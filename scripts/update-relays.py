#!/usr/bin/env python3
"""Check the three relays. Only --apply can dispatch updates or deploy code."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("rollout", Path(__file__).with_name("ssmcp-rollout.py"))
rollout = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rollout)
updater = rollout.updater
require = updater.require

METER = Path(__file__).resolve().parents[1]
WORKER = METER.parent / "ssmcp-worker"
REPO = "LIghtJUNction/meter"
WORKFLOW = "ssmcp-update.yml"
CF = "https://ssmcp.lightjunction.net.eu.org"
SITES = {**rollout.RESOURCES, "worker": CF + "/mcp"}
ISSUERS = {"ssmcp": "", "lmm_api": "/ssmcp", "worker": "/client-oauth"}
FIELDS = "databaseId,displayTitle,headBranch,headSha,event"


def request(url):
    try:
        return updater.decode_json(updater.HTTP().read(url, 65536, github=False))
    except updater.UpdateError as error:
        raise updater.UpdateError(f"{url}: {error}") from error


def check_sites(verify=(), revision=None):
    for site, resource in SITES.items():
        origin = resource.removesuffix("/mcp")
        metadata = request(origin + "/.well-known/oauth-protected-resource/mcp")
        require(metadata.get("resource") == resource
                and metadata.get("authorization_servers") == [origin + ISSUERS[site]],
                f"{site}: unexpected OAuth resource or issuer")
        if site == "worker":
            health = request(origin + "/healthz")
            require(health.get("ok") is True and health.get("service") == "ssmcp-worker",
                    "Worker is not ready")
        if site not in verify:
            continue
        info = request(origin + ("/ssmcp" if site == "lmm_api" else "") + "/oauth/relay/v1")
        require(info.get("schema_version") == 1 and info.get("resource") == resource
                and info.get("runtime") == ("worker" if site == "worker" else "native")
                and info.get("admin_path") == ("/ssmcp/oauth/admin" if site == "lmm_api" else "/account/admin")
                and info.get("billing_mode") in ("free", "quota", "prepaid", "wallet"),
                f"{site}: unexpected relay metadata")
        if site == "worker":
            require(info["billing_mode"] == "free" and info.get("receiver_revision") == revision,
                    "Worker billing mode or receiver revision differs from the deployment plan")


def command(directory, *args, capture=True):
    result = subprocess.run(args, cwd=directory, check=True, text=True, timeout=900 if args[0] == "npm" else 60,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE if capture else None,
                            env={**os.environ, "GH_HOST": "github.com", "GH_PROMPT_DISABLED": "1", "CI": "true"})
    return result.stdout.strip() if capture else ""


def synchronized(directory, repo):
    require(command(directory, "git", "branch", "--show-current") == "main"
            and not command(directory, "git", "status", "--porcelain", "--untracked-files=all"),
            f"{repo}: use a clean main checkout")
    sha = command(directory, "git", "rev-parse", "HEAD")
    require(re.fullmatch("[0-9a-f]{40}", sha) and sha == command(
        directory, "gh", "api", f"repos/{repo}/git/ref/heads/main", "--jq", ".object.sha"),
        f"{repo}: local HEAD differs from GitHub main")
    return sha


def workflow(sha, tag):
    token = secrets.token_hex(8)
    title = "SSMCP update " + token
    print(f"Dispatching {title} for {tag}", flush=True)
    command(METER, "gh", "workflow", "run", WORKFLOW, "-R", REPO, "--ref", "main",
            "-f", "rollout_id=" + token, "-f", "expected_tag=" + tag)
    for _ in range(24):
        rows = json.loads(command(METER, "gh", "run", "list", "-R", REPO, "--workflow", WORKFLOW,
                                  "--event", "workflow_dispatch", "--branch", "main", "--json", FIELDS))
        matches = [row for row in rows if row["displayTitle"] == title]
        if matches:
            break
        time.sleep(5)
    require(len(matches) == 1, "cannot identify a unique dispatch, stopping before Worker deployment")
    run_id = matches[0]["databaseId"]
    require(type(run_id) is int and run_id > 0, "invalid workflow run ID")
    identity = dict(databaseId=run_id, displayTitle=title, headBranch="main",
                    headSha=sha, event="workflow_dispatch")
    require(matches[0] == identity, "dispatched workflow does not match the local commit")
    print(f"https://github.com/{REPO}/actions/runs/{run_id}", flush=True)
    deadline = time.monotonic() + 2700
    while time.monotonic() < deadline:
        run = json.loads(command(METER, "gh", "run", "view", str(run_id), "-R", REPO,
                                 "--json", FIELDS + ",status,conclusion,jobs"))
        require(all(run[key] == value for key, value in identity.items()), "workflow identity changed")
        if run["status"] == "completed":
            require(run["conclusion"] == "success" and all(job["conclusion"] == "success" for job in run["jobs"])
                    and {"offline-checks", "release", "ssmcp", "lmm_api"} <= {job["name"] for job in run["jobs"]},
                    "Linux rollout failed or a required job did not run")
            return
        time.sleep(12)
    raise updater.UpdateError("workflow still pending, stopping before Worker deployment")


def worker_revision():
    source = (WORKER / "src/receiver-revision.js").read_text().strip()
    match = re.fullmatch(r'export const revision = "([0-9a-f]{40})";', source)
    require(match, "invalid Worker receiver revision")
    config = json.loads((WORKER / "wrangler.jsonc").read_text())
    require(config.get("name") == "ssmcp-worker" and config.get("routes") == [
        {"pattern": CF.removeprefix("https://"), "custom_domain": True}], "unexpected Worker target")
    return match[1]


def update(apply):
    if apply:
        meter = synchronized(METER, REPO)
        worker = synchronized(WORKER, "LIghtJUNction/ssmcp-worker")
    revision = worker_revision()
    release = rollout.resolve(updater.HTTP())
    check_sites()
    print(f"ssmcp → lmm_api: {release['tag']} ({release['source_sha']})")
    print(f"worker: receiver {revision}")
    if not apply:
        print("Dry run. Public metadata checked. No workflow or deployment started.")
        return
    workflow(meter, release["tag"])
    check_sites(rollout.RESOURCES)
    require(synchronized(WORKER, "LIghtJUNction/ssmcp-worker") == worker, "Worker changed during rollout")
    command(WORKER, "npm", "test", capture=False)
    require(synchronized(WORKER, "LIghtJUNction/ssmcp-worker") == worker
            and worker_revision() == revision, "Worker changed during testing")
    rollout.resolve(updater.HTTP(), expected_digest=release["manifest_sha256"])
    command(WORKER, "npm", "run", "deploy", "--", "--config", "wrangler.jsonc", "--keep-vars", capture=False)
    check_sites(SITES, revision)
    print("All three relays verified.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true", help="roll out Linux receivers, then test and deploy the Worker")
    mode.add_argument("--dry-run", action="store_true", help="check public metadata only (default)")
    try:
        update(parser.parse_args().apply)
    except (updater.UpdateError, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"Stopped: {error}")
