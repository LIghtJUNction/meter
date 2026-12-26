#!/usr/bin/env python3
"""Verify the same official SSMCP release on each leg of a rolling update."""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("updater", Path(__file__).with_name("meter-ssmcp-update.py"))
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)
require = updater.require

# These identities only check the response. The remote helper owns the URLs it uses.
RESOURCES = {"ssmcp": "https://ssmcp.lmm.best/mcp", "lmm_api": "https://api.lmm.best/mcp"}


class RolloutHTTP(updater.HTTP):
    """Attach optional GH_TOKEN/GITHUB_TOKEN only for the GitHub API metadata request."""

    def read(self, url, limit, destination=None, github=True):
        token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
        if url != updater.API or not token or destination is not None:
            return super().read(url, limit, destination=destination, github=github)
        require(re.fullmatch(r"[!-~]+", token) is not None, "invalid GitHub API token format")
        parsed = urllib.parse.urlsplit(url)
        hosts = {"api.github.com", "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"} if github else {parsed.hostname}
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile="/etc/ssl/certs/ca-certificates.crt")
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=context),
            updater.RestrictedRedirect(hosts),
        )
        request = urllib.request.Request(url, headers={
            "User-Agent": "meter-ssmcp-update/1",
            "Accept": "application/vnd.github+json",
            "Accept-Encoding": "identity",
            "Authorization": f"Bearer {token}",
        })
        started = time.monotonic()
        sink = io.BytesIO()
        try:
            with contextlib.closing(sink), opener.open(request, timeout=20) as response:
                require(response.status == 200, "download did not return HTTP 200")
                length = response.headers.get("Content-Length")
                if length is not None:
                    require(length.isdigit() and int(length) <= limit, "download exceeds size limit")
                total = 0
                for chunk in iter(lambda: response.read(65536), b""):
                    total += len(chunk)
                    require(total <= limit and time.monotonic() - started < 180,
                            "download exceeds size or duration limit")
                    sink.write(chunk)
                if length is not None:
                    require(total == int(length), "incomplete download")
                return sink.getvalue()
        except urllib.error.HTTPError as error:
            raise updater.UpdateError("HTTPS request failed with status " + str(error.code)) from error
        except (OSError, urllib.error.URLError) as error:
            raise updater.UpdateError("HTTPS transport failed") from error


def resolve(http, rollout_id="", expected_tag="", expected_digest=None):
    require(not rollout_id or re.fullmatch("[0-9a-f]{16}", rollout_id), "invalid rollout ID")
    if expected_tag:
        updater.version_tuple(expected_tag)
    if expected_digest is not None:
        require(updater.SHA.fullmatch(expected_digest), "missing or invalid pinned manifest SHA-256")
    manifest, archive, digest = updater.discover(http)
    require(not expected_tag or expected_tag == manifest["tag"], "latest release differs from expected tag")
    require(expected_digest is None or expected_digest == digest, "latest release changed during rollout")
    return {"tag": manifest["tag"], "source_sha": manifest["source_sha"],
            "archive_sha256": archive["sha256"], "manifest_sha256": digest}


def verify_result(report, site, release):
    require(site in RESOURCES and report.get("resource") == RESOURCES[site], "wrong receiver identity")
    require(report.get("status") in ("updated", "up_to_date")
            and report.get("candidate_version") == release["tag"][1:], "unexpected update status or version")
    services = report.get("services")
    require(isinstance(services, list) and len(services) == 2 and all(
        isinstance(item, dict) and item.get("active") is True and item.get("executable_hash_ok") is True
        for item in services), "expected two healthy verified services")
    if "manifest_sha256" in report or "pinned" in report:
        require(report.get("manifest_sha256") == release["manifest_sha256"] and report.get("pinned") is True,
                "remote helper did not apply the pinned manifest")
        return "pinned"
    # Legacy helpers ignore stdin and report the applied version only.
    return "legacy"


def summary(line):
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            print(line, file=stream)


def main():
    require(len(sys.argv) == 2 and sys.argv[1] in ("pin", "before", "after"), "invalid rollout step")
    http = RolloutHTTP()
    if sys.argv[1] == "pin":
        release = resolve(http, os.environ.get("ROLLOUT_ID", ""), os.environ.get("EXPECTED_TAG", ""))
        for key, value in release.items():
            print(f"{key}={value}")
        summary(f"SSMCP **{release['tag']}** · source `{release['source_sha']}` · manifest `{release['manifest_sha256']}`")
        return
    site = os.environ.get("SSMCP_SITE")
    require(site in RESOURCES, "unknown receiver")
    digest = os.environ.get("SSMCP_MANIFEST_SHA256", "")
    if sys.argv[1] == "before":
        resolve(http, expected_digest=digest)
        return
    data = sys.stdin.buffer.read(65537)
    require(len(data) <= 65536, "oversized remote report")
    report = updater.decode_json(data)
    release = resolve(http, expected_digest=digest)
    verification = verify_result(report, site, release)
    if verification == "legacy":
        print("::warning::Legacy helper verified by version and surrounding manifest checks only.")
    line = f"{site} · {release['tag']} · {report['status']} · {verification}"
    print(line)
    summary(line)


if __name__ == "__main__":
    try:
        main()
    except updater.UpdateError as error:
        sys.exit(str(error))
