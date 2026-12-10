#!/usr/bin/env python3
"""Exercise the complete rollout with no network, git, account, or subprocess operations."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("update", Path(__file__).with_name("update-relays.py"))
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)


class RelayTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(patch.stopall)
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        patch.object(app.subprocess, "run", side_effect=AssertionError("real subprocess")).start()
        patch.object(app.updater.HTTP, "read", side_effect=AssertionError("real network")).start()
        patch.object(app.time, "sleep").start()
        patch.object(app.secrets, "token_hex", return_value="0" * 16).start()
        self.sha, self.revision = "a" * 40, "b" * 40
        self.pin = {"tag": "v1.2.3", "source_sha": "c" * 40, "manifest_sha256": "d" * 64}
        self.resolve = patch.object(app.rollout, "resolve", return_value=self.pin).start()
        patch.object(app, "worker_revision", return_value=self.revision).start()
        self.sites = {app.CF + "/healthz": {"ok": True, "service": "ssmcp-worker"}}
        for site, resource in app.SITES.items():
            origin = resource[:-4]
            self.sites[origin + "/.well-known/oauth-protected-resource/mcp"] = {
                "resource": resource, "authorization_servers": [origin + app.ISSUERS[site]]}
            prefix = "/ssmcp" if site == "lmm_api" else ""
            self.sites[origin + prefix + "/oauth/relay/v1"] = {
                "schema_version": 1, "runtime": "worker" if site == "worker" else "native",
                "resource": resource, "billing_mode": "free" if site == "worker" else "quota",
                "admin_path": "/ssmcp/oauth/admin" if prefix else "/account/admin",
                "receiver_revision": self.revision}
        self.http = patch.object(app, "request", side_effect=self.sites.__getitem__).start()
        self.row = dict(databaseId=81, displayTitle="SSMCP update " + "0" * 16, headBranch="main",
                        headSha=self.sha, event="workflow_dispatch")
        self.rows = [{**self.row, "databaseId": 82, "displayTitle": "SSMCP update other"}, self.row]
        self.run = dict(**self.row, status="completed", conclusion="success",
                        jobs=[dict(name=name, conclusion="success")
                              for name in ("offline-checks", "release", "ssmcp", "lmm_api")])
        self.calls = []
        self.status = ""
        self.remote = self.sha
        self.npm_failure = False
        patch.object(app, "command", side_effect=self.command).start()

    def command(self, directory, *args, capture=True):
        self.calls.append(args)
        if args[0] == "git":
            return {"branch": "main", "status": self.status, "rev-parse": self.sha}[args[1]]
        if args[0] == "npm":
            self.assertEqual(directory, app.WORKER)
            if self.npm_failure:
                raise subprocess.CalledProcessError(1, args)
            return ""
        self.assertEqual(args[0], "gh")
        if args[1] == "api":
            return self.remote
        if args[1:3] == ("workflow", "run"):
            self.assertIn("rollout_id=" + "0" * 16, args)
            self.assertIn("expected_tag=v1.2.3", args)
            return ""
        if args[1:3] == ("run", "list"):
            return json.dumps(self.rows)
        self.assertEqual(args[1:4], ("run", "view", "81"))
        return json.dumps(self.run)

    def test_default_plan_uses_public_metadata_only(self):
        app.update(False)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.http.call_count, 4)

    def test_selects_exact_run_and_checks_worker_separately(self):
        app.update(True)
        self.assertEqual([v for v in self.calls if v[0] == "npm"], [
            ("npm", "test"), ("npm", "run", "deploy", "--", "--config", "wrangler.jsonc", "--keep-vars")])
        self.assertEqual(self.resolve.call_args.kwargs["expected_digest"], self.pin["manifest_sha256"])

    def test_dirty_or_unsynced_checkout_stops_before_dispatch(self):
        for self.status, self.remote in [(" M x", self.sha), ("", "e" * 40)]:
            with self.assertRaises(app.updater.UpdateError):
                app.update(True)
        self.assertFalse(any("workflow" in call for call in self.calls))

    def test_mismatched_or_unhealthy_site_stops_before_dispatch(self):
        for endpoint in list(self.sites):
            if "/oauth/relay/" in endpoint:
                continue
            with patch.dict(self.sites, {endpoint: {}}), self.assertRaises(app.updater.UpdateError):
                app.update(True)
        self.assertFalse(any("workflow" in call for call in self.calls))

    def test_ambiguous_or_wrong_run_never_deploys(self):
        for self.rows in [[], [self.row, self.row], [dict(self.row, headSha="e" * 40)]]:
            with self.assertRaises(app.updater.UpdateError):
                app.update(True)
        self.assertFalse(any(call[0] == "npm" for call in self.calls))

    def test_missed_skipped_or_failed_job_stops_worker(self):
        for changed in (dict(conclusion="failure"), dict(jobs=self.run["jobs"][:-1]),
                        dict(jobs=[*self.run["jobs"][:-1], dict(name="lmm_api", conclusion="skipped")])):
            with patch.dict(self.run, changed), self.assertRaises(app.updater.UpdateError):
                app.update(True)
        self.assertFalse(any(call[0] == "npm" for call in self.calls))

    def test_worker_test_failure_blocks_deployment(self):
        self.npm_failure = True
        with self.assertRaises(subprocess.CalledProcessError):
            app.update(True)
        self.assertFalse(any("deploy" in call for call in self.calls))

    def test_wrong_deployed_worker_revision_fails_validation(self):
        self.sites[app.CF + "/oauth/relay/v1"]["receiver_revision"] = "e" * 40
        with self.assertRaisesRegex(app.updater.UpdateError, "revision"):
            app.update(True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
