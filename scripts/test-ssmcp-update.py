#!/usr/bin/env python3
"""Offline release/transaction checks; no live network, systemd, sudo or binaries."""
import hashlib
import gzip
import importlib.util
import io
import json
import os
import stat
import sys
import types
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True

SPEC = importlib.util.spec_from_file_location("ssmcp_update", Path(__file__).with_name("meter-ssmcp-update.py"))
updater = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(updater)
ROLLOUT = importlib.util.spec_from_file_location("rollout", Path(__file__).with_name("ssmcp-rollout.py"))
rollout = importlib.util.module_from_spec(ROLLOUT)
ROLLOUT.loader.exec_module(rollout)


def encoded(value):
    return (json.dumps(value, sort_keys=True) + "\n").encode()


def binary(name, version):
    header = bytearray(64)
    header[:6] = b"\x7fELF\x02\x01"
    header[18:20] = (62).to_bytes(2, "little")
    return bytes(header) + (name + " " + version).encode()


def fixture(version="0.15.0", unsafe=False):
    tag = "v" + version
    binaries = {name: binary(name, version) for name in updater.BINARIES}
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as bundle:
        for name, content in binaries.items():
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(content), 0o755
            bundle.addfile(entry, io.BytesIO(content))
        if unsafe:
            entry = tarfile.TarInfo("../escape")
            entry.size = 1
            bundle.addfile(entry, io.BytesIO(b"x"))
    archive = gzip.compress(stream.getvalue(), mtime=0)
    def digest(data):
        return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    identity = "a" * 40
    manifest = {
        "schema_version": 1, "repository": updater.REPOSITORY, "tag": tag,
        "version": version, "source_sha": identity, "complete": True,
        "assets": {name: digest(content) for name, content in binaries.items()},
        "native_builds": [{"target": updater.TARGET, "tag": tag, "source_sha": identity,
                          "asset": updater.ARCHIVE, "sha256": updater.sha256(archive),
                          "executable_versions": {name: name + " " + version for name in binaries}}],
    }
    manifest["assets"][updater.ARCHIVE] = digest(archive)
    manifest_body = encoded(manifest)
    release = {"tag_name": tag, "draft": False, "prerelease": False, "assets": []}
    urls = {}
    for name, content in [("RELEASE-MANIFEST.json", manifest_body), (updater.ARCHIVE, archive)]:
        url = updater.DOWNLOAD_BASE + tag + "/" + name
        release["assets"].append({"name": name, "browser_download_url": url,
                                  "digest": "sha256:" + updater.sha256(content), "size": len(content)})
        urls[url] = content
    urls[updater.API] = encoded(release)
    return urls, binaries, release, manifest


class FakeHTTP:
    def __init__(self, config, responses):
        self.responses = responses
        self.responses[config.metadata] = encoded({
            "resource": config.resource, "authorization_servers": ["https://test.example"]})
        self.calls = []

    def read(self, url, limit, destination=None, github=True):
        self.calls.append(url)
        data = self.responses[url]
        if destination is None:
            return data
        Path(destination).write_bytes(data)
        return len(data)


class FakeSystem:
    def __init__(self, config):
        self.config = config
        self.active = True
        self.actions = []
        self.running = self.hashes()
        self.fail_version = None

    def hashes(self):
        return {name: updater.file_hash(self.config.install_dir / name) for name in updater.BINARIES}

    def version(self, path):
        return Path(path).read_bytes()[64:].decode().split(" ")[1]

    def change(self, action, services):
        self.actions.append((action, services))
        self.active = action != "stop"
        if self.active:
            self.running = self.hashes()

    def status(self, services, install_dir, expected):
        failure = self.fail_version == self.version(install_dir / "ssmcp")
        return [{"service": service, "active": self.active, "pid": 123,
                 "executable_hash_ok": self.running[name] == expected[name] and not failure}
                for service, name in zip(services, ("ssmcpd", "ssmcp"))]


class UpdaterTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.config = updater.Configuration(self.directory, ["ssmcpd.service", "ssmcp.service"],
                                            "https://test.example/mcp")
        for name in updater.BINARIES:
            path = self.directory / name
            path.write_bytes(binary(name, "0.14.1"))
            path.chmod(0o755)
        self.original = {name: (self.directory / name).read_bytes() for name in updater.BINARIES}
        self.record = encoded({"repository": updater.REPOSITORY, "version": "0.14.1",
                               "binary_sha256": {name: updater.sha256(content)
                                                 for name, content in self.original.items()}})
        (self.directory / "RELEASE.json").write_bytes(self.record)
        self.addCleanup(patch.stopall)
        patch.object(updater, "secure_path", side_effect=lambda path, directory=False: Path(path).stat()).start()
        patch.object(updater.time, "sleep").start()
        patch.object(updater.signal, "signal").start()

    def prepared(self, version="0.15.0", unsafe=False):
        responses, binaries, release, manifest = fixture(version, unsafe)
        http = FakeHTTP(self.config, responses)
        system = FakeSystem(self.config)
        return updater.Updater(self.config, http, system), binaries, release, manifest

    def assert_original(self, failed=False):
        for name, content in self.original.items():
            self.assertEqual((self.directory / name).read_bytes(), content)
        self.assertEqual((self.directory / "RELEASE.json").read_bytes(), self.record)
        expected = {"ssmcp", "ssmcpd", "RELEASE.json"}
        if failed:
            expected.add("FAILED-RELEASE.json")
        self.assertEqual(set(path.name for path in self.directory.iterdir()), expected)

    def test_optional_dispatch_constraints(self):
        runner, _, _, _ = self.prepared()
        for identifier, tag in (("A" * 16, ""), ("a" * 15, ""), ("a" * 16 + "\n", ""),
                                ("", "main"), ("", "v01.2.3"), ("", "v1.2.3\n")):
            with self.subTest(identifier=identifier, tag=tag), self.assertRaises(rollout.updater.UpdateError):
                rollout.resolve(runner.http, identifier, tag)
        self.assertEqual(runner.http.calls, [])
        with self.assertRaisesRegex(rollout.updater.UpdateError, "expected tag"):
            rollout.resolve(runner.http, expected_tag="v0.14.1")
        pin = rollout.resolve(runner.http, "0123456789abcdef", "v0.15.0")
        self.assertEqual(pin, rollout.resolve(runner.http))
        self.assertEqual(pin["tag"], "v0.15.0")
        self.assertEqual(pin["source_sha"], "a" * 40)
        self.assertEqual(set(pin), {"tag", "source_sha", "archive_sha256", "manifest_sha256"})
        self.assert_original()

    def test_manifest_stdin_accepts_only_optional_digest(self):
        self.assertIsNone(updater.manifest_constraint(io.BytesIO()))
        terminal = io.BytesIO(b"ignored")
        terminal.isatty = lambda: True
        self.assertIsNone(updater.manifest_constraint(terminal))
        for value in [b"a" * 64, b"b" * 64 + b"\n"]:
            self.assertEqual(updater.manifest_constraint(io.BytesIO(value)), value.decode().strip())
        for value in [b"\n", b"A" * 64, b"a" * 63, b"f" * 64 + b"\nX", b"https://example.com"]:
            with self.subTest(value=value), self.assertRaises(updater.UpdateError):
                updater.manifest_constraint(io.BytesIO(value))

    def test_rollout_rejects_drift_before_archive_download(self):
        runner, _, release, _ = self.prepared()
        digest = rollout.resolve(runner.http)["manifest_sha256"]
        # Even a fresh, self-consistent release manifest under the same tag is a different pin.
        asset = release["assets"][0]
        replacement = runner.http.responses[asset["browser_download_url"]] + b" "
        runner.http.responses[asset["browser_download_url"]] = replacement
        asset.update(size=len(replacement), digest="sha256:" + updater.sha256(replacement))
        runner.http.responses[updater.API] = encoded(release)
        for changed in [runner, self.prepared("0.15.1")[0]]:
            with self.assertRaisesRegex(rollout.updater.UpdateError, "changed during rollout"):
                rollout.resolve(changed.http, expected_digest=digest)
            with self.assertRaisesRegex(updater.UpdateError, "changed during rollout"):
                changed.run(apply=True, expected_digest=digest)
            self.assertFalse(any(url.endswith(".tar.gz") for url in changed.http.calls))
            self.assertEqual(changed.system.actions, [])
        self.assert_original()

    def test_pinned_update_and_legacy_receipt(self):
        runner, _, _, _ = self.prepared()
        pin = rollout.resolve(runner.http)
        for status in ["updated", "up_to_date"]:
            report = runner.run(apply=True, expected_digest=pin["manifest_sha256"])
            report["resource"] = rollout.RESOURCES["ssmcp"]
            self.assertEqual(report["status"], status)
            self.assertEqual(rollout.verify_result(report, "ssmcp", pin), "pinned")
            del report["pinned"], report["manifest_sha256"]
            self.assertEqual(rollout.verify_result(report, "ssmcp", pin), "legacy")
            for changed in [dict(status="blocked_failed_release"), dict(candidate_version="0.15.1"),
                            dict(resource=rollout.RESOURCES["lmm_api"]), dict(services=[]),
                            dict(manifest_sha256="0" * 64, pinned=True),
                            dict(manifest_sha256=pin["manifest_sha256"], pinned=False)]:
                with self.subTest(changed=changed), self.assertRaises(rollout.updater.UpdateError):
                    rollout.verify_result({**report, **changed}, "ssmcp", pin)
            report["services"][0]["executable_hash_ok"] = False
            with self.assertRaises(rollout.updater.UpdateError):
                rollout.verify_result(report, "ssmcp", pin)
        self.assertEqual(len(runner.system.actions), 1)

    def test_check_reports_candidate_without_write_or_restart(self):
        runner, _, _, _ = self.prepared()
        result = runner.run()
        self.assertEqual(result["status"], "update_available")
        self.assertEqual(runner.system.actions, [])
        self.assertFalse(any(url.endswith(".tar.gz") for url in runner.http.calls))
        self.assert_original()

    def test_same_version_does_not_download_archive_or_restart(self):
        runner, _, _, _ = self.prepared("0.14.1")
        self.assertEqual(runner.run(apply=True)["status"], "up_to_date")
        self.assertEqual(runner.system.actions, [])
        self.assertFalse(any(url.endswith(".tar.gz") for url in runner.http.calls))
        self.assert_original()

    def test_downgrade_refused_before_changes(self):
        runner, _, _, _ = self.prepared("0.13.9")
        with self.assertRaisesRegex(updater.UpdateError, "downgrade"):
            runner.run(apply=True)
        self.assertEqual(runner.system.actions, [])
        self.assert_original()

    def test_bad_manifest_digest_refused(self):
        runner, _, _, _ = self.prepared()
        key = next(url for url in runner.http.responses if url.endswith("RELEASE-MANIFEST.json"))
        runner.http.responses[key] = b"{}"
        with self.assertRaisesRegex(updater.UpdateError, "manifest digest"):
            runner.run(apply=True)
        self.assertEqual(runner.system.actions, [])
        self.assert_original()

    def test_bad_archive_digest_refused_before_services_restart(self):
        runner, _, _, _ = self.prepared()
        key = next(url for url in runner.http.responses if url.endswith(".tar.gz"))
        data = runner.http.responses[key]
        runner.http.responses[key] = b"X" + data[1:]
        with self.assertRaisesRegex(updater.UpdateError, "archive digest"):
            runner.run(apply=True)
        self.assertEqual(runner.system.actions, [])
        self.assert_original()

    def test_missing_github_digest_refused(self):
        runner, _, release, _ = self.prepared()
        del release["assets"][1]["digest"]
        runner.http.responses[updater.API] = encoded(release)
        with self.assertRaisesRegex(updater.UpdateError, "SHA-256 digest"):
            runner.run(apply=True)
        self.assert_original()

    def test_paper_and_prerelease_rejected(self):
        for tag, prerelease in [("paper-v0.4", False), ("v0.15.0", True)]:
            with self.subTest(tag=tag, prerelease=prerelease):
                runner, _, release, _ = self.prepared()
                release.update(tag_name=tag, prerelease=prerelease)
                runner.http.responses[updater.API] = encoded(release)
                with self.assertRaises(updater.UpdateError):
                    runner.run(apply=True)
                self.assert_original()

    def test_unsafe_archive_refused_before_services_restart(self):
        runner, _, _, _ = self.prepared(unsafe=True)
        with self.assertRaisesRegex(updater.UpdateError, "unsafe"):
            runner.run(apply=True)
        self.assertEqual(runner.system.actions, [])
        self.assert_original()

    def test_success_updates_only_binaries_and_record(self):
        runner, binaries, _, _ = self.prepared()
        self.assertEqual(runner.run(apply=True)["status"], "updated")
        for name, content in binaries.items():
            self.assertEqual((self.directory / name).read_bytes(), content)
        record = json.loads((self.directory / "RELEASE.json").read_bytes())
        self.assertEqual(record["version"], "0.15.0")
        self.assertEqual(record["binary_sha256"], runner.system.running)
        self.assertEqual([action for action, _ in runner.system.actions], ["restart"])
        self.assertEqual(set(path.name for path in self.directory.iterdir()), {"ssmcp", "ssmcpd", "RELEASE.json"})

    def test_failed_new_process_restores_files_record_and_old_processes(self):
        runner, _, _, _ = self.prepared()
        runner.system.fail_version = "0.15.0"
        with self.assertRaisesRegex(updater.UpdateError, "previous binaries restored and healthy"):
            runner.run(apply=True)
        self.assert_original(failed=True)
        self.assertEqual([action for action, _ in runner.system.actions], ["restart", "restart"])
        self.assertTrue(runner.system.active)
        self.assertEqual(runner.system.running, {name: updater.sha256(content)
                                               for name, content in self.original.items()})

    def test_second_atomic_replace_failure_restores_the_first_binary(self):
        runner, _, _, _ = self.prepared()
        actual_replace = updater.os.replace
        injected = False
        def replace(source, destination):
            nonlocal injected
            source = Path(source)
            if source.name == "ssmcpd" and source.parent.name.startswith(".ssmcp-update-") and not injected:
                injected = True
                raise OSError("simulated second replacement failure")
            return actual_replace(source, destination)
        with patch.object(updater.os, "replace", side_effect=replace):
            with self.assertRaisesRegex(updater.UpdateError, "previous binaries restored and healthy"):
                runner.run(apply=True)
        self.assertTrue(injected)
        self.assert_original(failed=True)
        self.assertEqual([action for action, _ in runner.system.actions], ["restart"])

    def test_failed_candidate_is_blocked_without_archive_download_or_restart(self):
        first, _, _, _ = self.prepared()
        first.system.fail_version = "0.15.0"
        with self.assertRaisesRegex(updater.UpdateError, "previous binaries restored and healthy"):
            first.run(apply=True)
        second, _, _, _ = self.prepared()
        self.assertEqual(second.run()["status"], "blocked_failed_release")
        with self.assertRaisesRegex(updater.UpdateError, "candidate previously failed"):
            second.run(apply=True)
        self.assertFalse(any(url.endswith(".tar.gz") for url in second.http.calls))
        self.assertEqual(second.system.actions, [])
        self.assert_original(failed=True)

    def test_new_candidate_updates_and_clears_old_failure_marker(self):
        first, _, _, _ = self.prepared()
        first.system.fail_version = "0.15.0"
        with self.assertRaises(updater.UpdateError):
            first.run(apply=True)
        second, _, _, _ = self.prepared("0.15.1")
        self.assertEqual(second.run(apply=True)["status"], "updated")
        self.assertFalse((self.directory / "FAILED-RELEASE.json").exists())
        self.assertEqual(second.system.version(self.directory / "ssmcp"), "0.15.1")

    def test_marker_write_failure_keeps_the_restored_processes_healthy(self):
        runner, _, _, _ = self.prepared()
        runner.system.fail_version = "0.15.0"
        actual_replace = updater.os.replace
        def replace(source, destination):
            if Path(destination).name == "FAILED-RELEASE.json":
                raise OSError("simulated marker write failure")
            return actual_replace(source, destination)
        with patch.object(updater.os, "replace", side_effect=replace):
            with self.assertRaisesRegex(updater.UpdateError, "restored and healthy, but failed-release marker"):
                runner.run(apply=True)
        self.assert_original()
        self.assertTrue(runner.system.active)
        self.assertEqual(runner.system.version(self.directory / "ssmcp"), "0.14.1")
        self.assertEqual([action for action, _ in runner.system.actions], ["restart", "restart"])

    def test_wrong_instance_metadata_refused_before_changes(self):
        runner, _, _, _ = self.prepared()
        runner.http.responses[self.config.metadata] = encoded({
            "resource": "https://other.example/mcp", "authorization_servers": ["https://other.example"]})
        with self.assertRaisesRegex(updater.UpdateError, "another instance"):
            runner.run(apply=True)
        self.assertEqual(runner.system.actions, [])
        self.assert_original()



class FilesystemIdentityTests(unittest.TestCase):
    def test_hardlink_at_another_path_has_the_same_executable_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root / "old-version"
            installed = root / "ssmcpd"
            original.write_bytes(b"same executable")
            os.link(original, installed)
            self.assertTrue(updater.executable_matches(original, installed, updater.file_hash(installed)))

    def test_same_bytes_in_another_inode_are_not_the_running_installation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root / "old-version"
            installed = root / "ssmcpd"
            original.write_bytes(b"same executable")
            installed.write_bytes(b"same executable")
            self.assertFalse(updater.executable_matches(original, installed, updater.file_hash(installed)))

    def test_root_owned_path_is_accepted_and_unsafe_ancestors_are_rejected(self):
        target = Path("/locked/install/ssmcpd")
        def entry(path, bad=None):
            is_target = path == target
            value = types.SimpleNamespace(st_uid=0,
                                          st_mode=(stat.S_IFREG if is_target else stat.S_IFDIR) | 0o755)
            if path == Path("/locked") and bad == "writable":
                value.st_mode |= 0o020
            if path == Path("/locked") and bad == "owner":
                value.st_uid = 1000
            if path == Path("/locked") and bad == "symlink":
                value.st_mode = stat.S_IFLNK | 0o777
            return value
        with patch.object(Path, "lstat", autospec=True, side_effect=entry):
            updater.secure_path(target)
        for bad in ["writable", "owner", "symlink"]:
            with self.subTest(bad=bad):
                with patch.object(Path, "lstat", autospec=True,
                                  side_effect=lambda path: entry(path, bad)):
                    with self.assertRaises(updater.UpdateError):
                        updater.secure_path(target)


if __name__ == "__main__":
    unittest.main(verbosity=2)
