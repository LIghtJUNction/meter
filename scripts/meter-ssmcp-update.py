#!/usr/bin/env python3
"""Fixed-policy SSMCP updater. Run the installed file with python3 -I."""
import argparse
import contextlib
import datetime
import fcntl
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import signal
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

REPOSITORY = "LIghtJUNction/ssmcp"
API = "https://api.github.com/repos/" + REPOSITORY + "/releases/latest"
DOWNLOAD_BASE = "https://github.com/" + REPOSITORY + "/releases/download/"
CONFIG = Path("/etc/meter-ssmcp-update.json")
INSTALLED_HELPER = Path("/usr/local/libexec/meter-ssmcp-update.py")
LOCK = Path("/run/meter-ssmcp-update.lock")
TARGET = "x86_64-unknown-linux-gnu"
ARCHIVE = "ssmcp-" + TARGET + ".tar.gz"
BINARIES = ("ssmcp", "ssmcpd")
JSON_LIMIT = 1024 * 1024
ARCHIVE_LIMIT = 64 * 1024 * 1024
BINARY_LIMIT = 64 * 1024 * 1024
TAR_LIMIT = 128 * 1024 * 1024
TAG = re.compile(r"v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})")
SHA = re.compile(r"[0-9a-f]{64}")
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
ROOT_UID = 0
HANDLED_SIGNALS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)


class UpdateError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise UpdateError(message)


def version_tuple(tag):
    match = TAG.fullmatch(tag) if isinstance(tag, str) else None
    require(match is not None, "release must be a stable vMAJOR.MINOR.PATCH tag")
    return tuple(int(part) for part in match.groups())


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def file_hash(path):
    result = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(65536), b""):
            result.update(chunk)
    return result.hexdigest()


def decode_json(data):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON field")
            result[key] = value
        return result
    try:
        value = json.loads(data, object_pairs_hook=unique)
    except (ValueError, UnicodeError) as error:
        raise UpdateError("invalid JSON document") from error
    require(isinstance(value, dict), "JSON document must be an object")
    return value


def secure_path(path, directory=False):
    """Reject symlinks and any non-root or group/other-writable ancestor."""
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts, "unsafe absolute path")
    for item in (*reversed(path.parents), path):
        entry = item.lstat()
        require(entry.st_uid == ROOT_UID and not entry.st_mode & 0o022,
                "path must be root-owned and not group/other-writable: " + str(item))
        require(not stat.S_ISLNK(entry.st_mode), "symlink not allowed: " + str(item))
        wanted_directory = item != path or directory
        require(stat.S_ISDIR(entry.st_mode) if wanted_directory else stat.S_ISREG(entry.st_mode),
                "unexpected path type: " + str(item))
    return entry


class Configuration:
    def __init__(self, install_dir, services, resource):
        self.install_dir = Path(install_dir)
        self.services = services
        self.resource = resource
        parsed = urllib.parse.urlsplit(resource)
        self.metadata = urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, "/.well-known/oauth-protected-resource" + parsed.path, "", ""))

    @classmethod
    def load(cls):
        secure_path(CONFIG)
        require(CONFIG.stat().st_size <= 16384, "configuration is too large")
        data = decode_json(CONFIG.read_bytes())
        require(set(data) == {"install_dir", "services", "resource"}, "unexpected configuration fields")
        directory, services, resource = data["install_dir"], data["services"], data["resource"]
        require(isinstance(directory, str) and re.fullmatch(r"/[A-Za-z0-9_/-]+", directory)
                and directory != "/" and not directory.endswith("/") and "//" not in directory,
                "invalid install_dir")
        require(isinstance(services, list) and len(services) == 2 and len(set(services)) == 2
                and all(isinstance(unit, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]*\.service", unit)
                        for unit in services), "services must contain receiver then publisher")
        require(isinstance(resource, str), "resource must be HTTPS")
        parsed = urllib.parse.urlsplit(resource)
        require(parsed.scheme == "https" and parsed.hostname and parsed.path == "/mcp"
                and not parsed.username and not parsed.password and not parsed.query and not parsed.fragment
                and not any(character.isspace() for character in resource), "invalid MCP resource URL")
        secure_path(Path(directory), directory=True)
        return cls(directory, services, resource)


class RestrictedRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed_hosts):
        self.allowed_hosts = allowed_hosts

    def redirect_request(self, request, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        require(parsed.scheme == "https" and parsed.hostname in self.allowed_hosts
                and parsed.port in (None, 443) and not parsed.username and not parsed.password,
                "download redirected outside the permitted HTTPS hosts")
        return super().redirect_request(request, fp, code, msg, headers, newurl)


class HTTP:
    def read(self, url, limit, destination=None, github=True):
        parsed = urllib.parse.urlsplit(url)
        hosts = ({"api.github.com", "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}
                 if github else {parsed.hostname})
        # Explicit CA files and no proxy handler prevent caller environment overrides.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile="/etc/ssl/certs/ca-certificates.crt")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                            urllib.request.HTTPSHandler(context=context),
                                            RestrictedRedirect(hosts))
        request = urllib.request.Request(url, headers={
            "User-Agent": "meter-ssmcp-update/1", "Accept": "application/vnd.github+json" if url == API else "*/*",
            "Accept-Encoding": "identity"})
        started = time.monotonic()
        sink = io.BytesIO() if destination is None else open(destination, "wb")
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
                return sink.getvalue() if destination is None else total
        except urllib.error.HTTPError as error:
            raise UpdateError("HTTPS request failed with status " + str(error.code)) from error
        except (OSError, urllib.error.URLError) as error:
            raise UpdateError("HTTPS transport failed") from error


def asset_info(release, name, maximum):
    assets = release.get("assets")
    require(isinstance(assets, list), "release has no assets")
    matches = [item for item in assets if isinstance(item, dict) and item.get("name") == name]
    require(len(matches) == 1, "missing or duplicate release asset: " + name)
    asset = matches[0]
    expected = DOWNLOAD_BASE + release["tag_name"] + "/" + name
    require(asset.get("browser_download_url") == expected, "unexpected official asset URL")
    size = asset.get("size")
    require(type(size) is int and 0 < size <= maximum, "invalid asset size")
    digest = asset.get("digest")
    require(isinstance(digest, str) and digest.startswith("sha256:") and SHA.fullmatch(digest[7:]),
            "release asset lacks a SHA-256 digest")
    return {"url": expected, "size": size, "sha256": digest[7:]}


def manifest_asset(manifest, name, maximum):
    item = manifest.get("assets", {}).get(name, {})
    require(isinstance(item, dict) and type(item.get("size")) is int
            and 0 < item["size"] <= maximum and isinstance(item.get("sha256"), str)
            and SHA.fullmatch(item["sha256"]), "invalid manifest asset: " + name)
    return item


def discover(http):
    release = decode_json(http.read(API, JSON_LIMIT))
    tag = release.get("tag_name")
    version_tuple(tag)
    require(release.get("draft") is False and release.get("prerelease") is False,
            "draft and prerelease releases are not accepted")
    entry = asset_info(release, "RELEASE-MANIFEST.json", JSON_LIMIT)
    body = http.read(entry["url"], entry["size"])
    require(len(body) == entry["size"] and sha256(body) == entry["sha256"], "manifest digest mismatch")
    manifest = decode_json(body)
    require(manifest.get("schema_version") == 1 and manifest.get("repository") == REPOSITORY
            and manifest.get("tag") == tag and manifest.get("version") == tag[1:]
            and manifest.get("complete") is True
            and isinstance(manifest.get("source_sha"), str)
            and re.fullmatch(r"[0-9a-f]{40}", manifest["source_sha"]), "invalid completed release identity")
    require(isinstance(manifest.get("assets"), dict), "invalid manifest assets")
    archive = asset_info(release, ARCHIVE, ARCHIVE_LIMIT)
    recorded = manifest_asset(manifest, ARCHIVE, ARCHIVE_LIMIT)
    require(archive["sha256"] == recorded["sha256"] and archive["size"] == recorded["size"],
            "GitHub archive digest/size disagrees with manifest")
    builds = manifest.get("native_builds", [])
    require(isinstance(builds, list), "invalid native build records")
    selected = [build for build in builds if isinstance(build, dict) and build.get("target") == TARGET]
    require(len(selected) == 1, "missing or duplicate native build record")
    build = selected[0]
    require(build.get("tag") == tag and build.get("source_sha") == manifest["source_sha"]
            and build.get("asset") == ARCHIVE and build.get("sha256") == archive["sha256"]
            and build.get("executable_versions") == {name: name + " " + tag[1:] for name in BINARIES},
            "native build identity disagrees with manifest")
    for name in BINARIES:
        manifest_asset(manifest, name, BINARY_LIMIT)
    return manifest, archive, entry["sha256"]


def manifest_constraint(stream):
    # Old manual and unattended invocations have a terminal or empty stdin.
    # A CI pin can only reject a release, never select a URL, path or older version.
    if stream.isatty():
        return None
    value = stream.read(66)
    if not value:
        return None
    require(re.fullmatch(rb"[0-9a-f]{64}\n?", value), "invalid manifest constraint")
    return value.rstrip(b"\n").decode("ascii")


class BoundedReader:
    def __init__(self, source):
        self.source, self.total = source, 0

    def read(self, size=-1):
        size = TAR_LIMIT + 1 - self.total if size < 0 else min(size, TAR_LIMIT + 1 - self.total)
        chunk = self.source.read(size)
        self.total += len(chunk)
        require(self.total <= TAR_LIMIT, "archive expands beyond size limit")
        return chunk


def unpack(archive, stage, manifest):
    names, found, total = set(), set(), 0
    with gzip.open(archive, "rb") as compressed:
        with tarfile.open(fileobj=BoundedReader(compressed), mode="r|") as bundle:
            for member in bundle:
                name = member.name
                parts = PurePosixPath(name).parts
                require(name and not name.startswith("/") and "\\" not in name
                        and "\0" not in name and ".." not in parts and "." not in name.split("/")
                        and name not in names and len(names) < 256, "unsafe or duplicate archive entry")
                require("/".join(parts) == name.rstrip("/"), "non-canonical archive path")
                require(member.isfile() or member.isdir(), "archive links and special entries are forbidden")
                require(not member.mode & 0o7000 and 0 <= member.size <= BINARY_LIMIT,
                        "unsafe archive mode or member size")
                total += member.size
                require(total <= TAR_LIMIT, "archive member sizes exceed limit")
                names.add(name)
                if name not in BINARIES:
                    continue
                expected = manifest_asset(manifest, name, BINARY_LIMIT)
                require(member.isfile() and member.size == expected["size"], "binary archive size mismatch")
                source = bundle.extractfile(member)
                require(source is not None, "archive binary cannot be read")
                destination = stage / name
                with source, open(destination, "xb") as output:
                    for chunk in iter(lambda: source.read(65536), b""):
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
                require(file_hash(destination) == expected["sha256"], "extracted binary digest mismatch")
                with open(destination, "rb") as source:
                    header = source.read(64)
                require(len(header) == 64 and header[:6] == b"\x7fELF\x02\x01"
                        and int.from_bytes(header[18:20], "little") == 62, "binary is not Linux x86-64 ELF")
                destination.chmod(0o755)
                found.add(name)
    require(found == set(BINARIES), "archive lacks both binaries")


def executable_matches(running, installed, expected_hash):
    try:
        return os.path.samefile(running, installed) and file_hash(running) == expected_hash
    except OSError:
        return False


class System:
    def command(self, args, timeout=60):
        try:
            return subprocess.check_output(args, env=ENV, stderr=subprocess.DEVNULL,
                                           text=True, timeout=timeout).strip()
        except (OSError, subprocess.SubprocessError) as error:
            raise UpdateError("system command failed: " + Path(args[0]).name) from error

    def version(self, path):
        result = self.command([str(path), "--version"], timeout=10)
        require(result.startswith(path.name + " "), "unexpected binary version output")
        version = result.removeprefix(path.name + " ")
        version_tuple("v" + version)
        return version

    def change(self, action, services):
        self.command(["/usr/bin/systemctl", action, *services], timeout=90)

    def status(self, services, install_dir, expected):
        result = []
        for unit, binary in zip(services, ("ssmcpd", "ssmcp")):
            value = self.command(["/usr/bin/systemctl", "show", "--property=ActiveState,MainPID", unit], timeout=10)
            fields = dict(line.split("=", 1) for line in value.splitlines() if "=" in line)
            pid = fields.get("MainPID", "")
            healthy = False
            if fields.get("ActiveState") == "active" and pid.isdigit() and int(pid) > 1:
                executable = Path("/proc") / pid / "exe"
                try:
                    healthy = executable_matches(executable, install_dir / binary, expected[binary])
                except OSError:
                    healthy = False
            result.append({"service": unit, "active": fields.get("ActiveState") == "active",
                           "pid": int(pid) if pid.isdigit() else None, "executable_hash_ok": healthy})
        return result


def fsync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def replace_from_fd(descriptor, destination):
    descriptor_copy = os.dup(descriptor)
    os.lseek(descriptor_copy, 0, os.SEEK_SET)
    handle, temporary = tempfile.mkstemp(prefix=".restore-", dir=destination.parent)
    try:
        with os.fdopen(descriptor_copy, "rb") as source, os.fdopen(handle, "wb") as output:
            for chunk in iter(lambda: source.read(65536), b""):
                output.write(chunk)
            os.fchmod(output.fileno(), os.fstat(descriptor).st_mode & 0o777)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, destination)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


class Updater:
    def __init__(self, config, http=None, system=None):
        self.config = config
        self.http = http or HTTP()
        self.system = system or System()

    def health(self, hashes):
        statuses = self.system.status(self.config.services, self.config.install_dir, hashes)
        require(all(entry["active"] and entry["executable_hash_ok"] for entry in statuses),
                "service is inactive or running an unexpected executable")
        metadata = decode_json(self.http.read(self.config.metadata, JSON_LIMIT, github=False))
        require(metadata.get("resource") == self.config.resource
                and isinstance(metadata.get("authorization_servers"), list)
                and bool(metadata["authorization_servers"]), "protected-resource metadata identifies another instance")
        return statuses

    def wait_healthy(self, hashes):
        for attempt in range(6):
            try:
                return self.health(hashes)
            except UpdateError:
                if attempt == 5:
                    raise
                time.sleep(2)

    def run(self, apply=False, expected_digest=None):
        directory = self.config.install_dir
        current_versions, old_hashes = {}, {}
        for name in BINARIES:
            path = directory / name
            entry = secure_path(path)
            require(0 < entry.st_size <= BINARY_LIMIT, "invalid installed binary size")
            current_versions[name] = self.system.version(path)
            old_hashes[name] = file_hash(path)
        require(len(set(current_versions.values())) == 1, "installed binary versions differ")
        current = current_versions["ssmcp"]
        manifest, archive, digest = discover(self.http)
        require(expected_digest is None or expected_digest == digest, "latest release changed during rollout")
        candidate = manifest["version"]
        require(version_tuple("v" + candidate) >= version_tuple("v" + current), "release downgrade refused")
        record_path = directory / "RELEASE.json"
        if record_path.exists() or record_path.is_symlink():
            secure_path(record_path)
            require(record_path.stat().st_size <= 16384, "installed release record is too large")
            record = decode_json(record_path.read_bytes())
            require(record.get("repository") == REPOSITORY and record.get("version") == current
                    and record.get("binary_sha256") == old_hashes, "installed release record mismatch")
        failed_path = directory / "FAILED-RELEASE.json"
        failed = None
        if failed_path.exists() or failed_path.is_symlink():
            secure_path(failed_path)
            require(failed_path.stat().st_size <= 16384, "failed release record is too large")
            failed = decode_json(failed_path.read_bytes())
            require(failed.get("repository") == REPOSITORY
                    and isinstance(failed.get("source_sha"), str)
                    and re.fullmatch(r"[0-9a-f]{40}", failed["source_sha"])
                    and isinstance(failed.get("archive_sha256"), str)
                    and SHA.fullmatch(failed["archive_sha256"]), "invalid failed release record")
            version_tuple(failed.get("tag"))
        candidate_identity = {"tag": manifest["tag"], "source_sha": manifest["source_sha"],
                              "archive_sha256": archive["sha256"]}
        statuses = self.health(old_hashes)
        report = {"status": "update_available", "current_version": current, "candidate_version": candidate,
                  "resource": self.config.resource, "services": statuses,
                  "manifest_sha256": digest, "pinned": expected_digest is not None}
        expected = {name: manifest["assets"][name]["sha256"] for name in BINARIES}
        if current == candidate:
            require(old_hashes == expected, "installed binaries differ from the same official version")
            report["status"] = "up_to_date"
            return report
        if failed and all(failed.get(key) == value for key, value in candidate_identity.items()):
            report["status"] = "blocked_failed_release"
            report["failed_candidate"] = candidate_identity
            require(not apply, "candidate previously failed; inspect the instance and clear FAILED-RELEASE.json before retry")
            return report
        if not apply:
            return report
        with tempfile.TemporaryDirectory(prefix=".ssmcp-update-", dir=directory) as temporary:
            stage = Path(temporary)
            archive_path = stage / ARCHIVE
            self.http.read(archive["url"], archive["size"], destination=archive_path)
            require(archive_path.stat().st_size == archive["size"]
                    and file_hash(archive_path) == archive["sha256"], "archive digest mismatch")
            unpack(archive_path, stage, manifest)
            require(all(self.system.version(stage / name) == candidate for name in BINARIES),
                    "candidate binary version mismatch")
            with contextlib.ExitStack() as stack:
                old_descriptors = {}
                for name in BINARIES:
                    descriptor = os.open(directory / name, os.O_RDONLY | os.O_NOFOLLOW)
                    stack.callback(os.close, descriptor)
                    old_descriptors[name] = descriptor
                old_record = record_path.read_bytes() if record_path.exists() else None
                changed = False
                try:
                    # Existing processes keep their old inodes while both verified files are replaced.
                    changed = True
                    for name in BINARIES:
                        os.replace(stage / name, directory / name)
                    fsync_directory(directory)
                    self.system.change("restart", self.config.services)
                    report["services"] = self.wait_healthy(expected)
                    new_record = {"schema_version": 1, "repository": REPOSITORY, "tag": manifest["tag"],
                                  "version": candidate, "source_sha": manifest["source_sha"],
                                  "archive_sha256": archive["sha256"], "binary_sha256": expected,
                                  "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat()}
                    temporary_record = stage / "RELEASE.json"
                    temporary_record.write_text(json.dumps(new_record, indent=2) + "\n")
                    temporary_record.chmod(0o644)
                    with open(temporary_record, "rb") as source:
                        os.fsync(source.fileno())
                    os.replace(temporary_record, record_path)
                    failed_path.unlink(missing_ok=True)
                    fsync_directory(directory)
                except BaseException as original:
                    if changed:
                        # Old files stay open only for this transaction; no persistent backup is made.
                        for signum in HANDLED_SIGNALS:
                            signal.signal(signum, signal.SIG_IGN)
                        try:
                            for name, descriptor in old_descriptors.items():
                                replace_from_fd(descriptor, directory / name)
                            if old_record is None:
                                record_path.unlink(missing_ok=True)
                            else:
                                temporary_record = stage / "old-record"
                                temporary_record.write_bytes(old_record)
                                temporary_record.chmod(0o644)
                                os.replace(temporary_record, record_path)
                            fsync_directory(directory)
                            self.system.change("restart", self.config.services)
                            self.wait_healthy(old_hashes)
                        except BaseException as rollback:
                            raise UpdateError("update failed and rollback health failed; operator recovery required") from rollback
                        try:
                            failure = {"schema_version": 1, "repository": REPOSITORY, **candidate_identity,
                                       "failed_at": datetime.datetime.now(datetime.timezone.utc).isoformat()}
                            temporary_failure = stage / "failed-record"
                            temporary_failure.write_text(json.dumps(failure, indent=2) + "\n")
                            temporary_failure.chmod(0o644)
                            with open(temporary_failure, "rb") as source:
                                os.fsync(source.fileno())
                            os.replace(temporary_failure, failed_path)
                            fsync_directory(directory)
                        except (OSError, ValueError) as marker_error:
                            raise UpdateError("update failed; previous binaries restored and healthy, but failed-release marker could not be saved") from marker_error
                    raise UpdateError("update failed; previous binaries restored and healthy") from original
        report["status"] = "updated"
        return report


@contextlib.contextmanager
def operation_lock():
    secure_path(LOCK.parent, directory=True)
    descriptor = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        entry = os.fstat(descriptor)
        require(stat.S_ISREG(entry.st_mode) and entry.st_uid == 0 and not entry.st_mode & 0o022,
                "unsafe updater lock")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise UpdateError("another SSMCP update is in progress") from error
        yield
    finally:
        os.close(descriptor)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        require(os.geteuid() == 0, "run as root using the fixed installed helper")
        require(sys.flags.isolated, "python3 -I is required")
        require(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                "only Linux x86-64 is supported")
        secure_path(INSTALLED_HELPER)
        require(Path(__file__) == INSTALLED_HELPER, "run the fixed installed helper path")
        config = Configuration.load()
        def interrupted(signum, frame):
            raise UpdateError("update interrupted")
        for signum in HANDLED_SIGNALS:
            signal.signal(signum, interrupted)
        constraint = manifest_constraint(sys.stdin.buffer) if args.apply else None
        with operation_lock() if args.apply else contextlib.nullcontext():
            report = Updater(config).run(apply=args.apply, expected_digest=constraint)
        print(json.dumps(report, sort_keys=True))
        return 0
    except (UpdateError, OSError, ValueError, TypeError, tarfile.TarError) as error:
        message = str(error) if isinstance(error, UpdateError) else type(error).__name__
        print(json.dumps({"status": "failed", "error": message}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
