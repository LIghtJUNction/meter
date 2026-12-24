#!/usr/bin/env python3
"""Exercise real Meter login routes using isolated state and a local HTTPS OIDC provider.

Only Python's standard library and openssl are needed. All keys/accounts are synthetic.
The bundled WebPKI mount client MUST reject our private fixture CA; directory contents
are intentionally covered separately by Rust load/render tests, not claimed here.
"""
import argparse
import base64
import contextlib
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit


def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def run(*args, data=None):
    return subprocess.run(args, input=data, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE).stdout


def reserve_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def account_key(issuer, subject):
    return "oidc-" + hashlib.sha256((issuer + "\0" + subject).encode()).hexdigest()


def signed_cookie(secret, kind, value):
    payload = f"{kind}.{value}.{int(time.time()) + 300}"
    signature = b64(hmac.digest(secret.encode(), payload.encode(), "sha256"))
    return f"__Host-meter={payload}.{signature}"


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs = []

    def handle_starttag(self, tag, attrs):
        self.hrefs += [value for name, value in attrs if name == "href"]


class Provider:
    def __init__(self, root, fixture):
        self.private_key = fixture / "test-rsa-private.pem"
        assert self.private_key.is_file(), self.private_key
        ca_key, ca_cert = root / "ca-key.pem", root / "ca.pem"
        csr, leaf = root / "leaf.csr", root / "leaf.pem"
        extensions = root / "extensions.cnf"
        extensions.write_text("basicConstraints=critical,CA:FALSE\n"
                              "keyUsage=critical,digitalSignature,keyEncipherment\n"
                              "extendedKeyUsage=serverAuth\n"
                              "subjectKeyIdentifier=hash\n"
                              "authorityKeyIdentifier=keyid:always\n"
                              "subjectAltName=DNS:localhost,IP:127.0.0.1\n")
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-keyout", str(ca_key), "-out", str(ca_cert), "-days", "1", "-subj",
            "/CN=Mount Browser Test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
            "-addext", "authorityKeyIdentifier=keyid:always")
        ca_key.chmod(0o600)
        run("openssl", "req", "-new", "-key", str(self.private_key), "-out", str(csr),
            "-subj", "/CN=localhost")
        run("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAkey",
            str(ca_key), "-set_serial", "1", "-days", "1", "-sha256", "-extfile",
            str(extensions), "-out", str(leaf))
        modulus = run("openssl", "rsa", "-in", str(self.private_key), "-noout", "-modulus")
        modulus = bytes.fromhex(modulus.decode().strip().split("=", 1)[1])
        public = run("openssl", "pkey", "-in", str(self.private_key), "-text_pub", "-noout")
        exponent = int(re.search(rb"Exponent: (\d+)", public)[1])
        self.jwk = dict(kty="RSA", kid="fixture", use="sig", alg="RS256", n=b64(modulus),
                        e=b64(exponent.to_bytes((exponent.bit_length() + 7) // 8, "big")))
        self.codes, self.events = {}, []
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def reply(self, status, value=None, **headers):
                body = b"" if value is None else json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Content-Type", "application/json")
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                path = urlsplit(self.path)
                provider.events.append(("GET", path.path))
                if path.path == "/authorize":
                    args = {key: values[0] for key, values in parse_qs(path.query).items()}
                    assert args["client_id"] == "mount-test-client"
                    assert args["response_type"] == "code"
                    assert args["code_challenge_method"] == "S256"
                    assert args["redirect_uri"] == provider.issuer + "/ssmcp/oauth/identity/callback"
                    code = os.urandom(16).hex()
                    provider.codes[code] = args
                    self.reply(303, Location=args["redirect_uri"] + "?" + urlencode(
                        dict(code=code, state=args["state"], iss=provider.issuer)))
                elif path.path == "/jwks":
                    self.reply(200, {"keys": [provider.jwk]})
                elif path.path == "/userinfo":
                    assert self.headers["Authorization"] == "Bearer fixture-access"
                    self.reply(200, {"sub": "123", "preferred_username": "fixture-user"})
                else:
                    self.reply(404)

            def do_POST(self):
                provider.events.append(("POST", self.path))
                assert self.path == "/token"
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                args = {key: values[0] for key, values in parse_qs(body).items()}
                original = provider.codes.pop(args["code"])
                assert args["grant_type"] == "authorization_code"
                assert args["client_id"] == original["client_id"]
                assert args["redirect_uri"] == original["redirect_uri"]
                assert b64(hashlib.sha256(args["code_verifier"].encode()).digest()) == original["code_challenge"]
                now = int(time.time())
                claims = dict(iss=provider.issuer, sub="123", aud=args["client_id"], exp=now + 120,
                              iat=now, nonce=original["nonce"])
                header = b64(json.dumps(dict(alg="RS256", kid="fixture"), separators=(",", ":")).encode())
                payload = b64(json.dumps(claims, separators=(",", ":")).encode())
                signed = (header + "." + payload).encode()
                signature = run("openssl", "dgst", "-sha256", "-sign", str(provider.private_key), data=signed)
                self.reply(200, dict(access_token="fixture-access", token_type="Bearer",
                                     id_token=signed.decode() + "." + b64(signature)))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(leaf, self.private_key)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.issuer = f"https://127.0.0.1:{self.server.server_port}"
        self.ca_cert = ca_cert
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def authorize(self, url):
        parts = urlsplit(url)
        assert parts.scheme == "https" and parts.netloc == urlsplit(self.issuer).netloc
        context = ssl.create_default_context(cafile=str(self.ca_cert))
        connection = http.client.HTTPSConnection(parts.hostname, parts.port, context=context, timeout=3)
        try:
            connection.request("GET", parts.path + "?" + parts.query)
            response = connection.getresponse()
            response.read()
            assert response.status == 303
            return response.headers["Location"]
        finally:
            connection.close()


class Meter:
    def __init__(self, binary, root, origin, keys, provider=None, *, docs=False, public_origin=None, wallet=False, personal_routes=False):
        root.mkdir(mode=0o700)
        public_origin = public_origin or origin
        self.origin, self.port = origin, reserve_port()
        config = root / "meter.toml"
        config.write_text(f'''listen = "127.0.0.1:{self.port}"
public_url = "{public_origin}"
state_dir = "{root / 'state'}"
session_key_env = "MOUNT_TEST_SESSION"
receiver_key_env = "MOUNT_TEST_RECEIVER"
metering_key_env = "MOUNT_TEST_INTERNAL"
oauth_issuer_path = "{'/ssmcp' if provider and public_origin == origin else ''}"
[oauth.github]
client_id = "fixture-github-client"
client_secret_env = "MOUNT_TEST_GITHUB"
redirect_uri = "{public_origin}/oauth/callback/github"
[commerce]
enabled = false
''')
        if personal_routes:
            state = root / "state"
            state.mkdir(mode=0o700)
            # Synthetic operator-provisioned empty registry; runtime never
            # automatically creates a production registry when it is missing.
            registry = state / "personal-route-registry.json"
            if personal_routes != "missing":
                registry.write_text("corrupt fixture" if personal_routes == "corrupt" else json.dumps({"schema":1,"revision":0,"routes":{},"aliases":{}}))
                registry.chmod(0o600)
            config.write_text(config.read_text().replace("[oauth.github]", "personal_route_registry_v1 = true\n[oauth.github]", 1))
        if wallet:
            # No listener is installed. Browser identity must not reserve or charge a frame.
            keys = dict(keys, MOUNT_TEST_WALLET=os.urandom(32).hex())
            with config.open("a") as stream:
                stream.write(f'[lmm_wallet]\nsocket = "{root}/fixture.sock"\ntoken_env = "MOUNT_TEST_WALLET"\n')
        if docs:
            with config.open("a") as stream:
                stream.write('''[docs]
repository = "example/documentation"
branch = "main"
content_root = "docs"
token_env = "MOUNT_TEST_DOCS"
default_locale = "en"
''')
        if provider:
            with config.open("a") as stream:
                stream.write(f'''[publisher_frontend]
origin = "{origin}"
[publisher_frontend.oidc]
issuer = "{provider.issuer}"
authorization_endpoint = "{provider.issuer}/authorize"
token_endpoint = "{provider.issuer}/token"
userinfo_endpoint = "{provider.issuer}/userinfo"
jwks_uri = "{provider.issuer}/jwks"
client_id = "mount-test-client"
ca_file = "{provider.ca_cert}"
require_issuer = true
profile_handles = true
''')
        self.diagnostics = tempfile.TemporaryFile()
        self.process = subprocess.Popen([str(binary), str(config)], env=dict(os.environ, **keys),
                                        stdout=self.diagnostics, stderr=self.diagnostics)
        for _ in range(100):
            if self.process.poll() is not None:
                break
            try:
                if self.request("/healthz")[0] == 200:
                    return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.05)
        self.diagnostics.seek(0)
        raise AssertionError("Meter did not start: " + self.diagnostics.read().decode())

    def request(self, path, cookie=None, host=None, *, method="GET", body=None, origin=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=12)
        headers = {"Host": host or urlsplit(self.origin).netloc}
        if cookie:
            headers["Cookie"] = cookie
        if origin is not None:
            headers["Origin"] = origin
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.headers, response.read().decode()
        finally:
            connection.close()

    def close(self):
        self.process.terminate()
        self.process.wait(timeout=5)
        self.diagnostics.close()


def main(binary, fixtures):
    checked = []
    with tempfile.TemporaryDirectory(prefix="mount-browser-process-") as temporary, contextlib.ExitStack() as stack:
        root = Path(temporary)
        provider = Provider(root, fixtures)
        stack.callback(provider.close)
        keys = {name: os.urandom(32).hex() for name in
                ("MOUNT_TEST_SESSION", "MOUNT_TEST_RECEIVER", "MOUNT_TEST_INTERNAL", "MOUNT_TEST_GITHUB", "MOUNT_TEST_DOCS")}
        standalone = Meter(binary, root / "standalone", provider.issuer.replace("127.0.0.1", "localhost"), keys, docs=True)
        stack.callback(standalone.close)
        hosted = Meter(binary, root / "hosted", provider.issuer, keys, provider)
        stack.callback(hosted.close)
        github = signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", "github-123")
        status, headers, _ = standalone.request("/account/mounts")
        assert status == 303 and headers["Location"] == "/oauth/github"
        status, headers, _ = standalone.request(headers["Location"])
        assert status == 303 and urlsplit(headers["Location"]).netloc == "github.com"
        fields = parse_qs(urlsplit(headers["Location"]).query)
        assert fields["redirect_uri"] == [standalone.origin + "/oauth/callback/github"]
        assert standalone.request("/account/mounts?path=%2F..", github)[0] == 400
        assert standalone.request("/ssmcp/mounts")[0] == 404
        checked.append("standalone signed-in boundary and same-service GitHub callback")

        for cookie in (None, github, signed_cookie(keys["MOUNT_TEST_SESSION"], "oidc-web1",
                       account_key("https://other.invalid", "session") + "~" + account_key(provider.issuer, "123"))):
            status, headers, _ = hosted.request("/ssmcp/mounts", cookie)
            assert status == 303 and headers["Location"] == "/ssmcp/mounts/login"
        for path in ("/ssmcp/mounts", "/ssmcp/mounts/login", "/ssmcp/oauth/identity/callback"):
            assert hosted.request(path, host=urlsplit(standalone.origin).netloc)[0] == 404
        assert hosted.request("/account/mounts")[0] == 404
        checked.append("hosted rejects GitHub sessions, other issuer sessions, and other Host")

        status, headers, _ = hosted.request("/ssmcp/mounts/login")
        assert status == 303
        start = headers["Location"]
        assert start.startswith(provider.issuer + "/authorize?")
        flow_cookie = headers["Set-Cookie"].split(";", 1)[0]
        assert "Secure" in headers["Set-Cookie"] and "HttpOnly" in headers["Set-Cookie"]
        callback = provider.authorize(start)
        parsed = urlsplit(callback)
        assert parsed.netloc == urlsplit(hosted.origin).netloc
        args = {key: values[0] for key, values in parse_qs(parsed.query).items()}
        for bad in (dict(args, state="wrong"), dict(args, iss="https://other.invalid")):
            assert hosted.request(parsed.path + "?" + urlencode(bad), flow_cookie)[0] == 401
        assert ("POST", "/token") not in provider.events
        assert hosted.request(parsed.path + "?" + parsed.query, flow_cookie + "tampered")[0] == 400
        status, headers, _ = hosted.request(parsed.path + "?" + parsed.query, flow_cookie)
        assert status == 303 and headers["Location"] == "/ssmcp/mounts"
        cookies = headers.get_all("Set-Cookie")
        session_header = next(value for value in cookies if value.startswith("__Host-meter="))
        session_cookie = session_header.split(";", 1)[0]
        assert "Secure" in session_header and "HttpOnly" in session_header and "Domain=" not in session_header
        assert any(value.startswith("__Host-meter-oidc=") and "Max-Age=0" in value for value in cookies)
        assert ("POST", "/token") in provider.events
        assert ("GET", "/jwks") in provider.events and ("GET", "/userinfo") in provider.events
        assert hosted.request("/ssmcp/mounts?path=%2F..", session_cookie)[0] == 400
        assert hosted.request("/ssmcp/mounts/login", session_cookie)[1]["Location"] == "/ssmcp/mounts"
        assert standalone.request("/account/mounts", session_cookie)[1]["Location"] == "/oauth/github"
        assert hosted.request("/ssmcp/mounts", session_cookie + "; " + github)[1]["Location"] == "/ssmcp/mounts/login"
        checked.append("real HTTPS OIDC code, PKCE, RS256, nonce, callback, and session isolation")
        checked.append("wrong state/issuer/tampered flow rejected before token exchange")

        # Use a separate site state and a dedicated group-readable guide directory.
        default_guide = root / "default-SKILLS.md"
        default_guide.write_text("# Default guide\n")
        shared_guide = root / "shared" / "SKILLS.md"
        shared_guide.parent.mkdir(mode=0o750)
        skills_site = Meter(binary, root / "skills-hosted", provider.issuer,
                            dict(keys, SSMCP_SKILLS_DEFAULT=str(default_guide),
                                 SSMCP_SKILLS_FILE=str(shared_guide),
                                 SSMCP_SKILLS_OIDC_ADMINS="123"), provider)
        stack.callback(skills_site.close)
        editor = "/ssmcp/docs/_/skills"
        raw = editor + "/raw"
        status, _, page = skills_site.request(editor, github)
        assert status == 401 and f'href="{editor}/login"' in page
        assert skills_site.request(raw)[2] == default_guide.read_text()
        assert skills_site.request(raw, host=urlsplit(standalone.origin).netloc)[0] == 404
        status, headers, _ = skills_site.request(editor + "/login")
        assert status == 303 and headers["Location"].startswith(provider.issuer + "/authorize?")
        skills_flow = headers["Set-Cookie"].split(";", 1)[0]
        callback = urlsplit(provider.authorize(headers["Location"]))
        status, headers, _ = skills_site.request(callback.path + "?" + callback.query, skills_flow)
        assert status == 303 and headers["Location"] == editor
        admin_cookie = next(value.split(";", 1)[0] for value in headers.get_all("Set-Cookie")
                            if value.startswith("__Host-meter="))
        status, _, page = skills_site.request(editor, admin_cookie)
        assert status == 200 and f'action="{editor}"' in page
        other_account = signed_cookie(keys["MOUNT_TEST_SESSION"], "oidc-web1",
                         account_key(provider.issuer, "session") + "~" + account_key(provider.issuer, "456"))
        assert skills_site.request(editor, other_account)[0] == 403
        revision = re.search(r'name="revision" value="([0-9a-f]{64})"', page)[1]
        markdown = "# Hosted guide\n"
        payload = urlencode({"markdown": markdown, "revision": revision})
        def save(cookie, origin):
            return skills_site.request(editor, cookie, method="POST", body=payload, origin=origin)
        assert save(other_account, skills_site.origin)[0] == 403
        assert save(admin_cookie, standalone.origin)[0] == 403
        status, headers, _ = save(admin_cookie, skills_site.origin)
        assert status == 303 and headers["Location"] == raw
        assert save(admin_cookie, skills_site.origin)[0] == 409
        assert skills_site.request(raw)[2] == shared_guide.read_text() == markdown
        assert shared_guide.stat().st_mode & 0o777 == 0o640
        assert default_guide.read_text() == "# Default guide\n"
        checked.append("hosted guide uses site OIDC admins, validates Origin, isolates state, and publishes a group-readable file")

        # This verifies fail-closed TLS and rendered navigation, not receiver contents.
        for meter, path, cookie in ((standalone, "/account/mounts", github),
                                    (hosted, "/ssmcp/mounts", session_cookie)):
            # The same signed-in route defaults to a synthetic FHS root. It
            # must work even when the configured receiver's TLS is unavailable.
            status, _, root_page = meter.request(path, cookie)
            assert status == 200
            for folder in ("home", "mnt", "srv", "etc", "usr"):
                assert f"layout=fhs&amp;path=%2F{folder}" in root_page
            status, _, body = meter.request(path + "?layout=fhs&path=%2Fproc", cookie)
            assert status == 404 and "此虚拟目录不存在" in body
            status, _, body = meter.request(path + "?layout=fhs&path=%2Fetc%2Fannouncement", cookie)
            assert status == 503 and "公共资源尚未配置" in body
            # Legacy bookmark remains a real device catalog and still fails
            # closed when the receiver's TLS is unavailable.
            status, _, body = meter.request(path + "?path=%2F", cookie)
            assert status == 503 and "暂时无法读取挂载目录" in body
            assert 'name="viewport" content="width=device-width, initial-scale=1"' in body
            links = Links()
            links.feed(body)
            assert path + ".css" in links.hrefs
            if meter is hosted:
                assert all(value.startswith("/ssmcp") for value in links.hrefs), links.hrefs
                assert "GitHub" not in body and 'href="/account' not in body
        # Browser-only navigation aliases retain exactly the old protected GET
        # handlers, headers and POST endpoints (no redirect/replay of mutations).
        for meter, prefix, cookie in ((standalone, "", github), (hosted, "/ssmcp", session_cookie)):
            pairs = (("/srv/collaboration", "/_/collaboration", 200),
                     ("/srv/shares", "/_/shares", 200),
                     ("/account/profile", "/_/profile", 200),
                     ("/account/resource?device=fixture&path=%2Ftest.txt", "/_/resource?device=fixture&path=%2Ftest.txt", 200),
                     ("/account/actions/" + "a"*32, "/_/actions/" + "a"*32, 404))
            for alias, old, expected in pairs:
                status, headers, body = meter.request(prefix + alias, cookie)
                old_status, old_headers, _ = meter.request(prefix + old, cookie)
                assert status == old_status == expected, (alias, status, old_status)
                assert headers["Referrer-Policy"] == old_headers["Referrer-Policy"] == "no-referrer"
                assert headers["Cache-Control"] == "no-store"
                assert meter.request(prefix + alias, method="POST", body="csrf=invalid", cookie=cookie)[0] == 405
                if alias.endswith("/profile"):
                    assert 'action="' + prefix + '/_/profile"' in body
                if alias.endswith("/collaboration"):
                    assert 'action="' + prefix + '/_/collaboration"' in body
        assert all(not path.startswith("/mcp") for _, path in provider.events)
        checked.append("private receiver TLS rejected; hosted error-page navigation stays on /ssmcp")

        # Editor and rejected submissions do not issue GitHub requests. The
        # dedicated hosted fixture has a different public_url, exercising the
        # docs Origin selection without relying on the mounts login flow.
        assert standalone.request("/docs")[1]["Location"] == "/docs/en"
        status, headers, body = standalone.request("/docs/en?new=true")
        assert status == 401 and 'href="/oauth/github"' in body
        assert headers["Cache-Control"] == "no-store"
        assert standalone.request("/docs/en?new=true", github)[0] == 200
        docs_hosted = Meter(binary, root / "docs-hosted", provider.issuer, keys, provider,
                            docs=True, public_origin=standalone.origin)
        stack.callback(docs_hosted.close)
        assert docs_hosted.request("/ssmcp/docs")[1]["Location"] == "/ssmcp/docs/en"
        status, _, body = docs_hosted.request("/ssmcp/docs/en?new=true", github)
        assert status == 401 and 'href="/ssmcp/docs/_/login"' in body
        assert docs_hosted.request("/ssmcp/docs/_/login", host=urlsplit(standalone.origin).netloc)[0] == 404

        status, headers, _ = docs_hosted.request("/ssmcp/docs/_/login")
        assert status == 303 and headers["Location"].startswith(provider.issuer + "/authorize?")
        docs_flow = headers["Set-Cookie"].split(";", 1)[0]
        callback = urlsplit(provider.authorize(headers["Location"]))
        status, headers, _ = docs_hosted.request(callback.path + "?" + callback.query, docs_flow)
        assert status == 303 and headers["Location"] == "/ssmcp/docs"
        docs_session = next(value.split(";", 1)[0] for value in headers.get_all("Set-Cookie")
                            if value.startswith("__Host-meter="))
        assert docs_hosted.request("/ssmcp/docs/_/login", docs_session)[1]["Location"] == "/ssmcp/docs"
        for locale, title in (("en", "Edit document"), ("zh-CN", "编辑文档")):
            status, headers, body = docs_hosted.request(f"/ssmcp/docs/{locale}?new=true", docs_session)
            assert status == 200 and title in body
            assert f'action="/ssmcp/docs/{locale}"' in body
            assert headers["Cache-Control"] == "no-store"
        checked.append("docs standalone auth and hosted OIDC login return to localized editors")

        # Invalid slug guarantees no GitHub mutation even when auth succeeds.
        draft = urlencode(dict(slug="../outside", content="<draft>& preserved",
                               message="fixture", sha="", confirm="commit"))
        assert docs_hosted.request("/ssmcp/docs/en", method="POST", body=draft,
                                   origin=docs_hosted.origin)[0] == 401
        for origin in (None, standalone.origin):
            assert docs_hosted.request("/ssmcp/docs/en", docs_session, method="POST",
                                       body=draft, origin=origin)[0] == 403
        status, headers, body = docs_hosted.request("/ssmcp/docs/en", docs_session,
                                                    method="POST", body=draft, origin=docs_hosted.origin)
        assert status == 400 and "&lt;draft&gt;&amp; preserved" in body
        assert headers["Cache-Control"] == "no-store"
        checked.append("docs POST rejects unsigned/wrong-Origin requests and preserves escaped drafts")

    print(json.dumps({"result": "PASS", "checks": checked,
                      "resource_listing": "Covered separately by Rust load/render regression; not claimed by this process test."},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--fixtures", type=Path)
    args = parser.parse_args()
    candidates = [Path(__file__).resolve().parents[1] / "src/commerce/pancake/fixtures",
                  Path(__file__).resolve().parent / "input/src/commerce/pancake/fixtures"]
    fixtures = args.fixtures or next((path for path in candidates if path.is_dir()), None)
    assert fixtures is not None, "Pass --fixtures with the Meter synthetic RSA fixture directory"
    main(args.binary.resolve(), fixtures.resolve())
