#!/usr/bin/env python3
"""Run the real metered receiver and Meter as a loopback-only Windows lab sidecar."""
import argparse
import base64
from contextlib import ExitStack
from functools import partial
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import signal
import ssl
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen

from device_login import begin_browser, decision, register, request
from mount_browser import Meter, reserve_port, signed_cookie

PREFIX = "/oauth"
OWNER = "fixture-owner"
DEVICE = "fixture-desktop"

def hash_id(client_id):
    return base64.urlsafe_b64encode(hashlib.sha256(client_id.encode()).digest()).decode().rstrip("=")

def command(*argv, input=None):
    return subprocess.run(argv, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, input=input).stdout

def start(stack, log, argv, environment=None):
    output = stack.enter_context(log.open("ab"))
    proc = subprocess.Popen(argv, env=environment, stdout=output, stderr=output)
    def reap():
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=4)
    stack.callback(reap)
    return proc

def wait_http(url, expected, *, tls=None, proc=None):
    for _ in range(80):
        if proc is not None and proc.poll() is not None:
            break
        try:
            with urlopen(url, timeout=0.5, context=tls) as result:
                if result.status == expected:
                    return
        except HTTPError as err:
            if err.code == expected:
                err.close()
                return
            err.close()
        except (OSError, URLError):
            pass
        time.sleep(0.1)
    raise RuntimeError("fixture endpoint did not become ready")

def nginx_config(root, front, daemon, oauth):
    return f'''daemon off;
pid {root}/nginx.pid;
error_log {root}/nginx.log;
events {{}}
http {{
  access_log off;
  client_body_temp_path {root}/body;
  proxy_temp_path {root}/proxy;
  fastcgi_temp_path {root}/fastcgi;
  scgi_temp_path {root}/scgi;
  uwsgi_temp_path {root}/uwsgi;
  map $http_upgrade $connection_upgrade {{
    default upgrade;
    '' close;
  }}
  server {{
    listen 127.0.0.1:{front} ssl;
    server_name localhost;
    ssl_certificate {root}/fixture-server.pem;
    ssl_certificate_key {root}/fixture-server-key.pem;
    proxy_set_header Host $http_host;
    proxy_http_version 1.1;
    location /oauth/ {{ proxy_pass http://127.0.0.1:{oauth}; }}
    location = /.well-known/oauth-authorization-server {{ proxy_pass http://127.0.0.1:{oauth}; }}
    location ^~ /.well-known/oauth-protected-resource {{ proxy_pass http://127.0.0.1:{oauth}; }}
    location / {{
      proxy_pass https://127.0.0.1:{daemon};
      proxy_ssl_name localhost;
      proxy_ssl_verify on;
      proxy_ssl_trusted_certificate {root}/fixture-ca.pem;
      proxy_set_header Host $http_host;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection $connection_upgrade;
      proxy_buffering off;
      proxy_read_timeout 85s;
    }}
  }}
}}
'''

class Control:
    def __init__(self, site, keys, consumer, callback):
        self.site, self.keys, self.consumer, self.callback = site, keys, consumer, callback
        self.nonce = secrets.token_urlsafe(32)

    def approval(self, route, document):
        if not isinstance(document, dict) or set(document) != {"url", "identity"}:
            raise ValueError()
        if document["identity"] not in ("owner", "other") or not isinstance(document["url"], str):
            raise ValueError()
        url = urlsplit(document["url"])
        original = urlsplit(self.site.origin)
        if (url.scheme, url.netloc) != (original.scheme, original.netloc) or url.fragment:
            raise ValueError()
        query = parse_qs(url.query)
        subject = "123" if document["identity"] == "owner" else "456"
        session = signed_cookie(self.keys["MOUNT_TEST_SESSION"], "gh-web1", "github-" + subject)
        if route == "/approve-device" and url.path == PREFIX + "/device":
            if document["identity"] != "owner" or len(query.get("user_code", [])) != 1:
                raise ValueError()
            cookie = begin_browser(self.site, PREFIX, {"user_code": query["user_code"][0]}, session)
            status, _, page = request(self.site, url.path, cookie=cookie)
            assert status == 200 and "允许发布终端" in page and OWNER in page
            flow = re.search(r'name=flow value="([^"]+)"', page)[1]
            assert decision(self.site, PREFIX, cookie, flow, "terminal")[0] == 200
            return {"approved": True}
        if route == "/approve-ordinary-device" and url.path == PREFIX + "/device":
            # This test-only role must never approve a terminal, publisher,
            # cross-account, or arbitrary identity flow.
            if (document["identity"] != "owner" or set(query) != {"user_code"}
                    or len(query["user_code"]) != 1
                    or not re.fullmatch(r"[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}",
                                        query["user_code"][0], re.IGNORECASE)):
                raise ValueError()
            cookie = begin_browser(self.site, PREFIX, {"user_code": query["user_code"][0]}, session)
            status, _, page = request(self.site, url.path, cookie=cookie)
            assert (status == 200 and "允许访问资源" in page and "value=access" in page
                    and "value=terminal" not in page
                    and re.search(r"<dt>当前账号</dt><dd>(?:github-123|fixture-owner)</dd>", page))
            flow = re.search(r'name=flow value="([^"]+)"', page)[1]
            assert decision(self.site, PREFIX, cookie, flow, "access")[0] == 200
            return {"approved": True}
        if route != "/approve-browser" or url.path != PREFIX + "/authorize":
            raise ValueError()
        expected = dict(scope="mcp", resource=self.site.origin + "/mcp", owner_terminal="1",
                        client_id=self.consumer, redirect_uri=self.callback, code_challenge_method="S256")
        if any(query.get(key) != [value] for key, value in expected.items()):
            raise ValueError()
        status, headers, _ = request(self.site, url.path + "?" + url.query, cookie=session)
        assert status == 303 and headers["Location"].startswith(PREFIX + "/consent")
        cookies = session + "; " + headers["Set-Cookie"].split(";", 1)[0]
        status, _, page = request(self.site, headers["Location"], cookie=cookies)
        assert status == 200 and "允许终端访问" in page
        flow = re.search(r'name=flow value="([^"]+)"', page)[1]
        status, headers, _ = request(self.site, PREFIX + "/consent", cookie=cookies,
                                     origin=self.site.origin, fields={"flow": flow, "terminal": "approve"})
        location = headers.get("Location", "")
        assert status == 303 and location.split("?", 1)[0] == self.callback
        assert "code" in parse_qs(urlsplit(location).query)
        return {"approved": True, "callback_url": location}

    def handler(self):
        control = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, _message, *_args):
                pass
            def do_POST(self):
                values = self.headers.get_all("Authorization", [])
                if len(values) != 1 or not secrets.compare_digest(values[0], "Bearer " + control.nonce):
                    self.send_error(401)
                    return
                try:
                    count = int(self.headers.get("Content-Length", "0"))
                    if not 0 < count <= 8192:
                        raise ValueError()
                    response = control.approval(self.path, json.loads(self.rfile.read(count)))
                except (ValueError, AssertionError, KeyError, TypeError):
                    self.send_error(400, "Fixture approval rejected")
                    return
                body = json.dumps(response).encode()
                self.send_response(200)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        return Handler

def lab(opt):
    os.umask(0o077)
    root = opt.directory.resolve()
    # Nginx configuration interpolates only an unambiguous private local path.
    if not re.fullmatch(r"/[A-Za-z0-9._/-]+", str(root)):
        raise ValueError("fixture directory must have a simple absolute Linux path")
    root.mkdir(mode=0o700, parents=False)
    front = opt.port or reserve_port()
    origin = f"https://localhost:{front}"
    callback = f"http://127.0.0.1:{opt.callback_port}/callback"
    keys = {name: os.urandom(32).hex() for name in
            ("MOUNT_TEST_SESSION", "MOUNT_TEST_RECEIVER", "MOUNT_TEST_INTERNAL", "MOUNT_TEST_GITHUB")}
    with ExitStack() as stack:
        site = Meter(opt.meter.resolve(), root / "meter", origin, keys)
        stack.callback(site.diagnostics.close)
        initial = site.process
        try:
            publisher = register(site, PREFIX, "Native Windows owner publisher fixture")
            status, _, raw = request(site, PREFIX + "/register", document={
                "client_name": "Native Windows owner consumer fixture",
                "redirect_uris": [callback], "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
            })
            assert status == 201
            consumer = json.loads(raw)["client_id"]
        finally:
            initial.terminate()
            initial.wait(timeout=5)
        config = root / "meter" / "meter.toml"
        with config.open("a") as output:
            output.write(f'\n[owner_terminal_consent]\npublisher_client_hashes = ["{hash_id(publisher)}"]\n'
                         f'consumer_client_hashes = ["{hash_id(consumer)}"]\n')
        meter = start(stack, root / "meter.log", [str(opt.meter.resolve()), str(config)], dict(os.environ, **keys))
        wait_http(f"http://127.0.0.1:{site.port}/healthz", 200, proc=meter)
        ca, ca_key = root / "fixture-ca.pem", root / "fixture-ca-key.pem"
        leaf, key = root / "fixture-server.pem", root / "fixture-server-key.pem"
        tls_config, csr = root / "fixture-tls.cnf", root / "fixture-server.csr"
        tls_config.write_text("""[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
""")
        command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-config", str(tls_config), "-extensions", "ca", "-subj", "/CN=SSMCP fixture CA",
                "-out", str(ca), "-keyout", str(ca_key))
        command("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-config", str(tls_config), "-subj", "/CN=localhost",
                "-out", str(csr), "-keyout", str(key))
        command("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca),
                "-CAkey", str(ca_key), "-set_serial", "2", "-days", "1",
                "-extfile", str(tls_config), "-extensions", "leaf", "-out", str(leaf))
        command("openssl", "verify", "-purpose", "sslserver", "-CAfile", str(ca), str(leaf))
        # Trust the CA but pin the HTTPS leaf, as production rustls expects.
        pubkey = command("openssl", "x509", "-in", str(leaf), "-pubkey", "-noout")
        spki = "SHA256:" + base64.b64encode(hashlib.sha256(command("openssl", "pkey", "-pubin", "-outform", "DER", input=pubkey)).digest()).decode().rstrip("=")
        daemon_port = reserve_port()
        receiver_config = root / "receiver.toml"
        receiver_config.write_text(f'''[server]
listen = "127.0.0.1:{daemon_port}"
public_url = "{origin}"
cert = "{leaf}"
key = "{key}"
token_key_env = "MOUNT_TEST_RECEIVER"
[meter]
listen = "127.0.0.1:{site.port}"
key_env = "MOUNT_TEST_INTERNAL"
public_url = "{origin}"
owner_terminal_enabled = true
''')
        receiver = start(stack, root / "receiver.log", [
            str(opt.receiver.resolve()), "-F", str(receiver_config),
        ], dict(os.environ, **keys))
        tls = ssl.create_default_context(cafile=str(ca))
        wait_http(f"https://localhost:{daemon_port}/mcp", 401, tls=tls, proc=receiver)
        config = root / "nginx.conf"
        config.write_text(nginx_config(root, front, daemon_port, site.port))
        proxy = start(stack, root / "proxy.log", ["nginx", "-p", str(root), "-c", str(config)])
        wait_http(origin + "/mcp", 401, tls=tls, proc=proxy)
        wait_http(origin + "/.well-known/oauth-authorization-server", 200, tls=tls, proc=proxy)
        control = Control(site, keys, consumer, callback)
        server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", opt.control_port), control.handler()))
        ready = {
            "schema": "ssmcp-meter-native-fixture-v1", "origin": origin, "issuer": origin,
            "control_origin": f"http://127.0.0.1:{server.server_port}", "control_nonce": control.nonce,
            "ca_file": ca.name, "spki": spki, "publisher_client_id": publisher,
            "consumer_client_id": consumer, "callback": callback, "owner": OWNER, "device": DEVICE,
        }
        tmp = root / "ready.json.tmp"
        tmp.write_text(json.dumps(ready) + "\n")
        tmp.replace(root / "ready.json")
        print("READY: private fixture receipt and public CA are in the fixture directory.", flush=True)
        server.serve_forever()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--meter", required=True, type=Path)
    parser.add_argument("--receiver", required=True, type=Path)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--control-port", type=int, default=0)
    parser.add_argument("--callback-port", type=int, default=47831)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:
        lab(parser.parse_args())
    except KeyboardInterrupt:
        pass
