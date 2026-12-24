#!/usr/bin/env python3
"""Real device authorization with isolated Meter state, synthetic accounts and TLS."""
import argparse
import base64
import concurrent.futures
import contextlib
import hashlib
import hmac
import http.client
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit

sys.dont_write_bytecode = True

from mount_browser import Meter, Provider, account_key, run, signed_cookie

GRANT = "urn:ietf:params:oauth:grant-type:device_code"


def request(site, path, *, fields=None, document=None, cookie=None, origin=None, html=False):
    connection = http.client.HTTPConnection("127.0.0.1", site.port, timeout=12)
    headers = {"Host": urlsplit(site.origin).netloc}
    if html:
        headers["Accept"] = "text/html"
    if cookie:
        headers["Cookie"] = cookie
    if origin is not None:
        headers["Origin"] = origin
    body = None
    if document is not None:
        body = json.dumps(document)
        headers["Content-Type"] = "application/json"
    elif fields is not None:
        body = urlencode(fields)
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        connection.request("POST" if body is not None else "GET", path, body, headers)
        response = connection.getresponse()
        return response.status, response.headers, response.read().decode()
    finally:
        connection.close()


def register(site, prefix, name="Device integration"):
    status, _, body = request(site, prefix + "/register", document={
        "client_name": name, "redirect_uris": [], "token_endpoint_auth_method": "none",
        "grant_types": [GRANT, "refresh_token"], "response_types": [],
    })
    assert status == 201, (status, body)
    result = json.loads(body)
    assert result["redirect_uris"] == [] and result["response_types"] == []
    return result["client_id"]


def start(site, prefix, client, name="fixture-user"):
    status, headers, body = request(site, prefix + "/device/code", fields={
        "client_id": client, "scope": "publish", "resource": site.origin + "/tunnel/" + name,
        "device_name": '<new device & "test">',
    })
    assert status == 200, (status, body)
    result = json.loads(body)
    assert "no-store" in headers["Cache-Control"]
    assert result["verification_uri"] == site.origin + prefix + "/device"
    assert result["expires_in"] == 600 and result["interval"] == 5
    assert re.fullmatch(r"[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}", result["user_code"])
    assert result["device_code"] != result["user_code"]
    return result


def begin_browser(site, prefix, grant, session=None):
    status, headers, _ = request(site, prefix + "/device?" + urlencode({"user_code": grant["user_code"].lower()}), cookie=session)
    assert status == 303 and headers["Location"] == prefix + "/device"
    cookie = headers["Set-Cookie"].split(";", 1)[0]
    assert "Secure" in headers["Set-Cookie"] and "HttpOnly" in headers["Set-Cookie"]
    return (session + "; " if session else "") + cookie


def form(site, prefix, cookies):
    status, headers, body = request(site, prefix + "/device", cookie=cookies)
    assert status == 200, (status, body)
    assert "device_code" not in body
    assert '&lt;new device &amp; &quot;test&quot;&gt;' in body
    assert headers["Referrer-Policy"] == "no-referrer"
    return re.search(r'name=flow value="([^"]+)"', body)[1]


def decision(site, prefix, cookies, flow, value="approve", *, origin=None):
    return request(site, prefix + "/device", fields={"flow": flow, "decision": value},
                   cookie=cookies, origin=site.origin if origin is None else origin)


def token(site, prefix, client, grant, **extra):
    fields = {"grant_type": GRANT, "client_id": client, "device_code": grant["device_code"]}
    fields.update(extra)
    status, headers, body = request(site, prefix + "/token", fields=fields)
    return status, headers, json.loads(body)


def hosted_browser_checks(site, provider, session, keys):
    """Check browser login and consent on local TLS with disposable test identities."""
    prefix = "/ssmcp/oauth"
    callback = "http://127.0.0.1:45123/callback"
    status, _, body = request(site, prefix + "/register", document={
        "client_name": "Mobile fixture", "redirect_uris": [callback], "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
    })
    assert status == 201
    client = json.loads(body)["client_id"]
    verifier = "v" * 43
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    resource = site.origin + "/mcp"

    def begin(cookie=None, scope="mcp", target=resource, *, html=False, state="roundtrip"):
        query = urlencode(dict(response_type="code", client_id=client, state=state,
                               redirect_uri=callback, resource=target, scope=scope,
                               code_challenge_method="S256", code_challenge=challenge))
        status, headers, _ = request(site, prefix + "/authorize?" + query, cookie=cookie, html=html)
        assert status == 303
        cookies = [v.split(";", 1)[0] for v in headers.get_all("Set-Cookie")]
        flow = next(v for v in cookies if v.startswith("__Host-meter-mcp-flow="))
        return headers["Location"], flow, cookies

    def consent(cookie):
        status, headers, page = request(site, prefix + "/consent", cookie=cookie)
        assert status == 200 and "Location" not in headers and "Mobile fixture" in page
        return re.search(r'name=flow value="([^"]+)"', page)[1], page

    def post(cookie, flow, origin=site.origin, **fields):
        return request(site, prefix + "/consent", cookie=cookie, origin=origin,
                       fields={"flow": flow, **fields})

    def redeem(headers, scope="mcp"):
        location = urlsplit(headers["Location"])
        assert location.scheme + "://" + location.netloc + location.path == callback
        params = parse_qs(location.query)
        assert params["state"] == ["roundtrip"]
        fields = dict(grant_type="authorization_code", client_id=client, resource=resource,
                      redirect_uri=callback, code_verifier=verifier, code=params["code"][0], scope=scope)
        status, _, body = request(site, prefix + "/token", fields=fields)
        assert status == 200
        assert request(site, prefix + "/token", fields=fields)[0] == 400
        return json.loads(body)

    # No session means OIDC, with the selected flow nonce kept in a separate cookie.
    location, flow, cookies = begin()
    assert location.startswith(provider.issuer + "/authorize?")
    assert any(v.startswith("__Host-meter-oidc=") for v in cookies)
    returned = urlsplit(provider.authorize(location))
    status, headers, _ = request(site, returned.path + "?" + returned.query, cookie="; ".join(cookies))
    assert status == 303 and headers["Location"] == prefix + "/consent"
    fresh = next(v.split(";", 1)[0] for v in headers.get_all("Set-Cookie") if v.startswith("__Host-meter="))
    browser = fresh + "; " + flow
    key, _ = consent(browser)
    status, headers, _ = post(browser, key)
    assert status == 303 and redeem(headers)["scope"] == "mcp"

    count = len(provider.events)
    namespace = account_key(provider.issuer, "session")
    other = signed_cookie(keys["MOUNT_TEST_SESSION"], "oidc-web1", namespace + "~" + account_key(provider.issuer, "456"))
    expired_payload = "oidc-web1." + namespace + "~" + account_key(provider.issuer, "123") + ".1"
    signature = hmac.digest(keys["MOUNT_TEST_SESSION"].encode(), expired_payload.encode(), "sha256")
    expired = "__Host-meter=" + expired_payload + "." + base64.urlsafe_b64encode(signature).decode().rstrip("=")
    for missing in [other, expired, session + "; " + other]:
        assert begin(missing)[0].startswith(provider.issuer + "/authorize?")
    assert begin(session, "publish", site.origin + "/tunnel/fixture-user")[0].startswith(provider.issuer + "/authorize?")
    location, flow, cookies = begin(session)
    assert location == prefix + "/consent" and cookies == [flow]
    browser = session + "; " + flow
    key, _ = consent(browser)
    assert request(site, prefix + "/consent", cookie=other + "; " + flow)[0] == 400
    assert post(expired + "; " + flow, key)[0] == 401
    assert post(browser, key, origin="https://other.test")[0] == 403
    assert post(browser, "wrong")[0] == 400
    assert post(other + "; " + flow, key)[0] == 400
    assert post(browser, key)[0] == 400  # mismatched POST spent this flow
    location, flow, _ = begin(session)
    assert location == prefix + "/consent"
    browser = session + "; " + flow
    key, _ = consent(browser)
    status, headers, _ = post(browser, key)
    assert status == 303 and post(browser, key)[0] == 400
    grant = redeem(headers)
    assert grant["scope"] == "mcp" and "management_token" not in grant
    # A real hosted HTTPS web callback must still use ordinary redirect, even
    # when a browser explicitly supplies the standalone-only return option.
    https_callback = "https://registered-callback.test/oauth/receive"
    status, _, body = request(site, prefix + "/register", document={
        "client_name": "Hosted HTTPS fixture", "redirect_uris": [https_callback],
        "token_endpoint_auth_method": "none", "grant_types": ["authorization_code"],
        "response_types": ["code"],
    })
    assert status == 201
    https_client = json.loads(body)["client_id"]
    query = urlencode(dict(response_type="code", client_id=https_client,
                           redirect_uri=https_callback, resource=resource, scope="mcp",
                           state="hosted-https", code_challenge_method="S256",
                           code_challenge=challenge))
    status, headers, _ = request(site, prefix + "/authorize?" + query,
                                 cookie=session, html=True)
    assert status == 303
    flow_cookie = next(v.split(";", 1)[0] for v in headers.get_all("Set-Cookie")
                       if v.startswith("__Host-meter-mcp-flow="))
    hosted_browser = session + "; " + flow_cookie
    status, _, page = request(site, headers["Location"], cookie=hosted_browser, html=True)
    assert status == 200 and "return_mode" not in page
    key = re.search(r'name=flow value="([^"]+)"', page)[1]
    assert request(site, prefix + "/consent", cookie=hosted_browser, html=True,
                   origin=site.origin, fields={"flow": key, "return_mode": "manual"})[0] == 400

    class ConsentForm(HTMLParser):
        def __init__(self, html):
            super().__init__()
            self.fields = {}
            self.feed(html)

        def handle_starttag(self, tag, attrs):
            values = dict(attrs)
            if tag == "form":
                assert values["method"] == "post"
                self.action = values["action"]
            if tag == "input" and "name" in values:
                self.fields[values["name"]] = values["value"]

    # All tabs share one cookie jar. Parse and submit the actual rendered form.
    jar = {}

    def remember(rows):
        for row in rows:
            name, value = row.split(";", 1)[0].split("=", 1)
            if value:
                jar[name] = value
            else:
                jar.pop(name, None)

    def browser_cookies(account=session):
        return "; ".join([account] + [k + "=" + v for k, v in jar.items()])

    def tab(state, expected=200):
        url, flow, rows = begin(browser_cookies(), html=True, state=state)
        assert url.startswith(prefix + "/consent?request=") and flow.split("=", 1)[1] not in url
        remember(rows)
        status, headers, page = request(site, url, cookie=browser_cookies(), html=True)
        assert status == expected and headers["Cache-Control"] == "no-store"
        if expected != 200:
            assert "授权未完成" in page
            return
        cookies = headers.get_all("Set-Cookie", [])
        assert len(cookies) == 1 and "; Secure; HttpOnly; SameSite=Lax;" in cookies[0]
        remember(cookies)
        parsed = ConsentForm(page)
        assert parsed.action == prefix + "/consent" and parsed.fields == {"flow": flow.split("=", 1)[1]}
        return parsed

    def click(form, state, account=session):
        status, headers, page = request(site, form.action, cookie=browser_cookies(account), html=True,
                                        origin=site.origin, fields=form.fields)
        remember(headers.get_all("Set-Cookie", []))
        if state is None:
            assert status == 400 and "授权未完成" in page and "Location" not in headers
        else:
            assert status == 303 and parse_qs(urlsplit(headers["Location"]).query)["state"] == [state]

    first, second = tab("A"), tab("B")
    click(first, "A")
    click(first, None)
    click(second, "B")
    click(second, None)
    changed = tab("changed")
    click(changed, None, other)
    click(changed, None)
    pending = [tab(str(i)) for i in range(6)]
    tab("full", 429)
    assert sum(name.startswith("__Host-meter-consent-") for name in jar) == 6
    for i, item in enumerate(pending):
        click(item, str(i))
    assert not any(name.startswith("__Host-meter-consent-") for name in jar)
    assert len(provider.events) == count
    return ["hosted browser OIDC starts directly and still requires consent",
            "linked MCP account reuses identity, checks session, CSRF, scope and replay",
            "wallet-enabled browser tabs submit their own form once, reject account changes and cap cookies"]


def consumer_device_checks(site, prefix, client, session, keys):
    resource = site.origin + "/mcp"
    def begin(**override):
        fields = dict(client_id=client, scope="mcp", resource=resource)
        fields.update(override)
        code, _, payload = request(site, prefix + "/device/code", fields=fields)
        return code, json.loads(payload)
    assert begin(scope="publish")[0] == 400
    assert begin(scope="mcp ssmcp.manage")[0] == 400
    assert begin(owner_terminal="1")[0] == 400
    assert begin(resource=resource + "/private")[0] == 400
    status, grant = begin()
    assert status == 200
    cookies = begin_browser(site, prefix, grant, session)
    status, _, body = request(site, prefix + "/device", cookie=cookies)
    assert status == 200 and "允许访问资源" in body and "不授权发布资源或管理账号" in body
    flow = re.search(r'name=flow value="([^"]+)"', body)[1]
    assert decision(site, prefix, cookies, flow, "approve")[0] == 400
    stranger = signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", "github-456")
    assert decision(site, prefix, cookies.replace(session, stranger), flow, "access")[0] == 400
    assert decision(site, prefix, cookies, flow, "access")[0] == 200
    assert token(site, prefix, client, grant, resource=site.origin + "/tunnel/test")[0] == 400
    time.sleep(grant["interval"] + 0.1)
    status, _, credential = token(site, prefix, client, grant, resource=resource)
    assert status == 200 and credential["scope"] == "mcp"
    assert "management_token" not in credential and "owner_terminal_v1" not in credential
    assert token(site, prefix, client, grant)[0] == 400
    status, _, refreshed = request(site, prefix + "/token", fields={
        "grant_type": "refresh_token", "client_id": client, "resource": resource,
        "refresh_token": credential["refresh_token"]})
    assert status == 200 and json.loads(refreshed)["scope"] == "mcp"
    return ["standalone device access: explicit MCP-only consent bound to current account",
            "no publishing/management/terminal grant or scoped-mount reuse",
            "single-use exchange and same-scope refresh"]


def api_checks(binary, root, provider, keys):
    checked = []
    with contextlib.ExitStack() as stack:
        standalone = Meter(binary, root / "standalone", "https://standalone.test", keys)
        stack.callback(standalone.close)
        prefix = "/oauth"
        metadata = json.loads(request(standalone, "/.well-known/oauth-authorization-server")[2])
        assert metadata["device_authorization_endpoint"] == standalone.origin + prefix + "/device/code"
        assert GRANT in metadata["grant_types_supported"]
        client = register(standalone, prefix)
        other = register(standalone, prefix, "Different client")
        grant = start(standalone, prefix, client)
        denied = start(standalone, prefix, client, "denied-device")
        session = signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", "github-123")
        assert metadata["ssmcp_device_access_supported"] is True
        checked += consumer_device_checks(standalone, prefix, client, session, keys)
        cookies = begin_browser(standalone, prefix, grant, session)
        flow = form(standalone, prefix, cookies)
        assert token(standalone, prefix, other, grant)[2]["error"] == "invalid_grant"
        assert token(standalone, prefix, client, grant, resource="https://standalone.test/tunnel/other")[2]["error"] == "invalid_grant"
        assert token(standalone, prefix, client, dict(grant, device_code=grant["user_code"]))[2]["error"] == "invalid_grant"
        assert decision(standalone, prefix, cookies, flow, origin="https://evil.test")[0] == 403
        assert decision(standalone, prefix, cookies, "wrong")[0] == 400
        assert decision(standalone, prefix, None, flow)[0] == 401
        denied_cookies = begin_browser(standalone, prefix, denied, session)
        assert decision(standalone, prefix, denied_cookies, form(standalone, prefix, denied_cookies), "deny")[0] == 200
        time.sleep(5.1)
        assert token(standalone, prefix, client, grant)[2]["error"] == "authorization_pending"
        assert token(standalone, prefix, client, denied)[2]["error"] == "access_denied"
        assert decision(standalone, prefix, cookies, flow)[0] == 200
        assert decision(standalone, prefix, cookies, flow)[0] == 400
        time.sleep(5.1)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: token(standalone, prefix, client, grant), range(2)))
        assert sorted(row[0] for row in outcomes) == [200, 400], [(row[0], row[2].get("error")) for row in outcomes]
        credentials = next(row[2] for row in outcomes if row[0] == 200)
        assert credentials["scope"] == "publish" and credentials["token_type"] == "Bearer"
        assert token(standalone, prefix, client, grant)[2]["error"] == "invalid_grant"
        refreshed = request(standalone, prefix + "/token", fields={
            "grant_type": "refresh_token", "client_id": client, "refresh_token": credentials["refresh_token"]})
        assert refreshed[0] == 200
        assert request(standalone, prefix + "/token", fields={
            "grant_type": "refresh_token", "client_id": client, "refresh_token": credentials["refresh_token"]})[0] == 400
        checked += ["standalone existing browser session", "GET never grants authorization",
                    "CSRF / origin / unauthenticated approval rejected", "client / resource / code binding",
                    "denial, concurrent single-use exchange and refresh rotation"]

        wrong_account = start(standalone, prefix, client)
        stranger = signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", "github-456")
        stranger_cookies = begin_browser(standalone, prefix, wrong_account, stranger)
        status, _, body = decision(standalone, prefix, stranger_cookies, form(standalone, prefix, stranger_cookies))
        assert status == 400 and json.loads(body)["error"] == "connection_name_taken"
        checked.append("another account cannot claim an existing connection name")

        # A no-session browser is routed to login, preserving only its browser nonce.
        logged_out = start(standalone, prefix, client)
        logged_out_cookies = begin_browser(standalone, prefix, logged_out)
        status, headers, _ = request(standalone, prefix + "/device", cookie=logged_out_cookies)
        assert status == 303 and headers["Location"] == "/oauth/github"
        assert request(standalone, "/ssmcp/oauth/device")[0] == 404
        checked.append("standalone login continuation and deployment routing")
        for _ in range(121):
            request(standalone, "/oauth/device?user_code=WRONG")
        assert request(standalone, "/oauth/device?user_code=WRONG")[0] == 429
        authenticated = begin_browser(standalone, "/oauth", logged_out, session)
        form(standalone, "/oauth", authenticated)
        checked.append("anonymous lookup limit cannot exhaust a signed-in account's budget")


        hosted = Meter(binary, root / "hosted", provider.issuer, keys, provider, wallet=True)
        stack.callback(hosted.close)
        prefix = "/ssmcp/oauth"
        hosted_client = register(hosted, prefix)
        hosted_info = json.loads(request(hosted, "/.well-known/oauth-authorization-server/ssmcp")[2])
        assert "ssmcp_device_access_supported" not in hosted_info
        assert request(hosted, prefix + "/device/code", fields={
            "client_id": hosted_client, "scope": "mcp", "resource": hosted.origin + "/mcp"})[0] == 400
        hosted_grant = start(hosted, prefix, hosted_client)
        status, headers, _ = request(hosted, prefix + "/device?" + urlencode({"user_code": hosted_grant["user_code"]}))
        assert status == 303 and headers["Location"].startswith(provider.issuer)
        assert headers["Referrer-Policy"] == "no-referrer"
        assert hosted_grant["user_code"] not in headers["Location"]
        jar = [v.split(";", 1)[0] for v in headers.get_all("Set-Cookie")]
        cookies = next(v for v in jar if v.startswith("__Host-meter-device-flow="))
        oidc_cookie = next(v for v in jar if v != cookies)
        callback = urlsplit(provider.authorize(headers["Location"]))
        status, headers, _ = request(hosted, callback.path + "?" + callback.query, cookie=cookies + "; " + oidc_cookie)
        assert status == 303 and headers["Location"] == prefix + "/device"
        hosted_session = next(value.split(";", 1)[0] for value in headers.get_all("Set-Cookie")
                              if value.startswith("__Host-meter="))
        status, headers, body = request(hosted, prefix + "/device", cookie=cookies)
        assert status == 200 and "重新登录" in body and "Location" not in headers
        checked.append("direct hosted login, lost session stops at an explicit retry")
        cookies = hosted_session + "; " + cookies
        assert decision(hosted, prefix, cookies, form(hosted, prefix, cookies))[0] == 200
        time.sleep(5.1)
        assert token(hosted, "/oauth", hosted_client, hosted_grant)[2]["error"] == "invalid_grant"
        assert token(hosted, prefix, hosted_client, hosted_grant)[0] == 200
        provider_count = len(provider.events)
        second = start(hosted, prefix, hosted_client)
        second_cookies = begin_browser(hosted, prefix, second, hosted_session)
        assert decision(hosted, prefix, second_cookies, form(hosted, prefix, second_cookies))[0] == 200
        assert len(provider.events) == provider_count, "existing account must not repeat upstream OAuth"
        mismatch = start(hosted, prefix, hosted_client, "someone-else")
        mismatch_cookies = begin_browser(hosted, prefix, mismatch, hosted_session)
        result = decision(hosted, prefix, mismatch_cookies, form(hosted, prefix, mismatch_cookies))
        assert result[0] == 400 and json.loads(result[2])["error"] == "account_handle_mismatch"
        checked += hosted_browser_checks(hosted, provider, hosted_session, keys)
        checked += ["hosted real OIDC callback returns to device confirmation",
                    "hosted existing session skips upstream OAuth",
                    "hosted account handle and token route isolation"]
    return checked


class TLSProxy:
    def __init__(self, root, provider):
        self.site = None
        self.paths = []
        self.grants = []
        self.publishing = threading.Event()
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def exchange(self):
                proxy.paths.append(self.path)
                if self.path.startswith("/tunnel/"):
                    if self.headers.get("Authorization", "").startswith("Bearer "):
                        proxy.publishing.set()
                    self.send_response(503)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                connection = http.client.HTTPConnection("127.0.0.1", proxy.site.port, timeout=10)
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                headers = {name: value for name, value in self.headers.items()
                           if name.lower() not in ("connection", "content-length")}
                try:
                    connection.request(self.command, self.path, body=body, headers=headers)
                    response = connection.getresponse()
                    data = response.read()
                    if self.path.endswith("/device/code") and response.status == 200:
                        proxy.grants.append(json.loads(data))
                    self.send_response(response.status)
                    for name, value in response.headers.items():
                        if name.lower() not in ("content-length", "transfer-encoding", "connection"):
                            self.send_header(name, value)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                finally:
                    connection.close()

            do_GET = exchange
            do_POST = exchange

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(root / "leaf.pem", provider.private_key)
        self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
        self.origin = f"https://localhost:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def cli_checks(binary, client, root, provider, keys):
    with contextlib.ExitStack() as stack:
        proxy = TLSProxy(root, provider)
        stack.callback(proxy.close)
        site = Meter(binary, root / "cli-site", proxy.origin, keys)
        stack.callback(site.close)
        proxy.site = site
        state = root / "client-state"
        env = dict(os.environ, XDG_STATE_HOME=str(state))
        config = root / "publisher.toml"
        config.write_text(f'[hosts."fixture-user@localhost"]\nserver_port = {proxy.server.server_port}\npublisher_name = "device-login-cli"\nca_file = {json.dumps(str(provider.ca_cert))}\n')
        pem = run("openssl", "x509", "-in", str(root / "leaf.pem"), "-pubkey", "-noout")
        der = run("openssl", "pkey", "-pubin", "-outform", "DER", data=pem)
        fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(der).digest()).decode().rstrip("=")
        subprocess.run([str(client), "trust", "add", f"localhost:{proxy.server.server_port}", fingerprint],
                       env=env, check=True, capture_output=True, timeout=5)
        diagnostic = tempfile.TemporaryFile()
        stack.callback(diagnostic.close)
        process = subprocess.Popen([str(client), "-F", str(config), "--device-code", "fixture-user@localhost"],
                                   env=env, stdin=subprocess.DEVNULL, stdout=diagnostic, stderr=diagnostic)
        def stop():
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
        stack.callback(stop)
        deadline = time.monotonic() + 10
        while not proxy.grants and time.monotonic() < deadline and process.poll() is None:
            time.sleep(0.05)
        if not proxy.grants:
            diagnostic.seek(0)
            raise AssertionError("CLI did not request a device code: " + diagnostic.read().decode())
        grant = proxy.grants[0]
        session = signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", "github-123")
        cookies = begin_browser(site, "/oauth", grant, session)
        status, _, body = request(site, "/oauth/device", cookie=cookies)
        assert status == 200 and "device-login-cli" in body
        flow = re.search(r'name=flow value="([^"]+)"', body)[1]
        assert decision(site, "/oauth", cookies, flow)[0] == 200
        assert proxy.publishing.wait(15), "CLI did not use the granted credential for publishing"
        stop()
        credentials = list((state / "ssmcp/oauth").glob("*.json"))
        assert len(credentials) == 1
        saved = json.loads(credentials[0].read_text())
        assert all(saved.get(key) for key in ("access_token", "refresh_token", "client_id", "expires"))
        assert credentials[0].stat().st_mode & 0o077 == 0
        diagnostic.seek(0)
        output = diagnostic.read().decode()
        assert grant["user_code"] in output and grant["verification_uri_complete"] in output
        assert grant["device_code"] not in output and saved["access_token"] not in output
        assert not any("/authorize" in path for path in proxy.paths)
        before = len(proxy.grants)
        proxy.publishing.clear()
        process = subprocess.Popen([str(client), "-F", str(config), "--background", "fixture-user@localhost"],
                                   env=env, stdin=subprocess.DEVNULL, stdout=diagnostic, stderr=diagnostic)
        assert proxy.publishing.wait(10)
        stop()
        assert len(proxy.grants) == before, "background reconnect requested another login"
        # Explicit consumer login must obtain a distinct grant, not repurpose the
        # publisher credential already held for the same account and issuer.
        process = subprocess.Popen([str(client), "-F", str(config), "route", "login", "fixture-user@localhost", "--device-code"],
                                   env=env, stdin=subprocess.DEVNULL, stdout=diagnostic, stderr=diagnostic)
        deadline = time.monotonic() + 12
        while len(proxy.grants) == before and time.monotonic() < deadline and process.poll() is None:
            time.sleep(0.05)
        assert len(proxy.grants) == before + 1, ("consumer did not request device access", proxy.paths)
        access_code = proxy.grants[-1]
        access_cookie = begin_browser(site, "/oauth", access_code, session)
        status, _, body = request(site, "/oauth/device", cookie=access_cookie)
        assert status == 200 and "允许访问资源" in body
        flow = re.search(r'name=flow value="([^"]+)"', body)[1]
        assert decision(site, "/oauth", access_cookie, flow, "access")[0] == 200
        assert process.wait(timeout=15) == 0
        stored = list((state / "ssmcp/oauth").glob("*.json"))
        assert len(stored) == 2 and all(file.stat().st_mode & 0o077 == 0 for file in stored)
        assert len({json.loads(file.read_text())["access_token"] for file in stored}) == 2
        return ["real SSMCP CLI over verified TLS with no callback listener",
                "private credentials saved without logging secrets",
                "background reconnect reuses saved device authorization",
                "real route login --device-code gets an independent MCP access grant over TLS"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--meter", required=True, type=Path)
    parser.add_argument("--ssmcp", required=True, type=Path)
    args = parser.parse_args()
    fixtures = Path(__file__).resolve().parents[1] / "src/commerce/pancake/fixtures"
    with tempfile.TemporaryDirectory(prefix="ssmcp-device-login-") as temporary, contextlib.ExitStack() as stack:
        root = Path(temporary)
        provider = Provider(root, fixtures)
        stack.callback(provider.close)
        keys = {name: os.urandom(32).hex() for name in
                ("MOUNT_TEST_SESSION", "MOUNT_TEST_RECEIVER", "MOUNT_TEST_INTERNAL", "MOUNT_TEST_GITHUB")}
        checked = api_checks(args.meter.resolve(), root, provider, keys)
        checked += cli_checks(args.meter.resolve(), args.ssmcp.resolve(), root, provider, keys)
        print(json.dumps({"passed": len(checked), "checks": checked}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
