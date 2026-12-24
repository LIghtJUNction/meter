#!/usr/bin/env python3
"""Standalone visibility form and owner confirmation regression.

All accounts and sessions are disposable fixtures. Optional Chromium tests use
an isolated localhost adapter and preserve the browser's actual form headers.
They never connect to the public service.
"""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlencode, urlsplit
from urllib.request import urlopen

from mount_browser import Meter, reserve_port, signed_cookie
from device_login import register, start, begin_browser, form, decision
from relay_policy import access_token

ORIGIN = "https://profile-visibility.example"
PROFILE = "/_/profile"
NAV = [("Sec-Fetch-Site", "same-origin"), ("Sec-Fetch-Mode", "navigate"),
       ("Sec-Fetch-Dest", "document")]
NULL_NAV = [("Origin", "null"), *NAV]
CSRF = re.compile(r'name="csrf" value="([^"]+)"')
CHECKED = re.compile(r'name="visible" value="yes" checked>')


def request_http(site, path, cookie=None, fields=None, headers=()):
    connection = http.client.HTTPConnection("127.0.0.1", site.port, timeout=12)
    try:
        connection.putrequest("POST" if fields is not None else "GET", path, skip_host=True)
        connection.putheader("Host", urlsplit(site.origin).netloc)
        if cookie:
            connection.putheader("Cookie", cookie)
        for key, value in headers:
            connection.putheader(key, value)
        body = None
        if fields is not None:
            body = urlencode(fields).encode()
            connection.putheader("Content-Type", "application/x-www-form-urlencoded")
            connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body)
        result = connection.getresponse()
        return result.status, result.headers, result.read().decode()
    finally:
        connection.close()


def read_profile(site, account, visible):
    status, headers, page = request_http(site, PROFILE, account)
    assert status == 200 and headers["Referrer-Policy"] == "no-referrer"
    assert headers["Cache-Control"] == "no-store"
    assert bool(CHECKED.search(page)) == visible
    return CSRF.search(page)[1]


def begin(site, owner, visible, origin, csrf):
    fields = {"csrf": csrf}
    if visible:
        fields["visible"] = "yes"
    status, headers, _ = request_http(site, PROFILE, owner, fields, origin)
    assert status == 303, status
    location = urlsplit(headers["Location"])
    assert f"{location.scheme}://{location.netloc}" == ORIGIN
    assert re.fullmatch(r"/_/actions/[0-9a-f]{32}", location.path)
    status, headers, page = request_http(site, location.path, owner)
    assert status == 200 and headers["Referrer-Policy"] == "no-referrer"
    return location.path, CSRF.search(page)[1]


def http_checks(site, owner, other):
    csrf = read_profile(site, owner, False)
    read_profile(site, other, False)
    fields = {"csrf": csrf, "visible": "yes"}
    rejected_headers = [
        [("Origin", "https://different.example"), *NAV],
        [("Origin", "null"), ("Sec-Fetch-Site", "cross-site"), *NAV[1:]],
        [("Sec-Fetch-Site", "same-site"), *NAV[1:]],
        [("Origin", "null"), ("Sec-Fetch-Site", "none"), *NAV[1:]],
        [("Origin", "null")],
        [("Origin", "null"), *NAV[:1]],
        [("Origin", "null"), *NAV, ("Origin", "null")],
        [("Origin", ORIGIN), ("Origin", ORIGIN), *NAV],
        [*NULL_NAV, ("Sec-Fetch-Site", "same-origin")],
        [*NULL_NAV, ("Sec-Fetch-Mode", "navigate")],
        [("Origin", ORIGIN), *NAV, ("Sec-Fetch-Dest", "document")],
        [("Origin", "null"), *NAV, ("Host", "another.example")],
    ]
    for origin in rejected_headers:
        status, _, page = request_http(site, PROFILE, owner, fields, origin)
        # A duplicate Host may be rejected by the HTTP parser itself.
        assert status in (400, 403), status
        if status == 403:
            assert "操作未完成" in page
    assert request_http(site, PROFILE, owner, {**fields, "csrf": "invalid"}, NULL_NAV)[0] == 403
    assert request_http(site, PROFILE, other, fields, NULL_NAV)[0] == 403
    assert request_http(site, PROFILE, None, fields, NULL_NAV)[0] == 401
    assert request_http(site, PROFILE, owner, {**fields, "visible": "unexpected"}, NULL_NAV)[0] == 400
    read_profile(site, owner, False)
    read_profile(site, other, False)

    action, nonce = begin(site, owner, True, NULL_NAV, csrf)
    # A prepared change remains private until the explicit owner decision.
    read_profile(site, owner, False)
    assert request_http(site, action, other)[0] == 404
    decision = {"csrf": nonce, "decision": "approve"}
    for origin in rejected_headers[:-1]:
        assert request_http(site, action, owner, decision, origin)[0] == 403
    assert request_http(site, action, owner, {**decision, "csrf": "invalid"}, NULL_NAV)[0] == 403
    assert request_http(site, action, None, decision, NULL_NAV)[0] == 401
    assert request_http(site, action, other, decision, [("Origin", ORIGIN)])[0] == 404
    assert request_http(site, action, other, decision, NULL_NAV)[0] == 403
    read_profile(site, owner, False)
    read_profile(site, other, False)
    assert request_http(site, action, owner, decision, NULL_NAV)[0] == 200
    assert request_http(site, action, owner, decision, NULL_NAV)[0] == 409
    read_profile(site, owner, True)
    read_profile(site, other, False)

    # Missing Origin and valid navigation metadata also work. Refusing a
    # prepared change leaves the prior value unchanged.
    action, nonce = begin(site, owner, False, NAV, read_profile(site, owner, True))
    assert request_http(site, action, owner, {"csrf": nonce, "decision": "reject"}, NAV)[0] == 200
    read_profile(site, owner, True)
    action, nonce = begin(site, owner, False, NAV, read_profile(site, owner, True))
    assert request_http(site, action, owner, {"csrf": nonce, "decision": "approve"}, NAV)[0] == 200
    read_profile(site, owner, False)
    # Existing exact-origin submission flow is unchanged for older clients.
    exact = [("Origin", ORIGIN)]
    action, nonce = begin(site, owner, True, exact, read_profile(site, owner, False))
    assert request_http(site, action, owner, {"csrf": nonce, "decision": "approve"}, exact)[0] == 200
    action, nonce = begin(site, owner, False, exact, read_profile(site, owner, True))
    assert request_http(site, action, owner, {"csrf": nonce, "decision": "approve"}, exact)[0] == 200
    read_profile(site, owner, False)
    read_profile(site, other, False)
    print("PASS visibility HTTP: no side effects before approval, private/public round-trip, rejected origin/metadata/owner/nonce, one-time decisions", flush=True)


def onboarding_checks(site, keys):
    cookie = lambda number: signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", f"github-{number}")
    alice, bob, observer = map(cookie, (7001, 7002, 7003))
    def create_name(user, name):
        client = register(site, "/oauth")
        grant = start(site, "/oauth", client, name)
        cookies = begin_browser(site, "/oauth", grant, user)
        assert decision(site, "/oauth", cookies, form(site, "/oauth", cookies))[0] == 200

    def access(query):
        connection = http.client.HTTPConnection("127.0.0.1", site.port, timeout=12)
        try:
            connection.request("POST", "/internal/access", json.dumps(query), {
                "Host": urlsplit(site.origin).netloc,
                "Content-Type": "application/json",
                "Authorization": "Bearer " + observer_token,
                "X-Meter-Key": keys["MOUNT_TEST_INTERNAL"],
            })
            response = connection.getresponse()
            data = response.read()
            assert response.status == 200, (response.status, query)
            return json.loads(data)
        finally:
            connection.close()

    def names():
        entries = access({"op": "users"})["entries"]
        assert all(set(entry) <= {"name", "kind", "mode", "path", "test"} for entry in entries)
        return {entry["name"] for entry in entries}

    observer_token = access_token(site, observer)
    # Genuine first account creation through account UI, then publisher name;
    # direct publisher onboarding exercises the alternative registration path.
    assert request_http(site, "/account", alice)[0] == 200
    create_name(alice, "fixture-alice")
    create_name(bob, "fixture-bob")
    create_name(alice, "fixture-old-alias")
    assert read_profile(site, alice, True)
    assert read_profile(site, bob, True)
    assert "确认前保持私密" in request_http(site, "/account", alice)[2]
    assert names().isdisjoint({"fixture-alice", "fixture-bob", "fixture-old-alias", "github-7003"})
    exact = [("Origin", ORIGIN)]
    pending, nonce = begin(site, alice, True, exact, read_profile(site, alice, True))
    # Checkbox is a suggestion, not server-side visibility, even after review.
    assert "fixture-alice" not in names()
    assert request_http(site, pending, observer, {"csrf":nonce, "decision":"approve"}, exact)[0] == 404
    assert request_http(site, pending, alice, {"csrf":nonce, "decision":"approve"}, exact)[0] == 200
    assert "fixture-alice" in names()
    assert names().isdisjoint({"fixture-bob", "fixture-old-alias", "github-7003"})
    check = access({"op":"check", "owner":"fixture-alice", "device":"fixture", "path":"/private",
                    "permission":"read", "client":"a"*64})
    assert not check["allowed"]
    pending, nonce = begin(site, bob, False, exact, read_profile(site, bob, True))
    assert request_http(site, pending, bob, {"csrf":nonce, "decision":"approve"}, exact)[0] == 200
    read_profile(site, bob, False)
    assert "fixture-bob" not in names()
    request_http(site, "/account", bob)
    read_profile(site, bob, False)
    print("PASS new account discovery: actual account creation, default checkbox, owner confirmation, explicit opt-out, current handle only, private cross-account resource", flush=True)


class BrowserProxy:
    """Only the fixture site and test account; no browser profile or live keys."""
    def __init__(self, site, account):
        self.events = []
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                self.forward()

            def do_POST(self):
                self.forward()

            def forward(self):
                path = urlsplit(self.path).path
                if not (path in (PROFILE, "/site.css", "/mounts.css") or
                        re.fullmatch(r"/_/actions/[0-9a-f]{32}", path)):
                    self.send_error(404)
                    return
                connection = http.client.HTTPConnection("127.0.0.1", site.port, timeout=12)
                try:
                    body = self.rfile.read(int(self.headers.get("Content-Length", "0"))) or None
                    headers = {"Host": urlsplit(site.origin).netloc, "Cookie": account}
                    for key in ("Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Content-Type", "Accept"):
                        if key in self.headers:
                            headers[key] = self.headers[key]
                    connection.request(self.command, path, body, headers)
                    response = connection.getresponse()
                    data = response.read()
                    if self.command == "POST":
                        proxy.events.append((path == PROFILE, response.status,
                                             self.headers.get("Origin"), self.headers.get("Sec-Fetch-Site"),
                                             self.headers.get("Sec-Fetch-Mode"), self.headers.get("Sec-Fetch-Dest")))
                    self.send_response(response.status)
                    for key in ("Content-Type", "Referrer-Policy", "Cache-Control", "Content-Security-Policy", "Location"):
                        value = response.headers.get(key)
                        if value is not None:
                            if key == "Location":
                                target = urlsplit(value)
                                assert f"{target.scheme}://{target.netloc}" == ORIGIN
                                value = target.path
                            self.send_header(key, value)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                finally:
                    connection.close()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def chromium_checks(site, owner, root, expect_old):
    # The browser is a fresh synthetic process, not the user's desktop. Use
    # its local test-only DevTools connection to click the real rendered form.
    import websocket
    chromium = shutil.which("chromium")
    assert chromium, "Chromium is required for --chromium"
    proxy = BrowserProxy(site, owner)
    profile = root / "browser-profile"
    process = subprocess.Popen([chromium, "--headless=new", "--no-first-run",
                                "--disable-background-networking", "--remote-debugging-port=0",
                                "--remote-debugging-address=127.0.0.1", f"--user-data-dir={profile}",
                                "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ws = None
    counter = 0

    def cdp(method, params=None):
        nonlocal counter
        counter += 1
        ws.send(json.dumps({"id": counter, "method": method, "params": params or {}}))
        while True:
            message = json.loads(ws.recv())
            if message.get("id") == counter:
                assert "error" not in message, message.get("error")
                return message.get("result", {})

    def evaluate(expression):
        result = cdp("Runtime.evaluate", {"expression": expression, "returnByValue": True})
        assert "exceptionDetails" not in result, result.get("exceptionDetails")
        return result["result"].get("value")

    def wait(predicate):
        for _ in range(200):
            if predicate():
                return
            time.sleep(.05)
        raise AssertionError("fixture browser navigation timed out")

    def navigate_profile():
        cdp("Page.navigate", {"url": proxy.origin + PROFILE})
        wait(lambda: evaluate("document.readyState === 'complete' && !!document.querySelector('input[name=visible]')"))

    def click(selector):
        evaluate(f"document.querySelector({json.dumps(selector)}).click(); true")

    try:
        portfile = profile / "DevToolsActivePort"
        wait(lambda: portfile.exists())
        port = int(portfile.read_text().splitlines()[0])
        with urlopen(f"http://127.0.0.1:{port}/json/list", timeout=5) as response:
            target = next(page for page in json.load(response) if page["type"] == "page")
        ws = websocket.create_connection(target["webSocketDebuggerUrl"], timeout=10, suppress_origin=True)
        cdp("Page.enable")
        navigate_profile()
        click('input[name="visible"]')
        click('form button')
        wait(lambda: len(proxy.events) == 1)
        assert proxy.events
        print("Chromium native POST", proxy.events[-1], flush=True)
        if expect_old:
            assert proxy.events == [(True, 403, "null", "same-origin", "navigate", "document")]
            read_profile(site, owner, False)
            print("EXPECTED old server 403 reproduced in Chromium; visibility unchanged", flush=True)
            return
        assert proxy.events[0] == (True, 303, "null", "same-origin", "navigate", "document")
        read_profile(site, owner, False)
        wait(lambda: evaluate("document.readyState === 'complete' && !!document.querySelector('button[name=decision]')"))
        click('button[name="decision"][value="approve"]')
        wait(lambda: len(proxy.events) == 2)
        assert proxy.events[-1] == (False, 200, "null", "same-origin", "navigate", "document")
        read_profile(site, owner, True)
        navigate_profile()
        click('input[name="visible"]')
        click('form button')
        wait(lambda: len(proxy.events) == 3)
        wait(lambda: evaluate("document.readyState === 'complete' && !!document.querySelector('button[name=decision]')"))
        click('button[name="decision"][value="approve"]')
        wait(lambda: len(proxy.events) == 4)
        assert proxy.events[-2:] == [(True, 303, "null", "same-origin", "navigate", "document"),
                                      (False, 200, "null", "same-origin", "navigate", "document")]
        read_profile(site, owner, False)
        print("PASS Chromium native profile publish and restore through real confirmation", flush=True)
    finally:
        if ws:
            ws.close()
        process.terminate()
        process.wait(timeout=10)
        proxy.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("meter", type=Path)
    parser.add_argument("--chromium", action="store_true")
    parser.add_argument("--expect-old", action="store_true")
    args = parser.parse_args()
    assert not args.expect_old or args.chromium
    keys = {name: os.urandom(32).hex() for name in
            ("MOUNT_TEST_SESSION", "MOUNT_TEST_RECEIVER", "MOUNT_TEST_INTERNAL", "MOUNT_TEST_GITHUB")}
    owner = signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", "github-123")
    other = signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", "github-456")
    with tempfile.TemporaryDirectory(prefix="meter-visibility-fixture-") as directory:
        root = Path(directory)
        site = Meter(args.meter.resolve(strict=True), root / "instance", ORIGIN, keys)
        try:
            if not args.expect_old:
                http_checks(site, owner, other)
                onboarding_checks(site, keys)
            if args.chromium:
                chromium_checks(site, owner, root, args.expect_old)
        finally:
            site.close()


if __name__ == "__main__":
    main()
