#!/usr/bin/env python3
"""HTTP smoke test against a disposable standalone Meter; never sends mail."""

import base64
import hashlib
import http.client
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import queue
import re
import threading
import time
import os
from pathlib import Path
import sys
import tempfile
from urllib.parse import parse_qs, urlencode, urlsplit

from mount_browser import Meter, signed_cookie


def main(binary):
    with tempfile.TemporaryDirectory(prefix="meter-email-http-") as tmp:
        root = Path(tmp)
        keys = {name: os.urandom(32).hex() for name in (
            "MOUNT_TEST_SESSION", "MOUNT_TEST_RECEIVER", "MOUNT_TEST_INTERNAL",
            "MOUNT_TEST_GITHUB", "METER_EMAIL_FIXTURE_KEY",
        )}

        # Preserve the standard fixture bootstrap. Add the setting in a wrapper
        # whose executable only receives the disposable TOML path.
        launcher = root / "launch"
        launcher.write_text(
            "#!/usr/bin/env python3\n"
            "import os,sys\n"
            "with open(sys.argv[1], 'a', encoding='utf-8') as config:\n"
            "    config.write('[email_auth]\\napi_key_env = \"METER_EMAIL_FIXTURE_KEY\"\\n"
            "from_email = \"login@auth.example.invalid\"\\n')\n"
            f"os.execv({str(binary)!r}, [{str(binary)!r}, sys.argv[1]])\n",
            encoding="utf-8",
        )
        launcher.chmod(0o700)
        site = Meter(launcher, root / "site", "https://relay.example.invalid", keys)
        try:
            # Presentation-only preference: no identity creation, auth, or consent.
            status, headers, _ = site.request("/appearance?language=en&theme=dark")
            assert status == 303 and headers["Location"] == "/appearance"
            cookies = headers.get_all("Set-Cookie")
            assert len(cookies) == 1 and cookies[0].startswith("ssmcp_appearance=en.dark;")
            assert "Secure" in cookies[0] and "HttpOnly" in cookies[0] and "SameSite=Strict" in cookies[0]
            pref = cookies[0].split(";", 1)[0]
            assert site.request("/appearance?language=unexpected&theme=dark")[0] == 400
            assert site.request("/appearance?language=en&theme=unexpected")[0] == 400
            for route, text in (("/", "Your devices."),
                                ("/account", "Sign in to SSMCP"),
                                ("/account/email", "Email sign-in"),
                                ("/account/email?verify=1", "Verification code"),
                                ("/appearance", "Appearance and language")):
                status, _, html = site.request(route, pref)
                assert status == 200 and 'lang="en"' in html and 'data-theme="dark"' in html and text in html, route
            assert site.request("/account/mounts", pref)[0] == 303
            fake = signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", "github-923")
            assert site.request("/account", fake)[0] == 200
            authenticated = fake + "; " + pref
            for route, text in (("/account", "My Resources"),
                                ("/account/settings", "Profile settings"),
                                ("/account/context", "Cloud context"),
                                ("/_/resource?device=fixture&path=%2Ftest.txt", "Share &amp; access"),
                                ("/_/profile", "Profile visibility"),
                                ("/_/collaboration", "Collaboration"),
                                ("/_/shares", "My shares")):
                status, _, html = site.request(route, authenticated)
                assert status == 200 and text in html and 'lang="en"' in html and 'data-theme="dark"' in html, route
                if route.startswith("/_/resource"):
                    assert "Access permissions" in html and "Read, write and execute" in html and "Program SHA-256" in html
            status, _, html = site.request("/_/profile", fake)
            assert status == 200 and "用户可见性" in html and 'data-theme="system"' in html
            status, _, html = site.request("/account", "ssmcp_appearance=zh.light")
            assert status == 200 and "欢迎回来" in html and 'data-theme="light"' in html

            status, headers, _ = site.request("/account/mounts")
            assert status == 303 and headers["Location"] == "/account/email"
            status, _, html = site.request("/account/email")
            assert status == 200 and "邮箱登录" in html and "用 GitHub 登录" in html
            assert html.count('name=email') == 1 and 'action="/account/email/request"' in html
            assert 'name=code' not in html and 'href="/account/email?verify=1"' in html
            assert "script" not in html
            status, _, html = site.request("/account/email?verify=1")
            assert status == 200 and html.count('name=email') == 1 and html.count('name=code') == 1
            assert 'action="/account/email/confirm"' in html and 'href="/account/email"' in html
            status, _, html = site.request("/account")
            assert status == 200 and "欢迎回来" in html and "设备码审批" in html and "手机 App 审批" in html
            assert 'href="/oauth/device"' in html and 'href="/account/email"' in html

            data = urlencode({"email": "unbound@example.invalid", "purpose": "login"})
            assert site.request("/account/email/request", method="POST", body=data, origin="https://wrong.invalid")[0] == 403
            status, _, html = site.request("/account/email/request", method="POST", body=data, origin=site.origin)
            assert status == 200 and "如果邮箱符合条件" in html
            assert html.count('name=email') == 1 and html.count('name=code') == 1
            assert 'value="unbound@example.invalid"' in html and 'action="/account/email/confirm"' in html
            assert 'action="/account/email/request"' not in html and "script" not in html
            assert site.request("/account/email/request", method="POST",
                body=urlencode({"email": "unbound@example.invalid", "purpose": "login", "code":"unexpected"}),
                origin=site.origin)[0] == 422

            data = urlencode({"email": "unbound@example.invalid", "purpose": "login", "code": "012345abcdef"})
            status, headers, html = site.request("/account/email/confirm", method="POST", body=data, origin=site.origin)
            assert status == 200 and "无法核验验证码" in html and "Set-Cookie" not in headers
            assert html.count('name=email') == 1 and 'value="unbound@example.invalid"' in html
            assert '012345abcdef' not in html and html.count('name=code') == 1

            github = signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", "github-123")
            assert site.request("/account", github)[0] == 200
            status, _, html = site.request("/account/email", github)
            assert status == 200 and "验证并绑定邮箱" in html
            data = urlencode({"email": "unbound@example.invalid", "purpose": "bind"})
            assert site.request("/account/email/request", method="POST", body=data, origin=site.origin)[0] == 401
            fabricated = signed_cookie(keys["MOUNT_TEST_SESSION"], "email-web1", "123~" + "a" * 32)
            status, headers, _ = site.request("/account/mounts", fabricated)
            assert status == 303 and headers["Location"] == "/account/email"
        finally:
            site.close()
        print("email routes, native sign-in chooser, same-origin, unknown mailbox, primary-only bind, and unbound session: PASS")
    return 0


def complete_http(test_exe):
    delivery = queue.Queue()

    class LocalMail(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            assert self.path == "/send"
            assert self.headers["Authorization"] == "Bearer synthetic-email-fixture-token-test-only"
            message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert message["to"] == ["fixture@example.invalid"]
            assert message["strictFrom"] is True
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"success":true}')
            self.wfile.flush()
            delivery.put(message)

    with ThreadingHTTPServer(("127.0.0.1", 0), LocalMail) as mock:
        server = threading.Thread(target=mock.serve_forever, daemon=True)
        server.start()
        try:
            for mode in ("browser", "device", "notice", "corrupt-notice"):
                http_scenario(test_exe, f"http://127.0.0.1:{mock.server_port}/send", delivery, mode)
        finally:
            mock.shutdown()
            server.join(timeout=5)
    print("Local mail→real HTTP bind/logout/login/browser+device consent/unlink: PASS")


def approval_notifications(site,keys,owner,delivery,expect_delivery=True):
    """Actual authorized request, opt-in and loopback mail sink; no real provider."""
    admin=signed_cookie(keys["MOUNT_TEST_SESSION"],"gh-web1","github-456")
    requester=signed_cookie(keys["MOUNT_TEST_SESSION"],"gh-web1","github-789")
    def post(path,cookie,data):
        return site.request(path,cookie,method="POST",body=urlencode(data),origin=site.origin)
    def form(path,cookie):
        status,_,html=site.request(path,cookie)
        assert status==200,(path,status)
        return html,re.search(r'name="csrf" value="([^"]+)"',html)[1]
    assert site.request("/account",admin)[0]==200
    assert site.request("/account",requester)[0]==200
    for cookie,name in ((owner,"fixture-owner"),(requester,"fixture-requester")):
        assert post("/account/settings/name",cookie,{"name":name})[0]==303
    _,csrf=form("/_/profile",owner)
    status,headers,_=post("/_/profile",owner,{"csrf":csrf,"visible":"yes"})
    assert status==303
    action=urlsplit(headers["Location"]).path
    _,nonce=form(action,owner)
    assert post(action,owner,{"csrf":nonce,"decision":"approve"})[0]==200
    admin_html,csrf=form("/account/admin/notifications",admin)
    if not expect_delivery:
        assert "投递服务尚未启用" in admin_html
        assert site.request("/healthz")[0]==200
    assert post("/account/admin/notifications",admin,{"csrf":csrf,"confirm":"yes","in_app":"yes","email":"yes"})[0]==303
    def consent(enabled):
        html,csrf=form("/account/notification-settings",owner)
        review=re.search(r'name="review" value="([^"]+)"',html)[1]
        fields={"csrf":csrf,"review":review,"confirm":"yes"}
        if enabled:fields["email"]="yes"
        assert post("/account/notification-settings",owner,fields)[0]==303
    def request(path):
        _,csrf=form("/_/collaboration",requester)
        result=post("/_/collaboration",requester,{"csrf":csrf,"kind":"request","path":"/_users/fixture-owner/~fixture/"+path,"permissions":"r--"})
        assert result[0]==303,(result[0],result[2][:300])
    def notice():
        message=delivery.get(timeout=22)
        assert message["to"]==["fixture@example.invalid"]
        assert message["subject"].startswith("SSMCP · Authorization activity")
        body=message["body"]
        assert site.origin+"/srv/collaboration" in body
        assert "private-do-not-mail" not in body and "fixture-requester" not in body and "verification code" not in body
        assert message["trackingSettings"]=={"clickTracking":False,"openTracking":False,"replyTracking":False}
    consent(True)
    # Strict seconds boundary avoids old actions after enabling/consenting.
    time.sleep(1.1)
    request("private-do-not-mail")
    if not expect_delivery:
        # Corrupt outbox disables only mail. Current human review remains
        # available and the owner can decline the request normally.
        status,_,html=site.request("/account/notifications",owner)
        assert status==200 and "待处理 1" in html
        link=re.search(r'href="([^"]+/account/actions/[0-9a-f]{32})"',html)[1]
        path=urlsplit(link).path
        _,nonce=form(path,owner)
        canonical=path.replace("/account/actions/","/_/actions/")
        assert post(canonical,owner,{"csrf":nonce,"decision":"reject"})[0]==200
        assert site.request("/healthz")[0]==200
        try:
            unexpected=delivery.get(timeout=12)
            raise AssertionError("corrupt outbox unexpectedly delivered notice")
        except queue.Empty:
            pass
        print("PASS corrupt outbox readiness false, core health and actual owner approval unaffected")
        return
    notice()
    consent(False)
    request("private-do-not-mail-old")
    try:
        unexpected=delivery.get(timeout=12)
        raise AssertionError("opt-out unexpectedly sent mail")
    except queue.Empty:
        pass
    consent(True)
    time.sleep(1.1)
    request("private-do-not-mail-new")
    notice()
    try:
        unexpected=delivery.get(timeout=12)
        raise AssertionError("prior-epoch request was reactivated or duplicate delivered")
    except queue.Empty:
        pass
    print("PASS real HTTP consent/admin/recipient request plus loopback generic email, opt-out and re-opt-in no old-event replay")

def http_scenario(test_exe, endpoint, delivery, mode):
    with tempfile.TemporaryDirectory(prefix="meter-email-full-http-") as tmp:
        root = Path(tmp)
        keys = {name: os.urandom(32).hex() for name in (
            "MOUNT_TEST_SESSION", "MOUNT_TEST_RECEIVER", "MOUNT_TEST_INTERNAL", "MOUNT_TEST_GITHUB",
        )}
        keys["METER_EMAIL_FIXTURE_KEY"] = "synthetic-email-fixture-token-test-only"
        launcher = root / "launch"
        launcher.write_text(
            "#!/usr/bin/env python3\n"
            "import os,sys\n"
            "with open(sys.argv[1], 'a', encoding='utf-8') as config:\n"
            "    config.write('[email_auth]\\napi_key_env = \"METER_EMAIL_FIXTURE_KEY\"\\n"
            "from_email = \"login@auth.example.invalid\"\\n')\n"
            "os.environ['METER_EMAIL_TEST_CONFIG'] = sys.argv[1]\n"
            f"os.environ['METER_EMAIL_TEST_LOCAL_TRANSPORT'] = {endpoint!r}\n"
            + ("from pathlib import Path\np=Path(sys.argv[1]);p.write_text(p.read_text().replace('[oauth.github]','notification_mail_dispatch = true\\nadmin_github_ids = [456]\\n[oauth.github]'))\n" if mode in ("notice","corrupt-notice") else "") +
            ("import tomllib\nstate=Path(tomllib.loads(Path(sys.argv[1]).read_text())[\"state_dir\"]);state.mkdir(mode=0o700,exist_ok=True)\nbad=state/\"notification-outbox.json\";bad.write_text(\"corrupt synthetic outbox\");bad.chmod(0o600)\n" if mode=="corrupt-notice" else "") +

            f"os.execv({str(test_exe)!r}, [{str(test_exe)!r}, '--exact',"
            " 'email_auth::tests::fixture_http_server', '--nocapture'])\n",
            encoding="utf-8",
        )
        launcher.chmod(0o700)
        site = Meter(launcher, root / "site", "https://relay.example.invalid", keys)
        jars = {}

        def web(path, data=None, cookie=None):
            provisional = "; ".join(f"{k}={v}" for k, v in jars.items())
            if cookie:
                provisional = "; ".join(filter(None, (provisional, cookie)))
            if data is None:
                result = site.request(path, provisional or None)
            else:
                result = site.request(path, provisional or None, method="POST",
                                      body=urlencode(data), origin=site.origin)
            for header in result[1].get_all("Set-Cookie", []):
                for name, morsel in SimpleCookie(header).items():
                    if morsel["max-age"] == "0":
                        jars.pop(name, None)
                    else:
                        jars[name] = morsel.value
            return result

        def reg(redirect):
            g = "urn:ietf:params:oauth:grant-type:device_code"
            request = {
                "client_name": "Email fixture " + mode, "redirect_uris": [redirect],
                "grant_types": ["authorization_code", g], "token_endpoint_auth_method": "none",
            }
            connection = http.client.HTTPConnection("127.0.0.1", site.port, timeout=10)
            try:
                connection.request("POST", "/oauth/register", json.dumps(request),
                                   {"Host": urlsplit(site.origin).netloc, "Content-Type": "application/json"})
                response = connection.getresponse()
                body = response.read()
                assert response.status == 201, (response.status, body)
                return json.loads(body)["client_id"]
            finally:
                connection.close()

        def assert_mail_flow(purpose, cookie=None):
            data = {"email": "fixture@example.invalid", "purpose": purpose}
            status, _, body = web("/account/email/request", data, cookie)
            assert status == 200 and "如果邮箱符合条件" in body, (status, body)
            # A repeated request must not replace the first code or cause another delivery.
            assert web("/account/email/request", data, cookie)[0] == 200
            message = delivery.get(timeout=5)
            assert ("binds this email" if purpose == "bind" else "signs you in") in message["body"]
            code = re.search(r"(?m)^SSMCP verification code: ([0-9a-f]{12})$", message["body"])[1]
            data["code"] = code
            for attempt in range(30):
                res = web("/account/email/confirm", data, cookie)
                if res[0] == 303 or "邮箱已验证并绑定当前账号" in res[2]:
                    assert delivery.empty()
                    return res, data
                time.sleep(0.025)
            raise AssertionError((purpose, res))

        try:
            github = signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", "github-123")
            assert web("/account", cookie=github)[0] == 200
            assert_mail_flow("bind", github)
            if mode in ("notice","corrupt-notice"):
                approval_notifications(site,keys,github,delivery,expect_delivery=mode=="notice")
                return
            status, headers, _ = web("/account/logout", {}, github)
            assert status == 303 and "Max-Age=0" in headers["Set-Cookie"]
            redirect = "http://127.0.0.1:54321/callback"
            client = reg(redirect)
            if mode == "browser":
                verifier = "a" * 43
                challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
                status, headers, body = web("/oauth/authorize?" + urlencode({
                    "client_id": client, "redirect_uri": redirect, "response_type": "code",
                    "code_challenge": challenge, "code_challenge_method": "S256",
                    "scope": "mcp", "resource": site.origin + "/mcp", "state": "fixture-state",
                }))
                assert status == 303 and headers["Location"] == "/account/email", (status, body)
                consent = "/oauth/consent"
            else:
                status, _, body = web("/oauth/device/code", {
                    "client_id": client, "resource": site.origin + "/mcp",
                    "scope": "mcp", "device_name": "Fixture device",
                })
                assert status == 200, (status, body)
                device = json.loads(body)
                code = device["user_code"]
                consent = "/oauth/device"
                status, headers, body = web(consent + "?" + urlencode({"user_code": code}))
                assert status == 303 and headers["Location"] == consent, (status, body)
                status, headers, body = web(consent)
                assert status == 303 and headers["Location"] == "/account/email", (status, body)
            (status, headers, body), consumed = assert_mail_flow("login")
            assert status == 303 and headers["Location"] == consent, (status, headers, body)
            assert "Secure" in headers["Set-Cookie"] and "HttpOnly" in headers["Set-Cookie"]
            saved_email = "; ".join(f"{k}={v}" for k, v in jars.items() if "email-web1" in v)
            assert saved_email
            status, _, html = web(consent)
            assert status == 200 and "fixture" in html.lower(), (status, html)
            flow = re.search(r'name=flow value="([^"]+)"', html)[1]
            if mode == "browser":
                status, headers, body = web(consent, {"flow": flow})
                location = headers.get("Location", "")
                assert status == 303 and location.startswith(redirect), (status, body)
                callback = parse_qs(urlsplit(location).query)
                assert callback.get("state") == ["fixture-state"] and callback.get("code"), location
                exchange = {"grant_type": "authorization_code", "code": callback["code"][0],
                            "code_verifier": verifier, "redirect_uri": redirect}
            else:
                decision = re.search(r'name=decision value=([^>]+)>', html)[1]
                status, _, body = web(consent, {"flow": flow, "decision": decision})
                assert status == 200 and "已确认登录" in body, (status, body)
                exchange = {"grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                            "device_code": device["device_code"]}
                time.sleep(device["interval"] + 1)
            exchange.update(client_id=client, resource=site.origin + "/mcp")
            status, _, body = web("/oauth/token", exchange)
            assert status == 200 and json.loads(body).get("access_token"), (status, body)
            status, headers, body = web("/account/email/confirm", consumed)
            assert status == 200 and "无法核验验证码" in body and not headers.get("Set-Cookie")
            assert web("/account/email/remove", {})[0] == 401
            jars.clear()
            status, _, body = web("/account/email/remove", {}, github)
            assert status == 200 and "已移除邮箱绑定" in body
            status, headers, _ = web("/account/mounts", cookie=saved_email)
            assert status == 303 and headers["Location"] == "/account/email"
        finally:
            site.close()


if __name__ == "__main__":
    if sys.argv[1] == "--test-executable":
        complete_http(Path(sys.argv[2]).resolve())
    else:
        sys.exit(main(Path(sys.argv[1]).resolve()))
