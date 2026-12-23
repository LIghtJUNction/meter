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
            status, headers, _ = site.request("/account/mounts")
            assert status == 303 and headers["Location"] == "/account/email"
            status, _, html = site.request("/account/email")
            assert status == 200 and "邮箱登录" in html and "用 GitHub 登录" in html
            assert "邮箱注册" not in html
            assert site.request("/account/email/register")[0] == 404
            assert site.request("/account/email/register?verify=1")[0] == 404
            signup = urlencode({"email":"new@example.invalid","purpose":"register"})
            assert site.request("/account/email/request", method="POST", body=signup, origin=site.origin)[0] == 403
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
            assert message["to"] in (["fixture@example.invalid"], ["signup@example.invalid"])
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
            for mode in ("browser", "device"):
                http_scenario(test_exe, f"http://127.0.0.1:{mock.server_port}/send", delivery, mode)
        finally:
            mock.shutdown()
            server.join(timeout=5)
    print("Local mail→real HTTP bind/logout/login/browser+device consent/unlink: PASS")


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
            "from pathlib import Path\n"
            "config_path = Path(sys.argv[1])\n"
            "config_path.write_text('admin_github_ids = [999]\\n' + config_path.read_text())\n"
            "with open(sys.argv[1], 'a', encoding='utf-8') as config:\n"
            "    config.write('[email_auth]\\napi_key_env = \"METER_EMAIL_FIXTURE_KEY\"\\n"
            "from_email = \"login@auth.example.invalid\"\\nallow_registration = true\\nregistration_daily_limit = 1\\n')\n"
            "os.environ['METER_EMAIL_TEST_CONFIG'] = sys.argv[1]\n"
            f"os.environ['METER_EMAIL_TEST_LOCAL_TRANSPORT'] = {endpoint!r}\n"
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
                "grant_types": ["authorization_code", "refresh_token", g], "token_endpoint_auth_method": "none",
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

        def assert_mail_flow(purpose, cookie=None, address="fixture@example.invalid"):
            data = {"email": address, "purpose": purpose}
            status, _, body = web("/account/email/request", data, cookie)
            assert status == 200 and "如果邮箱符合条件" in body, (status, body)
            assert body.count('name=email') == 1 and body.count('name=code') == 1
            assert f'value="{address}"' in body and f'name=purpose value={purpose}' in body
            assert 'action="/account/email/confirm"' in body
            base = "/account/email/register" if purpose == "register" else "/account/email"
            assert f'href="{base}">修改邮箱或重新发送验证码' in body
            # A repeated request must not replace the first code or cause another delivery.
            assert web("/account/email/request", data, cookie)[0] == 200
            message = delivery.get(timeout=5)
            assert {"bind":"binds this email", "login":"signs you in", "register":"creates a new SSMCP account"}[purpose] in message["body"]
            assert message["to"] == [address]
            code = re.search(r"(?m)^SSMCP verification code: ([0-9a-f]{12})$", message["body"])[1]
            data["code"] = code
            if purpose == "register":
                wrong = dict(data, purpose="login")
                result = web("/account/email/confirm", wrong)
                assert result[0] == 200 and "无法核验验证码" in result[2] and not result[1].get("Set-Cookie")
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
            status, headers, _ = web("/account/logout", {}, github)
            assert status == 303 and "Max-Age=0" in headers["Set-Cookie"]
            assert web("/account/email/register")[0] == 200
            duplicate = {"email":"fixture@example.invalid","purpose":"register"}
            assert web("/account/email/request", duplicate)[0] == 200
            time.sleep(0.15)
            assert delivery.empty(), "bound email must not receive registration code"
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
            # Fresh isolated mailbox, standalone registration; do not use real email.
            jars.clear()
            status, _, body = web("/account/email/register")
            assert status == 200 and "邮箱注册" in body
            assert body.count('name=email') == 1 and 'name=code' not in body
            assert 'href="/account/email/register?verify=1"' in body
            status, _, body = web("/account/email/register?verify=1")
            assert status == 200 and body.count('name=email') == 1 and body.count('name=code') == 1
            assert 'name=purpose value=register' in body and 'href="/account/email/register"' in body
            (status, headers, body), registration = assert_mail_flow("register", address="signup@example.invalid")
            assert status == 303 and headers["Location"] == "/account"
            cookie = headers["Set-Cookie"]
            match = re.search(r"email-web1\.(email-[a-f0-9]{32})~", cookie)
            assert match, "new cookie must contain separate email identity"
            subject = match[1]
            assert web("/account")[0] == 200
            assert web("/account/email/register")[0] == 403
            assert web("/account/email/register?verify=1")[0] == 403
            assert web("/account/email/remove", {})[0] == 401
            assert web("/account/logout", {})[0] == 303
            status, headers, body = web("/account/email/confirm", registration)
            assert status == 200 and not headers.get("Set-Cookie")
            assert web("/account/email/request", {"email":"third@example.invalid","purpose":"register"})[0] == 200
            time.sleep(0.15)
            assert delivery.empty(), "configured registration cap must block further mail"
            (status, headers, _), _ = assert_mail_flow("login", address="signup@example.invalid")
            assert status == 303 and subject in headers["Set-Cookie"]
            assert web("/account")[0] == 200
            status, _, body = web("/oauth/device/code", {
                "client_id": client, "resource": site.origin + "/mcp",
                "scope": "mcp", "device_name": "Email registration device",
            })
            assert status == 200
            device = json.loads(body)
            status, headers, _ = web("/oauth/device?" + urlencode({"user_code": device["user_code"]}))
            assert status == 303 and headers["Location"] == "/oauth/device"
            status, _, html = web("/oauth/device")
            assert status == 200
            flow = re.search(r'name=flow value="([^"]+)"', html)[1]
            decision = re.search(r'name=decision value=([^>]+)>', html)[1]
            status, _, _ = web("/oauth/device", {"flow": flow, "decision": decision})
            assert status == 200
            time.sleep(device["interval"] + 1)
            status, _, body = web("/oauth/token", {
                "grant_type":"urn:ietf:params:oauth:grant-type:device_code",
                "device_code":device["device_code"], "client_id":client, "resource":site.origin + "/mcp",
            })
            credentials = json.loads(body)
            assert status == 200 and credentials["access_token"].startswith("gh-oauth1." + subject + "~")
            # Signed access token lifetime remains bounded; revocation stops new issuance
            # rather than pretending that already issued offline-verifiable tokens vanish.
            now = int(time.time())
            expiry = int(credentials["access_token"].rsplit(".", 2)[1])
            assert 0 < credentials["expires_in"] <= 3600
            assert abs(expiry - now - credentials["expires_in"]) <= 2
            session_cookie = "; ".join(f"{k}={v}" for k, v in jars.items() if "email-web1" in v)
            assert session_cookie
            # Fresh issuer uses independently generated signing keys and empty state.
            other_keys = dict(keys)
            for key in ("MOUNT_TEST_SESSION", "MOUNT_TEST_RECEIVER", "MOUNT_TEST_INTERNAL"):
                other_keys[key] = os.urandom(32).hex()
            other = Meter(launcher, root / "other", "https://other.example.invalid", other_keys)
            try:
                assert other.request("/account/settings", session_cookie)[0] == 401
                refresh = {"grant_type":"refresh_token", "client_id":client,
                           "refresh_token":credentials["refresh_token"], "resource":other.origin + "/mcp"}
                assert other.request("/oauth/token", method="POST", body=urlencode(refresh), origin=other.origin)[0] == 400
            finally:
                other.close()
            refresh = {"grant_type":"refresh_token", "client_id":client,
                       "refresh_token":credentials["refresh_token"], "resource":site.origin + "/mcp"}
            assert web("/oauth/token", dict(refresh, resource=site.origin + "/tunnel/other"))[0] == 400
            status, _, body = web("/oauth/token", refresh)
            assert status == 200
            rotated = json.loads(body)
            assert rotated["refresh_token"] != credentials["refresh_token"]
            assert rotated["access_token"].startswith("gh-oauth1." + subject + "~")
            assert web("/oauth/token", refresh)[0] == 400
            refresh["refresh_token"] = rotated["refresh_token"]
            ban = f"/account/admin/users/{subject}/ban"
            delete = f"/account/admin/users/{subject}/delete"
            assert web(ban, {"banned":"yes"})[0] == 403
            assert web(delete, {"confirm":"yes"})[0] == 403
            admin = signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", "github-999")
            assert site.request("/account/admin", admin)[0] == 200
            assert site.request(ban, admin, method="POST", body="banned=yes", origin=site.origin)[0] == 303
            assert site.request("/account/settings", session_cookie)[0] == 401
            assert web("/oauth/token", refresh)[0] == 400
            assert site.request(ban, admin, method="POST", body="banned=no", origin=site.origin)[0] == 303
            assert site.request("/account/settings", session_cookie)[0] == 200
            # Create a new grant after unban, then verify that deletion rejects
            # both the old browser session and an unspent authorized device grant.
            status, _, body = web("/oauth/device/code", {
                "client_id":client, "resource":site.origin + "/mcp", "scope":"mcp",
                "device_name":"Deletion fixture",
            })
            assert status == 200
            pending = json.loads(body)
            assert web("/oauth/device?" + urlencode({"user_code":pending["user_code"]}))[0] == 303
            status, _, html = web("/oauth/device")
            assert status == 200
            flow = re.search(r'name=flow value="([^"]+)"', html)[1]
            decision = re.search(r'name=decision value=([^>]+)>', html)[1]
            assert web("/oauth/device", {"flow":flow, "decision":decision})[0] == 200
            assert site.request(delete, admin, method="POST", body="confirm=yes", origin=site.origin)[0] == 303
            assert site.request("/account/settings", session_cookie)[0] == 401
            time.sleep(pending["interval"] + 1)
            assert web("/oauth/token", {"grant_type":"urn:ietf:params:oauth:grant-type:device_code",
                "client_id":client, "resource":site.origin + "/mcp",
                "device_code":pending["device_code"]})[0] == 400
            assert web("/oauth/token", refresh)[0] == 400
            state = json.loads((root / "site/state/accounts.json").read_text())
            assert subject in state["deleted_subjects"] and subject not in state["accounts"]
            assert "123" in state["accounts"], "independent GitHub account must remain intact"
        finally:
            site.close()


if __name__ == "__main__":
    if sys.argv[1] == "--test-executable":
        complete_http(Path(sys.argv[2]).resolve())
    else:
        sys.exit(main(Path(sys.argv[1]).resolve()))
