#!/usr/bin/env python3
"""Exercise Meter instance policies with temporary state, keys and loopback services."""

import argparse
import contextlib
import hashlib
import http.client
import json
import os
import re
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlencode, urlsplit

sys.dont_write_bytecode = True

from device_login import request
from mount_browser import Provider, account_key, b64, reserve_port, signed_cookie


ORIGIN = "https://relay.test"
FIXTURES = Path(__file__).resolve().parents[1] / "src/commerce/pancake/fixtures"


@contextlib.contextmanager
def relay(binary, root, keys, policy="", *, origin=ORIGIN, error=None):
    site = SimpleNamespace(origin=origin, port=reserve_port())
    config = root / "meter.toml"
    config.write_text(f'''listen = "127.0.0.1:{site.port}"
public_url = "{origin}"
state_dir = "{root / 'state'}"
session_key_env = "TEST_SESSION"
receiver_key_env = "TEST_RECEIVER"
metering_key_env = "TEST_INTERNAL"
admin_github_ids = [123]
{policy}
[oauth.github]
client_id = "fixture-github-client"
client_secret_env = "TEST_GITHUB"
redirect_uri = "{origin}/oauth/callback/github"
''')
    if error:
        result = subprocess.run([binary, config], env=keys, capture_output=True,
                                text=True, timeout=5)
        assert result.returncode != 0 and error in result.stderr, result.stderr
        yield
        return
    with tempfile.TemporaryFile() as log, subprocess.Popen(
        [binary, config], env=keys, stdout=log, stderr=log
    ) as process:
        try:
            for _ in range(100):
                if process.poll() is not None:
                    break
                try:
                    ready = request(site, "/healthz")[0] == 200
                except ConnectionRefusedError:
                    ready = False
                if ready:
                    yield site
                    return
                time.sleep(0.05)
            log.seek(0)
            raise AssertionError(log.read().decode())
        finally:
            process.terminate()
            process.wait(timeout=5)


def discovery(site, mode, hosted=False):
    path = ("/ssmcp" if hosted else "") + "/oauth/relay/v1"
    status, headers, body = request(site, path)
    assert status == 200 and "no-store" in headers["Cache-Control"]
    features = ["accounts", "announcements", "agents", "skills"]
    if mode in ("quota", "prepaid"):
        features.append("quota")
    assert json.loads(body) == {
        "schema_version": 1,
        "runtime": "native",
        "resource": site.origin + "/mcp",
        "billing_mode": mode,
        "admin_path": "/ssmcp/oauth/admin" if hosted else "/account/admin",
        "context_path": "/ssmcp/oauth/context" if hosted else "/account/context",
        "capabilities": features,
    }, body
    assert request(site, path, document={"billing_mode": "free"})[0] == 405
    assert request(site, path)[2] == body


def access_token(site, user):
    callback = "https://client.example/callback"
    status, _, body = request(site, "/oauth/register", document={
        "client_name": "Policy fixture", "redirect_uris": [callback],
        "token_endpoint_auth_method": "none",
    })
    assert status == 201
    client = json.loads(body)["client_id"]
    verifier = os.urandom(32).hex()
    resource = site.origin + "/mcp"
    query = urlencode(dict(client_id=client, redirect_uri=callback, response_type="code",
                           code_challenge=b64(hashlib.sha256(verifier.encode()).digest()),
                           code_challenge_method="S256", state="relay-test",
                           scope="mcp", resource=resource))
    status, headers, _ = request(site, "/oauth/authorize?" + query, cookie=user)
    assert status == 303 and headers["Location"] == "/oauth/consent"
    flow = headers["Set-Cookie"].split(";", 1)[0]
    status, headers, _ = request(site, "/oauth/consent", cookie=user + "; " + flow,
                                 origin=site.origin, fields={"flow": flow.split("=", 1)[1]})
    assert status == 303
    code = parse_qs(urlsplit(headers["Location"]).query)["code"][0]
    status, _, body = request(site, "/oauth/token", fields=dict(
        grant_type="authorization_code", client_id=client, redirect_uri=callback,
        code=code, code_verifier=verifier, resource=resource))
    assert status == 200
    return json.loads(body)["access_token"]


def reserve(site, keys, token, uploaded, size):
    connection = http.client.HTTPConnection("127.0.0.1", site.port, timeout=3)
    headers = {"Content-Type": "application/json", "X-Meter-Key": keys["TEST_INTERNAL"]}
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        body = json.dumps({"uploaded": uploaded, "bytes": size})
        connection.request("POST", "/internal/reserve", body, headers)
        with connection.getresponse() as reply:
            reply.read()
            return reply.status
    finally:
        connection.close()


def check_modes(binary, root, keys):
    user = signed_cookie(keys["TEST_SESSION"], "gh-web1", "github-456")
    admin = signed_cookie(keys["TEST_SESSION"], "gh-web1", "github-123")
    journal = root / "state/traffic.jsonl"
    base = "/account/admin"
    quota = base + "/users/456/quota"
    with relay(binary, root, keys) as site:
        discovery(site, "quota")
        assert request(site, base)[0] == 401
        assert request(site, base, cookie=user)[0] == 403
        assert base in request(site, "/account", cookie=admin)[2]
        account = request(site, "/account", cookie=user)[2]
        assert "1000000000 字节" in account and base not in account
        status, _, page = request(site, base, cookie=admin)
        assert status == 200 and quota in page and "管理员" in page
        token = access_token(site, user)
        assert reserve(site, keys, token, True, 1024) == 204
        assert "999998976 字节" in request(site, "/account", cookie=user)[2]
        for who, origin in [(user, ORIGIN), (admin, None), (admin, "https://other.test")]:
            assert request(site, quota, cookie=who, origin=origin, fields={"bytes": 0})[0] == 403
        assert request(site, quota, cookie=admin, origin=ORIGIN, fields={"bytes": 0})[0] == 303
        assert reserve(site, keys, token, True, 1) == 402
    before = journal.read_bytes()
    assert before

    with relay(binary, root, keys, 'billing_mode = "free"') as site:
        discovery(site, "free")
        assert "完全免费" in request(site, "/account", cookie=user)[2]
        status, _, page = request(site, base, cookie=admin)
        assert status == 200 and quota not in page and "完全免费" in page
        assert request(site, quota, cookie=admin, origin=ORIGIN, fields={"bytes": 1})[0] == 403
        assert reserve(site, keys, None, True, 1) == 401
        assert reserve(site, keys, token, True, 4 * 1024 * 1024 + 1) == 400
        for uploaded in (True, False):
            assert reserve(site, keys, token, uploaded, 4 * 1024 * 1024) == 204
        ban = base + "/users/456/ban"
        assert request(site, ban, cookie=admin, origin=ORIGIN, fields={"banned": "yes"})[0] == 303
        assert reserve(site, keys, token, False, 1) == 401
        assert request(site, ban, cookie=admin, origin=ORIGIN, fields={"banned": "no"})[0] == 303
    assert journal.read_bytes() == before

    with relay(binary, root, keys, 'billing_mode = "quota"') as site:
        discovery(site, "quota")
        assert reserve(site, keys, token, True, 1) == 402
    assert journal.read_bytes() == before


def check_oidc(binary, root, keys):
    base = "/ssmcp/oauth/admin"
    with contextlib.closing(Provider(root, FIXTURES)) as provider:
        issuer = provider.issuer
        policy = f'''oauth_issuer_path = "/ssmcp"
billing_mode = "free"
admin_oidc = [{{ issuer = "{issuer}", subject = "123" }}]
[publisher_frontend]
origin = "{issuer}"
[publisher_frontend.oidc]
issuer = "{issuer}"
authorization_endpoint = "{issuer}/authorize"
token_endpoint = "{issuer}/token"
userinfo_endpoint = "{issuer}/userinfo"
jwks_uri = "{issuer}/jwks"
client_id = "mount-test-client"
ca_file = "{provider.ca_cert}"
require_issuer = true
profile_handles = true'''
        mismatch = policy.replace(issuer, "https://other.test", 1)
        with relay(binary, root, keys, mismatch, origin=issuer, error="exact issuer"):
            pass
        with relay(binary, root, keys, policy, origin=issuer) as site:
            discovery(site, "free", hosted=True)
            assert request(site, "/account/admin")[0] == 404
            assert request(site, "/oauth/relay/v1")[0] == 404
            assert request(site, base)[0] == 401
            github = signed_cookie(keys["TEST_SESSION"], "gh-web1", "github-123")
            assert request(site, base, cookie=github)[0] == 401
            other = signed_cookie(keys["TEST_SESSION"], "oidc-web1",
                                  account_key(issuer, "session") + "~" + account_key(issuer, "456"))
            assert request(site, base, cookie=other)[0] == 403
            status, headers, _ = request(site, "/ssmcp/mounts/login")
            assert status == 303
            flow = headers["Set-Cookie"].split(";", 1)[0]
            callback = urlsplit(provider.authorize(headers["Location"]))
            status, headers, _ = request(site, callback.path + "?" + callback.query, cookie=flow)
            assert status == 303
            admin = next(c.split(";", 1)[0] for c in headers.get_all("Set-Cookie")
                         if c.startswith("__Host-meter="))
            status, _, page = request(site, base, cookie=admin)
            assert status == 200 and base + "/announcement" in page
            status, headers, _ = request(site, base + "/announcement", cookie=admin,
                                         origin=issuer, fields={"text": "Fixture notice"})
            assert status == 303 and headers["Location"] == base
            assert "Fixture notice" in request(site, base, cookie=admin)[2]



def internal_json(site, path, payload, *, meter_key=None, token=None):
    connection = http.client.HTTPConnection("127.0.0.1", site.port, timeout=5)
    headers = {"Content-Type": "application/json"}
    if meter_key is not None:
        headers["X-Meter-Key"] = meter_key
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    try:
        connection.request("POST", path, json.dumps(payload), headers)
        with connection.getresponse() as reply:
            raw = reply.read().decode()
            parsed = json.loads(raw) if raw else None
            return reply.status, parsed
    finally:
        connection.close()


def approve_action(site, user_cookie, action_url, extra_fields=None):
    path = urlsplit(action_url).path
    status, _, page = request(site, path, cookie=user_cookie)
    assert status == 200, (status, page)
    match = re.search(r'name="csrf" value="([^"]+)"', page)
    assert match, page
    fields = {"csrf": match.group(1), "decision": "approve"}
    if extra_fields:
        fields.update(extra_fields)
    status, _, body = request(site, path, cookie=user_cookie, origin=site.origin, fields=fields)
    assert status == 200, (status, body)


def check_access_and_sharing_errors(binary, root, keys):
    user = signed_cookie(keys["TEST_SESSION"], "gh-web1", "github-456")
    client_id = "a" * 64
    meter_key = keys["TEST_INTERNAL"]
    with relay(binary, root, keys, 'billing_mode = "free"') as site:
        token = access_token(site, user)

        # 401 structured errors on /internal/shares and /internal/access
        status, body = internal_json(site, "/internal/shares", {"op": "index"})
        assert status == 401 and body["code"] == "meter_auth_failed", (status, body)

        status, body = internal_json(site, "/internal/access", {"op": "users"})
        assert status == 401 and body["code"] == "meter_auth_failed", (status, body)

        status, body = internal_json(site, "/internal/access", {"op": "users"}, meter_key=meter_key)
        assert status == 401 and body["code"] == "authorization_header_invalid", (status, body)

        status, body = internal_json(
            site, "/internal/access", {"op": "users"}, meter_key=meter_key, token="invalid-token"
        )
        assert status == 401 and body["code"] == "bearer_token_invalid", (status, body)

        # 404 for unknown share id
        status, body = internal_json(
            site,
            "/internal/shares",
            {"op": "check", "id": "b" * 32, "tail": "", "operation": "download"},
            meter_key=meter_key,
        )
        assert status == 404 and body["code"] == "share_not_found", (status, body)

        # Create anonymous unlisted single-file share via /internal/access + confirmation
        status, created = internal_json(
            site,
            "/internal/access",
            {
                "op": "action",
                "client": client_id,
                "device": "light",
                "path": "/docs/report.txt",
                "action": {
                    "kind": "grant",
                    "visibility": "unlisted",
                    "directory": False,
                    "expires_in": 3600,
                },
            },
            meter_key=meter_key,
            token=token,
        )
        assert status == 200 and created["status"] == "human_action_required", (status, created)
        approve_action(site, user, created["url"])
        status, done = internal_json(
            site,
            "/internal/access",
            {"op": "status", "action_id": created["action_id"]},
            meter_key=meter_key,
            token=token,
        )
        assert status == 200 and done["status"] == "completed", (status, done)
        share_id = done["share_id"]

        # 200 anonymous valid share link path
        status, ok = internal_json(
            site,
            "/internal/shares",
            {"op": "check", "id": share_id, "tail": "", "operation": "download"},
            meter_key=meter_key,
        )
        assert status == 200 and ok["anonymous"] is True and ok["visibility"] == "unlisted", (status, ok)

        # 403 disallowed operation on anonymous read-only share
        status, body = internal_json(
            site,
            "/internal/shares",
            {"op": "check", "id": share_id, "tail": "", "operation": "write"},
            meter_key=meter_key,
        )
        assert status == 403 and body["code"] == "share_operation_forbidden", (status, body)

        # 409 directory/file kind conflicts on single-file share
        status, body = internal_json(
            site,
            "/internal/shares",
            {"op": "check", "id": share_id, "tail": "", "operation": "download", "directory": True},
            meter_key=meter_key,
        )
        assert status == 409 and body["code"] == "share_kind_conflict", (status, body)

        status, body = internal_json(
            site,
            "/internal/shares",
            {"op": "check", "id": share_id, "tail": "/child", "operation": "download"},
            meter_key=meter_key,
        )
        assert status == 409 and body["code"] == "share_kind_conflict", (status, body)

        # 423 node_offline on live share
        status, body = internal_json(
            site,
            "/internal/shares",
            {"op": "check", "id": share_id, "tail": "", "operation": "download", "node_online": False},
            meter_key=meter_key,
        )
        assert status == 423 and body["code"] == "node_offline", (status, body)

        # Password-lock the shared file -> 423 resource_locked
        status, lock_act = internal_json(
            site,
            "/internal/access",
            {
                "op": "action",
                "client": client_id,
                "device": "light",
                "path": "/docs/report.txt",
                "action": {"kind": "set_password"},
            },
            meter_key=meter_key,
            token=token,
        )
        assert status == 200, (status, lock_act)
        approve_action(
            site,
            user,
            lock_act["url"],
            {"password": "correct-horse-battery", "repeat_password": "correct-horse-battery"},
        )
        status, body = internal_json(
            site,
            "/internal/shares",
            {"op": "check", "id": share_id, "tail": "", "operation": "download"},
            meter_key=meter_key,
        )
        assert status == 423 and body["code"] == "resource_locked", (status, body)

        # Remove password lock -> 200 again
        status, unlock_act = internal_json(
            site,
            "/internal/access",
            {
                "op": "action",
                "client": client_id,
                "device": "light",
                "path": "/docs/report.txt",
                "action": {"kind": "remove_password"},
            },
            meter_key=meter_key,
            token=token,
        )
        assert status == 200, (status, unlock_act)
        approve_action(site, user, unlock_act["url"])
        status, ok = internal_json(
            site,
            "/internal/shares",
            {"op": "check", "id": share_id, "tail": "", "operation": "download"},
            meter_key=meter_key,
        )
        assert status == 200 and ok["anonymous"] is True, (status, ok)

        # Revoke share -> 403 share_revoked (distinct from 404 share_not_found)
        status, rev_act = internal_json(
            site,
            "/internal/access",
            {
                "op": "action",
                "client": client_id,
                "device": "light",
                "path": "/docs/report.txt",
                "action": {"kind": "revoke_link", "share_id": share_id},
            },
            meter_key=meter_key,
            token=token,
        )
        assert status == 200, (status, rev_act)
        approve_action(site, user, rev_act["url"])
        status, body = internal_json(
            site,
            "/internal/shares",
            {"op": "check", "id": share_id, "tail": "", "operation": "download"},
            meter_key=meter_key,
        )
        assert status == 403 and body["code"] == "share_revoked", (status, body)

        # Short-lived share expiry -> 403 share_expired
        status, exp_act = internal_json(
            site,
            "/internal/access",
            {
                "op": "action",
                "client": client_id,
                "device": "light",
                "path": "/docs/report.txt",
                "action": {
                    "kind": "grant",
                    "visibility": "unlisted",
                    "directory": False,
                    "expires_in": 1,
                },
            },
            meter_key=meter_key,
            token=token,
        )
        assert status == 200, (status, exp_act)
        approve_action(site, user, exp_act["url"])
        status, exp_done = internal_json(
            site,
            "/internal/access",
            {"op": "status", "action_id": exp_act["action_id"]},
            meter_key=meter_key,
            token=token,
        )
        exp_id = exp_done["share_id"]
        time.sleep(2.1)
        status, body = internal_json(
            site,
            "/internal/shares",
            {"op": "check", "id": exp_id, "tail": "", "operation": "download"},
            meter_key=meter_key,
        )
        assert status == 403 and body["code"] == "share_expired", (status, body)

        # Directory share root kind conflict -> 409 share_kind_conflict
        status, dir_act = internal_json(
            site,
            "/internal/access",
            {
                "op": "action",
                "client": client_id,
                "device": "light",
                "path": "/docs",
                "action": {
                    "kind": "grant",
                    "visibility": "public",
                    "directory": True,
                    "expires_in": 3600,
                },
            },
            meter_key=meter_key,
            token=token,
        )
        assert status == 200, (status, dir_act)
        approve_action(site, user, dir_act["url"])
        status, dir_done = internal_json(
            site,
            "/internal/access",
            {"op": "status", "action_id": dir_act["action_id"]},
            meter_key=meter_key,
            token=token,
        )
        dir_id = dir_done["share_id"]
        status, ok = internal_json(
            site,
            "/internal/shares",
            {"op": "check", "id": dir_id, "tail": "", "operation": "download", "directory": True},
            meter_key=meter_key,
        )
        assert status == 200 and ok["visibility"] == "public", (status, ok)
        status, body = internal_json(
            site,
            "/internal/shares",
            {"op": "check", "id": dir_id, "tail": "", "operation": "download", "directory": False},
            meter_key=meter_key,
        )
        assert status == 409 and body["code"] == "share_kind_conflict", (status, body)

def main(binary):
    keys = {name: os.urandom(32).hex() for name in
            ("TEST_SESSION", "TEST_RECEIVER", "TEST_INTERNAL", "TEST_GITHUB", "TEST_WALLET")}
    with tempfile.TemporaryDirectory(prefix="relay-policy-") as temp:
        root = Path(temp)
        wallet = f'[lmm_wallet]\nsocket = "{root}/fixture.sock"\ntoken_env = "TEST_WALLET"'
        checkout = "[commerce]\nenabled = true"
        for policy, error in [
            ('billing_mode = "free"\n' + checkout, "billing_mode conflicts"),
            ('billing_mode = "free"\n' + wallet, "billing_mode conflicts"),
            ('billing_mode = "prepaid"', "billing_mode conflicts"),
            ('billing_mode = "wallet"', "billing_mode conflicts"),
            (wallet + "\n" + checkout, "just one billing provider"),
            ('admin_oidc = [{issuer="https://id.test",subject="123"}]', "admin_oidc requires"),
        ]:
            with relay(binary, root, keys, policy, error=error):
                pass
            assert not (root / "state").exists()
        check_modes(binary, root, keys)
        with relay(binary, root, keys, wallet) as site:
            discovery(site, "wallet")
        private = root / "private.pem"
        shutil.copyfile(FIXTURES / "test-rsa-private.pem", private)
        private.chmod(0o600)
        prepaid = f'''{checkout}
environment = "test"
api_base_url = "https://api.example.com"
checkout_origin = "https://checkout.example.com"
merchant_id = "MER_test"
store_id = "STO_test"
product_id = "PROD_test"
private_key_file = "{private}"
webhook_public_key_file = "{FIXTURES / 'test-rsa-public.pem'}"
currency = "USD"
currency_decimals = 2
price_per_gb_minor = 100
monthly_sellable_gb = 10
max_gb_per_order = 10'''
        with relay(binary, root, keys, prepaid) as site:
            discovery(site, "prepaid")
        hosted = root / "hosted"
        hosted.mkdir()
        check_oidc(binary, hosted, keys)
        sharing_root = root / "sharing"
        sharing_root.mkdir()
        check_access_and_sharing_errors(binary, sharing_root, keys)
    print("PASS four billing modes, relay discovery, quota/free transitions, startup conflicts, GitHub and OIDC roles")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("meter", type=Path)
    main(parser.parse_args().meter.resolve())
