#!/usr/bin/env python3
"""Run real browser and device consent routes against a disposable local Meter."""
import argparse
from contextlib import closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib.parse import parse_qs, urlencode, urlsplit

from device_login import begin_browser, decision, form, register, request, start, token
from mount_browser import Meter, b64, signed_cookie

PREFIX = "/oauth"
ORIGIN = "https://terminal-consent.test"
CALLBACK = "http://127.0.0.1:45124/callback"
VERIFIER = "v" * 43

def sha(value):
    return b64(hashlib.sha256(value.encode()).digest())

class LocalMeter:
    def __init__(self, binary, root, keys):
        self.binary, self.root, self.keys = binary, root, keys
        self.site = Meter(binary, root, ORIGIN, keys)
        self.config = root / "meter.toml"
        self.base_config = "admin_github_ids = [789]\n" + self.config.read_text()

    def close(self):
        self.site.close()

    def restart(self, pub=None, con=None):
        self.close()
        policy = ""
        if pub and con:
            policy = ("\n[owner_terminal_consent]\n"
                      f"publisher_client_hashes = [{json.dumps(sha(pub))}]\n"
                      f"consumer_client_hashes = [{json.dumps(sha(con))}]\n")
        self.config.write_text(self.base_config + policy)
        self.site.diagnostics = tempfile.TemporaryFile()
        self.site.process = subprocess.Popen(
            [str(self.binary), str(self.config)], env=dict(os.environ, **self.keys),
            stdout=self.site.diagnostics, stderr=self.site.diagnostics)
        for _ in range(100):
            try:
                if self.site.request("/healthz")[0] == 200:
                    return
            except (OSError, http.client.HTTPException):
                pass
            if self.site.process.poll() is not None:
                break
            time.sleep(0.05)
        raise RuntimeError("fixture Meter did not restart")

def browser_authorize(site, client, session, *, extra=None):
    fields = dict(response_type="code", client_id=client, state="fixture-state",
                  redirect_uri=CALLBACK, resource=site.origin + "/mcp", scope="mcp",
                  code_challenge_method="S256", code_challenge=sha(VERIFIER))
    fields.update(extra or {})
    return request(site, PREFIX + "/authorize?" + urlencode(fields), cookie=session)

def browser_form(site, client, session):
    status, headers, _ = browser_authorize(site, client, session, extra={"owner_terminal": "1"})
    assert status == 303
    flow_cookie = headers["Set-Cookie"].split(";", 1)[0]
    cookies = session + "; " + flow_cookie
    status, _, page = request(site, PREFIX + "/consent", cookie=cookies)
    assert status == 200 and "允许终端访问" in page
    return dict(flow=re.search(r'name=flow value="([^"]+)"', page)[1]), flow_cookie

def error(response, status, name):
    actual = json.loads(response[2]).get("error") if response[0] >= 400 else None
    assert (response[0], actual) == (status, name), (response[0], actual, status, name)

def device_start(site, client):
    return request(site, PREFIX + "/device/code", fields={
        "client_id": client, "scope": "publish", "resource": site.origin + "/tunnel/fixture-owner",
        "owner_terminal": "1", "device_name": '<new device & "test">',
    })

def gate(site, keys, pub, con, resource, *, authenticated=True):
    headers = {"Host": urlsplit(site.origin).netloc, "Authorization": "Bearer " + con,
               "Content-Type": "application/json"}
    if authenticated:
        headers["x-meter-key"] = keys["MOUNT_TEST_INTERNAL"]
    with closing(http.client.HTTPConnection("127.0.0.1", site.port, timeout=12)) as conn:
        payload = json.dumps({"publisher_bearer": pub, "publish_resource": resource})
        conn.request("POST", "/internal/owner-terminal/consent", payload, headers)
        response = conn.getresponse()
        response.read()
        return response.status

def browser_token(site, con, owner):
    fields, flow_cookie = browser_form(site, con, owner)
    fields["terminal"] = "approve"
    status, headers, _ = request(site, PREFIX + "/consent", cookie=owner + "; " + flow_cookie,
                                 origin=site.origin, fields=fields)
    assert status == 303
    callback = parse_qs(urlsplit(headers["Location"]).query)
    assert callback["state"] == ["fixture-state"]
    status, _, body = request(site, PREFIX + "/token", fields={
        "grant_type": "authorization_code", "client_id": con, "scope": "mcp",
        "resource": ORIGIN + "/mcp", "redirect_uri": CALLBACK, "code": callback["code"][0],
        "code_verifier": VERIFIER,
    })
    assert status == 200
    result = json.loads(body)
    assert set(result) == {"access_token", "token_type", "expires_in", "refresh_token", "scope"}
    return result

def rotate(site, client, credential):
    status, _, body = request(site, PREFIX + "/token", fields={
        "grant_type": "refresh_token", "client_id": client, "refresh_token": credential,
    })
    assert status == 200
    return json.loads(body)

def snapshot(root):
    return list(json.loads((root / "state" / "oauth-refresh.json").read_text()).values())

def revoke_terminal_grants(site, client, owner, sessions, resources, refreshes):
    # The privileged management grant retains native callback restrictions,
    # including rejection of an explicitly submitted manual web handoff.
    scope = "mcp ssmcp.manage"
    status, headers, _ = browser_authorize(site, client, owner, extra={"scope": scope, "ssmcp_account": "1"})
    assert status == 303
    cookies = owner + "; " + headers["Set-Cookie"].split(";", 1)[0]
    status, _, page = request(site, PREFIX + "/consent", cookie=cookies, html=True)
    assert status == 200 and "name=management value=account" in page
    assert "return_mode" not in page
    status, _, _ = request(site, PREFIX + "/consent", cookie=cookies, origin=site.origin, html=True,
                           fields={"flow": re.search(r'name=flow value="([^"]+)"', page)[1],
                                   "management": "account", "return_mode": "manual"})
    assert status == 400

    scope = "mcp ssmcp.manage"
    status, headers, _ = browser_authorize(site, client, owner, extra={"scope": scope, "ssmcp_account": "1"})
    assert status == 303
    cookies = owner + "; " + headers["Set-Cookie"].split(";", 1)[0]
    status, _, page = request(site, PREFIX + "/consent", cookie=cookies)
    assert status == 200 and "name=management value=account" in page
    status, headers, _ = request(site, PREFIX + "/consent", cookie=cookies, origin=site.origin,
                                 fields={"flow": re.search(r'name=flow value="([^"]+)"', page)[1],
                                         "management": "account"})
    assert status == 303
    callback = parse_qs(urlsplit(headers["Location"]).query)
    status, _, body = request(site, PREFIX + "/token", fields={
        "grant_type": "authorization_code", "client_id": client, "scope": scope,
        "resource": ORIGIN + "/mcp", "redirect_uri": CALLBACK, "code": callback["code"][0],
        "code_verifier": VERIFIER,
    })
    assert status == 200
    manager = json.loads(body)["management_token"]
    for resource, (role_client, refresh) in zip(resources, refreshes, strict=True):
        with closing(http.client.HTTPConnection("127.0.0.1", site.port, timeout=12)) as conn:
            conn.request("POST", PREFIX + "/mobile?view=account",
                         json.dumps({"action": "revoke", "id": sessions[resource]}),
                         {"Host": urlsplit(site.origin).netloc, "Authorization": "Bearer " + manager,
                          "Content-Type": "application/json"})
            response = conn.getresponse()
            assert response.status == 200, response.status
            response.read()
        error(request(site, PREFIX + "/token", fields={
            "grant_type": "refresh_token", "client_id": role_client, "refresh_token": refresh,
        }), 400, "invalid_grant")

def relay_probe(binary, site, keys, publisher, consumer, resource, expected, *, enabled=True):
    env = dict(os.environ,
               SSMCP_FIXTURE_METER_PORT=str(site.port),
               SSMCP_FIXTURE_METER_KEY=keys["MOUNT_TEST_INTERNAL"],
               SSMCP_FIXTURE_RECEIVER_KEY=keys["MOUNT_TEST_RECEIVER"],
               SSMCP_FIXTURE_ENABLED="1" if enabled else "0",
               SSMCP_FIXTURE_PUBLISH_RESOURCE=resource,
               SSMCP_FIXTURE_PUBLISH=publisher,
               SSMCP_FIXTURE_CONSUME=consumer,
               SSMCP_FIXTURE_EXPECT=str(expected))
    result = subprocess.run([str(binary), "--ignored", "standalone_meter_fixed_terminal_gate_and_frame_accounting"],
                            env=env, check=True, timeout=12, text=True, capture_output=True)
    assert "test result: ok. 1 passed; 0 failed;" in result.stdout

def journal(root):
    path = root / "state" / "traffic.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

def checks(binary, root, keys, receiver_test=None):
    local = LocalMeter(binary, root, keys)
    try:
        site = local.site
        pub = register(site, PREFIX, "publisher fixture")
        wrong = register(site, PREFIX, "unenrolled publisher fixture")
        assert wrong != pub
        status, _, body = request(site, PREFIX + "/register", document={
            "client_name": "consumer fixture", "redirect_uris": [CALLBACK],
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        })
        assert status == 201
        con = json.loads(body)["client_id"]
        owner = signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", "github-123")
        other = signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", "github-456")

        error(device_start(site, pub), 400, "invalid_scope")
        error(browser_authorize(site, con, owner, extra={"owner_terminal": "1"}), 400, "invalid_scope")
        local.restart(pub, con)
        error(device_start(site, wrong), 400, "invalid_scope")
        error(browser_authorize(site, con, owner, extra={"owner_terminal": "1", "resource": ORIGIN + "/mcp/file"}), 400, "invalid_scope")
        error(browser_authorize(site, con, owner, extra={"owner_terminal": "1", "scope": "mcp ssmcp.manage"}), 400, "invalid_scope")
        assert "owner_terminal" not in request(site, "/.well-known/oauth-authorization-server")[2]

        for switched in (False, True):
            fields, flow_cookie = browser_form(site, con, owner)
            if switched:
                fields["terminal"] = "approve"
            error(request(site, PREFIX + "/consent", cookie=(other if switched else owner) + "; " + flow_cookie,
                          origin=site.origin, fields=fields), 400, "access_denied")

        fields, flow_cookie = browser_form(site, con, owner)
        fields["terminal"] = "deny"
        status, headers, _ = request(site, PREFIX + "/consent", cookie=owner + "; " + flow_cookie,
                                     origin=site.origin, fields=fields)
        assert status == 303 and parse_qs(urlsplit(headers["Location"]).query)["error"] == ["access_denied"]

        owner_consumer = browser_token(site, con, owner)

        status, _, body = device_start(site, pub)
        assert status == 200
        grant = json.loads(body)
        cookie = begin_browser(site, PREFIX, grant, owner)
        flow = form(site, PREFIX, cookie)
        assert "允许发布终端" in request(site, PREFIX + "/device", cookie=cookie)[2]
        error(decision(site, PREFIX, cookie, flow), 400, "access_denied")
        error(decision(site, PREFIX, cookie.replace(owner, other), flow, "terminal"), 400, "access_denied")
        assert decision(site, PREFIX, cookie, flow, "terminal")[0] == 200
        assert decision(site, PREFIX, cookie, flow, "terminal")[0] != 200

        ordinary = start(site, PREFIX, pub, "ordinary-tunnel")
        ordinary_cookie = begin_browser(site, PREFIX, ordinary, owner)
        assert decision(site, PREFIX, ordinary_cookie, form(site, PREFIX, ordinary_cookie))[0] == 200
        time.sleep(5.2)
        status, _, pub_token = token(site, PREFIX, pub, grant)
        assert status == 200
        assert set(pub_token) == set(owner_consumer)
        status, _, ordinary_token = token(site, PREFIX, pub, ordinary)
        assert status == 200
        pub_resource = ORIGIN + "/tunnel/fixture-owner"
        assert gate(site, keys, pub_token["access_token"], owner_consumer["access_token"], pub_resource) == 204
        assert gate(site, keys, pub_token["access_token"], owner_consumer["access_token"], pub_resource,
                    authenticated=False) == 401
        assert gate(site, keys, pub_token["access_token"], owner_consumer["access_token"], ORIGIN + "/mcp") == 403
        assert gate(site, keys, ordinary_token["access_token"], owner_consumer["access_token"],
                    ORIGIN + "/tunnel/ordinary-tunnel") == 403

        expected = {
            ORIGIN + "/mcp": {"issuer": ORIGIN, "role": "mcp"},
            ORIGIN + "/tunnel/fixture-owner": {"issuer": ORIGIN, "role": "publish"},
            ORIGIN + "/tunnel/ordinary-tunnel": None,
        }
        def verify_snapshot():
            rows = snapshot(root)
            def approval(row):
                item = row.get("owner_terminal_v1")
                if item is None:
                    return None
                assert len(item["access_hash"]) == 43
                return {name: item[name] for name in ("issuer", "role")}
            assert {row["resource"]: approval(row) for row in rows} == expected
            assert all(row["subject"] == "123" for row in rows)
            assert len({row["session_id"] for row in rows}) == len(expected)
            return {row["resource"]: row["session_id"] for row in rows}

        sessions = verify_snapshot()
        local.restart(pub, con)
        pub_rotated = rotate(site, pub, pub_token["refresh_token"])
        con_rotated = rotate(site, con, owner_consumer["refresh_token"])
        assert gate(site, keys, pub_token["access_token"], con_rotated["access_token"], pub_resource) == 403
        assert gate(site, keys, pub_rotated["access_token"], owner_consumer["access_token"], pub_resource) == 403
        assert gate(site, keys, pub_rotated["access_token"], con_rotated["access_token"], pub_resource) == 204
        assert verify_snapshot() == sessions
        stranger = browser_token(site, con, other)
        assert gate(site, keys, pub_rotated["access_token"], stranger["access_token"], pub_resource) == 403
        if receiver_test:
            before = journal(root)
            relay_probe(receiver_test, site, keys, pub_rotated["access_token"], con_rotated["access_token"], pub_resource, 404, enabled=False)
            relay_probe(receiver_test, site, keys, pub_rotated["access_token"], stranger["access_token"], pub_resource, 404)
            assert journal(root) == before
            relay_probe(receiver_test, site, keys, pub_rotated["access_token"], con_rotated["access_token"], pub_resource, 200)
            paid_frames = journal(root)[len(before):]
            assert len(paid_frames) == 2
            assert all(row["subject"] == "123" for row in paid_frames)
            fixed_payload = '{"device":"desktop","terminal":"powershell","args":["-NoProfile","-Command","Write-Output SSMCP_RELAY_READY"]}'
            assert [(row["uploaded_bytes"], row["downloaded_bytes"]) for row in paid_frames] == [(len(fixed_payload), 0), (len(fixed_payload), len("SSMCP_RELAY_READY"))]
            admin = signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", "github-789")
            assert request(site, "/account/admin/users/123/quota", cookie=admin, origin=site.origin,
                           fields={"bytes": 0})[0] == 303
            no_budget = journal(root)
            relay_probe(receiver_test, site, keys, pub_rotated["access_token"], con_rotated["access_token"], pub_resource, 402)
            assert journal(root) == no_budget
        revoke_terminal_grants(site, con, owner, sessions,
                               [ORIGIN + "/tunnel/fixture-owner", ORIGIN + "/mcp"],
                               [(pub, pub_rotated["refresh_token"]), (con, con_rotated["refresh_token"])])
        assert gate(site, keys, pub_rotated["access_token"], con_rotated["access_token"], pub_resource) == 403
        if receiver_test:
            revoked = journal(root)
            relay_probe(receiver_test, site, keys, pub_rotated["access_token"], con_rotated["access_token"], pub_resource, 403)
            assert journal(root) == revoked
            print("PASS actual receiver handler + exact Meter: owner and paid frames; no send/extra charge on feature-off, quota, cross-account, revocation")
        assert all("owner_terminal_v1" not in row for row in snapshot(root) if row["subject"] == "123")
    finally:
        local.close()
    print("PASS disposable Meter HTTP: default-off, per-role enrollment, signed-in consent, account switch denial, device/browser approval, ordinary grant isolation, restart/refresh and per-role revocation")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--meter", required=True, type=Path)
    parser.add_argument("--receiver-test", type=Path, help="exact ssmcp Rust unit test executable for the fixed relay fixture")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="meter-terminal-consent-") as directory:
        keys = {name: os.urandom(32).hex() for name in
                ("MOUNT_TEST_SESSION", "MOUNT_TEST_RECEIVER", "MOUNT_TEST_INTERNAL", "MOUNT_TEST_GITHUB")}
        receiver = args.receiver_test.resolve(strict=True) if args.receiver_test else None
        checks(args.meter.resolve(strict=True), Path(directory) / "instance", keys, receiver)
