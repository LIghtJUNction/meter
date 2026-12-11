#!/usr/bin/env python3
"""Hosted Android consent on temporary state and an isolated local OIDC provider."""
import argparse
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from urllib.parse import parse_qs, urlencode, urlsplit

sys.dont_write_bytecode = True
from device_login import request, register, start, form, decision
from mount_browser import Meter, Provider, b64

PREFIX = "/ssmcp/oauth"
SCOPE = "mcp ssmcp.manage"
CALLBACK = "http://127.0.0.1:45231/callback"


def checks(site, provider):
    # Link one fixture account through ordinary device confirmation.
    device = start(site, PREFIX, register(site, PREFIX))
    status, headers, _ = request(site, PREFIX + "/device?" + urlencode({"user_code": device["user_code"]}))
    assert status == 303
    jar = [v.split(";", 1)[0] for v in headers.get_all("Set-Cookie")]
    returned = urlsplit(provider.authorize(headers["Location"]))
    status, headers, _ = request(site, returned.path + "?" + returned.query, cookie="; ".join(jar))
    assert status == 303
    session = next(v.split(";", 1)[0] for v in headers.get_all("Set-Cookie") if v.startswith("__Host-meter="))
    cookies = session + "; " + next(v for v in jar if v.startswith("__Host-meter-device-flow="))
    assert decision(site, PREFIX, cookies, form(site, PREFIX, cookies))[0] == 200
    count = len(provider.events)
    status, _, body = request(site, PREFIX + "/register", document={
        "client_name": "Android fixture", "redirect_uris": [CALLBACK], "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
    })
    assert status == 201
    client = json.loads(body)["client_id"]
    verifier = "v" * 43
    resource = site.origin + "/mcp"

    def begin(scope=SCOPE, account=False):
        query = urlencode(dict(response_type="code", client_id=client, state="fixture",
                               redirect_uri=CALLBACK, resource=resource, scope=scope,
                               code_challenge_method="S256", code_challenge=b64(hashlib.sha256(verifier.encode()).digest())))
        if account:
            query += "&ssmcp_account=1"
        status, headers, _ = request(site, PREFIX + "/authorize?" + query, cookie=session)
        assert status == 303 and headers["Location"] == PREFIX + "/consent"
        browser = session + "; " + headers["Set-Cookie"].split(";", 1)[0]
        status, headers, page = request(site, PREFIX + "/consent", cookie=browser)
        assert status == 200 and "Location" not in headers
        assert "type=checkbox" not in page and "Android fixture" in page
        if account:
            assert "name=management value=account" in page and "服务器公告" in page
            assert "name=management value=yes" not in page
        elif scope == SCOPE:
            assert "name=management value=yes" in page and "name=management value=deny" in page
            assert "访问 MCP 并管理审批" in page and "权限变更" in page
        else:
            assert "name=management" not in page
        return browser, re.search(r'name=flow value="([^"]+)"', page)[1]

    def submit(pair, value=None, origin=site.origin):
        fields = {"flow": pair[1]}
        if value is not None:
            fields["management"] = value
        return request(site, PREFIX + "/consent", cookie=pair[0], origin=origin, fields=fields)

    def exchange(pair, ok, managed):
        status, headers, _ = submit(pair, ok)
        assert status == 303
        params = parse_qs(urlsplit(headers["Location"]).query)
        assert params["state"] == ["fixture"]
        assert submit(pair, ok)[0] == 400
        fields = dict(grant_type="authorization_code", client_id=client, resource=resource,
                      redirect_uri=CALLBACK, code_verifier=verifier, code=params["code"][0], scope=SCOPE)
        status, _, raw = request(site, PREFIX + "/token", fields=fields)
        assert status == 200
        reply = json.loads(raw)
        assert ("management_token" in reply) == managed
        assert reply["scope"] == (SCOPE if managed else "mcp")
        if managed:
            assert reply["management_token"] != reply["access_token"]
            return reply["management_token"]

    def mobile(token, query="", data=None):
        conn = http.client.HTTPConnection("127.0.0.1", site.port, timeout=12)
        headers = {"Host": urlsplit(site.origin).netloc, "Authorization": "Bearer " + token}
        try:
            body = None
            if data is not None:
                headers["Content-Type"] = "application/json"
                body = json.dumps(data)
            conn.request("POST" if body else "GET", PREFIX + "/mobile" + query, body, headers)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    assert submit(begin())[0] == 400
    assert submit(begin("mcp"), "yes")[0] == 400
    status, headers, _ = submit(begin(), "deny")
    assert status == 303
    assert parse_qs(urlsplit(headers["Location"]).query) == {"error": ["access_denied"], "state": ["fixture"]}
    exchange(begin("mcp"), None, False)
    pair = begin()
    assert submit(pair, "yes", origin="https://wrong.test")[0] == 403
    old = exchange(pair, "yes", True)
    assert mobile(old)[0] == 200
    query = "?view=account"
    assert mobile(old, query)[0] == 401
    assert submit(begin(account=True), "yes")[0] == 400
    account_token = exchange(begin(account=True), "account", True)
    assert mobile(account_token)[0] == 200
    status, raw = mobile(account_token, query)
    assert status == 200
    overview = json.loads(raw)
    assert overview["account"] and not overview["admin"] and "users" not in overview
    assert mobile(account_token, query, {"action":"announcement", "text":"fixture"})[0] == 403
    own = next(s for s in overview["sessions"] if s["current"])
    assert not own["can_revoke"]
    assert mobile(account_token, query, {"action":"revoke", "id":own["id"]})[0] == 403
    another = exchange(begin(account=True), "account", True)
    views = json.loads(mobile(another, query)[1])
    assert any(s["id"] == own["id"] and s["can_revoke"] for s in views["sessions"])
    assert mobile(another, query, {"action":"revoke", "id":own["id"]})[0] == 200
    assert mobile(account_token, query)[0] == 401
    assert mobile(account_token)[0] == 401
    assert not any(s["id"] == own["id"] for s in json.loads(mobile(another, query)[1])["sessions"])
    assert len(provider.events) == count


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--meter", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mobile-consent-") as temporary, contextlib.ExitStack() as stack:
        root = Path(temporary)
        provider = Provider(root, Path(__file__).resolve().parents[1] / "src/commerce/pancake/fixtures")
        stack.callback(provider.close)
        keys = {name: os.urandom(32).hex() for name in
                ("MOUNT_TEST_SESSION", "MOUNT_TEST_RECEIVER", "MOUNT_TEST_INTERNAL", "MOUNT_TEST_GITHUB")}
        site = Meter(args.meter.resolve(), root / "hosted", provider.issuer, keys, provider)
        stack.callback(site.close)
        checks(site, provider)
        print("PASS hosted consent, denial, explicit scope, token separation, origin and replay")
