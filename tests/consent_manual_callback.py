#!/usr/bin/env python3
"""Disposable HTTP coverage for an explicitly chosen browser HTTPS handoff."""
import argparse
import hashlib
import html
import json
import os
from pathlib import Path
import re
import tempfile
from urllib.parse import parse_qs, urlencode, urlsplit

from device_login import request
from mount_browser import Meter, b64, signed_cookie

ORIGIN = "https://manual-consent.test"
PREFIX = "/oauth"
CALLBACK = "https://registered-callback.test/oauth/receive"
LOOPBACK = "http://127.0.0.1:45126/callback"
VERIFIER = "v" * 43


def checks(site, keys):
    owner = signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", "github-123")

    def register(callback):
        status, _, body = request(site, PREFIX + "/register", document={
            "client_name": "Manual callback fixture", "redirect_uris": [callback],
            "grant_types": ["authorization_code"], "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        })
        assert status == 201
        return json.loads(body)["client_id"]

    def begin(client, callback, *, browser=True, state="fixture-state"):
        status, headers, _ = request(site, PREFIX + "/authorize?" + urlencode({
            "response_type": "code", "client_id": client, "state": state,
            "redirect_uri": callback, "resource": ORIGIN + "/mcp", "scope": "mcp",
            "code_challenge_method": "S256",
            "code_challenge": b64(hashlib.sha256(VERIFIER.encode()).digest()),
        }), cookie=owner, html=browser)
        assert status == 303
        cookies = owner + "; " + headers["Set-Cookie"].split(";", 1)[0]
        status, _, page = request(site, PREFIX + "/consent", cookie=cookies, html=browser)
        assert status == 200
        return cookies, re.search(r'name=flow value="([^"]+)"', page)[1], page

    def approve(cookies, flow, *, manual=False, browser=True, origin=ORIGIN):
        fields = {"flow": flow}
        if manual:
            fields["return_mode"] = "manual"
        return request(site, PREFIX + "/consent", fields=fields, cookie=cookies,
                       origin=origin, html=browser)

    def redeem(client, callback, location, state):
        location = urlsplit(location)
        assert location.scheme + "://" + location.netloc + location.path == callback
        params = parse_qs(location.query)
        assert set(params) == {"code", "state", "iss"} and params["state"] == [state] and params["iss"] == [ORIGIN + PREFIX]
        fields = dict(grant_type="authorization_code", client_id=client, resource=ORIGIN + "/mcp",
                      scope="mcp", redirect_uri=callback, code_verifier=VERIFIER, code=params["code"][0])
        status, _, body = request(site, PREFIX + "/token", fields=fields)
        assert status == 200 and json.loads(body)["scope"] == "mcp"
        assert request(site, PREFIX + "/token", fields=fields)[0] == 400

    client = register(CALLBACK)
    cookies, flow, page = begin(client, CALLBACK, state="default-state")
    assert 'name=return_mode value=manual' in page
    status, headers, _ = approve(cookies, flow)
    assert status == 303  # Default browser behavior stays protocol-compatible.
    redeem(client, CALLBACK, headers["Location"], "default-state")

    cookies, flow, page = begin(client, CALLBACK, state="manual-state")
    assert 'name=return_mode value=manual' in page
    assert approve(cookies, flow, manual=True, origin="https://other.test")[0] == 403
    status, headers, page = approve(cookies, flow, manual=True)
    assert status == 200 and headers.get("Location") is None
    assert "no-store" in headers["Cache-Control"]
    assert headers["Referrer-Policy"] == "no-referrer"
    assert headers["Content-Security-Policy"] == "default-src 'none'; style-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
    assert "<script" not in page and "<form" not in page and "access_token" not in page
    match = re.search(r'id=ssmcp-oauth-return-app href="([^"]+)"', page)
    assert match and "返回 App" in page
    assert flow not in page
    redeem(client, CALLBACK, html.unescape(match[1]), "manual-state")
    assert approve(cookies, flow, manual=True)[0] == 400

    cookies, flow, page = begin(client, CALLBACK, browser=False)
    assert "return_mode" not in page
    assert approve(cookies, flow, manual=True, browser=False)[0] == 400
    loopback = register(LOOPBACK)
    cookies, flow, page = begin(loopback, LOOPBACK)
    assert "return_mode" not in page
    assert approve(cookies, flow, manual=True)[0] == 400
    cookies, flow, page = begin(loopback, LOOPBACK, state="loopback-state")
    status, headers, _ = approve(cookies, flow)
    assert status == 303
    redeem(loopback, LOOPBACK, headers["Location"], "loopback-state")
    print("PASS opt-in HTTPS browser handoff: default 303, explicit callback link, strict CSP, PKCE single-use, API and native unchanged")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--meter", required=True, type=Path)
    args = parser.parse_args()
    keys = {name: os.urandom(32).hex() for name in
            ("MOUNT_TEST_SESSION", "MOUNT_TEST_RECEIVER", "MOUNT_TEST_INTERNAL", "MOUNT_TEST_GITHUB")}
    with tempfile.TemporaryDirectory(prefix="meter-manual-callback-") as directory:
        site = Meter(args.meter.resolve(strict=True), Path(directory)/"instance", ORIGIN, keys)
        try:
            checks(site, keys)
        finally:
            site.close()
