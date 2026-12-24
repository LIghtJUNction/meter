#!/usr/bin/env python3
"""Disposable real Meter HTTP coverage for standalone browser consent recovery."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from urllib.parse import parse_qs, urlencode, urlsplit

from device_login import request
from mount_browser import Meter, b64, signed_cookie

PREFIX = "/oauth"
ORIGIN = "https://consent-recovery.test"
CALLBACK = "http://127.0.0.1:45125/callback"
VERIFIER = "v" * 43


def checks(site, keys):
    owner = signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", "github-123")
    status, _, body = request(site, PREFIX + "/register", document={
        "client_name": "Recovery fixture", "redirect_uris": [CALLBACK],
        "grant_types": ["authorization_code"], "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    })
    assert status == 201
    client = json.loads(body)["client_id"]
    fields = dict(response_type="code", client_id=client, state="fixture-state",
                  redirect_uri=CALLBACK, resource=ORIGIN + "/mcp", scope="mcp",
                  code_challenge_method="S256",
                  code_challenge=b64(hashlib.sha256(VERIFIER.encode()).digest()))
    status, headers, _ = request(site, PREFIX + "/authorize?" + urlencode(fields), cookie=owner)
    assert status == 303 and headers["Location"] == PREFIX + "/consent"
    flow_cookie = headers["Set-Cookie"].split(";", 1)[0]
    cookies = owner + "; " + flow_cookie
    status, headers, page = request(site, PREFIX + "/consent", cookie=cookies)
    assert status == 200 and "Recovery fixture" in page
    assert 'href="/oauth/consent?check=1"' in page
    script = re.search(r"<script>(.*?)</script>", page, re.S)[1]
    import base64
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    assert f"script-src 'sha256-{digest}'" in headers["Content-Security-Policy"]
    assert "'unsafe-inline'" not in headers["Content-Security-Policy"]
    key = re.search(r'name=flow value="([^"]+)"', page)[1]
    # Recovering an unsubmitted request is a GET and preserves the real form.
    status, _, recovered = request(site, PREFIX + "/consent?check=1", cookie=cookies, html=True)
    assert status == 200 and re.search(r'name=flow value="([^"]+)"', recovered)[1] == key
    # Recovery does not relax the existing same-origin POST check.
    assert request(site, PREFIX + "/consent", fields={"flow": key},
                   cookie=cookies, origin="https://other.test")[0] == 403
    status, headers, _ = request(site, PREFIX + "/consent", fields={"flow": key},
                                 cookie=cookies, origin=ORIGIN)
    assert status == 303
    callback = urlsplit(headers["Location"])
    assert callback.scheme + "://" + callback.netloc + callback.path == CALLBACK
    params = parse_qs(callback.query)
    assert params["state"] == ["fixture-state"]
    # A consumed nonce is never replayed, even by the recovery link.
    status, headers, recovery = request(site, PREFIX + "/consent?check=1", cookie=cookies, html=True)
    assert status == 400 and "当前授权请求已结束或不可用" in recovery
    assert "no-store" in headers["Cache-Control"] and "'none'" in headers["Content-Security-Policy"]
    assert key not in recovery and params["code"][0] not in recovery and "<form" not in recovery
    assert request(site, PREFIX + "/consent", fields={"flow": key},
                   cookie=cookies, origin=ORIGIN)[0] == 400
    status, _, body = request(site, PREFIX + "/consent", cookie=cookies)
    assert status == 400 and json.loads(body)["error"] == "invalid_request"
    status, _, body = request(site, PREFIX + "/consent?check=1", cookie=cookies)
    assert status == 400 and json.loads(body)["error"] == "invalid_request"
    status, _, recovery = request(site, PREFIX + "/consent?check=1", html=True)
    assert status == 401 and "当前授权请求已结束或不可用" in recovery
    exchange = dict(grant_type="authorization_code", client_id=client, resource=ORIGIN + "/mcp",
                    scope="mcp", redirect_uri=CALLBACK, code_verifier=VERIFIER, code=params["code"][0])
    status, _, body = request(site, PREFIX + "/token", fields=exchange)
    assert status == 200 and json.loads(body)["scope"] == "mcp"
    assert request(site, PREFIX + "/token", fields=exchange)[0] == 400
    print("PASS standalone consent HTTP: real callback, PKCE single-use, GET recovery, consumed/missing session")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--meter", required=True, type=Path)
    args = parser.parse_args()
    keys = {name: os.urandom(32).hex() for name in
            ("MOUNT_TEST_SESSION", "MOUNT_TEST_RECEIVER", "MOUNT_TEST_INTERNAL", "MOUNT_TEST_GITHUB")}
    with tempfile.TemporaryDirectory(prefix="meter-consent-recovery-") as directory:
        site = Meter(args.meter.resolve(strict=True), Path(directory)/"instance", ORIGIN, keys)
        try:
            checks(site, keys)
        finally:
            site.close()
