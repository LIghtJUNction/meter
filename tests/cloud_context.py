#!/usr/bin/env python3
"""Loopback acceptance for the three context scopes. Uses only temporary test state."""

import argparse
import html
import http.client
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from urllib.parse import urlencode

sys.dont_write_bytecode = True

from relay_policy import ORIGIN, access_token, account_key, relay, request, signed_cookie


EDITOR = "/account/context"
SERVER = "/AGENTS.md"
USER = "/_users/me"
HOST = "/_hosts/light"


def edit(site, cookie, path, expected=200):
    status, headers, page = request(site, site.editor + "?" + urlencode({"path": path}), cookie=cookie)
    assert status == expected, (path, expected, status)
    if expected != 200:
        return
    assert "no-store" in headers["Cache-Control"]
    assert f'name="path" value="{path}"' in page
    rev = re.search(r'name="revision" value="([0-9a-f]{64})"', page)
    text = re.search(r'<textarea [^>]*name="markdown"[^>]*>\n(.*?)</textarea>', page, re.S)
    assert rev and text, path
    return rev[1], html.unescape(text[1])


def submit(site, cookie, path, revision, text, *, action="save", expected=303, same_origin=True):
    fields = dict(path=path, revision=revision, markdown=text, action=action)
    status, headers, page = request(site, site.editor, fields=fields, cookie=cookie,
                                    origin=site.origin if same_origin else None)
    assert status == expected, (path, action, expected, status)
    if expected == 303:
        location = USER + SERVER if action == "remove" else path
        assert headers["Location"] == site.editor + "?path=" + location
    if expected == 409:
        assert "role=alert" in page and html.escape(text, quote=False) in page


def lookup(site, internal, token, path, expected=200, **extra):
    headers = {"Content-Type": "application/json"}
    if internal:
        headers["X-Meter-Key"] = internal
    if token:
        headers["Authorization"] = "Bearer " + token
    connection = http.client.HTTPConnection("127.0.0.1", site.port, timeout=4)
    try:
        body = json.dumps(dict(op="context", path=path, **extra))
        connection.request("POST", "/internal/access", body, headers)
        with connection.getresponse() as reply:
            data = reply.read()
            assert reply.status == expected, (path, expected, reply.status)
            if expected == 200:
                return json.loads(data)
    finally:
        connection.close()


def update_twice(site, cookie, path, text):
    initial, _ = edit(site, cookie, path)
    submit(site, cookie, path, initial, "first draft")
    current, body = edit(site, cookie, path)
    assert initial != current and body == "first draft"
    submit(site, cookie, path, current, text.replace("\n", "\r\n"))
    submit(site, cookie, path, current, "stale draft <保留> & merge", expected=409)
    revision, body = edit(site, cookie, path)
    assert current != revision and body == text
    return revision


def hosted(binary, root, keys, github):
    policy = f"""oauth_issuer_path = "/ssmcp"
admin_oidc = [{{ issuer = "{ORIGIN}", subject = "123" }}]
[publisher_frontend]
origin = "{ORIGIN}"
[publisher_frontend.oidc]
issuer = "{ORIGIN}"
authorization_endpoint = "{ORIGIN}/authorize"
token_endpoint = "{ORIGIN}/token"
userinfo_endpoint = "{ORIGIN}/userinfo"
jwks_uri = "{ORIGIN}/jwks"
client_id = "context-test-client"
require_issuer = true
profile_handles = true"""
    # Create only local test sessions. The editor should never call a provider.
    admin, member = [signed_cookie(keys["TEST_SESSION"], "oidc-web1",
                                    account_key(ORIGIN, "session") + "~" + account_key(ORIGIN, subject))
                     for subject in ("123", "456")]
    with relay(binary, root, keys, policy) as site:
        site.editor = "/ssmcp/oauth/context"
        assert request(site, EDITOR, cookie=admin)[0] == 404
        edit(site, None, SERVER, 401)
        edit(site, github, SERVER, 401)
        edit(site, member, SERVER, 403)
        update_twice(site, admin, SERVER, "Hosted server guide")
        update_twice(site, member, USER + SERVER, "Hosted account guide")
        assert edit(site, admin, USER + SERVER)[1] == ""


def main(binary):
    keys = {key: os.urandom(32).hex() for key in
            ("TEST_SESSION", "TEST_RECEIVER", "TEST_INTERNAL", "TEST_GITHUB")}
    key = keys["TEST_INTERNAL"]
    admin, alice, bob = [signed_cookie(keys["TEST_SESSION"], "gh-web1", f"github-{n}")
                         for n in (123, 456, 789)]
    scopes = [("", admin), (USER, alice), (HOST, alice)]
    with tempfile.TemporaryDirectory(prefix="meter-context-") as temporary:
        root = Path(temporary)
        default = root / "default.md"
        default.write_text("Initial server guide")
        keys["SSMCP_AGENTS_DEFAULT"] = str(default)
        with relay(binary, root, keys) as site:
            site.editor = EDITOR
            for cookie in (admin, alice, bob):
                assert request(site, "/account", cookie=cookie)[0] == 200
            first = access_token(site, alice)
            second = access_token(site, bob)
            assert request(site, EDITOR, cookie=alice)[0] == 200
            assert EDITOR in request(site, "/account", cookie=alice)[2]
            for base, writer in scopes:
                guide = base + SERVER
                revision, original = edit(site, writer, guide)
                assert original == ("" if base else default.read_text())
                edit(site, None, guide, 401)
                submit(site, None, guide, revision, "anonymous", expected=401)
                submit(site, writer, guide, revision, "missing origin", same_origin=False, expected=403)
                if not base:
                    edit(site, alice, guide, 403)
                    submit(site, alice, guide, revision, "ordinary account", expected=403)
                text = f"# Guide {base or 'server'}\n中文 & <example>"
                latest = update_twice(site, writer, guide, text)
                assert lookup(site, key, first, guide) == {"kind": "file", "text": text}
                if not base:
                    submit(site, admin, guide, latest, "", action="remove", expected=400)
                    for alias in (SERVER, "/SKILLS.md"):
                        assert request(site, alias)[2] == text
                    assert lookup(site, key, second, guide)["text"] == text
                else:
                    assert edit(site, bob, guide)[1] == ""
                    assert lookup(site, key, second, guide)["text"] == ""
                    submit(site, bob, guide, edit(site, bob, guide)[0], "Bob")
                    assert lookup(site, key, first, guide)["text"] == text

                catalog = base + "/_skills"
                folder = catalog + "/demo"
                skill = folder + "/SKILL.md"
                assert lookup(site, key, first, catalog) == {"kind": "directory", "entries": []}
                if not base:
                    edit(site, alice, skill, 403)
                    submit(site, alice, skill, edit(site, admin, skill)[0], "ordinary", expected=403)
                body = f"技能 {base or 'server'}"
                rev = update_twice(site, writer, skill, body)
                assert lookup(site, key, first, catalog)["entries"] == [{"kind": "directory", "name": "demo"}]
                assert lookup(site, key, first, folder)["entries"] == [
                    {"kind": "file", "name": "SKILL.md", "size": len(body.encode())}]
                assert lookup(site, key, first, skill)["text"] == body
                if base:
                    assert lookup(site, key, second, catalog)["entries"] == []
                    lookup(site, key, second, skill, 404)
                else:
                    assert lookup(site, key, second, skill)["text"] == body
                submit(site, writer, skill, rev, "", action="remove")
                assert lookup(site, key, first, catalog)["entries"] == []
                lookup(site, key, first, skill, 404)
                lookup(site, key, first, folder, 404)
                if base == HOST:
                    submit(site, writer, skill, edit(site, writer, skill)[0], "Persistent skill")

            assert [e["name"] for e in lookup(site, key, first, USER)["entries"]] == ["AGENTS.md", "_skills"]
            lookup(site, None, first, SERVER, 401)
            lookup(site, key, None, SERVER, 401)
            lookup(site, key, first, USER + SERVER, 403, owner="github-789")
            lookup(site, key, first, HOST + SERVER, 403, device="other")
            lookup(site, key, first, "/_users/789/AGENTS.md", 400)
            # The receiver only reads. Its request cannot replace web-managed files.
            saved = edit(site, alice, USER + SERVER)
            lookup(site, key, first, USER + SERVER, 422, markdown="replacement")
            assert edit(site, alice, USER + SERVER) == saved

        with relay(binary, root, keys) as site:
            site.editor = EDITOR
            for base, writer in scopes:
                guide = base + SERVER
                body = f"# Guide {base or 'server'}\n中文 & <example>"
                assert edit(site, writer, guide)[1] == body
                assert lookup(site, key, first, guide)["text"] == body
                if base:
                    assert lookup(site, key, second, guide)["text"] == "Bob"
                skill = base + "/_skills/demo/SKILL.md"
                if base == HOST:
                    assert lookup(site, key, first, skill)["text"] == "Persistent skill"
                    lookup(site, key, second, skill, 404)
                else:
                    lookup(site, key, first, skill, 404)
        separate = root / "hosted"
        separate.mkdir()
        hosted(binary, separate, keys, admin)
    print("PASS GitHub and OIDC roles, three scopes, revisions, skills, isolation, read-only context and restart")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("meter", type=Path)
    main(parser.parse_args().meter.resolve())
