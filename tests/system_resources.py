#!/usr/bin/env python3
"""Real loopback Meter HTTP/admin and virtual-resource checks; synthetic identities only."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import base64
import subprocess
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import tempfile
from urllib.parse import urlencode, urlsplit, parse_qs

from relay_policy import ORIGIN, relay, request, signed_cookie, access_token, b64

ADMIN, ALICE, BOB = "123", "456", "789"
BASE = "/account/admin"
PUBLIC = "/_users/public"


def access(site, keys, token, path, verb="stat", args=None, **extra):
    headers = {"Content-Type": "application/json", "X-Meter-Key": keys["TEST_INTERNAL"]}
    if token:
        headers["Authorization"] = "Bearer " + token
    body = json.dumps(dict(op="system", path=path, action={"verb": verb, "args": args or {}}, **extra))
    c = http.client.HTTPConnection("127.0.0.1", site.port, timeout=8)
    try:
        c.request("POST", "/internal/access", body, headers)
        with c.getresponse() as r:
            raw = r.read()
            return r.status, json.loads(raw) if r.status == 200 else None
    finally:
        c.close()


def management(site, cookie):
    callback = "http://127.0.0.1:45132/callback"
    status, _, raw = request(site, "/oauth/register", document={"client_name":"Admin fixture",
        "redirect_uris":[callback], "grant_types":["authorization_code","refresh_token"],
        "response_types":["code"],"token_endpoint_auth_method":"none"})
    assert status == 201
    client = json.loads(raw)["client_id"]
    verifier = "v"*43
    resource = ORIGIN+"/mcp"
    query = urlencode(dict(response_type="code",client_id=client,state="fixture",redirect_uri=callback,
        resource=resource,scope="mcp ssmcp.manage",code_challenge_method="S256",
        code_challenge=b64(hashlib.sha256(verifier.encode()).digest()),ssmcp_account=1))
    status, headers, _ = request(site, "/oauth/authorize?"+query, cookie=cookie)
    assert status == 303
    jar = cookie+"; "+headers["Set-Cookie"].split(";",1)[0]
    status, _, page = request(site,"/oauth/consent",cookie=jar)
    assert status == 200 and "name=management value=account" in page
    flow = re.search(r'name=flow value="([^"]+)"',page)[1]
    status, headers, _ = request(site,"/oauth/consent",cookie=jar,origin=ORIGIN,
        fields={"flow":flow,"management":"account"})
    assert status == 303
    code = parse_qs(urlsplit(headers["Location"]).query)["code"][0]
    status, _, raw = request(site, "/oauth/token", fields=dict(grant_type="authorization_code",
        client_id=client,resource=resource,redirect_uri=callback,code_verifier=verifier,code=code,
        scope="mcp ssmcp.manage"))
    assert status == 200
    return json.loads(raw)["management_token"]


def mobile(site, token, data):
    headers = {"Content-Type":"application/json","Authorization":"Bearer "+token,
        "Host":urlsplit(ORIGIN).netloc}
    c = http.client.HTTPConnection("127.0.0.1", site.port, timeout=8)
    try:
        c.request("POST", "/oauth/mobile?view=account", json.dumps(data), headers)
        with c.getresponse() as r:
            raw = r.read()
            return r.status, json.loads(raw) if r.status == 200 else None
    finally:
        c.close()


def checks(binary):
    keys = {k:os.urandom(32).hex() for k in ("TEST_SESSION","TEST_RECEIVER","TEST_INTERNAL","TEST_GITHUB")}
    cookies = {v:signed_cookie(keys["TEST_SESSION"],"gh-web1","github-"+v) for v in (ADMIN,ALICE,BOB)}
    with tempfile.TemporaryDirectory(prefix="meter-system-fixture-") as tmp:
        root=Path(tmp)
        # Reader-first stage: original names and overwrite remain legal, no v1 writes.
        with relay(binary,root,keys) as site:
            for actor,cookie in cookies.items():
                assert request(site,"/account",cookie=cookie)[0]==200
            assert request(site,"/account/settings/name",cookie=cookies[ALICE],origin=ORIGIN,fields={"name":"public"})[0]==303
            assert request(site,BASE+"/users/"+ALICE+"/quota",cookie=cookies[ADMIN],origin=ORIGIN,fields={"bytes":50})[0]==303
            assert request(site,BASE+"/users/"+ALICE+"/quota",cookie=cookies[ADMIN],origin=ORIGIN,fields={"bytes":50,"mode":"set","period":"2026-01","request_id":"fixture_wrong_0001"})[0]==403
            token=access_token(site,cookies[ADMIN])
            assert access(site,keys,token,"/","capabilities")[1]=={"system_resources_version":1,"enabled":False}
            assert access(site,keys,token,PUBLIC,"ls")[0]==404
            live=subprocess.run([binary,"--system-resources-preflight",root/"meter.toml"],env=keys,capture_output=True,text=True,timeout=5)
            assert live.returncode!=0 and not live.stdout and "stop the existing state writer" in live.stderr

        records=[json.loads(line) for line in (root/"state"/"traffic.jsonl").read_text().splitlines()]
        assert not any(r["type"]=="admin_adjusted" or r.get("state",{}).get("admin_adjustments") for r in records)
        def preflight():
            paths=[root/"state"/name for name in ("accounts.json","traffic.jsonl","accounts.lock")]
            before=[p.read_bytes() for p in paths]
            result=subprocess.run([binary,"--system-resources-preflight",root/"meter.toml"],env=keys,capture_output=True,text=True,timeout=5)
            assert result.returncode==0,result.stderr
            assert before==[p.read_bytes() for p in paths]
            return json.loads(result.stdout)
        before=preflight()
        assert before["public_name_conflict"] and not before["journal_requires_v1_reader"] and not before["receiver_compatibility_verified"]
        with relay(binary,root,keys,policy="system_resources_v1 = true",error="historical public name collision"):
            pass
        # Fixture-only reset of the historical test account name; production collision
        # must be resolved explicitly by its actual owner, not automatically by startup.
        accounts=root/"state"/"accounts.json"
        saved=json.loads(accounts.read_text())
        saved["accounts"][ALICE]["handle"]="alice-fixture"
        accounts.write_text(json.dumps(saved)); accounts.chmod(0o600)
        with relay(binary,root,keys,policy="system_resources_v1 = true") as site:
            for actor,cookie in cookies.items():
                assert request(site,"/account",cookie=cookie)[0]==200
            for name in ("public","PUBLIC"):
                assert request(site,"/account/settings/name",cookie=cookies[ALICE],origin=ORIGIN,fields={"name":name})[0]==400
            tokens={s:access_token(site,c) for s,c in cookies.items()}
            assert access(site,keys,None,PUBLIC)[0]==401
            for actor in (ADMIN,ALICE,BOB):
                t=tokens[actor]
                assert access(site,keys,t,PUBLIC,"ls")[0]==200
                assert access(site,keys,t,PUBLIC+"/health","exec")[1]["status"]=="ok"
                assert access(site,keys,t,PUBLIC+"/health","exec",{"command":"id"})[0]==400
                assert access(site,keys,t,PUBLIC+"/announcement","write")[0]==403
                assert access(site,keys,t,PUBLIC+"/arbitrary","exec")[0]==404
                assert access(site,keys,t,PUBLIC,"stat",owner="someone")[0]==403
            assert access(site,keys,tokens[ADMIN],"/_admin","ls")[0]==200
            for actor in (ALICE,BOB):
                assert access(site,keys,tokens[actor],"/_admin/manage","exec")[0]==403
            assert access(site,keys,tokens[ADMIN],"/_admin/manage","write")[0]==403
            assert access(site,keys,tokens[ADMIN],"/_admin/manage","exec",
                {"action":"ban","subject":BOB,"banned":True})[1]["status"]=="management_authorization_required"
            assert request(site,BASE+"/announcement",cookie=cookies[ALICE],origin=ORIGIN,fields={"text":"no"})[0]==403
            assert request(site,BASE+"/announcement",cookie=cookies[ADMIN],origin="https://wrong.test",fields={"text":"no"})[0]==403
            assert request(site,BASE+"/announcement",cookie=cookies[ADMIN],origin=ORIGIN,fields={"text":"Fixture notice <text>"})[0]==303
            assert access(site,keys,tokens[BOB],PUBLIC+"/announcement","read")[1]["text"]=="Fixture notice <text>"
            for path, who in ((PUBLIC+"/announcement",BOB),(PUBLIC+"/health",BOB),("/_admin/manage",ADMIN)):
                token=tokens[who]
                meta=access(site,keys,token,path,"stat")[1]
                raw=access(site,keys,token,path,"read")[1]["text"].encode()
                assert meta["size"]==len(raw)
                assert (meta.get("mimeType")=="application/vnd.ssmcp.executable+json") == (path.endswith(("/health","/manage")))
                if path.endswith(("/health","/manage")):
                    assert isinstance(json.loads(raw)["inputSchema"],dict)
                offset=0
                output=b""
                while True:
                    status,page=access(site,keys,token,path,"read",{"encoding":"base64","offset":offset,"limit":31})
                    assert status==200 and page["offset"]==offset and page["size"]==len(raw)
                    part=base64.b64decode(page["base64"],validate=True)
                    output+=part
                    assert page["next_offset"]==offset+len(part)
                    offset=page["next_offset"]
                    if page["eof"]:break
                assert output==raw
                assert access(site,keys,token,path,"read",{"encoding":"base64","offset":len(raw),"limit":1})[1]["eof"]
                for invalid in ({"offset":len(raw)+1},{"limit":0},{"limit":262145},{"other":1},{"encoding":"hex"}):
                    assert access(site,keys,token,path,"read",invalid)[0]==400
            assert access(site,keys,tokens[BOB],"/_admin/manage","read",{"encoding":"base64","offset":0,"limit":1})[0]==403

            status,_,page=request(site,BASE,cookie=cookies[ADMIN])
            assert status==200 and "subtract" in page and "request_id" in page
            period=re.search(r'name="period" value="(\d{4}-\d{2})"',page)[1]
            url=BASE+"/users/"+ALICE+"/quota"
            def adjust(mode, amount, nonce, actor=ADMIN, origin=ORIGIN):
                return request(site,url,cookie=cookies[actor],origin=origin,
                    fields={"mode":mode,"bytes":amount,"period":period,"request_id":nonce})[0]
            assert adjust("set",100,"fixture_set_0001")==303
            assert adjust("add",10,"fixture_add_0001")==303
            assert adjust("add",10,"fixture_add_0001")==303
            assert adjust("add",11,"fixture_add_0001")==400
            assert adjust("subtract",111,"fixture_sub_0001")==400
            assert adjust("subtract",10,"fixture_sub_0002")==303
            assert adjust("add",1,"fixture_denied_001",actor=ALICE)==403
            assert adjust("add",1,"fixture_denied_002",origin="https://wrong.test")==403
            with ThreadPoolExecutor(max_workers=4) as jobs:
                assert list(jobs.map(lambda i:adjust("add",1,f"fixture_parallel_{i:02d}"),range(4)))==[303]*4
            assert adjust("add",2**64-1,"fixture_overflow_01")==400
            assert "104 字节" in request(site,"/account",cookie=cookies[ALICE])[2]
            data={"action":"quota_adjust","subject":ALICE,"period":period,"request_id":"fixture_mobile_01","mode":"subtract","bytes":4}
            assert mobile(site,tokens[ADMIN],data)[0]==401
            nonadmin=management(site,cookies[ALICE])
            assert mobile(site,nonadmin,data)[0]==403
            admin=management(site,cookies[ADMIN])
            status, receipt=mobile(site,admin,data)
            assert status==200 and receipt["receipt"]["before"]==104 and receipt["receipt"]["after"]==100
            assert mobile(site,admin,data)[1]==receipt
            assert access(site,keys,tokens[ALICE],PUBLIC+"/health","exec")[0]==200
            assert request(site,BASE+"/users/"+BOB+"/ban",cookie=cookies[ADMIN],origin=ORIGIN,fields={"banned":"yes"})[0]==303
            assert access(site,keys,tokens[BOB],PUBLIC,"ls")[0]==401
        journal=root/"state"/"traffic.jsonl"
        records=[json.loads(line) for line in journal.read_text().splitlines()]
        effective=[r for r in records if r["type"]=="admin_adjusted"]
        assert len(effective)==8, len(effective)
        assert all(r["adjustment"]["actor"]==ADMIN for r in effective)
        assert len({r["request_id"] for r in effective})==8
        accounts=root/"state"/"accounts.json"
        db=json.loads(accounts.read_text())
        assert [a["change"]["operation"] for a in db["admin_audit"]]==["announcement","ban"]
        # Roll back functionality, not journal: the reader-first binary must still
        # open and account for every v1 adjustment on the current ledger.
        after=preflight()
        assert not after["public_name_conflict"] and after["journal_requires_v1_reader"]
        with relay(binary,root,keys) as site:
            assert access(site,keys,tokens[ADMIN],PUBLIC,"ls")[0]==404
            assert "100 字节" in request(site,"/account",cookie=cookies[ALICE])[2]
            assert request(site,BASE+"/users/"+ALICE+"/quota",cookie=cookies[ADMIN],origin=ORIGIN,fields={"bytes":99})[0]==303
            assert "99 字节" in request(site,"/account",cookie=cookies[ALICE])[2]
        assert preflight()["journal_requires_v1_reader"]
    print("PASS real Meter public/administrator: independent roles, management token, quota atomic/idempotency/concurrency/audit, collision")


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--meter",required=True,type=Path)
    args=parser.parse_args()
    checks(args.meter.resolve(strict=True))
