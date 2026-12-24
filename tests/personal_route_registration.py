#!/usr/bin/env python3
"""Isolated real HTTP owner review and trusted loopback receiver bridge fixture."""
import hashlib, hmac, http.client, json, os, re, subprocess, sys, tempfile, time
from pathlib import Path
from urllib.parse import urlencode, urlsplit
from mount_browser import Meter, signed_cookie, b64

ORIGIN="https://route-fixture.invalid"

def raw_token(key,subject,role,resource):
    audience=b64(hashlib.sha256(resource.encode()).digest())
    payload=f"gh-oauth1.{subject}~{role}~{audience}~{os.urandom(16).hex()}.{int(time.time())+300}"
    return payload+"."+b64(hmac.digest(key.encode(),payload.encode(),"sha256"))

def run(*args, input=None):
    return subprocess.run(args,input=input,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE).stdout

def main(binary):
    keys={name:os.urandom(32).hex() for name in ("MOUNT_TEST_SESSION","MOUNT_TEST_RECEIVER","MOUNT_TEST_INTERNAL","MOUNT_TEST_GITHUB")}
    with tempfile.TemporaryDirectory(prefix="personal-route-http-") as tmp:
        root=Path(tmp)
        disabled=Meter(binary,root/"disabled",ORIGIN,keys)
        try:
            assert disabled.request("/account/personal-routes/review/"+"a"*32)[0]==404
            assert not (root/"disabled/state/personal-route-registry.json").exists()
        finally: disabled.close()
        for failure in ("missing","corrupt"):
            unavailable=Meter(binary,root/failure,ORIGIN,keys,personal_routes=failure)
            try:
                assert unavailable.request("/healthz")[0]==200
                assert unavailable.request("/account/personal-routes/review/"+"a"*32)[0]==404
                path=root/failure/"state/personal-route-registry.json"
                if failure=="missing":assert not path.exists()
                else:assert path.read_text()=="corrupt fixture"
            finally:unavailable.close()
        site=Meter(binary,root/"enabled",ORIGIN,keys,personal_routes=True)
        try:
            owner=signed_cookie(keys["MOUNT_TEST_SESSION"],"gh-web1","github-123")
            other=signed_cookie(keys["MOUNT_TEST_SESSION"],"gh-web1","github-456")
            for cookie,name in [(owner,"fixture-owner"),(other,"fixture-other")]:
                assert site.request("/account",cookie)[0]==200
                assert site.request("/account/settings/name",cookie,method="POST",body=urlencode({"name":name}),origin=ORIGIN)[0]==303
            resource=ORIGIN+"/tunnel/fixture-owner"
            token=raw_token(keys["MOUNT_TEST_RECEIVER"],"123","publish",resource)
            wrong_role=raw_token(keys["MOUNT_TEST_RECEIVER"],"123","mcp",ORIGIN+"/mcp")
            wrong_sub=raw_token(keys["MOUNT_TEST_RECEIVER"],"456","publish",resource)
            wrong_audience=raw_token(keys["MOUNT_TEST_RECEIVER"],"123","publish",ORIGIN+"/tunnel/other")
            installation=root/"publisher.pem"
            run("openssl","genpkey","-algorithm","ED25519","-out",str(installation))
            public=run("openssl","pkey","-in",str(installation),"-pubout","-outform","DER")[-32:]
            mount_key=os.urandom(16).hex()
            lease=dict(connection=os.urandom(16).hex(),channels=2,device="fixture",declared_targets={"/docs":mount_key},legacy_devices=["default"])
            registry=root/"enabled/state/personal-route-registry.json"
            initial=registry.read_bytes()
            def internal(request, *, snap=None, bearer=token, meter=True, origin=None):
                conn=http.client.HTTPConnection("127.0.0.1",site.port,timeout=12)
                headers={"Host":urlsplit(ORIGIN).netloc,"Authorization":"Bearer "+bearer,"Content-Type":"application/json"}
                if meter:headers["X-Meter-Key"]=keys["MOUNT_TEST_INTERNAL"]
                if origin:headers["Origin"]=origin
                try:
                    conn.request("POST","/internal/personal-route",json.dumps(dict(publish_resource=resource,lease=snap or lease,request=request)),headers)
                    resp=conn.getresponse();data=resp.read()
                    return resp.status,json.loads(data) if data else None
                finally:conn.close()
            issue={"op":"issue","target":"/docs"}
            assert internal(issue,meter=False)[0]==401
            assert internal(issue,bearer=wrong_role)[0]==403
            assert internal(issue,bearer=wrong_sub)[0]==403
            assert internal(issue,bearer=wrong_audience)[0]==403
            assert internal(issue,origin=ORIGIN)[0]==401
            assert internal(issue,snap=dict(lease,channels=0))[0]==400
            assert internal({"op":"issue","target":"/unselected"})[0]==403
            def submit(snap,route_id=None):
                status,offer=internal(issue,snap=snap);assert status==200,(status,offer)
                challenge={field:offer["challenge"][field] for field in ("nonce","origin","owner","expires")}
                assert challenge["owner"]=="123" and challenge["origin"]==ORIGIN and "legacy_devices" not in challenge
                manifest=dict(schema=1,expected_revision=offer["expected_revision"],route_id=route_id,
                    mount_key=snap["declared_targets"]["/docs"],device=snap["device"],target="/docs")
                signed=json.dumps(["ssmcp-owner-route-registration-v1",challenge,manifest],separators=(",",":")).encode()
                # pkeyutl Ed25519 raw input uses a regular file (no stdin length ambiguity).
                message=root/"message";message.write_bytes(signed)
                signature=run("openssl","pkeyutl","-sign","-rawin","-inkey",str(installation),"-in",str(message))
                request=dict(op="submit",nonce=challenge["nonce"],manifest=manifest,public_key=list(public),proof=list(signature))
                status,result=internal(request,snap=snap);assert status==200,(status,result)
                assert internal(request,snap=snap)[0]==403
                return challenge["nonce"],result
            nonce,result=submit(lease)
            assert result["review_required"] and registry.read_bytes()==initial
            defer=dict(op="commit",nonce=nonce)
            assert internal(defer)==(200,{"pending_owner":True})
            path=urlsplit(result["review_url"]).path
            assert site.request(path,other)[0]==404 and site.request(path)[0]==401
            status,headers,html=site.request(path,owner)
            assert status==200 and headers["Cache-Control"]=="no-store"
            assert "fixture" in html and "/docs" in html
            csrf=re.search(r'name="csrf" value="([^"]+)"',html)[1]
            receipt=re.search(r'name="receipt" value="([^"]+)"',html)[1]
            fields={"csrf":csrf,"receipt":receipt,"confirm":"yes"}
            assert site.request(path,owner,method="POST",body=urlencode(fields),origin="https://foreign.invalid")[0]==403
            assert site.request(path,owner,method="POST",body=urlencode(dict(fields,receipt="bad")),origin=ORIGIN)[0]==403
            assert site.request(path,other,method="POST",body=urlencode(fields),origin=ORIGIN)[0]==403
            assert site.request(path,owner,method="POST",body=urlencode(fields),origin=ORIGIN)[0]==200
            assert site.request(path,owner,method="POST",body=urlencode(fields),origin=ORIGIN)[0]==404
            assert registry.read_bytes()==initial,"browser approval alone must not commit"
            assert internal(defer,snap=dict(lease,connection=os.urandom(16).hex()))[0]==403
            status,committed=internal(defer);assert status==200,(status,committed)
            route=committed["route_id"]
            state=json.loads(registry.read_text())
            assert state["revision"]==1 and state["aliases"]=={} and state["routes"][route]["owner"]=="123"
            assert internal(defer)[0]==404
            # A lost commit response may be safely recovered only by fresh
            # exact proof. No second owner approval or registry write.
            before=registry.read_bytes()
            nonce,recovery=submit(lease)
            assert recovery["recovery_available"] and not recovery["review_required"] and recovery["review_url"] is None
            assert internal(dict(op="commit",nonce=nonce))==(200,{"recovery_required":True})
            assert internal(dict(op="recover",nonce=nonce),snap=dict(lease,connection=os.urandom(16).hex()))[0]==403
            status,recovered=internal(dict(op="recover",nonce=nonce))
            assert status==200 and recovered["route_id"]==route
            assert internal(dict(op="recover",nonce=nonce))[0]==404
            assert registry.read_bytes()==before
            # Reconnect under different lease, same installation and source; no new consent.
            renamed=dict(lease,connection=os.urandom(16).hex(),device="renamed")
            nonce,result=submit(renamed,route)
            assert not result["review_required"] and result["review_url"] is None
            status,committed=internal(dict(op="commit",nonce=nonce),snap=renamed)
            assert status==200 and committed["route_id"]==route
            # Current source swap between proof and commit invalidates ticket permanently.
            nonce,result=submit(renamed,route)
            swapped=dict(renamed,declared_targets={"/docs":os.urandom(16).hex()})
            before=registry.read_bytes()
            assert internal(dict(op="commit",nonce=nonce),snap=swapped)[0]==403
            assert internal(dict(op="commit",nonce=nonce),snap=renamed)[0]==404
            assert registry.read_bytes()==before
            # Removing all selected sources is also a current lease update;
            # it must consume the old ticket, even if the target is later restored.
            nonce,_=submit(renamed,route)
            before=registry.read_bytes()
            assert internal(dict(op="commit",nonce=nonce),snap=dict(renamed,declared_targets={}))[0]==403
            assert internal(dict(op="commit",nonce=nonce),snap=renamed)[0]==404
            assert registry.read_bytes()==before
            # The same installation cannot register a second active identity
            # for the same device and target even after explicit user approval.
            replacement=dict(renamed,declared_targets={"/docs":os.urandom(16).hex()})
            nonce,result=submit(replacement)
            assert result["review_required"]
            path=urlsplit(result["review_url"]).path
            status,_,html=site.request(path,owner);assert status==200
            fields={"csrf":re.search(r'name="csrf" value="([^"]+)"',html)[1],
                "receipt":re.search(r'name="receipt" value="([^"]+)"',html)[1],"confirm":"yes"}
            assert site.request(path,owner,method="POST",body=urlencode(fields),origin=ORIGIN)[0]==200
            before=registry.read_bytes()
            assert internal(dict(op="commit",nonce=nonce),snap=replacement)[0]==403
            assert registry.read_bytes()==before
            print("PASS actual gated route owner review, exact publish token, no grant on browser approval, live lease commit and source replacement")
        finally: site.close()

if __name__=="__main__":
    main(Path(sys.argv[1]).resolve())
