#!/usr/bin/env python3
"""Current notification views using real standalone session/forms, synthetic accounts only."""
import os
import hashlib, http.client, json, re
from urllib.parse import urlencode, urlsplit, parse_qs
from pathlib import Path
import sys
import tempfile
from profile_visibility import ORIGIN, NULL_NAV, begin, read_profile, request_http
from mount_browser import Meter, signed_cookie, b64
from device_login import request

def management_token(site, cookie):
    callback="http://127.0.0.1:45231/callback"
    verifier="v"*43
    status,_,body=request(site,"/oauth/register",document={"client_name":"Fixture mobile","redirect_uris":[callback],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"]})
    assert status==201
    client=json.loads(body)["client_id"]
    resource=site.origin+"/mcp"
    scope="mcp ssmcp.manage"
    query=urlencode(dict(response_type="code",client_id=client,state="fixture",redirect_uri=callback,resource=resource,scope=scope,code_challenge_method="S256",code_challenge=b64(hashlib.sha256(verifier.encode()).digest())))
    status,headers,_=request(site,"/oauth/authorize?"+query,cookie=cookie)
    assert status==303
    browser=cookie+"; "+headers["Set-Cookie"].split(";",1)[0]
    status,_,page=request(site,"/oauth/consent",cookie=browser)
    assert status==200
    flow=re.search(r'name=flow value="([^"]+)"',page)[1]
    status,headers,_=request(site,"/oauth/consent",cookie=browser,origin=site.origin,fields={"flow":flow,"management":"yes"})
    assert status==303
    code=parse_qs(urlsplit(headers["Location"]).query)["code"][0]
    status,_,raw=request(site,"/oauth/token",fields=dict(grant_type="authorization_code",client_id=client,resource=resource,redirect_uri=callback,code_verifier=verifier,code=code,scope=scope))
    assert status==200
    token=json.loads(raw)
    return token["management_token"],token["access_token"]

def mobile(site, bearer, method="GET", query="view=notifications"):
    conn=http.client.HTTPConnection("127.0.0.1",site.port,timeout=12)
    headers={"Host":urlsplit(site.origin).netloc,"Authorization":"Bearer "+bearer}
    try:
        body=None
        if method=="POST":
            headers["Content-Type"]="application/json";body="{}"
        conn.request(method,"/oauth/mobile?"+query,body,headers)
        response=conn.getresponse()
        raw=response.read().decode()
        return response.status, raw
    finally:conn.close()

def main(binary):
    keys={name:os.urandom(32).hex() for name in (
        "MOUNT_TEST_SESSION","MOUNT_TEST_RECEIVER","MOUNT_TEST_INTERNAL","MOUNT_TEST_GITHUB")}
    owner=signed_cookie(keys["MOUNT_TEST_SESSION"],"gh-web1","github-123")
    other=signed_cookie(keys["MOUNT_TEST_SESSION"],"gh-web1","github-456")
    with tempfile.TemporaryDirectory(prefix="meter-inbox-") as td:
        site=Meter(binary,Path(td)/"instance",ORIGIN,keys)
        try:
            for path in ("/account/notifications","/account/grants"):
                assert site.request(path)[0]==401
                for cookie in (owner,other):
                    status,headers,html=site.request(path,cookie)
                    assert status==200 and headers["Cache-Control"]=="no-store" and headers["Referrer-Policy"]=="no-referrer"
            assert site.request("/oauth/mobile?view=notifications")[0]==401
            assert site.request("/oauth/mobile?view=notifications",owner)[0]==401
            action,nonce=begin(site,owner,True,NULL_NAV,read_profile(site,owner,False))
            status,_,body=site.request("/account/notifications",owner)
            clean=action.replace("/_/actions/","/account/actions/")
            assert status==200 and clean in body and "待处理 1" in body and nonce not in body
            assert clean not in site.request("/account/notifications",other)[2]
            assert site.request(action,other)[0]==404
            own_token,mcp_token=management_token(site,owner)
            other_token,_=management_token(site,other)
            status,raw=mobile(site,own_token)
            assert status==200 and clean in raw and nonce not in raw
            data=json.loads(raw)
            assert data["pending_count"]==1 and data["notifications"][0]["status"]=="pending"
            assert clean not in mobile(site,other_token)[1]
            assert mobile(site,own_token,query="view=notifications&subject=456")[0]==401
            assert mobile(site,own_token,query="view=notifications&view=notifications")[0]==401
            assert mobile(site,mcp_token)[0]==401
            assert mobile(site,own_token,"POST")[0]==405
            # Listing does not approve or mutate the underlying resource.
            read_profile(site,owner,False)
            assert request_http(site,action,owner,{"csrf":nonce,"decision":"approve"},NULL_NAV)[0]==200
            body=site.request("/account/notifications",owner)[2]
            assert clean in body and "已处理" in body and "待处理 0" in body
            assert clean not in site.request("/account/notifications",other)[2]
            assert "/account/notifications" in site.request("/account",owner)[2]
            assert "/account/grants" in site.request("/account",owner)[2]
        finally:
            site.close()
    print("PASS live own notification pending/handled projection, private response, no approval side effects, foreign isolation")
if __name__=="__main__":
    main(Path(sys.argv[1]).resolve())
