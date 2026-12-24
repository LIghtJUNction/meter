#!/usr/bin/env python3
"""Current notification views using real standalone session/forms, synthetic accounts only."""
import os
from pathlib import Path
import sys
import tempfile
from profile_visibility import ORIGIN, NULL_NAV, begin, read_profile, request_http
from mount_browser import Meter, signed_cookie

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
            assert status==200 and action in body and "待处理 1" in body and nonce not in body
            assert action not in site.request("/account/notifications",other)[2]
            assert site.request(action,other)[0]==404
            # Listing does not approve or mutate the underlying resource.
            read_profile(site,owner,False)
            assert request_http(site,action,owner,{"csrf":nonce,"decision":"approve"},NULL_NAV)[0]==200
            body=site.request("/account/notifications",owner)[2]
            assert action in body and "已处理" in body and "待处理 0" in body
            assert action not in site.request("/account/notifications",other)[2]
            assert "/account/notifications" in site.request("/account",owner)[2]
            assert "/account/grants" in site.request("/account",owner)[2]
        finally:
            site.close()
    print("PASS live own notification pending/handled projection, private response, no approval side effects, foreign isolation")
if __name__=="__main__":
    main(Path(sys.argv[1]).resolve())
