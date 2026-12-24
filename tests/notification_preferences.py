#!/usr/bin/env python3
"""Fixture admin/own preference checks; no mail provider or real addresses."""
import os
import re
from pathlib import Path
import sys
import tempfile
from profile_visibility import ORIGIN, CSRF, request_http, read_profile, begin
from mount_browser import Meter, signed_cookie

def main(binary):
    keys={name:os.urandom(32).hex() for name in (
        "MOUNT_TEST_SESSION","MOUNT_TEST_RECEIVER","MOUNT_TEST_INTERNAL","MOUNT_TEST_GITHUB")}
    admin=signed_cookie(keys["MOUNT_TEST_SESSION"],"gh-web1","github-123")
    user=signed_cookie(keys["MOUNT_TEST_SESSION"],"gh-web1","github-456")
    with tempfile.TemporaryDirectory(prefix="meter-prefs-") as td:
        root=Path(td)
        launcher=root/"launch"
        launcher.write_text("#!/usr/bin/env python3\nimport os,sys,pathlib\np=pathlib.Path(sys.argv[1]);p.write_text(p.read_text().replace('[oauth.github]','admin_github_ids = [123]\\n[oauth.github]'))\n"+f"os.execv({str(binary)!r},[{str(binary)!r},sys.argv[1]])\n")
        launcher.chmod(0o700)
        site=Meter(launcher,root/"site",ORIGIN,keys)
        path="/account/admin/notifications";own="/account/notification-settings"
        origin=[("Origin",ORIGIN)]
        try:
            for cookie in (admin,user):
                assert site.request("/account",cookie)[0]==200
            assert site.request(path)[0]==401
            assert site.request(path,user)[0]==403
            status,_,body=site.request(path,admin)
            assert status==200 and 'name="in_app" value="yes" checked' in body and 'name="email" value="yes" checked' not in body
            csrf=CSRF.search(body)[1]
            fields={"csrf":csrf,"confirm":"yes","email":"yes"}
            assert request_http(site,path,user,fields,origin)[0]==403
            assert request_http(site,path,admin,fields,[("Origin","https://foreign.invalid")])[0]==403
            assert request_http(site,path,admin,{**fields,"csrf":"bad"},origin)[0]==403
            assert request_http(site,path,admin,{**fields,"confirm":"no"},origin)[0]==400
            assert request_http(site,path,admin,list(fields.items())+[("email","yes")],origin)[0]==422
            assert request_http(site,path,admin,fields,origin)[0]==303
            assert request_http(site,path,admin,fields,origin)[0]==303
            body=site.request(path,admin)[2]
            assert 'name="in_app" value="yes" checked' not in body and 'name="email" value="yes" checked' in body
            assert "关闭站内通知" in site.request("/account/notifications",user)[2]
            # New accounts require an explicit handle before public discoverability.
            assert request_http(site,"/account/settings/name",user,{"name":"fixture-user"},origin)[0]==303
            # Original approvals untouched: users can still create and review an explicit action.
            # New-account onboarding suggests a checked choice, not actual public visibility.
            # Exercise rejecting the private choice without changing the account.
            action,nonce=begin(site,user,False,origin,read_profile(site,user,True))
            assert site.request(action,user)[0]==200
            assert request_http(site,action,user,{"csrf":nonce,"decision":"reject"},origin)[0]==200
            body=site.request(own,user)[2];csrf=CSRF.search(body)[1];review=re.search(r'name="review" value="([^"]+)"',body)[1]
            assert "请先绑定并验证邮箱" in body
            assert request_http(site,own,user,{"csrf":csrf,"review":"a"*64,"confirm":"yes"},origin)[0]==409
            assert request_http(site,own,user,{"csrf":csrf,"review":review,"confirm":"yes","email":"yes"},origin)[0]==403
            assert request_http(site,own,user,{"csrf":csrf,"review":review,"confirm":"yes"},origin)[0]==303
        finally:site.close()
    print("PASS admin channel isolation, explicit confirmation, duplicate guard, unverified account opt-out, and approvals unchanged")
if __name__=="__main__":main(Path(sys.argv[1]).resolve())
