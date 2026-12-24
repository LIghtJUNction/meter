#!/usr/bin/env python3
"""Synthetic standalone tool-count HTTP boundaries and durable replay."""
import http.client
import hashlib
import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from urllib.parse import urlsplit

from mount_browser import Meter, signed_cookie

def main(binary):
    with tempfile.TemporaryDirectory(prefix="meter-tool-calls-") as temporary:
        root=Path(temporary)
        keys={name:os.urandom(32).hex() for name in (
            "MOUNT_TEST_SESSION","MOUNT_TEST_RECEIVER","MOUNT_TEST_INTERNAL","MOUNT_TEST_GITHUB")}
        launcher=root/"launch"
        launcher.write_text("#!/usr/bin/env python3\nimport os,sys,pathlib\np=pathlib.Path(sys.argv[1]); s=p.read_text();\n"
            "p.write_text(s.replace('[oauth.github]', 'tool_call_statistics = true\\nadmin_github_ids = [123]\\n[oauth.github]'))\n"
            f"os.execv({str(binary)!r},[{str(binary)!r},sys.argv[1]])\n")
        launcher.chmod(0o700)
        site=Meter(launcher,root/"site","https://stats.example.invalid",keys)
        try:
            owner=signed_cookie(keys["MOUNT_TEST_SESSION"],"gh-web1","github-123")
            guest=signed_cookie(keys["MOUNT_TEST_SESSION"],"gh-web1","github-456")
            for cookie in (owner,guest):assert site.request("/account",cookie)[0]==200
            def call(subject,event,key=True,scope="mcp",resource=None):
                # Exact signed test bearer and local receiver credential; no tool args.
                audience=base64.urlsafe_b64encode(hashlib.sha256((resource or site.origin+"/mcp").encode()).digest()).decode().rstrip("=")
                auth=signed_cookie(keys["MOUNT_TEST_RECEIVER"],"gh-oauth1",subject+"~"+scope+"~"+audience).split("=",1)[1]
                headers={"Host":urlsplit(site.origin).netloc,"Authorization":"Bearer "+auth,"Content-Type":"application/json"}
                if key:headers["x-meter-key"]=keys["MOUNT_TEST_INTERNAL"]
                connection=http.client.HTTPConnection("127.0.0.1",site.port,timeout=10)
                try:
                    connection.request("POST","/internal/tool-calls",json.dumps({"event":event}),headers)
                    response=connection.getresponse();response.read();return response.status
                finally:connection.close()
            def count(path,cookie=None):
                status,_,body=site.request(path,cookie)
                assert status==200,(path,status)
                data=json.loads(body);assert set(data)=={"accepted_tool_calls","since_unix"}
                return data["accepted_tool_calls"]
            assert count("/tool-calls")==0
            event=f"{int(time.time()):020}:"+os.urandom(16).hex()
            assert call("123",event,False)==401
            assert call("123",event,scope="publish")==401
            assert call("123",event,resource=site.origin+"/other")==401
            assert call("123","invalid")==400
            assert call("123",event)==204 and call("123",event)==204
            assert call("456",event)==204
            assert count("/tool-calls")==2
            assert site.request("/account/tool-calls")[0]==401
            assert count("/account/tool-calls",owner)==1 and count("/account/tool-calls",guest)==1
            assert count("/account/tool-calls?subject=123",guest)==1
            assert site.request("/account/admin/tool-calls",guest)[0]==403
            assert count("/account/admin/tool-calls",owner)==2
            assert count("/account/admin/tool-calls?subject=456",owner)==1
            assert site.request("/account/admin/tool-calls?subject=789",owner)[0]==404
            body=site.request("/")[2]
            assert "全站工具调用" in body and "<strong>2</strong>" in body
            assert "github-123" not in body and "github-456" not in body
            assert "我的工具调用" in site.request("/account",owner)[2]
            print("PASS public aggregate, own account and scoped admin query, internal authentication and idempotency")
        finally:
            site.close()
        disabled=Meter(binary,root/"disabled","https://disabled.example.invalid",keys)
        try:
            assert disabled.request("/tool-calls")[0]==404
            assert "全站工具调用" not in disabled.request("/")[2]
        finally:
            disabled.close()

if __name__=="__main__":main(Path(sys.argv[1]).resolve())
