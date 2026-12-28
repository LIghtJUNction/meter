#!/usr/bin/env python3
"""Synthetic standalone tool-count HTTP boundaries and durable replay."""
import http.client
import hashlib
import base64
import concurrent.futures
import threading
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
            def call(subject,event,key=True,scope="mcp",resource=None,capability=False):
                # Exact signed test bearer and local receiver credential; no tool args.
                audience=base64.urlsafe_b64encode(hashlib.sha256((resource or site.origin+"/mcp").encode()).digest()).decode().rstrip("=")
                auth=signed_cookie(keys["MOUNT_TEST_RECEIVER"],"gh-oauth1",subject+"~"+scope+"~"+audience).split("=",1)[1]
                headers={"Host":urlsplit(site.origin).netloc,"Authorization":"Bearer "+auth,"Content-Type":"application/json"}
                if key:headers["x-meter-key"]=keys["MOUNT_TEST_INTERNAL"]
                connection=http.client.HTTPConnection("127.0.0.1",site.port,timeout=10)
                try:
                    if capability: connection.request("GET","/internal/tool-calls/capability",headers=headers)
                    else: connection.request("POST","/internal/tool-calls",json.dumps({"event":event}),headers)
                    response=connection.getresponse();response.read();
                    if capability and response.status==204: assert response.headers.get_all("x-ssmcp-tool-calls")==["v1"]
                    return response.status
                finally:connection.close()
            def count(path,cookie=None):
                status,_,body=site.request(path,cookie)
                assert status==200,(path,status)
                data=json.loads(body);assert set(data)=={"accepted_tool_calls","since_unix"}
                return data["accepted_tool_calls"]
            assert count("/tool-calls")==0
            event=f"{int(time.time()):020}:"+os.urandom(16).hex()
            assert call("123",event,False)==401
            assert call("123",event,capability=True)==204
            assert call("123",event,key=False,capability=True)==401
            assert call("123",event,scope="publish",capability=True)==401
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
            assert "累计统计启用期间已接受的工具调用" in body
            assert "首次启用时间" in body and "UTC+00:00" in body
            english=site.request("/", "ssmcp_appearance=en.dark")[2]
            assert "Server tool calls" in english and "<strong>2</strong>" in english
            assert "Cumulative accepted tool calls during periods when statistics were enabled" in english
            assert "First enabled" in english and "UTC+00:00" in english
            assert "github-123" not in body and "github-456" not in body
            assert "我的工具调用" in site.request("/account",owner)[2]
            # Exercise actual HTTP while independent writer workers fsync.
            # Read requests must respond promptly, or return explicit busy 503,
            # never block the current-thread runtime or fabricate a zero count.
            start=threading.Barrier(9)
            def writer(worker):
                start.wait()
                for i in range(8):
                    event=f"{int(time.time()):020}:"+os.urandom(16).hex()
                    assert call("123",event)==204
            worst=0; observed=2; samples=0
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                jobs=[pool.submit(writer,n) for n in range(8)]
                start.wait()
                while not all(job.done() for job in jobs):
                    before=time.monotonic()
                    assert site.request("/healthz")[0]==200
                    worst=max(worst,time.monotonic()-before)
                    before=time.monotonic()
                    status,_,body=site.request("/tool-calls")
                    worst=max(worst,time.monotonic()-before)
                    assert status in (200,503)
                    if status==200:
                        value=json.loads(body)["accepted_tool_calls"]
                        assert value>=observed
                        observed=value
                    samples+=1
                for job in jobs:job.result()
            assert samples and worst<2.0,(samples,worst)
            assert count("/tool-calls")==66
            print(f"PASS concurrent HTTP admissions/read/health: {samples} samples, max latency {worst:.3f}s")
            print("PASS public aggregate, own account and scoped admin query, internal authentication and idempotency")
        finally:
            site.close()
        disabled=Meter(binary,root/"disabled","https://disabled.example.invalid",keys)
        try:
            assert disabled.request("/tool-calls")[0]==404
            home_body = disabled.request("/")[2]
            assert 'class="tool-calls"' not in home_body and "<h2>全站工具调用</h2>" not in home_body
        finally:
            disabled.close()

if __name__=="__main__":main(Path(sys.argv[1]).resolve())
