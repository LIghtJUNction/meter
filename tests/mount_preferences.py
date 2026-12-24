#!/usr/bin/env python3
"""Actual authenticated Meter mount route against a private synthetic receiver.
The test-only executable trusts only the fixture's explicitly added test CA.
No application trust, production endpoints, real account or data are changed.
"""
import argparse
import base64
import contextlib
import hashlib
import hmac
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlencode, urlsplit
from mount_browser import signed_cookie, reserve_port

def main(args):
    with tempfile.TemporaryDirectory(prefix="mount-prefs-fixture-") as directory:
        root = Path(directory)
        cert, private = root / "cert.pem", root / "key.pem"
        ca, ca_key, csr, ext = (root / name for name in ("ca.pem","ca.key","leaf.csr","leaf.ext"))
        def openssl(*args):
            subprocess.run(["openssl",*args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Test CA",
                "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign",
                "-keyout",ca_key,"-out",ca)
        openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-keyout",private,"-out",csr)
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n")
        openssl("x509","-req","-in",csr,"-CA",ca,"-CAkey",ca_key,"-CAcreateserial","-days","1","-extfile",ext,"-out",cert)
        keys = {name: os.urandom(32).hex() for name in (
            "MOUNT_PREFS_SESSION","MOUNT_PREFS_RECEIVER","MOUNT_PREFS_METER","MOUNT_PREFS_GITHUB")}
        observed = []
        revoked = {"42":False,"43":False}
        class Receiver(http.server.BaseHTTPRequestHandler):
            def log_message(self,*_): pass
            def do_DELETE(self):
                self.send_response(204);self.end_headers()
            def do_POST(self):
                assert self.path == "/mcp"
                token = self.headers["Authorization"].removeprefix("Bearer ")
                payload, signature = token.rsplit(".",1)
                digest = base64.urlsafe_b64encode(hmac.digest(keys["MOUNT_PREFS_RECEIVER"].encode(),
                    payload.encode(),"sha256")).decode().rstrip("=")
                assert hmac.compare_digest(signature,digest)
                kind,value,_ = payload.split(".")
                subject = value.split("~")[0]
                assert kind == "gh-oauth1" and subject in ("42","43")
                request=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                method=request["method"]; result = {}
                if method=="initialize":
                    result={"protocolVersion":"2025-11-25","serverInfo":{"name":"ssmcp-filesystem"}}
                elif method=="notifications/initialized":
                    self.send_response(202);self.end_headers();return
                else:
                    assert method=="tools/call" and request["params"]["name"]=="shell"
                    verb,raw=request["params"]["arguments"]["command"].split(" ",1)
                    path=json.loads(raw)["path"]
                    observed.append((subject,verb,path))
                    if verb=="ls" and path in ("/docs","/_hosts/light/docs"):
                        entries=[{"name":"report.txt","kind":"file","mode":"0444","size":12},
                                 {"name":"sub","kind":"directory","mode":"0555"},
                                 {"name":"locked.txt","kind":"file","mode":"0000","locked":True}]
                        if subject=="42": entries.append({"name":"owner-only.txt","kind":"file","mode":"0400"})
                        if revoked[subject]: entries=[e for e in entries if e["name"]!="report.txt"]
                        result={"structuredContent":{"path":path,"entries":entries}}
                    elif verb=="ls" and path=="/empty":
                        result={"structuredContent":{"path":path,"entries":[]}}
                    elif verb=="read" and path in ("/docs/report.txt","/_hosts/light/docs/report.txt") and not revoked[subject]:
                        result={"structuredContent":{"path":path,"text":"<script>not executable</script>"}}
                    elif verb=="read" and path=="/docs/oversized.txt":
                        result={"structuredContent":{"path":path,"text":"a"*(256*1024+1)}}
                    else:
                        result={"isError":True,"content":[{"type":"text","text":"Permission denied"}]}
                data=json.dumps({"jsonrpc":"2.0","id":request["id"],"result":result}).encode()
                self.send_response(200);self.send_header("Content-Type","application/json")
                self.send_header("Mcp-Session-Id","mount-pref-fixture")
                self.send_header("Content-Length",str(len(data)));self.end_headers();self.wfile.write(data)
        receiver=http.server.ThreadingHTTPServer(("127.0.0.1",0),Receiver)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,private)
        receiver.socket=tls.wrap_socket(receiver.socket,server_side=True)
        runner=threading.Thread(target=receiver.serve_forever,daemon=True);runner.start()
        origin=f"https://localhost:{receiver.server_port}"
        meter_port=reserve_port()
        config=root/"config.toml"
        config.write_text(f"""listen = "127.0.0.1:{meter_port}"
public_url = "{origin}"
state_dir = "{root/'state'}"
session_key_env = "MOUNT_PREFS_SESSION"
receiver_key_env = "MOUNT_PREFS_RECEIVER"
metering_key_env = "MOUNT_PREFS_METER"
[oauth.github]
client_id = "fixture"
client_secret_env = "MOUNT_PREFS_GITHUB"
redirect_uri = "{origin}/oauth/callback/github"
[commerce]
enabled = false
""")
        process=subprocess.Popen([str(args.test_executable),"--exact","mounts::tests::fixture_mount_preferences_server",
             "--nocapture"],env=dict(os.environ,**keys,METER_MOUNT_PREFS_TEST_CONFIG=str(config),
              METER_MOUNT_PREFS_TEST_CA=str(ca)),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        cookies={s:signed_cookie(keys["MOUNT_PREFS_SESSION"],"gh-web1","github-"+s) for s in ("42","43")}
        def request(path, subject=None, lang="en", *, cookie=None, method="GET", body=None, post_origin=None):
            headers={"Host":urlsplit(origin).netloc,"Accept-Language":lang}
            cookie=cookies[subject] if subject else cookie
            headers["Cookie"]=(cookie+"; " if cookie else "")+"ssmcp_appearance="+("zh.dark" if lang=="zh" else "en.light")
            if method=="POST":
                headers["Content-Type"]="application/x-www-form-urlencoded"
                headers["Origin"]=post_origin or origin
            c=http.client.HTTPConnection("127.0.0.1",meter_port,timeout=8)
            try:
                c.request(method,path,body=body,headers=headers);r=c.getresponse();return r.status,r.headers,r.read()
            finally:c.close()
        try:
            for _ in range(100):
                try:
                    if request("/healthz")[0]==200:break
                except OSError: pass
                time.sleep(.05)
            else:raise AssertionError("fixture server did not start")
            route="/account/mounts?path=%2Fdocs"
            def page(subject, path=route):
                status,headers,body=request(path,subject)
                assert status==200,(status,body[:300])
                html=body.decode()
                ids=re.findall(r'data-local-id="([a-f0-9]{64})"',html)
                key=re.search(r'data-local-key="([a-f0-9]{64})"',html).group(1)
                script=re.search(r'<script>(.*?)</script>',html,re.S).group(1)
                digest=base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
                assert f"script-src 'sha256-{digest}'" in headers["Content-Security-Policy"]
                assert "no-store" in headers["Cache-Control"]
                return html,ids,key
            a,aid,ak=page("42"); b,bid,bk=page("43")
            assert len(aid)==3 and len(bid)==2 and not set(aid)&set(bid) and ak!=bk
            assert "owner-only.txt" in a and "owner-only.txt" not in b
            assert "locked.txt" in a and "locked.txt" in b
            assert page("42")[1:]==(aid,ak)
            assert request(route)[0] in (302,303,307)
            assert request("/account/mounts?path=%2Fdocs%2Fsecret.txt&preview=true","43")[0]==403
            status,headers,body=request("/account/mounts?path=%2Fdocs%2Freport.txt&preview=true","43")
            assert status==200 and b"&lt;script&gt;not executable&lt;/script&gt;" in body and b"<script>not executable</script>" not in body
            preview_script=re.search(rb"<script>(.*?)</script>",body,re.S).group(1)
            assert f"script-src 'sha256-{base64.b64encode(hashlib.sha256(preview_script).digest()).decode()}'" in headers["Content-Security-Policy"]
            assert b"local-browser" not in body.split(b"<script>")[0] and headers["Cache-Control"]=="no-store"
            assert request("/account/mounts?path=%2Fdocs%2Foversized.txt&preview=true","42")[0]==422
            assert observed[:3]==[("42","ls","/docs"),("43","ls","/docs"),("42","ls","/docs")]
            fhs = "/account/mounts?layout=fhs&path=%2Fmnt%2Flight%2Fdocs"
            legacy = "/account/mounts?path=%2F_hosts%2Flight%2Fdocs"
            projected, projected_ids, projected_key = page("42", fhs)
            old, old_ids, old_key = page("42", legacy)
            assert projected_ids == old_ids and projected_key == old_key
            assert "layout=fhs" in projected and "preview=true" in projected
            assert "/mnt/light/docs" in projected or "docs</" in projected
            print("PASS actual authenticated mount route: canonical aliases, account-bound opaque IDs, gated preview, size bound, CSP and no-store")
            assert b"local-clear" in request("/account/mounts?path=%2Fempty","42")[2]
            expired_payload=f"gh-web1.github-42.{int(time.time())-2}"
            expired_tag=base64.urlsafe_b64encode(hmac.digest(keys["MOUNT_PREFS_SESSION"].encode(),expired_payload.encode(),"sha256")).decode().rstrip("=")
            expired="__Host-meter="+expired_payload+"."+expired_tag
            before=len(observed)
            assert request(fhs,cookie=expired)[0] in (302,303,307)
            assert len(observed)==before
            if args.screenshots:
                browser_check(args.screenshots,request,fhs,observed,cookies,expired,revoked,origin)
        finally:
            process.terminate();process.wait(timeout=5)
            receiver.shutdown();receiver.server_close();runner.join(timeout=2)

def browser_check(out, request, route, observed, cookies, expired, revoked, fixture_origin):
    # Serve genuine Meter bodies and security headers at a local browser origin.
    # Account switching is fixture-only and does not set real browser cookies.
    import websocket
    from urllib.request import urlopen
    class Proxy(http.server.BaseHTTPRequestHandler):
        def log_message(self,*_):pass
        def do_GET(self):self.forward()
        def do_POST(self):self.forward()
        def forward(self):
            url=urlsplit(self.path)
            if url.path not in ("/","/account","/account/logout","/account/mounts","/site.css","/account/mounts.css"):
                self.send_error(401,"Sign in required by fixture");return
            kwargs={"cookie":self.headers.get("Cookie"),"method":self.command}
            if self.command=="POST":
                kwargs["body"]=self.rfile.read(int(self.headers.get("Content-Length","0")))
                assert self.headers.get("Origin")==f"http://127.0.0.1:{self.server.server_port}"
                kwargs["post_origin"]=fixture_origin
            status,headers,body=request(self.path,lang=self.server.lang,**kwargs)
            self.server.responses.append((self.command,url.path,status))
            self.send_response(status)
            for name in ("Content-Type","Cache-Control","Content-Security-Policy","Referrer-Policy","Set-Cookie","Location"):
                for value in headers.get_all(name,[]):
                    if name=="Location" and urlsplit(value).netloc:
                        assert value.startswith(fixture_origin+"/")
                        value=urlsplit(value).path
                    self.send_header(name,value)
            self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
    proxy=http.server.ThreadingHTTPServer(("127.0.0.1",0),Proxy);proxy.lang="zh";proxy.responses=[]
    thread=threading.Thread(target=proxy.serve_forever,daemon=True);thread.start()
    out.mkdir(parents=True,exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix="mount-browser-profile-") as profile:
            chrome=subprocess.Popen([shutil.which("chromium"),"--headless=new","--no-first-run",
                "--disable-background-networking","--remote-debugging-port=0",
                "--remote-debugging-address=127.0.0.1",f"--user-data-dir={profile}","about:blank"],
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            ws=None; counter=0
            def wait(predicate):
                for _ in range(240):
                    if predicate():return
                    time.sleep(.05)
                raise AssertionError("browser fixture timed out")
            try:
                portfile=Path(profile)/"DevToolsActivePort"
                wait(portfile.exists)
                port=int(portfile.read_text().splitlines()[0])
                with urlopen(f"http://127.0.0.1:{port}/json/list",timeout=5) as reply:
                    target=json.load(reply)[0]["webSocketDebuggerUrl"]
                ws=websocket.create_connection(target,suppress_origin=True,timeout=15)
                def cdp(method,params=None):
                    nonlocal counter
                    counter+=1;ws.send(json.dumps({"id":counter,"method":method,"params":params or {}}))
                    while True:
                        message=json.loads(ws.recv())
                        if message.get("id")==counter:
                            assert "error" not in message,message
                            return message.get("result",{})
                def evaluate(expression):
                    result=cdp("Runtime.evaluate",{"expression":expression,"returnByValue":True})
                    assert "exceptionDetails" not in result,result
                    return result["result"].get("value")
                def viewport(width,height):
                    cdp("Emulation.setDeviceMetricsOverride",{"width":width,"height":height,"deviceScaleFactor":1,"mobile":False})
                base=f"http://127.0.0.1:{proxy.server_port}"
                cdp("Network.enable")
                def session(cookie):
                    assert cdp("Network.setCookie",{"name":"__Host-meter","value":cookie.split("=",1)[1],
                        "url":base+"/","secure":True,"httpOnly":True,"path":"/","sameSite":"Lax"})["success"]
                def go():
                    before=len(proxy.responses)
                    cdp("Page.navigate",{"url":base+route})
                    wait(lambda:any(x==("GET","/account/mounts",200) for x in proxy.responses[before:]))
                    wait(lambda:evaluate("document.readyState==='complete' && document.querySelector('.local-browser')?.hidden===false"))
                def count():return evaluate("[...document.querySelectorAll('tbody tr')].filter(r=>!r.hidden).length")
                def click(selector):evaluate(f"document.querySelector({json.dumps(selector)}).click();true")
                def search(value):
                    evaluate(f"document.querySelector('#mount-filter').value={json.dumps(value)};document.querySelector('#mount-filter').dispatchEvent(new Event('input'));true")
                def image(name):
                    data=cdp("Page.captureScreenshot",{"format":"png"})["data"]
                    (out/name).write_bytes(base64.b64decode(data))
                session(cookies["42"]);viewport(390,844);go()
                assert evaluate("document.documentElement.scrollWidth <= innerWidth + 2")
                assert count()==4
                before=len(observed);search("REPORT");assert count()==1
                click("tbody tr:not([hidden]) .local-star");search("")
                click('[data-filter="favorite"]');assert count()==1
                assert len(observed)==before
                encoded=evaluate("JSON.stringify(Object.entries(localStorage))")
                assert "report.txt" not in encoded and "/docs" not in encoded
                image("mounts-starred-mobile-zh.png")
                click('[data-filter="all"]')
                evaluate("[...document.querySelectorAll('a.entry-name')].find(a=>a.textContent.includes('report.txt')).click();true")
                wait(lambda:evaluate("document.readyState==='complete' && !!document.querySelector('.preview')"))
                assert "not executable" in evaluate("document.querySelector('.preview').innerText")
                go();click('[data-filter="recent"]');assert count()==1
                proxy.lang="en";session(cookies["43"]);viewport(1440,900);go()
                click('[data-filter="favorite"]');assert count()==0
                click('[data-filter="recent"]');assert count()==0
                click('[data-filter="all"]');assert count()==3
                image("mounts-desktop-en.png")
                session(cookies["42"]);go();click('[data-filter="favorite"]');assert count()==1
                # A revocation changes authoritative results, not local labels.
                revoked["42"]=True;go();click('[data-filter="favorite"]')
                assert count()==0 and evaluate("!document.body.innerText.includes('report.txt')")
                assert request("/account/mounts?layout=fhs&path=%2Fmnt%2Flight%2Fdocs%2Freport.txt&preview=true","42")[0]==403
                revoked["42"]=False;go();click('[data-filter="favorite"]');assert count()==1
                # Real logout: browser native form, actual Meter cookie-clearing response.
                cdp("Page.navigate",{"url":base+"/account"})
                wait(lambda:evaluate("document.readyState==='complete' && !!document.querySelector('form[action=\"/account/logout\"] button')"))
                click('form[action="/account/logout"] button')
                wait(lambda:any(x==("POST","/account/logout",303) for x in proxy.responses))
                wait(lambda:evaluate("document.readyState==='complete' && location.pathname==='/'"))
                before=len(observed)
                history=cdp("Page.getNavigationHistory")["entries"]
                mount_entries=[entry for entry in history if entry["url"]==base+route]
                preview_entries=[entry for entry in history if "preview=true" in urlsplit(entry["url"]).query]
                assert mount_entries and preview_entries
                start=len(proxy.responses)
                cdp("Page.navigateToHistoryEntry",{"entryId":mount_entries[-1]["id"]})
                wait(lambda:any(x[0]=="GET" and x[1]=="/account/mounts" and x[2] in (302,303,307) for x in proxy.responses[start:]))
                wait(lambda:evaluate("document.readyState==='complete' && !document.querySelector('.local-browser')"))
                assert len(observed)==before
                start=len(proxy.responses)
                cdp("Page.navigateToHistoryEntry",{"entryId":preview_entries[-1]["id"]})
                wait(lambda:any(x[0]=="GET" and x[1]=="/account/mounts" and x[2] in (302,303,307) for x in proxy.responses[start:]))
                wait(lambda:evaluate("document.readyState==='complete' && !document.querySelector('.preview')"))
                assert len(observed)==before
                # Expired authentic fixture session must not load the directory or preview.
                session(expired);start=len(proxy.responses);cdp("Page.navigate",{"url":base+route})
                wait(lambda:any(x[0]=="GET" and x[1]=="/account/mounts" and x[2] in (302,303,307) for x in proxy.responses[start:]))
                wait(lambda:evaluate("document.readyState==='complete' && !document.querySelector('.local-browser')"))
                assert len(observed)==before
                start=len(proxy.responses);cdp("Page.navigate",{"url":preview_entries[-1]["url"]})
                wait(lambda:any(x[0]=="GET" and x[1]=="/account/mounts" and x[2] in (302,303,307) for x in proxy.responses[start:]))
                wait(lambda:evaluate("document.readyState==='complete' && !document.querySelector('.preview')"))
                assert len(observed)==before
                # Same account's harmless local preferences persist until clear.
                session(cookies["42"]);go();click('[data-filter="favorite"]');assert count()==1
                click(".local-clear");assert count()==0
            finally:
                if ws:ws.close()
                chrome.terminate();chrome.wait(timeout=10)
        print("PASS real Chromium search, favorites, recent opens, preview, account isolation, revoked row, directory/preview logout-back and expiry, clear and mobile/desktop")
    finally:proxy.shutdown();proxy.server_close();thread.join(timeout=2)

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--test-executable",type=Path,required=True);p.add_argument("--screenshots",type=Path)
    main(p.parse_args())
