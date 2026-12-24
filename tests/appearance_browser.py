#!/usr/bin/env python3
"""Optional real Chromium presentation checks on a disposable local Meter.
No public network requests, real account cookies or approval submissions.
"""
import argparse
import base64
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit, urlencode
from urllib.request import urlopen

from mount_browser import Meter, signed_cookie, b64
from device_login import request

ALLOWED = {"/", "/appearance", "/account", "/account/settings", "/account/email",
           "/account/mounts", "/account/context", "/_/resource", "/_/profile", "/_/collaboration", "/_/shares", "/account/resource", "/account/profile", "/srv/collaboration", "/srv/shares",
           "/oauth/device", "/oauth/consent", "/site.css", "/account/mounts.css"}
ORIGIN = "https://appearance-fixture.invalid"


def checks(binary, screenshots=None, compare_old=False):
    import websocket
    chromium = shutil.which("chromium")
    assert chromium, "Chromium is required"
    with tempfile.TemporaryDirectory(prefix="meter-appearance-browser-") as temp:
        root = Path(temp)
        keys = {name: os.urandom(32).hex() for name in (
            "MOUNT_TEST_SESSION", "MOUNT_TEST_RECEIVER", "MOUNT_TEST_INTERNAL",
            "MOUNT_TEST_GITHUB", "METER_EMAIL_FIXTURE_KEY")}
        launcher = root / "launch"
        launcher.write_text(
            "#!/usr/bin/env python3\nimport os,sys\n"
            "with open(sys.argv[1], 'a', encoding='utf-8') as config:\n"
            "    config.write('[email_auth]\\napi_key_env = \"METER_EMAIL_FIXTURE_KEY\"\\n"
            "from_email = \"login@auth.example.invalid\"\\n')\n"
            f"os.execv({str(binary)!r}, [{str(binary)!r}, sys.argv[1]])\n", encoding="utf-8")
        launcher.chmod(0o700)
        site = Meter(launcher, root / "site", ORIGIN, keys)
        seen = []

        class Proxy(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                path = urlsplit(self.path).path
                if path not in ALLOWED:
                    self.send_error(404)
                    return
                headers = {"Host": urlsplit(site.origin).netloc}
                for name in ("Cookie", "Accept-Language", "Accept"):
                    if name in self.headers:
                        headers[name] = self.headers[name]
                conn = http.client.HTTPConnection("127.0.0.1", site.port, timeout=12)
                try:
                    conn.request("GET", self.path, headers=headers)
                    response = conn.getresponse()
                    data = response.read()
                    seen.append((path, response.status))
                    self.send_response(response.status)
                    for key in ("Content-Type", "Referrer-Policy", "Cache-Control",
                                "Content-Security-Policy", "Location", "Set-Cookie"):
                        for value in response.headers.get_all(key, []):
                            if key == "Location":
                                target = urlsplit(value)
                                assert not target.netloc or target.netloc == urlsplit(ORIGIN).netloc
                                value = target.path + (("?" + target.query) if target.query else "")
                            self.send_header(key, value)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                finally:
                    conn.close()

        proxy = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
        thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        origin = f"http://127.0.0.1:{proxy.server_port}"
        profile = root / "browser"
        process = subprocess.Popen([chromium, "--headless=new", "--no-first-run",
            "--disable-background-networking", "--remote-debugging-port=0",
            "--remote-debugging-address=127.0.0.1", f"--user-data-dir={profile}",
            "--lang=zh-CN", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ws = None
        counter = 0

        def cdp(method, params=None):
            nonlocal counter
            counter += 1
            ws.send(json.dumps({"id": counter, "method": method, "params": params or {}}))
            while True:
                message = json.loads(ws.recv())
                if message.get("id") == counter:
                    assert "error" not in message, message.get("error")
                    return message.get("result", {})

        def evaluate(expression):
            result = cdp("Runtime.evaluate", {"expression": expression, "returnByValue": True})
            assert "exceptionDetails" not in result, result.get("exceptionDetails")
            return result["result"].get("value")

        def wait(predicate):
            for _ in range(240):
                if predicate():
                    return
                time.sleep(.05)
            raise AssertionError("Browser fixture navigation timed out")

        def navigate(route, text):
            cdp("Page.navigate", {"url": origin + route})
            wait(lambda: evaluate(f"document.readyState === 'complete' && location.pathname === {json.dumps(urlsplit(route).path)} && document.body.innerText.includes({json.dumps(text)})"))
            assert evaluate("document.documentElement.scrollWidth <= innerWidth + 2"), route

        def save_pref(language, theme, expected):
            navigate("/appearance", "SSMCP")
            begin = len(seen)
            evaluate(f'document.querySelector("#appearance-language").value={json.dumps(language)};document.querySelector("#appearance-theme").value={json.dumps(theme)};document.querySelector(".appearance-form button").click();true')
            wait(lambda: len(seen) >= begin + 2 and evaluate(f'document.readyState === "complete" && document.documentElement.dataset.theme === {json.dumps(theme)} && document.documentElement.lang === {json.dumps(expected)}'))
            assert evaluate('document.cookie.indexOf("ssmcp_appearance") < 0'), "Preference must be HttpOnly"

        def snapshot(name):
            if screenshots:
                screenshots.mkdir(parents=True, exist_ok=True)
                image = cdp("Page.captureScreenshot", {"format": "png"})["data"]
                (screenshots / (name + ".png")).write_bytes(base64.b64decode(image))

        def quiet_home(name, heading):
            navigate("/", heading)
            # Both links remain separate native navigations. The corrected UI
            # uses a single borderless filled primary and a spaced secondary.
            computed = evaluate("""(()=>{const group=document.querySelector('.hero-actions'), p=group.children[0], q=group.children[1], a=p.getBoundingClientRect(), b=q.getBoundingClientRect(), c=getComputedStyle(p), f=getComputedStyle(group); return {border:c.borderTopWidth,bg:c.backgroundColor, radius:c.borderTopLeftRadius,gap:f.columnGap,layout:f.display,separation:(a.right<=b.left?b.left-a.right:b.top-a.bottom), primary:p.getAttribute('href'), secondary:q.getAttribute('href'),surface:document.body.dataset.surface||''}})()""")
            assert computed["primary"]=="/account/mounts" and computed["secondary"].startswith("/guide/"), computed
            if not compare_old:
                assert computed["surface"]=="standalone", computed
                assert computed["border"]=="0px" and computed["bg"]!="rgba(0, 0, 0, 0)", computed
                assert computed["layout"]=="flex" and float(computed["gap"].removesuffix("px"))>=16, computed
                assert computed["separation"]>=12, computed
                # Keyboard focus is conspicuous independently of the removal of
                # default square button outlines.
                cdp("Input.dispatchKeyEvent", {"type":"keyDown","key":"Tab","code":"Tab","windowsVirtualKeyCode":9})
                cdp("Input.dispatchKeyEvent", {"type":"keyUp","key":"Tab","code":"Tab","windowsVirtualKeyCode":9})
                assert evaluate("document.activeElement.matches(':focus-visible') && getComputedStyle(document.activeElement).outlineStyle !== 'none'")
                evaluate("document.activeElement.blur();true")
            print(name, computed)
            snapshot(name)

        try:
            portfile = profile / "DevToolsActivePort"
            wait(lambda: portfile.exists())
            port = int(portfile.read_text().splitlines()[0])
            with urlopen(f"http://127.0.0.1:{port}/json/list", timeout=5) as response:
                target = next(page for page in json.load(response) if page["type"] == "page")
            ws = websocket.create_connection(target["webSocketDebuggerUrl"], timeout=10, suppress_origin=True)
            cdp("Page.enable")
            cdp("Network.enable")
            cdp("Network.setExtraHTTPHeaders", {"headers": {"Accept-Language": "zh-CN,zh;q=0.9"}})
            cdp("Emulation.setDeviceMetricsOverride", {"width": 390,"height": 844,"deviceScaleFactor": 1,"mobile": True})
            cdp("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-color-scheme", "value": "light"}]})
            quiet_home("mobile-zh-home-light", "把本机资源")
            navigate("/account", "欢迎回来")
            save_pref("en", "dark", "en")
            quiet_home("mobile-en-home-dark", "Your devices.")
            navigate("/account/email", "Email sign-in")
            assert evaluate("getComputedStyle(document.body).backgroundColor") == "rgb(25, 25, 23)"
            snapshot("mobile-en-dark")
            navigate("/oauth/device", "Device code sign-in")
            save_pref("zh", "light", "zh-CN")
            cdp("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-color-scheme", "value": "dark"}]})
            navigate("/account", "欢迎回来")
            assert evaluate("getComputedStyle(document.body).backgroundColor") == "rgb(250, 249, 246)"
            snapshot("mobile-zh-light")
            save_pref("en", "system", "en")
            navigate("/account", "Welcome back")
            assert evaluate("getComputedStyle(document.body).backgroundColor") == "rgb(25, 25, 23)"
            owner = signed_cookie(keys["MOUNT_TEST_SESSION"], "gh-web1", "github-932")
            name, value = owner.split("=",1)
            assert cdp("Network.setCookie", {"name": name,"value": value,"url": origin+"/","path":"/","secure":True,"httpOnly":True})["success"]
            for route,text in (("/account", "Browse mounts"), ("/account/settings","Profile settings"), ("/account/context","Cloud context"),
                               ("/_/resource?device=fixture&path=%2Ftest.txt","Resource access"),
                               ("/_/profile","Profile visibility"),("/_/collaboration","Collaboration"),
                               ("/_/shares","My shares")):
                navigate(route,text)
                assert evaluate("document.documentElement.lang") == "en"
                if route.startswith("/_/resource"):
                    if not compare_old:
                        assert evaluate("getComputedStyle(document.querySelector('.access-form select')).borderTopWidth") == "0px"
                        assert evaluate("getComputedStyle(document.querySelector('.access-form button')).borderTopWidth") == "0px"
                        assert evaluate("""(() => { const named = [...document.querySelectorAll('form')].find(f => f.querySelector('input[name=user], input[name=\"user\"]') && f.querySelector('select[name=permissions]')); const legacy = [...document.querySelectorAll('details')].find(d => d.querySelector('select[name=visibility]')); return !!named && !!legacy && named.querySelector('select[name=permissions]').value === 'r--' && named.querySelector('input[name=user]').required && named.getBoundingClientRect().height > 0 && !legacy.open && !(named.closest('details')); })()""")
                        assert evaluate("document.body.innerText.includes('Share with a specific account')")
                    snapshot("mobile-en-resource")
            if not compare_old:
                navigate("/account/mounts", "Legacy layout")
                assert evaluate("document.documentElement.lang") == "en"
                assert evaluate("Array.from(document.querySelectorAll('a.entry-name')).map(a=>a.innerText.trim()).join(',')") == "home,mnt,srv,etc,usr"
                assert evaluate("""document.querySelector('a.entry-name[href*="path=%2Fhome"]').getAttribute('href')""") == "/account/mounts?layout=fhs&path=%2Fhome"
                assert evaluate("""document.querySelector('a.entry-name[href*="path=%2Fmnt"]').getAttribute('href')""") == "/account/mounts?layout=fhs&path=%2Fmnt"
                assert evaluate("""document.querySelector('a[href="/srv/collaboration"]') !== null && document.querySelector('a[href="/account/profile"]') !== null && document.querySelector('a[href="/srv/shares"]') !== null""")
                navigate("/srv/collaboration", "Collaboration")
                assert evaluate("""document.querySelector('a[href="/account/profile"]') !== null && document.querySelector('form[action="/_/collaboration"]') !== null""")
                navigate("/account/profile", "Profile visibility")
                assert evaluate("""document.querySelector('form[action="/_/profile"]') !== null""")
                navigate("/account/mounts", "Legacy layout")
                snapshot("mobile-en-fhs-root")
                # This fixture deliberately has no trusted receiver TLS, so the
                # real canonical home/devices request must fail closed.
                navigate("/srv/shares", "My shares")
                assert evaluate("""document.querySelector('a[href*="path=%2Fsrv%2Fshared"]').getAttribute('href')""") == "/account/mounts?layout=fhs&path=%2Fsrv%2Fshared"
                navigate("/account/mounts?layout=fhs&path=%2Fsrv", "Mounts")
                assert evaluate("""document.querySelector('a.entry-name[href*="path=%2Fsrv%2Fshared"]').getAttribute('href')""") == "/account/mounts?layout=fhs&path=%2Fsrv%2Fshared"
                assert evaluate("""document.querySelector('a.entry-name[href*="path=%2Fsrv%2Fgroups"]').getAttribute('href')""") == "/account/mounts?layout=fhs&path=%2Fsrv%2Fgroups"
                navigate("/account/mounts?layout=fhs&path=%2Fsrv%2Fshared", "Cannot read mounts right now")
                assert evaluate("""document.querySelector('nav[aria-label="Current path"] [aria-current="page"]').textContent""") == "shared"
                navigate("/account/mounts?layout=fhs&path=%2Fsrv%2Fgroups", "Cannot read mounts right now")
                assert evaluate("""document.querySelector('nav[aria-label="Current path"] [aria-current="page"]').textContent""") == "groups"
                navigate("/account/mounts?layout=fhs&path=%2Fhome", "Cannot read mounts right now")
                assert evaluate("""document.querySelector('nav[aria-label="Current path"] [aria-current=page]').innerText""") == "home"
                navigate("/account/mounts?layout=fhs&path=%2Fmnt", "Cannot read mounts right now")
                assert evaluate("""document.querySelector('nav[aria-label="Current path"] [aria-current=page]').innerText""") == "mnt"
                navigate("/account/mounts?layout=legacy", "Cannot read mounts right now")
                assert evaluate("""document.querySelector('nav[aria-label="Current path"] [aria-current=page]').innerText""") == "Device"
                save_pref("zh", "light", "zh-CN")
                navigate("/account/mounts", "旧布局")
                assert evaluate("document.documentElement.lang") == "zh-CN"
                assert evaluate("getComputedStyle(document.body).backgroundColor") == "rgb(250, 249, 246)"
                snapshot("mobile-zh-fhs-root")
                save_pref("en", "system", "en")
            navigate("/_/profile", "Profile visibility")
            assert evaluate("document.querySelector('input[name=visible]').checked") is False
            snapshot("mobile-en-profile")
            # Read a genuine consent page from a disposable registered client.
            # No approve/deny button is clicked; the synthetic flow expires.
            status,_,body=request(site,"/oauth/register",document={
                "client_name":"Quiet UI fixture","redirect_uris":["https://callback.example.invalid/oauth"],
                "grant_types":["authorization_code"],"response_types":["code"],"token_endpoint_auth_method":"none"})
            assert status==201
            client=json.loads(body)["client_id"]
            status,headers,_=request(site,"/oauth/authorize?"+urlencode({
                "response_type":"code","client_id":client,"state":"fixture-state","scope":"mcp",
                "redirect_uri":"https://callback.example.invalid/oauth","resource":ORIGIN+"/mcp",
                "code_challenge_method":"S256","code_challenge":b64(hashlib.sha256(("v"*43).encode()).digest())
            }),cookie=owner,html=True)
            assert status==303
            for item in headers.get_all("Set-Cookie",[]):
                key,value=item.split(";",1)[0].split("=",1)
                assert cdp("Network.setCookie", {"name":key,"value":value,"url":origin+"/","path":"/","secure":True,"httpOnly":True})["success"]
            navigate("/oauth/consent","Authorize connection")
            assert evaluate("!!document.querySelector('#ssmcp-oauth-consent input[name=flow]')")
            assert evaluate("!!document.querySelector('#ssmcp-oauth-consent button[name=return_mode][value=manual]')")
            if not compare_old:
                assert evaluate("getComputedStyle(document.querySelector('#ssmcp-oauth-consent button')).borderTopWidth")=="0px"
            snapshot("mobile-en-consent")
            cdp("Emulation.setDeviceMetricsOverride", {"width":1280,"height":800,"deviceScaleFactor":1,"mobile":False})
            cdp("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-color-scheme", "value": "light"}]})
            quiet_home("desktop-en-home-light", "Your devices.")
            navigate("/account", "Browse mounts")
            assert evaluate("getComputedStyle(document.body).backgroundColor") == "rgb(250, 249, 246)"
            snapshot("desktop-en-system")
            print("PASS Chromium: two locales, forced themes, system theme, mobile + desktop, independent synthetic login and unchanged privacy setting")
        finally:
            if ws:
                ws.close()
            process.terminate()
            process.wait(timeout=10)
            proxy.shutdown()
            proxy.server_close()
            thread.join(timeout=2)
            site.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--screenshots",type=Path)
    parser.add_argument("--compare-old",action="store_true",help="capture baseline without applying the new style assertions")
    args = parser.parse_args()
    checks(args.binary.resolve(), args.screenshots, args.compare_old)
