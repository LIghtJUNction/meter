#!/usr/bin/env python3
"""Bilingual hosted copy on an isolated loopback Meter; no real accounts or API calls."""
import http.client
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

FIXTURES = Path(__file__).resolve().parents[1] / "src/commerce/pancake/fixtures"


def home(binary, origin, paid):
    with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryFile() as diagnostics:
        root = Path(directory)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        key = root / "fixture.pem"
        shutil.copyfile(FIXTURES / "test-rsa-private.pem", key)
        key.chmod(0o600)
        settings = root / "meter.toml"
        settings.write_text(f'''
listen = "127.0.0.1:{port}"
public_url = "{origin}"
state_dir = "{root / "state"}"
session_key_env = "TEST_SESSION"
receiver_key_env = "TEST_RECEIVER"
metering_key_env = "TEST_METER"
[oauth.github]
client_id = "fixture-client"
client_secret_env = "TEST_GITHUB"
redirect_uri = "{origin}/oauth/callback/github"
[commerce]
enabled = {str(paid).lower()}
environment = "test"
api_base_url = "https://api.example.invalid"
checkout_origin = "https://checkout.example.invalid"
merchant_id = "MER_test"
store_id = "STO_test"
product_id = "PROD_test"
private_key_file = "{key}"
webhook_public_key_file = "{FIXTURES / "test-rsa-public.pem"}"
currency = "USD"
currency_decimals = 2
price_per_gb_minor = 100
monthly_sellable_gb = 10
max_gb_per_order = 10
''', encoding="utf-8")
        keys = {name: os.urandom(32).hex() for name in (
            "TEST_SESSION", "TEST_RECEIVER", "TEST_METER", "TEST_GITHUB")}
        def get(path, language="en"):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                conn.request("GET", path, headers={"Host": urlsplit(origin).netloc,
                                                    "Accept-Language": language})
                response = conn.getresponse()
                return response.status, response.read().decode()
            finally:
                conn.close()
        with subprocess.Popen([binary, settings], env=dict(os.environ, **keys),
                              stdout=diagnostics, stderr=diagnostics) as meter:
            try:
                for _ in range(120):
                    try:
                        if get("/healthz")[0] == 200:
                            break
                    except OSError:
                        if meter.poll() is not None:
                            break
                        time.sleep(0.05)
                assert get("/healthz")[0] == 200
                result = []
                for language in ("en", "zh-CN"):
                    status, html = get("/", language)
                    assert status == 200
                    result.append(html)
                return result
            finally:
                meter.terminate()
                meter.wait(timeout=5)


def main(binary):
    en, zh = home(binary, "https://ssmcp.lmm.best", True)
    assert "free traffic allowance" in en and "免费流量额度" in zh
    for html in (en, zh):
        assert "MIT" in html
        assert 'href="/account/traffic"' in html
        assert 'href="/legal/privacy"' in html
        assert 'href="/legal/terms"' in html
    for origin, paid in (("https://other.example.invalid", True),
                         ("https://ssmcp.lmm.best", False)):
        for html in home(binary, origin, paid):
            assert 'id="hosting-title"' not in html
    print("PASS loopback hosted privacy and business copy, EN/ZH, other instance and disabled commerce excluded")


if __name__ == "__main__":
    main(sys.argv[1])
