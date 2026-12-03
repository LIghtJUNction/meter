"""Verify checkout entry points against an isolated ledger with no gateway calls."""

import base64
import datetime
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode


ORIGIN = "https://meter.example.com"
FIXTURES = Path(__file__).resolve().parents[1] / "src/commerce/pancake/fixtures"


def main(binary):
    with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryFile() as diagnostics:
        root = Path(directory)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]

        private_key = root / "private.pem"
        shutil.copyfile(FIXTURES / "test-rsa-private.pem", private_key)
        private_key.chmod(0o600)

        # Keep the fixture away from the production rule that closes sales near month end.
        now = datetime.datetime.now(datetime.timezone.utc)
        future = now + datetime.timedelta(minutes=16)
        offset = -720 if (now.year, now.month) != (future.year, future.month) else 0

        settings = root / "meter.toml"
        settings.write_text(f"""
listen = "127.0.0.1:{port}"
public_url = "{ORIGIN}"
state_dir = "{root / "state"}"
session_key_env = "METER_SESSION_KEY"
receiver_key_env = "SSMCP_TOKEN_KEY"
metering_key_env = "METER_INTERNAL_KEY"
admin_github_ids = [123]
unlimited_github_ids = [123, 456]

[oauth.github]
client_id = "test-client-id"
client_secret_env = "METER_GITHUB_SECRET"
redirect_uri = "{ORIGIN}/oauth/callback/github"

[commerce]
enabled = true
environment = "test"
api_base_url = "https://api.example.com"
checkout_origin = "https://checkout.example.com"
merchant_id = "MER_test"
store_id = "STO_test"
product_id = "PROD_test"
private_key_file = "{private_key}"
webhook_public_key_file = "{FIXTURES / "test-rsa-public.pem"}"
currency = "USD"
currency_decimals = 2
price_per_gb_minor = 100
monthly_sellable_gb = 10
max_gb_per_order = 10
utc_offset_minutes = {offset}
""")
        keys = {name: os.urandom(32).hex() for name in (
            "METER_SESSION_KEY", "SSMCP_TOKEN_KEY", "METER_INTERNAL_KEY", "METER_GITHUB_SECRET",
        )}

        def request(method, path, subject=None, form=None):
            headers = {}
            if subject is not None:
                session = f"gh-web1.github-{subject}.{int(time.time()) + 60}"
                mac = hmac.digest(keys["METER_SESSION_KEY"].encode(), session.encode(), "sha256")
                signature = base64.urlsafe_b64encode(mac).decode().rstrip("=")
                headers["Cookie"] = f"__Host-meter={session}.{signature}"
            if form is not None:
                headers.update(Origin=ORIGIN, **{"Content-Type": "application/x-www-form-urlencoded"})
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                connection.request(method, path, urlencode(form) if form is not None else None, headers)
                with connection.getresponse() as reply:
                    return reply.status, reply.headers, reply.read().decode()
            finally:
                connection.close()

        with subprocess.Popen([binary, settings], env=dict(os.environ, **keys), stderr=diagnostics) as meter:
            try:
                for _ in range(120):
                    try:
                        if request("GET", "/healthz")[0] == 200:
                            break
                    except ConnectionRefusedError:
                        if meter.poll() is not None:
                            break
                        time.sleep(0.05)
                assert request("GET", "/healthz")[0] == 200

                _, _, admin_page = request("GET", "/account/traffic", 123)
                assert "Unlimited" in admin_page and "Create order" in admin_page
                assert "Create order" not in request("GET", "/account/traffic", 456)[2]
                assert "Create order" in request("GET", "/account/traffic", 789)[2]

                order = {
                    "nonce": re.search(r"name=nonce value=([0-9a-f]+)", admin_page)[1],
                    "period": re.search(r"name=period value=(\d{4}-\d{2})", admin_page)[1],
                    "quantity": 1,
                    "confirmed": "yes",
                }
                path = "/account/traffic/orders"
                assert request("POST", path, 456, order)[0] == 400
                assert request("POST", path, None, order)[0] == 401
                status, headers, _ = request("POST", path, 123, order)
                assert status == 303
                detail = headers["Location"]
                assert "Reserved" in request("GET", detail, 123)[2]
                assert request("GET", detail, 456)[0] == 404
                assert request("POST", path, 123, order)[1]["Location"] == detail
                duplicate = dict(order, nonce="9" * 32, quantity=2)
                status, headers, _ = request("POST", path, 123, duplicate)
                assert status == 303 and headers["Location"] == detail
                _, _, pending = request("GET", "/account/traffic", 123)
                assert detail in pending and "Create order" not in pending
                ledger = json.loads((root / "state/commerce/orders.json").read_text())
                assert len(ledger["orders"]) == 1
                assert next(iter(ledger["orders"].values()))["subject"] == "123"
            except BaseException:
                diagnostics.seek(0)
                print(diagnostics.read().decode(), file=sys.stderr)
                raise
            finally:
                meter.terminate()
                meter.wait(timeout=5)

    print("PASS administrator checkout, route permissions, and idempotent order reservation")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
