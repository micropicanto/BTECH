"""One-run Windows NAT bridge. Invoke with vercel env run from the linked checkout."""
import argparse
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import subprocess
import sys
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
HOST = re.compile(r"autonomous-soc-multi-agent-[a-z0-9]{9}-the-team-8\.vercel\.app")
RULE = {"id": "110771", "level": 10}
MESSAGE = ("SOC_PHASE7_LAB Repeated failed SSH logins for account labtest "
           "on phase7-lab-server from 192.0.2.77. Controlled brute force simulation. Run ")


def normalize(data, run):
    if (set(data) != {"id","timestamp","agent","level","rule","run"}
            or data["run"] != run or data["agent"] != "000"
            or data["rule"] != RULE["id"] or data["level"] != RULE["level"]
            or not re.fullmatch(r"[0-9]{9,12}\.[0-9]{1,24}", data["id"])
            or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:?\d\d)", data["timestamp"])):
        raise ValueError("Unexpected event")
    datetime.fromisoformat(data["timestamp"].replace("Z","+00:00"))
    return dict(id=data["id"], timestamp=data["timestamp"], rule=RULE,
                agent={"id":"000","name":"phase7-lab-server"},
                data={"srcip":"192.0.2.77","dstuser":"labtest"},
                full_log=MESSAGE + run)


class Local(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def do_GET(self):
        if (self.path != "/setup" or self.headers.get("X-SOC-Lab") != "setup"
                or self.headers.get("Origin") or not self.server.bundle):
            self.send_error(403)
            return
        self.send_response(200)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(self.server.bundle)))
        self.end_headers()
        self.wfile.write(self.server.bundle)
        self.server.bundle = None
        print("Installer delivered. Awaiting manager event.", flush=True)

    def do_POST(self):
        if (self.path != "/event" or self.server.bundle or self.headers.get("Origin")
                or not hmac.compare_digest(self.headers.get("X-Lab-Key","").encode(), self.server.key.encode())):
            self.send_error(403)
            return
        try:
            n = int(self.headers["Content-Length"])
            if not 0 < n <= 512:
                raise ValueError()
            event = json.loads(self.rfile.read(n))
            normalize(event, self.server.run)
        except (ValueError, KeyError, TypeError):
            self.send_error(422)
            return
        # Durable, sanitized receipt before acknowledging the integration daemon.
        with self.server.record.open("x") as f:
            json.dump(event, f)
            f.flush()
            os.fsync(f.fileno())
        self.server.event = event
        self.send_response(202)
        self.end_headers()


def listen(directory):
    with HTTPServer(("127.0.0.1", 18771), Local) as server:
        server.timeout = 2
        server.event = None
        server.run = secrets.token_hex(8)
        server.key = secrets.token_hex(32)
        server.record = directory / ("lab-" + server.run + ".json")
        code = (ROOT / "install_lab.py").read_text(encoding="utf8")
        adapter = (ROOT / "custom-soc").read_text(encoding="utf8")
        code = code.replace("CONFIG = None", "CONFIG = " + repr(dict(key=server.key,run=server.run)))
        server.bundle = code.replace("ADAPTER = None", "ADAPTER = " + repr(adapter)).encode()
        print("Kali installer SHA256", hashlib.sha256(server.bundle).hexdigest(), flush=True)
        deadline = time.monotonic() + 1800
        while not server.event and time.monotonic() < deadline:
            server.handle_request()
        if not server.event:
            sys.exit("Lab wait expired.")
        print("Received Wazuh ID", server.event["id"], "run", server.run, flush=True)
        return server.event


def send(host, payload, token, oidc):
    # Never follow redirects or return provider bodies to the guest.
    connection = http.client.HTTPSConnection(host, timeout=70)
    try:
        connection.request("POST", "/api/integrations/wazuh/webhook", json.dumps(payload),
                           {"Content-Type":"application/json","X-SOC-Sender":"wazuh-integrator",
                            "X-Wazuh-Token":token,"x-vercel-trusted-oidc-idp-token":oidc})
        response = connection.getresponse()
        print("Webhook HTTP", response.status, flush=True)
        if response.status != 200:
            return "retry" if response.status >= 500 else "blocked"
        body = json.loads(response.read(2000000))
        if not body.get("accepted"):
            return "blocked"
        state = body.get("investigation_status")
        i = body.get("investigation") or {}
        print("Alert", body.get("alert_id"), state, "SLM", i.get("alert",{}).get("triage_inference_status"),
              "engine", i.get("orchestration_engine"), "nodes", len(i.get("execution_trace",[])),
              "reasoning", i.get("inference_status"), flush=True)
        return state
    except (http.client.HTTPException, OSError, ValueError):
        return "retry"
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("host")
    parser.add_argument("protected_token", type=Path)
    parser.add_argument("--resume", type=Path)
    args = parser.parse_args()
    if not HOST.fullmatch(args.host) or not os.environ.get("VERCEL_OIDC_TOKEN"):
        sys.exit("A verified immutable team Preview and Vercel development identity are required.")
    token = subprocess.check_output(["pwsh","-NoProfile","-Command",
        "Get-Content -LiteralPath $env:SOC_FILE | ConvertTo-SecureString | ConvertFrom-SecureString -AsPlainText"],
        env={**os.environ,"SOC_FILE":str(args.protected_token)}, stderr=subprocess.DEVNULL).decode().strip()
    if not token:
        sys.exit("Missing private webhook credential.")
    # Distinguish deployment protection from the application's expected missing-token rejection.
    check = http.client.HTTPSConnection(args.host, timeout=45)
    try:
        check.request("POST", "/api/integrations/wazuh/webhook", "{}",
                      {"Content-Type":"application/json",
                       "x-vercel-trusted-oidc-idp-token":os.environ["VERCEL_OIDC_TOKEN"]})
        reply = check.getresponse()
        if reply.status != 401 or b"Invalid Wazuh webhook token" not in reply.read(2048):
            sys.exit("Protected Preview unavailable or wrong authentication path.")
        print("Protected Preview reached. Missing-token rejection verified.", flush=True)
    finally:
        check.close()
    if args.resume:
        event = json.loads(args.resume.read_text())
    else:
        event = listen(args.protected_token.parent)
    if not re.fullmatch("[0-9a-f]{16}",event["run"]):
        sys.exit("Invalid run")
    payload = normalize(event, event["run"])
    for delay in (0, 80):
        time.sleep(delay)
        status = send(args.host, payload, token, os.environ["VERCEL_OIDC_TOKEN"])
        if status == "completed":
            return
        if status in ("filtered", "blocked"):
            break
    sys.exit("Incomplete. Inspect the saved receipt before resuming this exact event.")


if __name__ == "__main__":
    main()
