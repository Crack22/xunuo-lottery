#!/usr/bin/env python3
"""Deploy lottery Worker (ES Module + KV) via Cloudflare API.

Env:
  CLOUDFLARE_API_TOKEN   API token (Workers Scripts Edit + Workers KV Storage Edit)
  CLOUDFLARE_ACCOUNT_ID  Cloudflare account id
  LOTTERY_HOSTNAME       optional custom domain, e.g. lottery.example.com
  LOTTERY_ZONE           optional zone name for the custom domain, e.g. example.com
  LOTTERY_SCRIPT_NAME    optional worker name (default lottery)
  LOTTERY_KV_TITLE       optional KV namespace title (default lottery-kv)

After first deploy, add Worker secrets in the Cloudflare dashboard:
  SESSION_SECRET  random long string (session signing + encryption key; do not rotate)
  CLIENT_SECRET   OAuth client secret from your Connect app
"""
import json
import os
import secrets as pysecrets
import sys
import urllib.error
import urllib.request
import uuid

API_BASE = "https://api.cloudflare.com/client/v4"
ACCOUNT_ID = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")
API_TOKEN = os.environ.get("CLOUDFLARE_API_TOKEN", "")
SCRIPT_NAME = os.environ.get("LOTTERY_SCRIPT_NAME", "lottery")
KV_TITLE = os.environ.get("LOTTERY_KV_TITLE", "lottery-kv")
HOSTNAME = os.environ.get("LOTTERY_HOSTNAME", "")
ZONE_NAME = os.environ.get("LOTTERY_ZONE", "")


def call(method, url, body=None, content_type=None):
    req = urllib.request.Request(url, method=method)
    if body is not None:
        req.data = body
    if content_type:
        req.add_header("Content-Type", content_type)
    req.add_header("Authorization", f"Bearer {API_TOKEN}")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            payload = json.loads(e.read() or b"{}")
        except Exception:
            payload = {}
        return e.code, payload


def get_or_create_kv():
    status, data = call(
        "GET",
        f"{API_BASE}/accounts/{ACCOUNT_ID}/storage/kv/namespaces?per_page=100",
    )
    for ns in data.get("result", []):
        if ns.get("title") == KV_TITLE:
            return ns["id"], False
    status, data = call(
        "POST",
        f"{API_BASE}/accounts/{ACCOUNT_ID}/storage/kv/namespaces",
        json.dumps({"title": KV_TITLE}).encode(),
        "application/json",
    )
    if not data.get("success"):
        raise SystemExit(f"KV create failed: {status} {data}")
    return data["result"]["id"], True


def main():
    if not ACCOUNT_ID or not API_TOKEN:
        raise SystemExit("Set CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN first.")
    kv_id, kv_created = get_or_create_kv()
    script = open(os.path.join(os.path.dirname(__file__), "worker.js"), "rb").read()

    # Preserve existing SESSION_SECRET if already set; create one on first deploy.
    status, data = call(
        "GET",
        f"{API_BASE}/accounts/{ACCOUNT_ID}/workers/scripts/{SCRIPT_NAME}/secrets",
    )
    existing = {s.get("name") for s in data.get("result", [])} if data.get("success") else set()
    bindings = [{"type": "kv_namespace", "name": "LOTTERY_KV", "namespace_id": kv_id}]
    if "SESSION_SECRET" not in existing:
        bindings.append({
            "type": "secret_text",
            "name": "SESSION_SECRET",
            "text": pysecrets.token_urlsafe(48),
        })
        print("Generated a new SESSION_SECRET. Keep it stable; rotating it "
              "makes previously encrypted prizes unreadable.")

    boundary = "----lottery" + uuid.uuid4().hex
    metadata = json.dumps({"main_module": "worker.js", "bindings": bindings})
    body = b""
    body += f"--{boundary}\r\n".encode()
    body += b'Content-Disposition: form-data; name="metadata"\r\n'
    body += b"Content-Type: application/json\r\n\r\n"
    body += metadata.encode() + b"\r\n"
    body += f"--{boundary}\r\n".encode()
    body += b'Content-Disposition: form-data; name="worker.js"; filename="worker.js"\r\n'
    body += b"Content-Type: application/javascript+module\r\n\r\n"
    body += script + b"\r\n"
    body += f"--{boundary}--\r\n".encode()

    status, data = call(
        "PUT",
        f"{API_BASE}/accounts/{ACCOUNT_ID}/workers/scripts/{SCRIPT_NAME}",
        body,
        f"multipart/form-data; boundary={boundary}",
    )
    if not data.get("success"):
        raise SystemExit(f"Worker upload failed: {status} {data}")

    # workers.dev subdomain
    call(
        "POST",
        f"{API_BASE}/accounts/{ACCOUNT_ID}/workers/scripts/{SCRIPT_NAME}/subdomain",
        json.dumps({"enabled": True}).encode(),
        "application/json",
    )
    # Cron: every minute (auto-draw checks; batched rotation inside the worker)
    status, data = call(
        "PUT",
        f"{API_BASE}/accounts/{ACCOUNT_ID}/workers/scripts/{SCRIPT_NAME}/schedules",
        json.dumps([{"cron": "* * * * *"}]).encode(),
        "application/json",
    )
    cron_ok = bool(data.get("success"))

    result = {"kv_created": kv_created, "upload": "ok", "cron": cron_ok}
    if HOSTNAME and ZONE_NAME:
        status, zones = call("GET", f"{API_BASE}/zones?name={ZONE_NAME}")
        zone_id = zones["result"][0]["id"]
        status, data = call(
            "PUT",
            f"{API_BASE}/accounts/{ACCOUNT_ID}/workers/domains",
            json.dumps({
                "hostname": HOSTNAME,
                "service": SCRIPT_NAME,
                "environment": "production",
                "zone_id": zone_id,
            }).encode(),
            "application/json",
        )
        result["custom_domain"] = HOSTNAME if data.get("success") else data
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if "CLIENT_SECRET" not in existing:
        print("Next: add CLIENT_SECRET in the Cloudflare dashboard "
              "(Workers -> lottery -> Settings -> Variables and Secrets).")


if __name__ == "__main__":
    main()
