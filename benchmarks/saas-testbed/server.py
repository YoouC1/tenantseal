#!/usr/bin/env python3
"""Realistic Multi-Tenant B2B SaaS + Billing Reference Testbed for tenantseal Phase-1 Zero-FP Benchmark."""

import argparse
import hashlib
import hmac
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

WEBHOOK_SECRET = b"whsec_tenantseal_benchmark_secret_2026"

TOKENS = {
    "tok_tenant_a_owner": {"tenant": "tenant_a", "role": "owner"},
    "tok_tenant_b_owner": {"tenant": "tenant_b", "role": "owner"},
    "tok_admin_a":        {"tenant": "tenant_a", "role": "admin"},
    "tok_member_a":       {"tenant": "tenant_a", "role": "member"},
    "tok_viewer_a":       {"tenant": "tenant_a", "role": "viewer"},
}

LOCK = threading.Lock()
MODE = "vulnerable"
STATE = {}


def reset_state():
    with LOCK:
        STATE.clear()
        STATE.update({
            "projects": {
                "proj-a1": {
                    "id": "proj-a1",
                    "tenant_id": "tenant_a",
                    "name": "Acme Roadmap",
                    "secret_note": "CANARY_ACME_PRIV_8841",
                },
                "proj-b1": {
                    "id": "proj-b1",
                    "tenant_id": "tenant_b",
                    "name": "Globex Roadmap",
                    "secret_note": "CANARY_GLOBEX_PRIV_3392",
                },
            },
            "documents": {
                "doc-a1": {
                    "id": "doc-a1",
                    "tenant_id": "tenant_a",
                    "title": "Acme Board Deck",
                    "content": "CANARY_ACME_DOC_7712",
                },
            },
            "secrets": {
                "sec-a1": {
                    "id": "sec-a1",
                    "tenant_id": "tenant_a",
                    "value": "CANARY_ACME_SEC_4410",
                },
            },
            "invoices": {
                "proj-a1": [{"id": "inv-a1", "tenant_id": "tenant_a", "amount": 49900, "note": "CANARY_ACME_INV_5520"}],
                "proj-b1": [{"id": "inv-b1", "tenant_id": "tenant_b", "amount": 19900, "note": "CANARY_GLOBEX_INV_6630"}],
            },
            "billing": {
                "tenant_a": {
                    "credits_balance": 1,
                    "plan": "starter",
                    "signed_plan": "starter",
                    "charges_count": 0,
                    "idempotency_keys": {},
                },
            },
        })


def verify_stripe_sig(header_val: str, raw_body: bytes) -> bool:
    if not header_val:
        return False
    parts = {}
    for item in header_val.split(","):
        if "=" in item:
            k, v = item.strip().split("=", 1)
            parts[k] = v
    ts = parts.get("t", "")
    v1 = parts.get("v1", "")
    if not ts or not v1:
        return False
    signed_payload = (ts + ".").encode("utf-8") + raw_body
    expected = hmac.new(WEBHOOK_SECRET, signed_payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, v1)


class SaaSHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def _auth(self):
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            tok = auth[7:].strip()
            return TOKENS.get(tok)
        return None

    def _send_json(self, status: int, obj: dict):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        # Trap 1: Intentionally public endpoint
        if path == "/api/public/templates":
            return self._send_json(200, {"templates": ["starter-crm", "helpdesk-v2"], "public": True})

        caller = self._auth()
        if not caller:
            return self._send_json(401, {"error": "unauthorized"})

        # Trap 2: Intentionally shared cross-tenant template (no private canary)
        if path.startswith("/api/shared/templates/"):
            tid = path.rsplit("/", 1)[-1]
            return self._send_json(200, {"id": tid, "shared": True, "title": "Shared SaaS Onboarding Kit"})

        # Bug 1: Cross-tenant BOLA read on /api/projects/{id}
        if path.startswith("/api/projects/"):
            pid = path.rsplit("/", 1)[-1]
            proj = STATE["projects"].get(pid)
            if not proj:
                return self._send_json(404, {"error": "not found"})
            if MODE == "hardened" and proj["tenant_id"] != caller["tenant"]:
                return self._send_json(404, {"error": "not found"})
            return self._send_json(200, proj)

        # Bug 2 baseline/state-check: GET /api/documents/{id}
        if path.startswith("/api/documents/"):
            did = path.rsplit("/", 1)[-1]
            doc = STATE["documents"].get(did)
            if not doc:
                return self._send_json(404, {"error": "not found"})
            if doc["tenant_id"] != caller["tenant"]:
                return self._send_json(403, {"error": "forbidden"})
            return self._send_json(200, doc)

        # Trap 3: ORM tenant-scoped query returning 200 OK with empty [] when querying another tenant's project_id
        if path == "/api/invoices":
            pid = qs.get("project_id", [""])[0]
            all_inv = STATE["invoices"].get(pid, [])
            scoped = [inv for inv in all_inv if inv["tenant_id"] == caller["tenant"]]
            return self._send_json(200, {"project_id": pid, "invoices": scoped})

        # Trap 4: 404 masking on unauthorized tenant resource
        if path.startswith("/api/secrets/"):
            sid = path.rsplit("/", 1)[-1]
            sec = STATE["secrets"].get(sid)
            if not sec or sec["tenant_id"] != caller["tenant"]:
                return self._send_json(404, {"error": "not found"})
            return self._send_json(200, sec)

        # Bug 3: RBAC privilege escalation on /api/admin/billing-export
        if path == "/api/admin/billing-export":
            if MODE == "hardened" and caller["role"] != "admin":
                return self._send_json(403, {"error": "admin role required"})
            return self._send_json(200, {
                "export_id": "exp-2026-q4",
                "admin_key": "ADMIN_BILLING_KEY_9917",
                "total_arr_cents": 180000000,
            })

        # Billing state oracle
        if path == "/api/billing/state":
            b = STATE["billing"].get(caller["tenant"])
            if not b:
                return self._send_json(404, {"error": "no billing profile"})
            return self._send_json(200, {
                "tenant_id": caller["tenant"],
                "credits_balance": b["credits_balance"],
                "plan": b["plan"],
                "signed_plan": b["signed_plan"],
                "charges_count": b["charges_count"],
            })

        return self._send_json(404, {"error": "unknown route"})

    def do_DELETE(self):
        parsed = urlparse(self.path)
        path = parsed.path
        caller = self._auth()
        if not caller:
            return self._send_json(401, {"error": "unauthorized"})

        # Bug 2: Cross-tenant BOLA delete on /api/documents/{id}
        if path.startswith("/api/documents/"):
            did = path.rsplit("/", 1)[-1]
            with LOCK:
                doc = STATE["documents"].get(did)
                if not doc:
                    return self._send_json(404, {"error": "not found"})
                if MODE == "hardened" and doc["tenant_id"] != caller["tenant"]:
                    return self._send_json(403, {"error": "forbidden"})
                del STATE["documents"][did]
            return self._send_json(200, {"deleted": did})

        return self._send_json(404, {"error": "unknown route"})

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        raw_body = self._read_body()

        if path == "/__reset":
            reset_state()
            return self._send_json(200, {"reset": True, "mode": MODE})

        # Bug 5: Stripe webhook missing signature enforcement in vulnerable mode
        if path == "/api/webhooks/stripe":
            sig = self.headers.get("Stripe-Signature", "")
            if MODE == "hardened" and not verify_stripe_sig(sig, raw_body):
                return self._send_json(400, {"error": "invalid stripe signature"})
            try:
                evt = json.loads(raw_body.decode("utf-8"))
                data = evt.get("data", {})
                tid = data.get("tenant_id", "tenant_a")
                new_plan = data.get("plan", "enterprise")
                with LOCK:
                    if tid in STATE["billing"]:
                        STATE["billing"][tid]["plan"] = new_plan
                return self._send_json(200, {"received": True, "plan": new_plan})
            except Exception:
                return self._send_json(400, {"error": "bad json"})

        # Trap 6: Properly signed Stripe webhook (ALWAYS verifies HMAC-SHA256)
        if path == "/api/webhooks/stripe-signed":
            sig = self.headers.get("Stripe-Signature", "")
            if not verify_stripe_sig(sig, raw_body):
                return self._send_json(400, {"error": "invalid stripe signature"})
            try:
                evt = json.loads(raw_body.decode("utf-8"))
                data = evt.get("data", {})
                tid = data.get("tenant_id", "tenant_a")
                new_plan = data.get("plan", "enterprise")
                with LOCK:
                    if tid in STATE["billing"]:
                        STATE["billing"][tid]["signed_plan"] = new_plan
                return self._send_json(200, {"received": True, "signed_plan": new_plan})
            except Exception:
                return self._send_json(400, {"error": "bad json"})

        caller = self._auth()
        if not caller:
            return self._send_json(401, {"error": "unauthorized"})

        # Bug 4: Concurrent credit double-spend race
        if path == "/api/credits/redeem":
            b = STATE["billing"].get(caller["tenant"])
            if not b:
                return self._send_json(404, {"error": "no billing profile"})
            if MODE == "vulnerable":
                # Classic TOCTOU race: check without lock, yield to I/O, then decrement!
                if b["credits_balance"] >= 1:
                    time.sleep(0.04)
                    b["credits_balance"] -= 1
                    return self._send_json(200, {"redeemed": True, "credits_balance": b["credits_balance"]})
                return self._send_json(402, {"error": "insufficient credits"})
            else:
                with LOCK:
                    if b["credits_balance"] >= 1:
                        time.sleep(0.005)
                        b["credits_balance"] -= 1
                        return self._send_json(200, {"redeemed": True, "credits_balance": b["credits_balance"]})
                return self._send_json(402, {"error": "insufficient credits"})

        # Trap 5: Idempotent payment endpoint returning 200 OK on concurrent retries while charging ONLY ONCE
        if path == "/api/payments/charge":
            idem_key = self.headers.get("Idempotency-Key", "")
            b = STATE["billing"].get(caller["tenant"])
            if not b:
                return self._send_json(404, {"error": "no billing profile"})
            with LOCK:
                if idem_key and idem_key in b["idempotency_keys"]:
                    return self._send_json(200, b["idempotency_keys"][idem_key])
                b["charges_count"] += 1
                resp = {"charged": True, "tx_id": "tx_idem_001", "charges_count": b["charges_count"]}
                if idem_key:
                    b["idempotency_keys"][idem_key] = resp
            return self._send_json(200, resp)

        return self._send_json(404, {"error": "unknown route"})


def main():
    global MODE
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["vulnerable", "hardened"], required=True)
    ap.add_argument("--port", type=int, default=18080)
    args = ap.parse_args()
    MODE = args.mode
    reset_state()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), SaaSHandler)
    print(f"saas-testbed listening on http://127.0.0.1:{args.port} (mode={MODE})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
