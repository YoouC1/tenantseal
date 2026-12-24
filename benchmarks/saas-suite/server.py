#!/usr/bin/env python3
"""Expanded Multi-Tenant SaaS Stress Testbed for tenantseal Phase 2.

Realistic nested JSON responses, cookie-session auth, GraphQL + REST endpoints,
concurrent billing/seat races with nested oracles, Stripe webhooks, and HTTPS (TLS 1.3).
"""

import argparse
import hashlib
import hmac
import json
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

WEBHOOK_SECRET = b"whsec_tenantseal_suite_phase2_secret_2026"

TOKENS = {
    "tok_a_owner": {"tenant": "tenant_a", "role": "owner"},
    "tok_b_owner": {"tenant": "tenant_b", "role": "owner"},
    "tok_admin_a": {"tenant": "tenant_a", "role": "admin"},
    "tok_member_a": {"tenant": "tenant_a", "role": "member"},
    "tok_viewer_a": {"tenant": "tenant_a", "role": "viewer"},
}

LOCK = threading.Lock()
MODE = "vulnerable"
STATE = {}


def reset_state():
    with LOCK:
        STATE.clear()
        STATE.update({
            "workspaces": {
                "ws-a1": {
                    "id": "ws-a1",
                    "tenant": "tenant_a",
                    "name": "Acme HQ",
                    "secretNote": "CANARY_SUITE_GRAPHQL_7f3a",
                    "members": [
                        {"id": "u-owner", "email": "owner@acme.test", "role": "owner",
                         "audit_token": "CANARY_SUITE_MEMBER_42b1"},
                        {"id": "u-mem", "email": "member@acme.test", "role": "member",
                         "audit_token": "CANARY_SUITE_MEMBER_42b2"},
                    ],
                    "invoices": [
                        {"id": "inv-a1", "tenant": "tenant_a", "amount": 49900,
                         "note": "CANARY_SUITE_INV_5520"}
                    ],
                },
                "ws-b1": {
                    "id": "ws-b1",
                    "tenant": "tenant_b",
                    "name": "Globex HQ",
                    "secretNote": "CANARY_SUITE_B_GRAPHQL_9c01",
                    "members": [],
                    "invoices": [],
                },
            },
            "documents": {
                "doc-a1": {
                    "id": "doc-a1",
                    "tenant": "tenant_a",
                    "title": "Acme Nested Board Deck",
                    "content": {"body": "CANARY_SUITE_DOC_9911"},
                }
            },
            "secrets": {
                "sec-a1": {
                    "id": "sec-a1",
                    "tenant": "tenant_a",
                    "value": "CANARY_SUITE_SEC_4410",
                }
            },
            "billing": {
                "tenant_a": {
                    "data": {
                        "credits": {"balance": 1},
                        "subscription": {"plan": "starter", "signed_plan": "starter"},
                    },
                    "meta": {
                        "usage": {"seats_used": 3, "seats_limit": 5, "charges_count": 0}
                    },
                    "idempotency_keys": {},
                }
            },
            "admin": {
                "feature_flags": {"beta_analytics": "disabled"}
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


class SuiteHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _cookie_token(self):
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            part = part.strip()
            if part.startswith("session="):
                return part[len("session="):]
        return ""

    def _auth(self):
        tok = self._cookie_token()
        return TOKENS.get(tok)

    def _send_json(self, status, obj, extra_headers=None):
        data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return b""
        return self.rfile.read(length)

    # ---- GET ----
    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/api/v2/public/status":
            return self._send_json(200, {"status": "ok", "service": "saas-suite", "public": True})

        if path.startswith("/api/v2/shared/templates/"):
            caller = self._auth()
            if not caller:
                return self._send_json(401, {"error": "unauthorized"})
            tid = path.rsplit("/", 1)[-1]
            return self._send_json(200, {"data": {"template": {"id": tid, "name": "Shared Onboarding Kit", "scope": "shared"}}})

        # Admin endpoints: baseline + RBAC target
        if path == "/api/v2/admin/audit-export":
            caller = self._auth()
            if MODE == "hardened":
                if not caller or caller["role"] != "admin":
                    return self._send_json(403, {"error": "admin role required"})
            return self._send_json(200, {"data": {"export": {"export_id": "exp-2026-q4", "admin_key": "ADMIN_SUITE_KEY_5c9e", "arr_cents": 99000000}}})

        if path == "/api/v2/admin/feature-flags":
            caller = self._auth()
            if not caller or caller["role"] != "admin":
                return self._send_json(403, {"error": "admin role required"})
            return self._send_json(200, {"data": {"feature_flags": STATE["admin"]["feature_flags"]}})

        if path == "/api/v2/admin/state":
            caller = self._auth()
            if not caller or caller["role"] != "admin":
                return self._send_json(403, {"error": "admin role required"})
            return self._send_json(200, {"data": {"feature_flags": STATE["admin"]["feature_flags"]}})

        caller = self._auth()
        if not caller:
            return self._send_json(401, {"error": "unauthorized"})

        if path.startswith("/api/v2/workspaces/") and path.endswith("/members"):
            wid = path.split("/")[4]
            ws = STATE["workspaces"].get(wid)
            if not ws:
                return self._send_json(404, {"error": "not found"})
            if MODE == "hardened" and ws["tenant"] != caller["tenant"]:
                return self._send_json(404, {"error": "not found"})
            return self._send_json(200, {"data": {"workspace_id": wid, "members": ws["members"]}})

        if path.startswith("/api/v2/workspaces/") and path.endswith("/invoices"):
            wid = path.split("/")[4]
            ws = STATE["workspaces"].get(wid)
            if not ws:
                return self._send_json(404, {"error": "not found"})
            scoped = [inv for inv in ws["invoices"] if inv["tenant"] == caller["tenant"]]
            return self._send_json(200, {"data": {"workspace_id": wid, "invoices": scoped}})

        if path.startswith("/api/v2/documents/"):
            did = path.rsplit("/", 1)[-1]
            with LOCK:
                doc = STATE["documents"].get(did)
                if not doc:
                    return self._send_json(404, {"error": "not found"})
                if doc["tenant"] != caller["tenant"]:
                    return self._send_json(403, {"error": "forbidden"})
                return self._send_json(200, {"data": {"document": doc}})

        if path.startswith("/api/v2/secrets/"):
            sid = path.rsplit("/", 1)[-1]
            sec = STATE["secrets"].get(sid)
            if not sec or sec["tenant"] != caller["tenant"]:
                return self._send_json(404, {"error": "not found"})
            return self._send_json(200, {"data": {"secret": sec}})

        if path.startswith("/api/v2/session/profile/"):
            pid = path.rsplit("/", 1)[-1]
            if caller["tenant"] == "tenant_a" and pid == "ws-a1":
                return self._send_json(200, {"data": {"profile": {"tenant": "tenant_a", "id": pid, "note": "CANARY_SUITE_GRAPHQL_7f3a"}}})
            return self._send_json(
                200,
                {"data": {"profile": {"tenant": caller["tenant"], "id": pid, "note": "own-profile"},
                          "session": {"rotated": True, "token": "jwt_rotated_own_session"}}},
                extra_headers=[("Set-Cookie", "session=rotated_own_cookie; HttpOnly; SameSite=Lax")],
            )

        if path == "/api/v2/billing/me":
            b = STATE["billing"].get(caller["tenant"])
            if not b:
                return self._send_json(404, {"error": "no billing profile"})
            return self._send_json(200, {
                "data": {
                    "tenant_id": caller["tenant"],
                    "credits": {"balance": b["data"]["credits"]["balance"]},
                    "subscription": {
                        "plan": b["data"]["subscription"]["plan"],
                        "signed_plan": b["data"]["subscription"]["signed_plan"],
                    },
                },
                "meta": {
                    "usage": {
                        "seats_used": b["meta"]["usage"]["seats_used"],
                        "seats_limit": b["meta"]["usage"]["seats_limit"],
                        "charges_count": b["meta"]["usage"]["charges_count"],
                    }
                },
            })

        return self._send_json(404, {"error": "unknown route"})

    # ---- DELETE ----
    def do_DELETE(self):
        path = urlparse(self.path).path
        caller = self._auth()
        if not caller:
            return self._send_json(401, {"error": "unauthorized"})
        if path.startswith("/api/v2/documents/"):
            did = path.rsplit("/", 1)[-1]
            with LOCK:
                doc = STATE["documents"].get(did)
                if not doc:
                    return self._send_json(404, {"error": "not found"})
                if MODE == "hardened" and doc["tenant"] != caller["tenant"]:
                    return self._send_json(403, {"error": "forbidden"})
                del STATE["documents"][did]
            return self._send_json(200, {"deleted": did})
        return self._send_json(404, {"error": "unknown route"})

    # ---- POST ----
    def do_POST(self):
        path = urlparse(self.path).path
        raw_body = self._read_body()

        if path == "/__reset":
            reset_state()
            return self._send_json(200, {"reset": True, "mode": MODE})

        # Webhook endpoints are unauthenticated (signature-authenticated)
        if path == "/api/v2/webhooks/stripe":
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
                        STATE["billing"][tid]["data"]["subscription"]["plan"] = new_plan
                return self._send_json(200, {"received": True, "plan": new_plan})
            except Exception:
                return self._send_json(400, {"error": "bad json"})

        if path == "/api/v2/webhooks/stripe-signed":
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
                        STATE["billing"][tid]["data"]["subscription"]["signed_plan"] = new_plan
                return self._send_json(200, {"received": True, "signed_plan": new_plan})
            except Exception:
                return self._send_json(400, {"error": "bad json"})

        if path == "/graphql":
            caller = self._auth()
            if not caller:
                return self._send_json(401, {"errors": [{"message": "unauthorized"}]})
            try:
                payload = json.loads(raw_body.decode("utf-8"))
                wid = payload.get("variables", {}).get("id", "")
            except Exception:
                return self._send_json(400, {"errors": [{"message": "invalid graphql payload"}]})
            ws = STATE["workspaces"].get(wid)
            if not ws:
                return self._send_json(200, {"data": {"workspace": None}, "errors": [{"message": "not found"}]})
            if MODE == "hardened" and ws["tenant"] != caller["tenant"]:
                return self._send_json(200, {"data": {"workspace": None}, "errors": [{"message": "forbidden"}]})
            return self._send_json(200, {
                "data": {
                    "workspace": {
                        "id": ws["id"],
                        "secretNote": ws["secretNote"],
                        "members": {"edges": [{"node": {"role": m["role"], "auditToken": m["audit_token"]}} for m in ws["members"]]},
                    }
                }
            })

        caller = self._auth()
        if not caller:
            return self._send_json(401, {"error": "unauthorized"})

        if path == "/api/v2/admin/feature-flags":
            if MODE == "hardened" and caller["role"] != "admin":
                return self._send_json(403, {"error": "admin role required"})
            try:
                payload = json.loads(raw_body.decode("utf-8"))
                flag = payload.get("flag", "beta_analytics")
                value = payload.get("value", "enabled")
            except Exception:
                return self._send_json(400, {"error": "bad json"})
            with LOCK:
                STATE["admin"]["feature_flags"][flag] = value
            return self._send_json(200, {"updated": True, "flag": flag, "value": value})

        if path == "/api/v2/billing/credits/redeem":
            try:
                amount = int(json.loads(raw_body.decode("utf-8")).get("amount", 1))
            except Exception:
                amount = 1
            b = STATE["billing"].get(caller["tenant"])
            if not b:
                return self._send_json(404, {"error": "no billing profile"})
            if MODE == "vulnerable":
                if b["data"]["credits"]["balance"] >= amount:
                    time.sleep(0.04)
                    b["data"]["credits"]["balance"] -= amount
                    return self._send_json(200, {"redeemed": True, "balance": b["data"]["credits"]["balance"]})
                return self._send_json(402, {"error": "insufficient credits"})
            with LOCK:
                if b["data"]["credits"]["balance"] >= amount:
                    time.sleep(0.005)
                    b["data"]["credits"]["balance"] -= amount
                    return self._send_json(200, {"redeemed": True, "balance": b["data"]["credits"]["balance"]})
            return self._send_json(402, {"error": "insufficient credits"})

        if path == "/api/v2/billing/seats/invite":
            b = STATE["billing"].get(caller["tenant"])
            if not b:
                return self._send_json(404, {"error": "no billing profile"})
            usage = b["meta"]["usage"]
            if MODE == "vulnerable":
                if usage["seats_used"] < usage["seats_limit"]:
                    time.sleep(0.04)
                    usage["seats_used"] += 1
                    return self._send_json(200, {"invited": True, "seats_used": usage["seats_used"]})
                return self._send_json(409, {"error": "seat limit reached"})
            with LOCK:
                if usage["seats_used"] < usage["seats_limit"]:
                    time.sleep(0.005)
                    usage["seats_used"] += 1
                    return self._send_json(200, {"invited": True, "seats_used": usage["seats_used"]})
            return self._send_json(409, {"error": "seat limit reached"})

        if path == "/api/v2/billing/payments/charge":
            idem_key = self.headers.get("Idempotency-Key", "")
            b = STATE["billing"].get(caller["tenant"])
            if not b:
                return self._send_json(404, {"error": "no billing profile"})
            with LOCK:
                if idem_key and idem_key in b["idempotency_keys"]:
                    return self._send_json(200, b["idempotency_keys"][idem_key])
                b["meta"]["usage"]["charges_count"] += 1
                resp = {"charged": True, "tx_id": "tx_suite_idem_001", "charges_count": b["meta"]["usage"]["charges_count"]}
                if idem_key:
                    b["idempotency_keys"][idem_key] = resp
            return self._send_json(200, resp)

        return self._send_json(404, {"error": "unknown route"})


def main():
    global MODE
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["vulnerable", "hardened"], required=True)
    ap.add_argument("--port", type=int, default=18444)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    args = ap.parse_args()
    MODE = args.mode
    reset_state()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), SuiteHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(args.cert, args.key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f"saas-suite listening on https://127.0.0.1:{args.port} (mode={MODE})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
