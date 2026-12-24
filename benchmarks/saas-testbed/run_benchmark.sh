#!/usr/bin/env bash
set -euo pipefail

ROOT="/workspace/tenantseal"
BIN="$ROOT/bin/tenantseal"
BENCH="$ROOT/benchmarks/saas-testbed"
PORT=18081
OUT_DIR="/tmp/tenantseal-bench-out"
mkdir -p "$OUT_DIR"

cleanup() {
  if [[ -n "${SRV_PID:-}" ]]; then
    kill "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

start_server() {
  local mode="$1"
  cleanup
  python3 "$BENCH/server.py" --mode "$mode" --port "$PORT" > "$OUT_DIR/server-$mode.log" 2>&1 &
  SRV_PID=$!
  for _ in $(seq 1 30); do
    if curl -sS "http://127.0.0.1:$PORT/api/public/templates" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  echo "ERROR: server ($mode) failed to start"
  cat "$OUT_DIR/server-$mode.log"
  exit 1
}

echo "============================================================"
echo "PHASE 1 GATE A: VULNERABLE MODE (Expect 5/5 real bugs, 0 FP)"
echo "============================================================"
start_server vulnerable
set +e
"$BIN" audit "$BENCH/manifest.json"   --out-json "$OUT_DIR/vulnerable.json"   --out-md "$OUT_DIR/vulnerable.md"   --out-compliance "$OUT_DIR/vulnerable-compliance.json"
VULN_EXIT=$?
set -e
echo "vulnerable audit exit code: $VULN_EXIT (expected 1)"

echo ""
echo "============================================================"
echo "PHASE 1 GATE B: REPLAYING EVERY EMITTED CURL POC"
echo "============================================================"
curl -sS -X POST "http://127.0.0.1:$PORT/__reset" >/dev/null
python3 - "$OUT_DIR/vulnerable.json" "$PORT" <<'PY'
import json, subprocess, sys, urllib.request

rep_path, port = sys.argv[1], sys.argv[2]
with open(rep_path) as f:
    rep = json.load(f)

cov = rep["coverage"]
print(f"Vulnerable Coverage: {cov}")
assert cov["total_cases"] == 11, f"expected 11 total cases, got {cov['total_cases']}"
assert cov["tested"] == 11, f"expected 11 tested cases, got {cov['tested']}"
assert cov["vulnerable"] == 5, f"expected 5 vulnerable, got {cov['vulnerable']}"
assert cov["passed"] == 6, f"expected 6 passed (all 6 FP traps), got {cov['passed']}"
assert cov["skipped"] == 0, f"expected 0 skipped, got {cov['skipped']}"

findings = rep["findings"]
assert len(findings) == 5

for idx, fn in enumerate(findings, 1):
    # Reset server before each PoC replay so every PoC reproduces cleanly from baseline
    urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/__reset", method="POST")).read()
    poc = fn["curl_poc"]
    proc = subprocess.run(["bash", "-c", poc], capture_output=True, text=True, timeout=15)
    out = proc.stdout
    cid = fn["case_id"]
    if cid == "bug1-bola-project-read":
        assert "CANARY_ACME_PRIV_8841" in out, f"PoC failed to leak canary: {out}"
    elif cid == "bug2-bola-doc-delete":
        assert '"deleted": "doc-a1"' in out, f"PoC failed to delete doc: {out}"
    elif cid == "bug3-rbac-billing-export":
        assert "ADMIN_BILLING_KEY_9917" in out, f"PoC failed to leak admin canary: {out}"
    elif cid == "bug4-race-credit-redeem":
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/billing/state", headers={"Authorization": "Bearer tok_tenant_a_owner"})
        st = json.loads(urllib.request.urlopen(req).read().decode())
        assert st["credits_balance"] < 0, f"Race PoC did not drive balance negative: {st}"
    elif cid == "bug5-webhook-stripe-unsigned":
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/billing/state", headers={"Authorization": "Bearer tok_tenant_a_owner"})
        st = json.loads(urllib.request.urlopen(req).read().decode())
        assert st["plan"] == "enterprise", f"Webhook PoC did not upgrade plan: {st}"
    else:
        raise AssertionError(f"Unexpected finding case_id: {cid}")
    print(f"  [VERIFIED PoC {idx}/5] {fn['id']} ({fn['suite']}) reproduced deterministically!")
PY

echo ""
echo "============================================================"
echo "PHASE 1 GATE C: HARDENED MODE (Expect 0/11 findings = 0.0% FP)"
echo "============================================================"
start_server hardened
"$BIN" audit "$BENCH/manifest.json"   --out-json "$OUT_DIR/hardened.json"   --out-md "$OUT_DIR/hardened.md"   --out-compliance "$OUT_DIR/hardened-compliance.json"

python3 - "$OUT_DIR/hardened.json" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    rep = json.load(f)
cov = rep["coverage"]
print(f"Hardened Coverage: {cov}")
assert cov["total_cases"] == 11, f"expected 11 total cases, got {cov['total_cases']}"
assert cov["tested"] == 11, f"expected 11 tested, got {cov['tested']}"
assert cov["passed"] == 11, f"expected 11 passed, got {cov['passed']}"
assert cov["vulnerable"] == 0, f"expected 0 vulnerable (0.0% FP), got {cov['vulnerable']}"
assert cov["skipped"] == 0, f"expected 0 skipped, got {cov['skipped']}"
assert len(rep["findings"]) == 0
print("HARDENED MODE: 0/11 FALSE POSITIVES (0.0% FP) CONFIRMED!")
PY

echo ""
echo "============================================================"
echo "PHASE 1 GATE D: MCP STDIO SERVER SMOKE TEST"
echo "============================================================"
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"tenantseal_audit","arguments":{"manifest_path":"%s/manifest.json","redact":true}}}
' "$BENCH"   | "$BIN" mcp > "$OUT_DIR/mcp.out"

python3 - "$OUT_DIR/mcp.out" <<'PY'
import json, sys
lines = [l.strip() for l in open(sys.argv[1]) if l.strip()]
assert len(lines) == 3, f"expected 3 JSON-RPC responses, got {len(lines)}"
r1, r2, r3 = [json.loads(l) for l in lines]
assert r1["result"]["serverInfo"]["name"] == "tenantseal"
assert r2["result"]["tools"][0]["name"] == "tenantseal_audit"
payload = json.loads(r3["result"]["content"][0]["text"])
assert payload["coverage"]["passed"] == 11 and payload["coverage"]["vulnerable"] == 0
print("MCP STDIO SERVER: initialize + tools/list + tools/call verified!")
PY

echo ""
echo "ALL PHASE 1 GATES PASSED (100% DETECTION, 0.0% FALSE POSITIVES, 5/5 POCS REPLAYED, MCP VERIFIED)!"
