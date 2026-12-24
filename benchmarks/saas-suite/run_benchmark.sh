#!/usr/bin/env bash
set -euo pipefail

ROOT="/workspace/tenantseal"
BIN="$ROOT/bin/tenantseal"
BENCH="$ROOT/benchmarks/saas-suite"
PORT=18444
OUT_DIR="/tmp/tenantseal-suite-out"
mkdir -p "$OUT_DIR"

CERT_DIR="$OUT_DIR/tls"
mkdir -p "$CERT_DIR"
if [[ ! -f "$CERT_DIR/ca.pem" || ! -f "$CERT_DIR/cert.pem" ]]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$CERT_DIR/ca.key" -out "$CERT_DIR/ca.pem" -days 30 \
    -subj "/CN=Tenantseal Suite Local CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
  cat > "$CERT_DIR/leaf.ext" <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1,DNS:localhost
EXT
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$CERT_DIR/key.pem" -out "$CERT_DIR/leaf.csr" \
    -subj "/CN=127.0.0.1" >/dev/null 2>&1
  openssl x509 -req -in "$CERT_DIR/leaf.csr" -CA "$CERT_DIR/ca.pem" -CAkey "$CERT_DIR/ca.key" \
    -CAcreateserial -out "$CERT_DIR/cert.pem" -days 30 -extfile "$CERT_DIR/leaf.ext" >/dev/null 2>&1
fi

python3 - "$BENCH/manifest.template.json" "$CERT_DIR/ca.pem" "$OUT_DIR/manifest.json" <<'PY'
import sys
tpl = open(sys.argv[1]).read()
open(sys.argv[3], "w").write(tpl.replace("@CA_PEM@", sys.argv[2]))
PY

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
  python3 "$BENCH/server.py" --mode "$mode" --port "$PORT" --cert "$CERT_DIR/cert.pem" --key "$CERT_DIR/key.pem" > "$OUT_DIR/server-$mode.log" 2>&1 &
  SRV_PID=$!
  for _ in $(seq 1 50); do
    if curl -sS --cacert "$CERT_DIR/ca.pem" "https://127.0.0.1:$PORT/api/v2/public/status" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  echo "ERROR: suite server ($mode) failed to start"
  cat "$OUT_DIR/server-$mode.log"
  exit 1
}

echo "============================================================"
echo "PHASE 2 EXPANDED SUITE GATE A: VULNERABLE HTTPS MODE (Expect 8/8 real bugs, 0 FP)"
echo "============================================================"
start_server vulnerable
set +e
"$BIN" audit "$OUT_DIR/manifest.json" \
  --out-json "$OUT_DIR/vulnerable.json" \
  --out-md "$OUT_DIR/vulnerable.md" \
  --out-compliance "$OUT_DIR/vulnerable-compliance.json"
VULN_EXIT=$?
set -e
echo "vulnerable audit exit code: $VULN_EXIT (expected 1)"

echo ""
echo "============================================================"
echo "PHASE 2 EXPANDED SUITE GATE B: REPLAYING EVERY HTTPS CURL POC"
echo "============================================================"
curl -sS --cacert "$CERT_DIR/ca.pem" -X POST "https://127.0.0.1:$PORT/__reset" >/dev/null
python3 - "$OUT_DIR/vulnerable.json" "$PORT" "$CERT_DIR/ca.pem" <<'PY'
import json, os, subprocess, sys, urllib.request, ssl

rep_path, port, ca_path = sys.argv[1], sys.argv[2], sys.argv[3]
base = f"https://127.0.0.1:{port}"
ctx = ssl.create_default_context(cafile=ca_path)
with open(rep_path) as f:
    rep = json.load(f)

cov = rep["coverage"]
print(f"Vulnerable Coverage: {cov}")
assert cov["total_cases"] == 15, f"expected 15 total cases, got {cov['total_cases']}"
assert cov["tested"] == 15, f"expected 15 tested, got {cov['tested']}"
assert cov["vulnerable"] == 8, f"expected 8 vulnerable, got {cov['vulnerable']}"
assert cov["passed"] == 7, f"expected 7 passed (all 7 FP traps), got {cov['passed']}"
assert cov["skipped"] == 0, f"expected 0 skipped, got {cov['skipped']}"

findings = rep["findings"]
assert len(findings) == 8, f"expected 8 findings, got {len(findings)}"

def reset():
    urllib.request.urlopen(urllib.request.Request(base + "/__reset", method="POST"), context=ctx).read()

def get_json(path, cookie):
    req = urllib.request.Request(base + path, headers={"Cookie": cookie})
    return json.loads(urllib.request.urlopen(req, context=ctx).read().decode())

env = dict(os.environ)
env["CURL_CA_BUNDLE"] = ca_path

for idx, fn in enumerate(findings, 1):
    reset()
    proc = subprocess.run(["bash", "-c", fn["curl_poc"]], capture_output=True, text=True, timeout=20, env=env)
    assert proc.returncode == 0, f"PoC command failed: {proc.stderr}"
    out = proc.stdout
    cid = fn["case_id"]
    if cid == "suite-bug1-graphql-bola":
        assert "CANARY_SUITE_GRAPHQL_7f3a" in out, f"GraphQL BOLA PoC failed: {out}"
    elif cid == "suite-bug2-bola-members-array":
        assert "CANARY_SUITE_MEMBER_42b1" in out, f"members array BOLA PoC failed: {out}"
    elif cid == "suite-bug3-bola-doc-delete":
        assert '"deleted":"doc-a1"' in out, f"document delete PoC failed: {out}"
    elif cid == "suite-bug4-rbac-admin-export":
        assert "ADMIN_SUITE_KEY_5c9e" in out, f"RBAC canary PoC failed: {out}"
    elif cid == "suite-bug5-rbac-feature-flag-mutation":
        st = get_json("/api/v2/admin/state", "session=tok_admin_a")
        assert st["data"]["feature_flags"]["beta_analytics"] == "enabled", f"RBAC mutation PoC failed: {st}"
    elif cid == "suite-bug6-race-credits-nested":
        st = get_json("/api/v2/billing/me", "session=tok_a_owner")
        assert st["data"]["credits"]["balance"] < 0, f"credits race PoC failed: {st}"
    elif cid == "suite-bug7-race-seats-nested":
        st = get_json("/api/v2/billing/me", "session=tok_a_owner")
        assert st["meta"]["usage"]["seats_used"] > 5, f"seat race PoC failed: {st}"
    elif cid == "suite-bug8-webhook-stripe-nested":
        st = get_json("/api/v2/billing/me", "session=tok_a_owner")
        assert st["data"]["subscription"]["plan"] == "enterprise", f"webhook PoC failed: {st}"
    else:
        raise AssertionError(f"Unexpected finding case_id: {cid}")
    print(f"  [VERIFIED HTTPS PoC {idx}/8] {fn['id']} ({fn['suite']}) reproduced deterministically!")
PY

echo ""
echo "============================================================"
echo "PHASE 2 EXPANDED SUITE GATE C: HARDENED HTTPS MODE (Expect 0/15 findings = 0.0% FP)"
echo "============================================================"
start_server hardened
"$BIN" audit "$OUT_DIR/manifest.json" \
  --out-json "$OUT_DIR/hardened.json" \
  --out-md "$OUT_DIR/hardened.md" \
  --out-compliance "$OUT_DIR/hardened-compliance.json"

python3 - "$OUT_DIR/hardened.json" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    rep = json.load(f)
cov = rep["coverage"]
print(f"Hardened Coverage: {cov}")
assert cov["total_cases"] == 15, f"expected 15 total cases, got {cov['total_cases']}"
assert cov["tested"] == 15, f"expected 15 tested, got {cov['tested']}"
assert cov["passed"] == 15, f"expected 15 passed, got {cov['passed']}"
assert cov["vulnerable"] == 0, f"expected 0 vulnerable (0.0% FP), got {cov['vulnerable']}"
assert cov["skipped"] == 0, f"expected 0 skipped, got {cov['skipped']}"
assert len(rep["findings"]) == 0
print("HARDENED SUITE: 0/15 FALSE POSITIVES (0.0% FP) CONFIRMED OVER HTTPS!")
PY

echo ""
echo "ALL PHASE 2 EXPANDED SUITE GATES PASSED (8/8 DETECTED, 8/8 HTTPS POCS REPLAYED, 0.0% FP, NESTED JSON + COOKIE + GRAPHQL/REST + HTTPS)!"
