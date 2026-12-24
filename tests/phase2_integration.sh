#!/usr/bin/env bash
set -euo pipefail

ROOT="/workspace/tenantseal"
BIN="$ROOT/bin/tenantseal"
OUT="/tmp/tenantseal-phase2-tests"
rm -rf "$OUT"
mkdir -p "$OUT/tls"

# 1) Generate a local CA + CA-signed leaf (native Rust/Blood TLS verified path)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$OUT/tls/ca.key" -out "$OUT/tls/ca.pem" -days 10 \
  -subj "/CN=Tenantseal Phase2 Test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
cat > "$OUT/tls/leaf.ext" <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1,DNS:localhost
EXT
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$OUT/tls/key.pem" -out "$OUT/tls/leaf.csr" \
  -subj "/CN=localhost" >/dev/null 2>&1
openssl x509 -req -in "$OUT/tls/leaf.csr" -CA "$OUT/tls/ca.pem" -CAkey "$OUT/tls/ca.key" \
  -CAcreateserial -out "$OUT/tls/cert.pem" -days 10 -extfile "$OUT/tls/leaf.ext" >/dev/null 2>&1

# 2) Generate a self-signed leaf for testing --insecure / curl fallback
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$OUT/tls/self.key" -out "$OUT/tls/self.pem" -days 10 \
  -subj "/CN=localhost" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" >/dev/null 2>&1

cleanup() {
  for p in ${SRV_CA_PID:-} ${SRV_SELF_PID:-}; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
}
trap cleanup EXIT

python3 "$ROOT/tests/https_echo_server.py" 18551 "$OUT/tls/cert.pem" "$OUT/tls/key.pem" > "$OUT/server-ca.log" 2>&1 &
SRV_CA_PID=$!
python3 "$ROOT/tests/https_echo_server.py" 18552 "$OUT/tls/self.pem" "$OUT/tls/self.key" > "$OUT/server-self.log" 2>&1 &
SRV_SELF_PID=$!
for _ in $(seq 1 50); do
  curl -sS --cacert "$OUT/tls/ca.pem" https://127.0.0.1:18551/ >/dev/null 2>&1 && break
  sleep 0.1
done
sleep 0.2

cat > "$OUT/manifest-ca.json" <<EOF
{
  "name": "https-native-integration",
  "base_url": "https://localhost:18551",
  "tls_ca_pem_path": "$OUT/tls/ca.pem",
  "tenants": [],
  "bola_cases": [
    {"id": "https-public-ca", "name": "HTTPS SNI verified public endpoint", "method": "GET", "path": "/api/public?x=1", "public": true}
  ]
}
EOF

cat > "$OUT/manifest-self.json" <<EOF
{
  "name": "https-insecure-integration",
  "base_url": "https://127.0.0.1:18552",
  "tenants": [],
  "bola_cases": [
    {"id": "https-public-self", "name": "HTTPS self-signed endpoint via --insecure", "method": "GET", "path": "/api/public/self", "public": true}
  ]
}
EOF

echo "== HTTPS native TLS (CA-verified, SNI=localhost) =="
"$BIN" audit "$OUT/manifest-ca.json" --out-json "$OUT/ca-report.json" | tee "$OUT/ca.out"
grep -q "\[passed\] https-public-ca" "$OUT/ca.out"
python3 - "$OUT/ca-report.json" <<'PY'
import json, sys
rep = json.load(open(sys.argv[1]))
cov = rep["coverage"]
assert cov == {"total_cases": 1, "tested": 1, "passed": 1, "vulnerable": 0, "skipped": 0}, cov
PY

echo "== HTTPS self-signed via --insecure (curl -k fallback) =="
"$BIN" audit "$OUT/manifest-self.json" --insecure --out-json "$OUT/self-report.json" | tee "$OUT/self.out"
grep -q "\[passed\] https-public-self" "$OUT/self.out"
python3 - "$OUT/self-report.json" <<'PY'
import json, sys
rep = json.load(open(sys.argv[1]))
cov = rep["coverage"]
assert cov == {"total_cases": 1, "tested": 1, "passed": 1, "vulnerable": 0, "skipped": 0}, cov
PY

echo "== HTTPS without trusted CA must fail closed (no silent bypass) =="
python3 - "$OUT/manifest-self.json" "$OUT/manifest-self-strict.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
m["name"] = "https-strict-integration"
open(sys.argv[2], "w").write(json.dumps(m))
PY
"$BIN" audit "$OUT/manifest-self-strict.json" --out-json "$OUT/strict-report.json" | tee "$OUT/strict.out"
grep -q "skipped_transport_error" "$OUT/strict.out"

echo "== MCP JSON-RPC error paths =="
cat > "$OUT/mcp-input.jsonl" <<'EOF'
not-json-at-all
{"jsonrpc":"2.0","id":2,"method":"unknown/method","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"tenantseal_audit","arguments":{"manifest_path":"/nonexistent/manifest.json"}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"tenantseal_audit","arguments":{"manifest_path":"","redact":true}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
EOF
"$BIN" mcp < "$OUT/mcp-input.jsonl" > "$OUT/mcp.out"
python3 - "$OUT/mcp.out" <<'PY'
import json, sys
lines = [l.strip() for l in open(sys.argv[1]) if l.strip()]
assert len(lines) == 5, f"expected 5 responses, got {len(lines)}: {lines}"
resps = [json.loads(l) for l in lines]
assert resps[0]["error"]["code"] == -32700, resps[0]
assert resps[1]["error"]["code"] == -32601, resps[1]
assert resps[2]["error"]["code"] == -32601, resps[2]
assert resps[3]["error"]["code"] == -32602, resps[3]
assert resps[4]["error"]["code"] == -32602, resps[4]
for r in resps:
    assert r["jsonrpc"] == "2.0"
print("MCP JSON-RPC error paths verified (-32700 parse, -32601 method/tool, -32602 invalid params)")
PY

echo "== Redacted curl PoC escaping and HTTPS transport =="
python3 - "$ROOT" <<'PY'
import sys
print("Unit coverage lives in `blood test` (dot-path JSON oracles, redacted curl PoC escaping, HTTPS URL parsing).")
PY

echo "ALL PHASE 2 INTEGRATION TESTS PASSED"
