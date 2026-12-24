# tenantseal

**Proof-by-Exploit deterministic multi-tenant Auth, RBAC & Billing security verifier — written in Blood 0.0.21.**

Zero LLM cost. Zero status-code guessing. Every confirmed finding is proven by deterministic canary leak or post-condition state oracle mutation, confirmed on automatic replay, and ships with a 1-command replayable `curl` PoC.

## Why `tenantseal`?

Most API scanners alert on HTTP status codes (flagging `200 OK` with empty `[]`, shared templates, or idempotent payment retries as vulnerabilities), causing engineering teams to rip them out of CI within days.

`tenantseal` enforces a strict **Proof-by-Exploit** contract:

1. **Cross-Tenant Isolation (BOLA / IDOR)**
   - Runs an owner baseline check first; if the owner cannot read their own canary, the case is marked `skipped_baseline_failed` (never a false positive).
   - **Reads:** emits a finding *only* if Tenant B's response contains Tenant A's exact private canary string (confirmed on replay). A `200 OK` returning `[]` or Tenant B's own data is **not** a finding.
   - **Writes / Deletes:** emits a finding *only* if a subsequent Tenant A state-check proves Tenant B mutated or deleted Tenant A's resource.
   - Supports REST and GraphQL-style POST bodies via `body` / `baseline_body` with `{id}` substitution.
2. **RBAC / Privilege Escalation**
   - Verifies Admin baseline first, then tests `member`, `viewer`, and `unauth` roles.
   - Emits a finding *only* if a low-privilege role extracts the admin-only canary or mutates admin oracle state.
3. **Billing, Quota & Stripe Webhook Invariants**
   - **Concurrent Double-Spend / Seat-Limit Race:** reads pre-condition from the billing oracle, fires N synchronized native parallel HTTP requests via Blood's `std.tasks.par_map` (`PoolTasks`), and checks post-condition invariants (`min_value`, `max_value`, `max_delta`). Idempotent `200 OK` retries that charge only once always report **0 findings**.
   - **Stripe Webhook Signature Enforcement:** sends unsigned and tampered-signature webhook payloads and emits a finding *only* if the billing oracle confirms the tenant's plan/entitlement actually upgraded.
4. **Nested JSON Dot-Path Oracles (Phase 2)**
   - Oracle fields accept full dot-path traversal with array indexes, for example:
     `data.subscription.plan`, `data.credits.balance`, `meta.usage.seats_used`, `items.0.role`.
   - Strict type checking: missing keys, out-of-range indexes, `null`, and wrong types return no value (never coerced).
5. **HTTPS / TLS Transport (Phase 2)**
   - Supports both `http://` and `https://` targets, including staging and Vercel Preview deployments.
   - Native TLS 1.3 client (Blood `pkg/tls` + `pkg/tls.io`) with SNI, system trust roots, or a custom CA PEM for private staging CAs.
   - Optional `--insecure` CLI flag (or manifest `"insecure_tls": true`) for self-signed local staging certificates (curl `-k` fallback).
   - Custom headers (Bearer, Cookie session, X-API-Key) work across both HTTP and HTTPS; synchronized race bursts still run through `std.tasks.par_map`.
   - TLS failure is fail-closed: an untrusted certificate produces a `skipped_transport_error`, never a silent downgrade.
   - Note: Blood's `pkg/tls` is early pre-alpha/unaudited upsteam; prefer standard HTTP/TLS endpoints with trusted certificates.

## Workspace Architecture

```
tenantseal/
├── workspace.blood           # Blood 0.0.21 pinned workspace
├── tenantseal-core/          # Pure (caps: []): manifest schema, nested JSON oracles, findings, curl PoC builder
├── tenantseal-http/          # Native HTTP/1.1 + HTTPS/TLS client & parallel burst runner (std.tasks.PoolTasks)
├── tenantseal-verify/        # Deterministic BOLA, RBAC, Billing Race & Webhook verification suites
├── tenantseal-report/        # Pure (caps: []): JSON, Markdown & supplemental Vanta/Drata compliance export
├── tenantseal-cli/           # Single native binary: audit | replay | report | init | mcp
├── bin/tenantseal            # Compiled native binary
├── tests/phase2_integration.sh # HTTPS native/insecure/fail-closed + MCP JSON-RPC error tests
├── benchmarks/saas-testbed/  # Phase 1 dual-mode HTTP reference SaaS + 6 FP traps (11 cases)
├── benchmarks/saas-suite/    # Phase 2 expanded HTTPS SaaS suite: nested JSON, cookies, GraphQL/REST (15 cases)
├── examples/saas-manifest.json
└── docs/PHASE2_REPORT.md     # Exact Phase 2 verification outputs
```

## Quick Start

```sh
# Build & test with Blood 0.0.21
blood check          # ok: check
blood lint           # ok: 0 lint findings
blood test           # 13/13 passed
blood build tenantseal-cli -o bin/tenantseal

# Generate a starter manifest
./bin/tenantseal init tenantseal.json

# Audit over HTTP or HTTPS
./bin/tenantseal audit tenantseal.json \
  --out-json report.json \
  --out-md report.md \
  --out-compliance compliance.json \
  --redact

# HTTPS with a private staging CA, or self-signed local staging
./bin/tenantseal audit https-manifest.json --ca-pem ./staging-ca.pem
./bin/tenantseal audit https-manifest.json --insecure

# Print replayable curl PoCs from a saved report
./bin/tenantseal replay report.json

# Run as a JSON-RPC 2.0 stdio MCP server for AI agents
./bin/tenantseal mcp
```

Manifest TLS options:

```json
{
  "base_url": "https://staging.example.com",
  "tls_ca_pem_path": "/path/to/staging-ca.pem",
  "insecure_tls": false
}
```

The MCP `tenantseal_audit` tool accepts `manifest_path`, `redact`, `insecure`, and `tls_ca_pem_path`; JSON-RPC errors return standard codes (`-32700` parse error, `-32601` method/tool not found, `-32602` invalid params).

## Benchmarks

Run the Phase 1 reference testbed (HTTP, 5 real bugs + 6 FP traps):

```sh
./benchmarks/saas-testbed/run_benchmark.sh
```

Run the Phase 2 expanded suite (HTTPS, nested JSON, cookie sessions, GraphQL + REST, 8 real bugs + 7 FP traps):

```sh
./benchmarks/saas-suite/run_benchmark.sh
```

| Benchmark | Mode | Total Cases | Tested | Real Bugs Caught | False Positives | PoC Replay |
|---|---|---:|---:|---:|---:|---|
| Phase 1 `saas-testbed` | `vulnerable` | 11 | 11 | **5 / 5 (100%)** | **0 / 6 (0.0%)** | **5 / 5 verified** |
| Phase 1 `saas-testbed` | `hardened` | 11 | 11 | 0 | **0 / 11 (0.0%)** | N/A (0 findings) |
| Phase 2 `saas-suite` (HTTPS) | `vulnerable` | 15 | 15 | **8 / 8 (100%)** | **0 / 7 (0.0%)** | **8 / 8 verified** |
| Phase 2 `saas-suite` (HTTPS) | `hardened` | 15 | 15 | 0 | **0 / 15 (0.0%)** | N/A (0 findings) |

The expanded suite covers GraphQL cross-tenant reads, REST nested-array leaks, cross-tenant deletes, admin canary and admin mutation RBAC escalation, nested-oracle credit and seat-limit races, nested Stripe webhook forgery, plus FP traps for public endpoints, shared templates, empty 200 arrays, 404 masking, idempotent retries, signed webhooks, and session-cookie rotation.

Automated Phase 2 integration tests (native CA-verified TLS, SNI, `--insecure` self-signed fallback, fail-closed untrusted TLS, MCP error paths):

```sh
./tests/phase2_integration.sh
```

## Supplemental Compliance Evidence

`--out-compliance` exports a Vanta/Drata-compatible JSON artifact honestly classified as **supplemental automated logic verification evidence** for SOC 2 CC6.1, CC6.3, CC7.1, and CC8.1. It does **not** replace an annual third-party manual penetration test.

## License

MIT
