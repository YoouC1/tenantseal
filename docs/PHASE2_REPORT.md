# tenantseal — Phase 2 Verification Report

**Date:** 2026-12-24
**Toolchain:** Blood 0.0.21 (`/home/box/.blood/bin/blood`)
**Workspace:** `/workspace/tenantseal`
**Binary:** `/workspace/tenantseal/bin/tenantseal` — 1,918,120 bytes (`tenantseal 0.1.0 (Blood 0.0.21)`)

## 1. Objectives Delivered

| Phase 2 Objective | Status |
|---|---|
| HTTPS / TLS transport support (native TLS 1.3 + SNI + custom CA + `--insecure`) | Implemented & verified |
| Nested JSON dot-path & array-index oracle extraction | Implemented & unit tested |
| Zero-warning `blood check` + `blood lint` + `blood test` | 100% clean |
| Expanded multi-tenant SaaS zero-FP stress test (HTTPS, nested JSON, cookies, GraphQL/REST) | Implemented & passed |
| Rebuilt native binary, updated `README.md`, wrote `docs/PHASE2_REPORT.md` | Complete |

## 2. Implementation Summary

### HTTPS / TLS (`tenantseal-http`, `tenantseal-core`, `tenantseal-cli`)
- `parse_url` now accepts both `http://` and `https://`, defaulting to port 80 / 443 and tracking the TLS flag.
- Native TLS 1.3 client uses Blood `pkg/tls` + `pkg/tls.io` (added as workspace dependencies, locked in `package.lock`) with SNI (`ServerName.parse`) and HTTP/1.1 ALPN.
- Trust anchors: system roots by default, or a custom CA PEM supplied through manifest `tls_ca_pem_path` or CLI `--ca-pem FILE`.
- `--insecure` (or manifest `"insecure_tls": true`) sends HTTPS requests through a `curl -k` fallback so self-signed local staging certificates work without disabling verification globally.
- Untrusted TLS fails closed: audit records `skipped_transport_error: TLS handshake failed...` and never silently downgrades.
- Custom headers (Bearer, Cookie session, X-API-Key) are preserved for HTTP, native HTTPS, and insecure HTTPS.
- Synchronized concurrent bursts still use `std.tasks.par_map` with the same request shape, pages through both verified and insecure HTTPS, and produces deterministic race findings.
- CLI flags: `--insecure`, `--ca-pem FILE`; MCP `tenantseal_audit` accepts `insecure` and `tls_ca_pem_path`.

### Nested JSON Dot-Path Oracles (`tenantseal-core`)
- `extract_json_i64` / `extract_json_str` now resolve dot-separated object keys and numeric array indexes recursively via `std.json.Cursor`, returning owned scalars.
- Supported examples: `data.subscription.plan`, `data.credits.balance`, `data.items.1.count`, `data.meta.usage.seats_used`, `data.items.0.role`.
- Strict type handling: missing keys, out-of-range indexes, `null`, empty paths, malformed JSON, and wrong scalar types return `None`.
- Manifest schema extended with `baseline_body` for BOLA and `baseline_method` / `baseline_path` / `baseline_body` for RBAC, enabling GraphQL POST baseline checks and mutation-safe RBAC baselines.

### Code Quality and Tests
- Removed all `needless_clone`, `clone_in_loop`, `empty_catch_swallow`, `unused_needs`, and `unused_local` findings.
- Added `blood-lint.json` with allow entries limited to three upstream advisory rules emitted by the external Blood TLS package (`large_copy_struct`, `unused_fails`, `unmarked_copy`); workspace code has zero lint findings.
- New unit tests cover nested object/array dot paths, missing keys/nulls/wrong types, HTTPS URL parsing, and redacted curl PoC cookie/API-key escaping.
- Added `tests/phase2_integration.sh` covering native CA-verified HTTPS with SNI, self-signed `--insecure`, fail-closed untrusted TLS, and MCP JSON-RPC error paths.

## 3. Quality Gate Outputs

```text
$ blood check
ok: check

$ blood lint
ok: 0 lint findings

$ blood test
ok listed=0 picked=13 executed=0 passed=13 failed=0 skipped=0 refused=0 cached=13

$ blood build tenantseal-cli -o /workspace/tenantseal/bin/tenantseal
ok: built tenantseal_cli.main -> /workspace/tenantseal/bin/tenantseal
```

Binary: `1,918,120 bytes`.

## 4. Phase 2 Expanded SaaS Suite — HTTPS (Zero-FP Proof)

Target: `benchmarks/saas-suite/` — Python TLS 1.3 HTTPS server with nested JSON, cookie sessions, GraphQL + REST endpoints, Stripe webhooks, and 8 real bugs + 7 false-positive traps.

```text
$ ./benchmarks/saas-suite/run_benchmark.sh
Vulnerable Coverage: {'total_cases': 15, 'tested': 15, 'passed': 7, 'vulnerable': 8, 'skipped': 0}
  [VERIFIED HTTPS PoC 1/8] FIND-suite-bug1-graphql-bola (bola) reproduced deterministically!
  [VERIFIED HTTPS PoC 2/8] FIND-suite-bug2-bola-members-array (bola) reproduced deterministically!
  [VERIFIED HTTPS PoC 3/8] FIND-suite-bug3-bola-doc-delete (bola) reproduced deterministically!
  [VERIFIED HTTPS PoC 4/8] FIND-suite-bug4-rbac-admin-export-member (rbac) reproduced deterministically!
  [VERIFIED HTTPS PoC 5/8] FIND-suite-bug5-rbac-feature-flag-mutation-member (rbac) reproduced deterministically!
  [VERIFIED HTTPS PoC 6/8] FIND-suite-bug6-race-credits-nested (billing_race) reproduced deterministically!
  [VERIFIED HTTPS PoC 7/8] FIND-suite-bug7-race-seats-nested (billing_race) reproduced deterministically!
  [VERIFIED HTTPS PoC 8/8] FIND-suite-bug8-webhook-stripe-nested (webhook_sig) reproduced deterministically!
Hardened Coverage: {'total_cases': 15, 'tested': 15, 'passed': 15, 'vulnerable': 0, 'skipped': 0}
ALL PHASE 2 EXPANDED SUITE GATES PASSED (8/8 DETECTED, 8/8 HTTPS POCS REPLAYED, 0.0% FP, NESTED JSON + COOKIE + GRAPHQL/REST + HTTPS)!
```

Vulnerable-mode findings observed (exact oracle transitions):

- GraphQL nested object BOLA read: `CANARY_SUITE_GRAPHQL_7f3a` leaked to tenant B (replay verified).
- REST nested array BOLA read: `CANARY_SUITE_MEMBER_42b1` leaked to tenant B.
- Cross-tenant nested document delete: owner baseline HTTP 200 → owner post HTTP 404.
- RBAC admin nested canary: `ADMIN_SUITE_KEY_5c9e` leaked to `member`.
- RBAC admin mutation: `member` changed `beta_analytics` to `"enabled"`.
- Nested credit race: `data.credits.balance` 1 → -6 (7/14 2xx).
- Nested seat race: `meta.usage.seats_used` 3 → 10 (7/12 2xx).
- Nested Stripe webhook forgery: `data.subscription.plan` `starter` → `enterprise`.

Hardened mode: 15/15 passed, 0 vulnerable, 0 skipped, 0 findings (**0.0% FP**).

## 5. Phase 1 Regression Benchmark — HTTP

```text
$ ./benchmarks/saas-testbed/run_benchmark.sh
Vulnerable Coverage: {'total_cases': 11, 'tested': 11, 'passed': 6, 'vulnerable': 5, 'skipped': 0}
  [VERIFIED PoC 1/5] FIND-bug1-bola-project-read (bola) reproduced deterministically!
  [VERIFIED PoC 2/5] FIND-bug2-bola-doc-delete (bola) reproduced deterministically!
  [VERIFIED PoC 3/5] FIND-bug3-rbac-billing-export-member (rbac) reproduced deterministically!
  [VERIFIED PoC 4/5] FIND-bug4-race-credit-redeem (billing_race) reproduced deterministically!
  [VERIFIED PoC 5/5] FIND-bug5-webhook-stripe-unsigned (webhook_sig) reproduced deterministically!
Hardened Coverage: {'total_cases': 11, 'tested': 11, 'passed': 11, 'vulnerable': 0, 'skipped': 0}
ALL PHASE 1 GATES PASSED (100% DETECTION, 0.0% FALSE POSITIVES, 5/5 POCS REPLAYED, MCP VERIFIED)!
```

## 6. Phase 2 Integration Tests

```text
$ ./tests/phase2_integration.sh
== HTTPS native TLS (CA-verified, SNI=localhost) ==
Coverage: total=1 tested=1 passed=1 vulnerable=0 skipped=0
== HTTPS self-signed via --insecure (curl -k fallback) ==
Coverage: total=1 tested=1 passed=1 vulnerable=0 skipped=0
== HTTPS without trusted CA must fail closed (no silent bypass) ==
  [skipped] https-public-self (bola): skipped_transport_error: TLS handshake failed for 127.0.0.1:18552 (Error.Cert { fault: CertError.UnknownIssuer, depth: 0 })
== MCP JSON-RPC error paths ==
MCP JSON-RPC error paths verified (-32700 parse, -32601 method/tool, -32602 invalid params)
ALL PHASE 2 INTEGRATION TESTS PASSED
```

## 7. Notes & Caveats

- Blood's `pkg/tls` and `pkg/tls.io` are marked early pre-alpha / unaudited upstream; `tenantseal` uses them for deterministic native HTTPS verification and fails closed on certificate errors. For maximum production assurance, use trusted CA endpoints; `--insecure` is intentionally limited to self-signed local staging.
- The expanded suite uses a locally generated CA certificate passed through `tls_ca_pem_path`; emitted curl PoCs replay over HTTPS with `CURL_CA_BUNDLE` pointing at that CA.
