# ZeroMesh evaluation results

## 1. Added per-call latency (4000 calls, microseconds)

| Configuration | mean | p50 | p95 | p99 | added (mean) |
|---|---|---|---|---|---|
| baseline (no ZeroMesh) | 2 | 2 | 3 | 4 | +0 |
| ZeroMesh, handshake on every call | 201 | 200 | 204 | 213 | +198 |
| ZeroMesh, mTLS session reuse | 7 | 6 | 7 | 8 | +4 |

Policy evaluation alone: ~3 us/call. Full handshake (chain verify + proof-of-possession): ~194 us. SVID issuance: 0.07 ms.

## 2. Attack vs. revocation

### Stolen SVID replay + lateral scan
_Credentials stolen from frontend-0 are replayed from evil-0, which then scans every service for admin and debug endpoints (~15 req/s)._

| Mode | detected | time to detect (s) | time to block (s) | attacker calls ok / total | attacker blocked | legit traffic blocked after attack |
|---|---|---|---|---|---|---|
| baseline (perimeter only) | 0% | - | - | 6.0 / 42 | 0% | 0% |
| mTLS + policy, no revocation | 0% | - | - | 2.0 / 42 | 95% | 0% |
| ZeroMesh (identity revocation) | 100% | 0.67 | 0.73 | 2.0 / 42 | 95% | 53% |
| ZeroMesh (serial revocation) | 100% | 0.67 | 0.73 | 2.0 / 42 | 95% | 0% |

### Stealthy slow scan
_Same theft, but one probe every 4 s to stay under rate-based detection._

| Mode | detected | time to detect (s) | time to block (s) | attacker calls ok / total | attacker blocked | legit traffic blocked after attack |
|---|---|---|---|---|---|---|
| baseline (perimeter only) | 0% | - | - | 3.0 / 25 | 0% | 0% |
| mTLS + policy, no revocation | 0% | - | - | 1.0 / 25 | 96% | 0% |
| ZeroMesh (identity revocation) | 100% | 6.00 | 10.00 | 1.0 / 25 | 96% | 52% |
| ZeroMesh (serial revocation) | 100% | 6.00 | 10.00 | 1.0 / 25 | 96% | 0% |

### Unauthenticated lateral scan
_evil-0 has no identity and scans the cluster network directly._

| Mode | detected | time to detect (s) | time to block (s) | attacker calls ok / total | attacker blocked | legit traffic blocked after attack |
|---|---|---|---|---|---|---|
| baseline (perimeter only) | 0% | - | - | 4.0 / 40 | 0% | 0% |
| mTLS + policy, no revocation | 0% | - | - | 0.0 / 40 | 100% | 0% |
| ZeroMesh (identity revocation) | 0% | - | - | 0.0 / 40 | 100% | 0% |
| ZeroMesh (serial revocation) | 0% | - | - | 0.0 / 40 | 100% | 0% |

### Low-and-mimic replay (known limitation)
_Stolen SVID used only on endpoints the victim already uses, at the victim's rate._

| Mode | detected | time to detect (s) | time to block (s) | attacker calls ok / total | attacker blocked | legit traffic blocked after attack |
|---|---|---|---|---|---|---|
| baseline (perimeter only) | 0% | - | - | 296.8 / 297 | 0% | 0% |
| mTLS + policy, no revocation | 0% | - | - | 296.8 / 297 | 0% | 0% |
| ZeroMesh (identity revocation) | 0% | - | - | 296.8 / 297 | 0% | 0% |
| ZeroMesh (serial revocation) | 0% | - | - | 296.8 / 297 | 0% | 0% |

## 3. False positives on normal traffic

| Profile | simulated hours | legit calls | false alerts | per hour | per 100k calls |
|---|---|---|---|---|---|
| steady | 6.0 | 202801 | 0 | 0.00 | 0.00 |
| noisy | 6.0 | 208696 | 2 | 0.33 | 0.96 |

`noisy` adds 4x flash-crowd bursts, ~4 config glitches/h (denied call to an unused endpoint, 30% retried) and ~2 new-feature first-uses/h.

## 4. Threshold trade-off (noisy traffic)

| score threshold | false alerts / h | fast scan: detected / time (s) | slow scan: detected / time (s) |
|---|---|---|---|
| 3 | 36.00 | 100% / 0.6 | 100% / 2.0 |
| 5 | 1.33 | 100% / 0.7 | 100% / 6.0 |
| 7 | 0.67 | 100% / 0.7 | 100% / 10.0 |
| 9 | 0.00 | 100% / 0.7 | 100% / 10.0 |
| 12 | 0.00 | 100% / 0.8 | 0% / - |
