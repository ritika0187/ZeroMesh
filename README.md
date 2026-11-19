# ZeroMesh

**Dynamic Zero-Trust Policy Enforcement and Cryptographic Identity Federation in Distributed Microservice Architectures** — minor project, IGDTUW (BAI-403 group 56).

This repo is a local, runnable prototype of the control plane described in the proposal, plus a web dashboard to watch it work, an attack-simulation harness and an evaluation script. It runs on a laptop with Python only (no cluster needed).

## What is implemented

| Proposal element | Where | Notes |
|---|---|---|
| SPIFFE/SPIRE-style workload identity | `zeromesh/ca.py` | Real ECDSA P-256 X.509 certificates, SPIFFE ID in the URI SAN, 30 s TTL, node + workload attestation against registration entries, renewal at 50 % of lifetime |
| mutual TLS instead of shared secrets | `Sidecar.handshake` in `zeromesh/mesh.py` | Chain verification, validity check and a signed random challenge (proof of possession). Session reuse is modelled like a persistent TLS connection |
| Policy sidecar, Rego rules | `policies/zeromesh.rego`, `policies/rules.json`, `zeromesh/policy.py` | Decision depends on caller identity, target endpoint, method, path and runtime attributes. Default deny. The Python engine and the Rego are tested to agree on 3000 random inputs |
| Revocable trust (the "harder part") | `detector.py`, `controller.py` | Per-identity baseline; signals: repeated denials, never-seen endpoints, volume spike. Alert → refuse next SVID renewal + push deny rule to all sidecars |
| Attack simulation | `attack.py`, `sim.py` | Stolen-SVID replay from another pod, lateral scanning, slow scan, unauthenticated scan, and a mimic attack |
| Evaluation on three measures | `bench.py`, `results/bench.md` | Added latency, attack-to-revocation delay, false-positive rate (plus a threshold sweep) |
| Four sample services | `topology.py` | frontend, orders, inventory, payments (+ attacker pod `evil-0`) |

Kubernetes/k3s pieces (ClusterSPIFFEID, Envoy→OPA adapter, steps) are in `deploy/` and are **untested on a live cluster**.

## Run it

```bash
pip install -r requirements.txt
python -m zeromesh.webapp          # dashboard at http://127.0.0.1:5050
python -m pytest -q tests          # 20 tests (Rego-equivalence test needs the `opa` binary; skipped otherwise)
python -m zeromesh.bench           # full evaluation (~30 s) -> results/bench.md, results/bench.json
python -m zeromesh.bench --quick   # ~10 s
opa test policies/                 # Rego unit tests
```

### Demo script for the viva
1. Open the dashboard; wait ~25 s until "baseline frozen" (the detector learns normal behaviour).
2. Switch **Enforcement → Perimeter only**, click **Stolen SVID replay + scan**: every probe that hits a real admin endpoint returns 200. This is the problem the proposal describes.
3. Switch back to **ZeroMesh**, turn **Detector off**, repeat: the stolen certificate passes mTLS (it is genuine) but least-privilege policy blocks all but the victim's own endpoints, and the attacker can keep trying until the certificate expires.
4. Turn **Detector on**, repeat: within about a second the identity is quarantined, the sidecars get a deny rule, renewal is refused, and the scan is cut off. Open *Identities & detector* to see the signals and the **Reinstate** button.
5. Switch scope to **single certificate + rotate** and repeat: the attacker's copy dies while the legitimate frontend keeps running on a freshly issued SVID (no collateral outage).
6. **Mimic victim** shows the honest limitation: behaviour identical to the victim is not detectable by these signals.

## Results (from `results/bench.md`, one process, virtual clock, 10 seeds per attack)

* **Latency.** mTLS handshake (chain verify + proof of possession) ≈ 250 µs; policy evaluation ≈ 6 µs; with session reuse the mean added cost is ≈ 8 µs per call. These are compute costs inside one process and **exclude network and Envoy overhead** - re-measure on k3s for the report.
* **Revocation delay.** Fast replay+scan: first alert 0.67 s and first blocked call 0.73 s after the attack's first request (about the 3rd probe). Slow scan (1 probe / 4 s): 6 s to alert, 10 s to block.
* **Blast radius without revocation.** Stolen-SVID attacker is already confined to the victim's allowed endpoints (2 of 42 calls succeed vs. 6 of 42 with perimeter-only), but can keep going until the SVID expires.
* **Collateral damage.** Quarantining the whole identity (as proposed) blocks ~50 % of legitimate calls until an operator reinstates it; serial-scoped revocation blocks ~0 %.
* **False positives.** 0 alerts in 6 simulated hours of steady traffic; 0.33 / hour under noisy traffic (flash crowds, config glitches). The threshold sweep (`bench.md` §4) shows the trade-off: threshold 3 → 37 false alerts/h; 5 → ~1; ≥ 9 → 0 but threshold 12 misses most slow scans.
* **Not detected:** a mimic attacker using only endpoints/rates the victim already uses (by design - a limitation to discuss).

## Design notes and honest limitations
* Signals are weighted (denial 1, new endpoint 2, volume spike 3; alert at score ≥ 5 in 10 s). Volume alone never revokes, so flash crowds don't cause outages.
* The attacker's identity theft is a one-time event; an attacker with a persistent foothold in the victim pod could re-steal rotated SVIDs (the detector would fire again after its cooldown).
* Attacks during the learning window would poison the baseline.
* Deny rules propagate instantly in the simulation; real propagation delay must be measured on a cluster.
* The mesh is a simulation of Envoy/OPA/SPIRE behaviour in one Python process; the cryptography and Rego are real, the network is not.
