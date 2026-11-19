"""Evaluation: the three measures from the proposal.

  1. added per-call latency (mTLS handshake + policy evaluation)
  2. delay between an injected attack and revocation taking effect
  3. how often the detector flags normal traffic (false positives)

Run:  python -m zeromesh.bench            (full)
      python -m zeromesh.bench --quick    (about 20 s)
"""
from __future__ import annotations

import argparse
import json
import random
import statistics
import time
from pathlib import Path

from .attack import PLANS
from .clock import Clock, VirtualClock
from .mesh import Mesh
from .sim import Simulation
from .topology import FLOWS


def _pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(p / 100 * len(xs)))]


def _summ(xs):
    return {"mean": statistics.fmean(xs), "p50": _pct(xs, 50), "p95": _pct(xs, 95), "p99": _pct(xs, 99)}


# --------------------------------------------------------------------- 1
def bench_latency(n: int = 3000, seed: int = 0) -> dict:
    rng = random.Random(seed)
    from time import perf_counter
    calls = []
    for _ in range(n):
        f = rng.choices(FLOWS, weights=[x[4] for x in FLOWS])[0]
        calls.append((f[0], f[1], f[2], f[3].replace("{id}", str(rng.randint(1, 500)))))
    out = {}
    for label, kw in (("baseline (no ZeroMesh)", dict(zeromesh=False)),
                      ("ZeroMesh, handshake on every call", dict(zeromesh=True, session_reuse=False)),
                      ("ZeroMesh, mTLS session reuse", dict(zeromesh=True, session_reuse=True))):
        m = Mesh(clock=Clock(), svid_ttl=3600, detection=False, **kw)
        for c in calls[:200]:                      # warm-up
            m.call(*c)
        lat, hs, pol = [], [], []
        for c in calls:
            t0 = perf_counter()
            ev = m.call(*c)
            lat.append((perf_counter() - t0) * 1e6)
            hs.append(ev.handshake_us); pol.append(ev.policy_us)
        out[label] = {"total_us": _summ(lat), "handshake_us_mean": statistics.fmean(hs),
                      "policy_us_mean": statistics.fmean(pol)}
    base = out["baseline (no ZeroMesh)"]["total_us"]["mean"]
    for k, v in out.items():
        v["added_mean_us"] = v["total_us"]["mean"] - base
    m = Mesh(clock=Clock(), svid_ttl=3600)
    t0 = perf_counter()
    for _ in range(100):
        m.ca.fetch_svid(m.pods["frontend-0"].workload)
    out["svid_issue_ms"] = (perf_counter() - t0) / 100 * 1e3
    out["n_calls"] = n
    return out


# --------------------------------------------------------------------- 2
MODES = {
    "baseline (perimeter only)": dict(zeromesh=False, detection=False),
    "mTLS + policy, no revocation": dict(zeromesh=True, detection=False),
    "ZeroMesh (identity revocation)": dict(zeromesh=True, detection=True, scope="identity"),
    "ZeroMesh (serial revocation)": dict(zeromesh=True, detection=True, scope="serial"),
}


def bench_attacks(seeds: int = 8, learn: float = 120.0) -> dict:
    results = {}
    for pkey, pfn in PLANS.items():
        plan0 = pfn()
        results[pkey] = {"title": plan0.title, "description": plan0.description, "modes": {}}
        for mlabel, kw in MODES.items():
            rows = []
            for s in range(seeds):
                mesh = Mesh(clock=VirtualClock(), svid_ttl=600, learn_seconds=learn, **kw)
                plan = pfn(seed=s) if "seed" in pfn.__code__.co_varnames else pfn()
                r = Simulation(mesh, seed=s).run(learn + 20 + plan.duration + 40, plan, attack_at=learn + 20)
                rows.append(r)
            det = [r for r in rows if r["first_alert_t"] is not None]
            blk = [r for r in rows if r["first_block_t"] is not None]
            tcalls = statistics.fmean(r["attack_calls"] for r in rows)
            results[pkey]["modes"][mlabel] = {
                "detected_pct": 100 * len(det) / len(rows),
                "time_to_detect_s": statistics.fmean(r["first_alert_t"] - r["attack_first_t"] for r in det) if det else None,
                "time_to_block_s": statistics.fmean(r["first_block_t"] - r["attack_first_t"] for r in blk) if blk else None,
                "attack_calls": tcalls,
                "attack_succeeded": statistics.fmean(r["attack_200"] for r in rows),
                "attack_blocked_pct": 100 * statistics.fmean(
                    (r["attack_401"] + r["attack_policy_denied"] + r["attack_revoked"]) / max(r["attack_calls"], 1) for r in rows),
                "legit_blocked_pct_after_attack": 100 * statistics.fmean(
                    r["legit_blocked_after_attack"] / max(r["legit_after_attack"], 1) for r in rows),
            }
    return results


# --------------------------------------------------------------------- 3
def bench_false_positives(hours: float = 1.0, seeds: int = 2, learn: float = 120.0) -> dict:
    out = {}
    for profile in ("steady", "noisy"):
        alerts, calls, wall = 0, 0, 0.0
        flagged = {"new_endpoint": 0, "denial": 0, "volume_spike": 0}
        for s in range(seeds):
            mesh = Mesh(clock=VirtualClock(), svid_ttl=600, learn_seconds=learn, detection=True)
            mesh.act_on_alerts = False                 # record only, so one FP doesn't end the run
            t = time.time()
            r = Simulation(mesh, seed=100 + s, profile=profile).run(learn + hours * 3600)
            wall += time.time() - t
            alerts += r["alerts_total"]; calls += r["legit_calls"]
            for a in mesh.alerts:
                for sg in a.signals:
                    flagged[sg["kind"]] += 1
            for st in mesh.detector.state.values():
                pass
        hrs = hours * seeds
        out[profile] = {"simulated_hours": hrs, "legit_calls": calls, "false_alerts": alerts,
                        "false_alerts_per_hour": alerts / hrs,
                        "false_alert_rate_per_100k_calls": 1e5 * alerts / max(calls, 1),
                        "signals_in_alerts": flagged, "wall_s": round(wall, 1)}
    return out


def bench_tradeoff(quick: bool = False) -> list:
    """Threshold sweep: the precision / speed trade-off the proposal calls an open question."""
    rows = []
    hours, seeds = (0.5, 2) if quick else (1.0, 3)
    for thr in (3, 5, 7, 9, 12):
        cfg = {"threshold": float(thr)}
        fp = 0
        for s in range(seeds):
            mesh = Mesh(clock=VirtualClock(), svid_ttl=600, learn_seconds=120, detector_cfg=cfg)
            mesh.act_on_alerts = False
            fp += Simulation(mesh, seed=200 + s, profile="noisy").run(120 + hours * 3600)["alerts_total"]
        row = {"threshold": thr, "false_alerts_per_hour": fp / (hours * seeds)}
        for pk in ("replay_scan", "slow_scan"):
            ttd = []
            for s in range(seeds * 3):
                mesh = Mesh(clock=VirtualClock(), svid_ttl=600, learn_seconds=120, detector_cfg=cfg)
                plan = PLANS[pk](seed=s)
                r = Simulation(mesh, seed=s).run(120 + 20 + plan.duration + 40, plan, attack_at=140)
                ttd.append(None if r["first_alert_t"] is None else r["first_alert_t"] - r["attack_first_t"])
            ok = [x for x in ttd if x is not None]
            row[pk] = {"detected_pct": 100 * len(ok) / len(ttd), "time_to_detect_s": statistics.fmean(ok) if ok else None}
        rows.append(row)
    return rows


def run_all(quick: bool = False) -> dict:
    t0 = time.time()
    res = {"latency": bench_latency(1500 if quick else 4000),
           "attacks": bench_attacks(4 if quick else 10),
           "false_positives": bench_false_positives(0.5 if quick else 2.0, 2 if quick else 3),
           "tradeoff": bench_tradeoff(quick)}
    res["wall_s"] = round(time.time() - t0, 1)
    res["quick"] = quick
    return res


def to_markdown(res: dict) -> str:
    L = ["# ZeroMesh evaluation results", ""]
    lat = res["latency"]
    L += [f"## 1. Added per-call latency ({lat['n_calls']} calls, microseconds)", "",
          "| Configuration | mean | p50 | p95 | p99 | added (mean) |", "|---|---|---|---|---|---|"]
    for k, v in lat.items():
        if isinstance(v, dict):
            t = v["total_us"]
            L.append(f"| {k} | {t['mean']:.0f} | {t['p50']:.0f} | {t['p95']:.0f} | {t['p99']:.0f} | +{v['added_mean_us']:.0f} |")
    L += ["", f"Policy evaluation alone: ~{lat['ZeroMesh, mTLS session reuse']['policy_us_mean']:.0f} us/call. "
          f"Full handshake (chain verify + proof-of-possession): ~{lat['ZeroMesh, handshake on every call']['handshake_us_mean']:.0f} us. "
          f"SVID issuance: {lat['svid_issue_ms']:.2f} ms.", ""]
    L += ["## 2. Attack vs. revocation", ""]
    for pk, pv in res["attacks"].items():
        L += [f"### {pv['title']}", f"_{pv['description']}_", "",
              "| Mode | detected | time to detect (s) | time to block (s) | attacker calls ok / total | attacker blocked | legit traffic blocked after attack |",
              "|---|---|---|---|---|---|---|"]
        for mk, mv in pv["modes"].items():
            f = lambda x: "-" if x is None else f"{x:.2f}"
            L.append(f"| {mk} | {mv['detected_pct']:.0f}% | {f(mv['time_to_detect_s'])} | {f(mv['time_to_block_s'])} | "
                     f"{mv['attack_succeeded']:.1f} / {mv['attack_calls']:.0f} | {mv['attack_blocked_pct']:.0f}% | {mv['legit_blocked_pct_after_attack']:.0f}% |")
        L.append("")
    L += ["## 3. False positives on normal traffic", "",
          "| Profile | simulated hours | legit calls | false alerts | per hour | per 100k calls |", "|---|---|---|---|---|---|"]
    for k, v in res["false_positives"].items():
        L.append(f"| {k} | {v['simulated_hours']:.1f} | {v['legit_calls']} | {v['false_alerts']} | "
                 f"{v['false_alerts_per_hour']:.2f} | {v['false_alert_rate_per_100k_calls']:.2f} |")
    L += ["", "`noisy` adds 4x flash-crowd bursts, ~4 config glitches/h (denied call to an unused endpoint, 30% retried) and ~2 new-feature first-uses/h.", ""]
    L += ["## 4. Threshold trade-off (noisy traffic)", "",
          "| score threshold | false alerts / h | fast scan: detected / time (s) | slow scan: detected / time (s) |", "|---|---|---|---|"]
    f = lambda d: f"{d['detected_pct']:.0f}% / " + ("-" if d["time_to_detect_s"] is None else f"{d['time_to_detect_s']:.1f}")
    for r in res.get("tradeoff", []):
        L.append(f"| {r['threshold']} | {r['false_alerts_per_hour']:.2f} | {f(r['replay_scan'])} | {f(r['slow_scan'])} |")
    L.append("")
    return "\n".join(L)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--out", default="results")
    a = ap.parse_args()
    res = run_all(a.quick)
    out = Path(a.out); out.mkdir(exist_ok=True)
    (out / "bench.json").write_text(json.dumps(res, indent=2))
    md = to_markdown(res)
    (out / "bench.md").write_text(md)
    print(md)
