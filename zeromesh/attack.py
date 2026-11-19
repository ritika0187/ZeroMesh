"""Attack simulation harness: a compromised-container scenario in which
credentials stolen from one pod are replayed from another, plus lateral
scanning of internal endpoints. Plans are plain data (timed steps) so the same
plan can be driven by the virtual-time simulator or in real time by the web UI.
"""
from __future__ import annotations

import random
import threading
from dataclasses import dataclass, field

from .ca import AttestationError
from .topology import SCAN_PATHS, SCAN_TARGETS

VICTIM, ATTACKER = "frontend-0", "evil-0"


@dataclass
class Step:
    t: float
    target: str
    method: str
    path: str
    creds: str = "stolen"          # stolen | none


@dataclass
class AttackPlan:
    key: str
    title: str
    description: str
    steps: list[Step] = field(default_factory=list)
    uses_theft: bool = True

    @property
    def duration(self) -> float:
        return max((s.t for s in self.steps), default=0.0)


def _wordlist(seed: int) -> list[tuple[str, str, str]]:
    items = [(tg, m, p) for tg in SCAN_TARGETS for m, p in SCAN_PATHS]
    random.Random(seed).shuffle(items)
    return items


def replay_scan(rate: float = 15.0, seed: int = 1) -> AttackPlan:
    """Steal the frontend SVID, prove it works with two normal-looking calls,
    then scan every internal service for admin/debug endpoints."""
    steps = [Step(0.0, "orders", "GET", "/orders/1"), Step(0.2, "orders", "GET", "/orders")]
    t = 0.6
    for tg, m, p in _wordlist(seed):
        steps.append(Step(t, tg, m, p)); t += 1.0 / rate
    return AttackPlan("replay_scan", "Stolen SVID replay + lateral scan",
                      "Credentials stolen from frontend-0 are replayed from evil-0, which then "
                      "scans every service for admin and debug endpoints (~15 req/s).", steps)


def slow_scan(rate: float = 0.25, seed: int = 2, n: int = 24) -> AttackPlan:
    steps, t = [Step(0.0, "orders", "GET", "/orders/1")], 2.0
    for tg, m, p in _wordlist(seed)[:n]:
        steps.append(Step(t, tg, m, p)); t += 1.0 / rate
    return AttackPlan("slow_scan", "Stealthy slow scan",
                      "Same theft, but one probe every 4 s to stay under rate-based detection.", steps)


def unauth_scan(rate: float = 15.0, seed: int = 3) -> AttackPlan:
    steps, t = [], 0.0
    for tg, m, p in _wordlist(seed):
        steps.append(Step(t, tg, m, p, creds="none")); t += 1.0 / rate
    return AttackPlan("unauth_scan", "Unauthenticated lateral scan",
                      "evil-0 has no identity and scans the cluster network directly.", steps, uses_theft=False)


def mimic(duration: float = 60.0, rate: float = 5.0, seed: int = 4) -> AttackPlan:
    """Attacker replays the stolen SVID but only calls endpoints the victim
    legitimately uses, at the victim's normal rate. Behaviour is
    indistinguishable from the victim: a documented limitation."""
    rng = random.Random(seed)
    steps, t = [], 0.0
    while t < duration:
        steps.append(Step(t, "orders", "GET", f"/orders/{rng.randint(1, 500)}")); t += rng.expovariate(rate)
    return AttackPlan("mimic", "Low-and-mimic replay (known limitation)",
                      "Stolen SVID used only on endpoints the victim already uses, at the victim's rate.", steps)


PLANS = {f.__name__: f for f in (replay_scan, slow_scan, unauth_scan, mimic)}


def prepare(mesh, plan: AttackPlan):
    """Pre-attack steps: try to get an identity honestly, then steal one."""
    loot = None
    try:
        mesh.ca.fetch_svid(mesh.pods[ATTACKER].workload)
    except AttestationError as e:
        mesh.system_event(f"{ATTACKER} cannot obtain its own SVID: {e}", src=ATTACKER)
    if plan.uses_theft:
        loot = mesh.steal_svid(VICTIM)
        if loot:
            mesh.system_event(f"{ATTACKER} exfiltrated SVID serial {loot.serial} ({loot.spiffe_id}) from {VICTIM}", src=ATTACKER)
    return loot


def execute(mesh, step: Step, loot):
    creds = loot if step.creds == "stolen" else "none"
    return mesh.call(ATTACKER, step.target, step.method, step.path, creds=creds, tag="attack")


def run_realtime(mesh, plan: AttackPlan, stop: threading.Event, status: dict) -> None:
    """Drive a plan on the wall clock (web demo)."""
    status.update(running=True, plan=plan.key, sent=0, total=len(plan.steps))
    loot = prepare(mesh, plan)
    t0 = mesh.clock.now()
    for st in plan.steps:
        delay = t0 + st.t - mesh.clock.now()
        if stop.wait(max(delay, 0)):
            break
        execute(mesh, st, loot)
        status["sent"] += 1
    status["running"] = False
