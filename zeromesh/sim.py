"""Discrete-event simulator on a virtual clock: legitimate Poisson traffic,
optional noise (bursts, config glitches), optional attack plan. Deterministic
for a given seed and fast enough to simulate hours of traffic in seconds.
"""
from __future__ import annotations

import heapq
import random

from .attack import ATTACKER, VICTIM, AttackPlan, execute, prepare
from .topology import FLOWS


class Simulation:
    def __init__(self, mesh, seed: int = 0, profile: str = "steady", flows=FLOWS):
        self.mesh, self.rng, self.profile, self.flows = mesh, random.Random(seed), profile, flows
        self.heap, self._seq = [], 0

    def _push(self, t, kind, payload=None):
        self._seq += 1
        heapq.heappush(self.heap, (t, self._seq, kind, payload))

    def _template(self, path: str) -> str:
        return path.replace("{id}", str(self.rng.randint(1, 500)))

    def _noise(self, t_from: float, t_to: float):
        """Pre-schedule operational noise that is NOT an attack."""
        rng = self.rng
        t = t_from
        while True:                                    # flash-crowd bursts: 4x load for 3 s
            t += rng.expovariate(1 / 300)
            if t >= t_to: break
            for f in self.flows:
                n = round(f[4] * 3.0 * 3)
                for _ in range(n):
                    self._push(t + rng.uniform(0, 3), "call", (f[0], f[1], f[2], self._template(f[3])))
        t = t_from
        while True:                                    # config glitch: denied call to a never-used endpoint, sometimes retried
            t += rng.expovariate(4 / 3600)
            if t >= t_to: break
            c = (VICTIM, "payments", "POST", "/charge")
            self._push(t, "call", c)
            if rng.random() < 0.3:
                self._push(t + 2.0, "call", c)
        t = t_from
        while True:                                    # new feature: first use of an allowed endpoint
            t += rng.expovariate(2 / 3600)
            if t >= t_to: break
            self._push(t, "call", (VICTIM, "orders", "GET", self._template("/orders/{id}/status")))

    def run(self, duration: float, plan: AttackPlan | None = None, attack_at: float | None = None) -> dict:
        mesh = self.mesh
        clock = mesh.clock
        t0 = clock.now()
        end = t0 + duration
        mesh.detector.start()
        learn_end = t0 + mesh.detector.learn_seconds
        attack_at = (mesh.detector.learn_seconds + 20.0) if attack_at is None else attack_at

        for f in self.flows:
            self._push(t0 + self.rng.expovariate(f[4]), "flow", f)
        for k in range(int(duration)):
            self._push(t0 + k + 0.5, "tick")
        if self.profile == "noisy":
            self._noise(learn_end + 1, end)
        if plan:
            self._push(t0 + attack_at, "prepare")
            for st in plan.steps:
                self._push(t0 + attack_at + 0.5 + st.t, "attack", st)

        m = {"attack_calls": 0, "attack_200": 0, "attack_401": 0, "attack_policy_denied": 0,
             "attack_revoked": 0, "attack_first_t": None, "first_block_t": None,
             "legit_calls": 0, "legit_blocked": 0, "legit_blocked_after_attack": 0, "legit_after_attack": 0}

        def hook(ev):
            if ev.kind != "call":
                return
            if ev.tag == "attack":
                m["attack_calls"] += 1
                if m["attack_first_t"] is None:
                    m["attack_first_t"] = ev.ts
                if ev.status == 200: m["attack_200"] += 1
                elif ev.status == 401: m["attack_401"] += 1
                elif ev.reason in ("identity-revoked", "serial-revoked"):
                    m["attack_revoked"] += 1
                    if m["first_block_t"] is None:
                        m["first_block_t"] = ev.ts
                elif ev.status == 403: m["attack_policy_denied"] += 1
            else:
                m["legit_calls"] += 1
                blocked = ev.status in (401, 403)
                m["legit_blocked"] += blocked
                if m["attack_first_t"] is not None:
                    m["legit_after_attack"] += 1
                    m["legit_blocked_after_attack"] += blocked
        mesh.hooks.append(hook)
        loot = None
        try:
            while self.heap and self.heap[0][0] <= end:
                t, _, kind, payload = heapq.heappop(self.heap)
                clock.set(t)
                if kind == "flow":
                    src, tg, method, tmpl, rate = payload
                    mesh.call(src, tg, method, self._template(tmpl))
                    self._push(t + self.rng.expovariate(rate), "flow", payload)
                elif kind == "call":
                    src, tg, method, path = payload
                    mesh.call(src, tg, method, path)
                elif kind == "tick":
                    mesh.tick()
                elif kind == "prepare":
                    loot = prepare(mesh, plan)
                elif kind == "attack":
                    execute(mesh, payload, loot)
            clock.set(end)
        finally:
            mesh.hooks.remove(hook)

        victim_id = mesh.pods[VICTIM].svid.spiffe_id if mesh.pods[VICTIM].svid else None
        alerts_after = [a for a in mesh.alerts if m["attack_first_t"] is not None and a.ts >= m["attack_first_t"]]
        m["first_alert_t"] = alerts_after[0].ts if alerts_after else None
        m["false_alerts"] = len([a for a in mesh.alerts if m["attack_first_t"] is None or a.ts < m["attack_first_t"]
                                 or a.identity != victim_id])
        m["alerts_total"] = len(mesh.alerts)
        m["duration"] = duration
        return m
