"""Behavioural detector: learns a per-identity baseline from sidecar request
metadata, then scores divergence. Three signals, as in the proposal:

  * repeated policy denials                    (+w_denial each)
  * calls to endpoints never used before       (+w_new once per endpoint/window)
  * sudden jump in request volume              (+w_spike, once per window)

An alert fires when the weighted score inside a sliding window reaches
`threshold`. Everything is configurable so the precision question the
proposal calls "open" can be explored experimentally (see bench.py).
"""
from __future__ import annotations

import statistics
from collections import deque
from dataclasses import dataclass, field
from typing import Optional

from .clock import Clock
from .topology import normalise_path


@dataclass
class Alert:
    ts: float
    identity: str
    serial: Optional[int]
    score: float
    signals: list


@dataclass
class _State:
    endpoints: set = field(default_factory=set)
    buckets: dict = field(default_factory=dict)       # learning: second -> calls
    mean: float = 0.0
    std: float = 0.0
    signals: deque = field(default_factory=deque)     # (ts, weight, kind, detail)
    new_keys: dict = field(default_factory=dict)      # key -> ts
    cur_bucket: int = -1
    cur_count: int = 0
    spiked_bucket: int = -1
    last_alert: float = -1e18
    calls_seen: int = 0


class BehaviourDetector:
    def __init__(self, clock: Clock, learn_seconds: float = 30.0, window: float = 10.0,
                 threshold: float = 5.0, w_denial: float = 1.0, w_new: float = 2.0,
                 w_spike: float = 3.0, spike_k: float = 4.0, spike_mult: float = 3.0,
                 spike_floor: float = 10.0, cooldown: float = 30.0):
        self.clock = clock
        self.learn_seconds = learn_seconds
        self.window, self.threshold = window, threshold
        self.w_denial, self.w_new, self.w_spike = w_denial, w_new, w_spike
        self.spike_k, self.spike_mult, self.spike_floor = spike_k, spike_mult, spike_floor
        self.cooldown = cooldown
        self.state: dict[str, _State] = {}
        self.frozen = False
        self.t_start: Optional[float] = None
        self.alerts: list[Alert] = []

    # --- lifecycle ------------------------------------------------------
    def start(self) -> None:
        """Begin the learning phase (baseline is frozen after learn_seconds)."""
        self.t_start = self.clock.now()
        self.frozen = False

    def freeze(self) -> None:
        """Freeze baselines now: compute per-second rate mean/std."""
        t_end = int(self.clock.now())
        t0 = int(self.t_start if self.t_start is not None else t_end)
        for st in self.state.values():
            n = max(t_end - t0, 1)
            counts = [st.buckets.get(s, 0) for s in range(t0, t_end)] or [0]
            st.mean = sum(counts) / n
            st.std = statistics.pstdev(counts) if len(counts) > 1 else 0.0
            st.buckets = {}
        self.frozen = True

    def learning_progress(self) -> float:
        if self.frozen or self.t_start is None:
            return 1.0
        return min(1.0, (self.clock.now() - self.t_start) / max(self.learn_seconds, 1e-9))

    def reset_identity(self, identity: str) -> None:
        st = self.state.get(identity)
        if st:
            st.signals.clear(); st.new_keys.clear(); st.last_alert = -1e18

    def _st(self, identity: str) -> _State:
        st = self.state.get(identity)
        if st is None:
            st = self.state[identity] = _State()
        return st

    # --- main entry -----------------------------------------------------
    def observe(self, ev) -> Optional[Alert]:
        ident = ev.caller_id
        if not ident:
            return None
        st = self._st(ident)
        now = ev.ts
        key = (ev.target, ev.method, normalise_path(ev.path))

        if not self.frozen:
            if self.t_start is None:
                self.t_start = now
            if now - self.t_start >= self.learn_seconds:
                self.freeze()
            else:
                st.calls_seen += 1
                st.buckets[int(now)] = st.buckets.get(int(now), 0) + 1
                if ev.status < 400:
                    st.endpoints.add(key)
                return None

        if ev.reason in ("identity-revoked", "serial-revoked"):
            return None  # already handled by the controller

        st.calls_seen += 1
        # expire old signals
        sg = st.signals
        while sg and now - sg[0][0] > self.window:
            sg.popleft()
        for k in [k for k, t in st.new_keys.items() if now - t > self.window]:
            del st.new_keys[k]

        label = f"{ev.method} {ev.target}{ev.path}"
        if key not in st.endpoints and key not in st.new_keys:
            st.new_keys[key] = now
            sg.append((now, self.w_new, "new_endpoint", label))
        if ev.status == 403:
            sg.append((now, self.w_denial, "denial", label))

        b = int(now)
        if b != st.cur_bucket:
            st.cur_bucket, st.cur_count = b, 0
        st.cur_count += 1
        thr = max(st.mean + self.spike_k * st.std, self.spike_mult * st.mean, self.spike_floor)
        # volume is a corroborating signal: at most one spike signal per window, so a
        # flash crowd alone (w_spike < threshold) never triggers a revocation
        if st.cur_count > thr and st.spiked_bucket != b and not any(x[2] == "volume_spike" for x in sg):
            st.spiked_bucket = b
            sg.append((now, self.w_spike, "volume_spike", f"{st.cur_count} calls/s (baseline {st.mean:.1f}/s)"))

        score = sum(s[1] for s in sg)
        if score >= self.threshold and now - st.last_alert >= self.cooldown:
            st.last_alert = now
            alert = Alert(now, ident, ev.serial, score,
                          [{"kind": s[2], "detail": s[3], "w": s[1]} for s in sg])
            sg.clear(); st.new_keys.clear()
            self.alerts.append(alert)
            return alert
        return None

    def snapshot(self) -> dict:
        now = self.clock.now()
        out = {}
        for ident, st in self.state.items():
            live = [s for s in st.signals if now - s[0] <= self.window]
            out[ident] = {
                "score": round(sum(s[1] for s in live), 1),
                "signals": [{"kind": s[2], "detail": s[3]} for s in live][-6:],
                "baseline_endpoints": len(st.endpoints),
                "baseline_rate": round(st.mean, 2),
                "calls_seen": st.calls_seen,
            }
        return out
