"""The service mesh: pods, sidecars (mTLS verification + policy enforcement),
telemetry collection, detector and controller wired together.

A call between two services goes through the *callee's* sidecar:
  1. mTLS: verify the caller's X.509-SVID chain + validity, and proof of
     possession of the private key (signed random challenge). With
     session_reuse the handshake is amortised over a connection, like real TLS.
  2. Policy: deny-list pushed by the controller, then allow rules (caller
     SPIFFE ID, target endpoint, runtime attributes). Default deny.
  3. Request metadata is emitted to the collector (detector).
With zeromesh=False the same app runs with no mTLS and no policy (the
"perimeter only" baseline: anything inside the cluster is trusted).
"""
from __future__ import annotations

import copy
import os
import threading
from collections import deque
from dataclasses import asdict, dataclass
from time import perf_counter
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .ca import SVID, AttestationError, RenewalRefused, TrustDomainCA, Workload, spiffe_id_from_cert
from .clock import Clock
from .controller import Controller
from .detector import BehaviourDetector
from .policy import PolicyEngine, load_policy
from .topology import NAMESPACE, PODS, SERVICES, TRUST_DOMAIN, endpoint_exists, sid


@dataclass
class Event:
    ts: float
    src_pod: str
    caller_id: Optional[str]
    target: str
    method: str
    path: str
    status: int
    reason: str
    tag: str = "legit"             # ground-truth label, for metrics only
    serial: Optional[int] = None
    handshake_us: float = 0.0
    policy_us: float = 0.0
    total_us: float = 0.0
    resumed: bool = False
    kind: str = "call"             # call | system


@dataclass
class Pod:
    name: str
    workload: Workload
    svid: Optional[SVID] = None


class Sidecar:
    """Envoy + OPA stand-in sitting in front of one service."""

    def __init__(self, mesh: "Mesh", service: str, policy_doc: dict):
        self.mesh, self.service = mesh, service
        self.policy = PolicyEngine(policy_doc)
        self.sessions: dict[tuple, tuple] = {}   # (src_pod, serial) -> (spiffe_id, not_before, not_after)

    def handshake(self, src_pod: str, creds: Optional[SVID]):
        """-> (spiffe_id|None, serial|None, not_before, reason, resumed)"""
        if creds is None:
            return None, None, 0.0, "mtls:no-client-cert", False
        cert, now = creds.cert, self.mesh.clock.now()
        sess_key = (src_pod, cert.serial_number)
        if self.mesh.session_reuse:
            s = self.sessions.get(sess_key)
            if s and now < s[2]:
                return s[0], cert.serial_number, s[1], "ok", True
        ok, why = self.mesh.ca.verify_chain(cert, now)
        if not ok:
            return None, cert.serial_number, 0.0, f"mtls:{why}", False
        nonce = os.urandom(32)                                   # proof of possession
        sig = creds.key.sign(nonce, ec.ECDSA(hashes.SHA256()))
        try:
            cert.public_key().verify(sig, nonce, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return None, cert.serial_number, 0.0, "mtls:pop-failed", False
        spiffe_id = spiffe_id_from_cert(cert)
        nb, na = cert.not_valid_before_utc.timestamp(), cert.not_valid_after_utc.timestamp()
        if self.mesh.session_reuse:
            self.sessions[sess_key] = (spiffe_id, nb, na)
        return spiffe_id, cert.serial_number, nb, "ok", False


class Mesh:
    def __init__(self, clock: Optional[Clock] = None, zeromesh: bool = True, detection: bool = True,
                 scope: str = "identity", svid_ttl: float = 30.0, session_reuse: bool = True,
                 policy: Optional[dict] = None, learn_seconds: float = 30.0, detector_cfg: Optional[dict] = None):
        self.clock = clock or Clock()
        self.lock = threading.RLock()
        self.zeromesh, self.detection, self.session_reuse = zeromesh, detection, session_reuse
        self.policy_doc = copy.deepcopy(policy or load_policy())
        self.ca = TrustDomainCA(self.clock, TRUST_DOMAIN, svid_ttl)
        self.sidecars = {s: Sidecar(self, s, self.policy_doc) for s in SERVICES}
        self.pods: dict[str, Pod] = {}
        for name, (sa, node) in PODS.items():
            self.ca.add_node(node)
            self.pods[name] = Pod(name, Workload(name, node, NAMESPACE, sa))
        for sa in {sa for sa, _ in PODS.values() if sa != "default"}:
            self.ca.register(sid(sa), NAMESPACE, sa)
        self.detector = BehaviourDetector(self.clock, learn_seconds=learn_seconds, **(detector_cfg or {}))
        self.controller = Controller(self, scope)
        self.events: deque[Event] = deque(maxlen=4000)
        self.hooks = []
        self.alerts = []
        self.act_on_alerts = True      # False => detector only records alerts (used for FP measurement)
        self.counters = {"calls": 0, "allowed": 0, "mtls_denied": 0, "policy_denied": 0, "not_found": 0}
        self.issue_all()

    # --- identity lifecycle ---------------------------------------------
    def issue_all(self) -> None:
        for p in self.pods.values():
            try:
                p.svid = self.ca.fetch_svid(p.workload)
            except (AttestationError, RenewalRefused):
                p.svid = None

    def tick(self) -> None:
        """Workload-API behaviour: renew SVIDs at 50% of their lifetime."""
        with self.lock:
            now = self.clock.now()
            for p in self.pods.values():
                s = p.svid
                if s is None and p.name == "evil-0":
                    continue
                if s is None or now - s.issued_at >= self.ca.svid_ttl * 0.5:
                    try:
                        p.svid = self.ca.fetch_svid(p.workload)
                    except RenewalRefused:
                        pass            # keeps old SVID until it expires
                    except AttestationError:
                        pass

    def rotate_identity(self, identity: str) -> list[str]:
        out = []
        for p in self.pods.values():
            if p.svid and p.svid.spiffe_id == identity:
                try:
                    p.svid = self.ca.fetch_svid(p.workload)
                    out.append(p.name)
                except RenewalRefused:
                    pass
        return out

    def steal_svid(self, pod: str) -> Optional[SVID]:
        """Attacker reads the SVID (cert + private key) out of a compromised pod."""
        return self.pods[pod].svid

    # --- events ---------------------------------------------------------
    def system_event(self, text: str, src: str = "control-plane") -> None:
        self.events.append(Event(self.clock.now(), src, None, "-", "-", text, 0, text, "system", kind="system"))

    def _record(self, ev: Event) -> None:
        self.events.append(ev)
        c = self.counters
        c["calls"] += 1
        if ev.status == 200: c["allowed"] += 1
        elif ev.status == 401: c["mtls_denied"] += 1
        elif ev.status == 403: c["policy_denied"] += 1
        else: c["not_found"] += 1
        for h in self.hooks:
            h(ev)

    # --- the request path -----------------------------------------------
    def call(self, src_pod: str, target: str, method: str, path: str,
             creds="own", tag: str = "legit") -> Event:
        with self.lock:
            t0 = perf_counter()
            pod = self.pods[src_pod]
            cred = pod.svid if creds == "own" else (None if creds in (None, "none") else creds)
            now = self.clock.now()
            ev = Event(now, src_pod, None, target, method, path, 0, "", tag)
            if target not in self.sidecars:
                ev.status, ev.reason = 404, "no-such-service"
            elif not self.zeromesh:
                ev.caller_id = None
                ev.status, ev.reason = (200, "no-zero-trust") if endpoint_exists(target, method, path) else (404, "not-found")
            else:
                sc = self.sidecars[target]
                h0 = perf_counter()
                caller, serial, nb, why, resumed = sc.handshake(src_pod, cred)
                h1 = perf_counter()
                ev.handshake_us, ev.resumed, ev.serial = (h1 - h0) * 1e6, resumed, serial
                if why != "ok":
                    ev.status, ev.reason = 401, why
                else:
                    ev.caller_id = caller
                    d = sc.policy.evaluate({"caller": caller, "target": target, "method": method, "path": path,
                                            "serial": serial, "svid_age_s": now - nb, "attrs": {}})
                    ev.policy_us = (perf_counter() - h1) * 1e6
                    if not d.allow:
                        ev.status, ev.reason = 403, d.reason
                    elif endpoint_exists(target, method, path):
                        ev.status, ev.reason = 200, "allowed"
                    else:
                        ev.status, ev.reason = 404, "not-found"
            ev.total_us = (perf_counter() - t0) * 1e6
            self._record(ev)
            if self.zeromesh and self.detection and ev.caller_id:
                alert = self.detector.observe(ev)
                if alert:
                    self.alerts.append(alert)
                    if self.act_on_alerts:
                        self.controller.handle_alert(alert)
            return ev

    # --- admin ------------------------------------------------------------
    def update_policy(self, doc: dict) -> None:
        with self.lock:
            for sc in self.sidecars.values():
                denied_i, denied_s = set(sc.policy.denied_ids), set(sc.policy.denied_serials)
                sc.policy.load(doc)
                sc.policy.denied_ids |= denied_i
                sc.policy.denied_serials |= denied_s
                sc.policy.version += 1
            self.policy_doc = copy.deepcopy(doc)

    def snapshot(self, n_events: int = 80) -> dict:
        with self.lock:
            now = self.clock.now()
            pods = []
            for p in self.pods.values():
                s = p.svid
                pods.append({
                    "pod": p.name, "node": p.workload.node, "sa": p.workload.service_account,
                    "spiffe_id": s.spiffe_id if s else None,
                    "serial": s.serial if s else None,
                    "expires_in": round(s.expires_in(now), 1) if s else None,
                    "issued_age": round(now - s.issued_at, 1) if s else None,
                    "quarantined": bool(s and s.spiffe_id in self.controller.quarantined),
                })
            evs = list(self.events)[-n_events:]
            return {
                "now": now,
                "config": {"zeromesh": self.zeromesh, "detection": self.detection,
                           "scope": self.controller.scope, "svid_ttl": self.ca.svid_ttl},
                "learning": {"frozen": self.detector.frozen, "progress": round(self.detector.learning_progress(), 3)},
                "pods": pods,
                "events": [asdict(e) for e in reversed(evs)],
                "counters": dict(self.counters),
                "detector": self.detector.snapshot(),
                "quarantined": self.controller.quarantined,
                "revoked_serials": {str(k): v for k, v in self.controller.revoked_serials.items()},
                "actions": self.controller.actions[-8:],
                "alerts": [{"ts": a.ts, "identity": a.identity, "score": a.score, "signals": a.signals}
                           for a in self.alerts[-5:]],
                "ca": {"issued": self.ca.issued_count, "trust_domain": self.ca.trust_domain},
                "policy_version": next(iter(self.sidecars.values())).policy.version,
            }
