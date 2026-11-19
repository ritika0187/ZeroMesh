"""Revocation controller: turns detector alerts into (a) refusal of the next
SVID renewal for the identity and (b) a deny rule pushed to the sidecars.

scope="identity"  -- as in the proposal: quarantine the whole SPIFFE ID.
                     Stops the attacker, but also the legitimate pods that
                     share the identity until an operator reinstates it.
scope="serial"    -- extension: deny only the compromised certificate
                     (serial) and rotate the legitimate pods onto a fresh SVID,
                     so the attacker's stolen copy dies but the service keeps
                     running. Works because the attacker cannot attest.
"""
from __future__ import annotations

from .detector import Alert


class Controller:
    def __init__(self, mesh, scope: str = "identity"):
        self.mesh = mesh
        self.scope = scope
        self.quarantined: dict[str, dict] = {}
        self.revoked_serials: dict[int, dict] = {}
        self.actions: list[dict] = []

    def _log(self, kind: str, **kw) -> dict:
        rec = {"ts": self.mesh.clock.now(), "kind": kind, **kw}
        self.actions.append(rec)
        self.mesh.system_event(f"controller: {kind} " + " ".join(f"{k}={v}" for k, v in kw.items()))
        return rec

    def handle_alert(self, alert: Alert) -> None:
        if self.scope == "serial" and alert.serial is not None:
            self.revoke_serial(alert)
        else:
            self.quarantine(alert.identity, alert)

    def quarantine(self, identity: str, alert: Alert | None = None) -> None:
        if identity in self.quarantined:
            return
        self.mesh.ca.revoked_ids.add(identity)           # (a) refuse renewal
        for sc in self.mesh.sidecars.values():           # (b) push deny rule
            sc.policy.denied_ids.add(identity)
            sc.policy.version += 1
        self.quarantined[identity] = {
            "since": self.mesh.clock.now(),
            "score": alert.score if alert else None,
            "signals": alert.signals if alert else [],
        }
        self._log("quarantine", identity=identity, score=alert.score if alert else "manual")

    def revoke_serial(self, alert: Alert) -> None:
        if alert.serial in self.revoked_serials:
            return
        for sc in self.mesh.sidecars.values():
            sc.policy.denied_serials.add(alert.serial)
            sc.policy.version += 1
        self.revoked_serials[alert.serial] = {"since": self.mesh.clock.now(), "identity": alert.identity}
        self._log("revoke-serial", identity=alert.identity, serial=alert.serial, score=alert.score)
        rotated = self.mesh.rotate_identity(alert.identity)
        self._log("rotate-svid", identity=alert.identity, pods=",".join(rotated))

    def reinstate(self, identity: str) -> bool:
        if identity not in self.quarantined:
            return False
        self.mesh.ca.revoked_ids.discard(identity)
        for sc in self.mesh.sidecars.values():
            sc.policy.denied_ids.discard(identity)
            sc.policy.version += 1
        del self.quarantined[identity]
        self.mesh.detector.reset_identity(identity)
        self.mesh.rotate_identity(identity)
        self._log("reinstate", identity=identity)
        return True
