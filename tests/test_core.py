import pytest
from cryptography import x509

from zeromesh.attack import ATTACKER, VICTIM, PLANS, prepare, execute, replay_scan
from zeromesh.ca import AttestationError, RenewalRefused, spiffe_id_from_cert
from zeromesh.clock import VirtualClock
from zeromesh.mesh import Mesh
from zeromesh.sim import Simulation
from zeromesh.topology import sid, glob_match


def mk(**kw):
    kw.setdefault("clock", VirtualClock())
    kw.setdefault("svid_ttl", 30)
    kw.setdefault("learn_seconds", 0)
    return Mesh(**kw)


# ---- CA / SVIDs ---------------------------------------------------------------
def test_svid_is_real_x509_with_spiffe_san():
    m = mk()
    s = m.pods["orders-0"].svid
    assert isinstance(s.cert, x509.Certificate)
    assert spiffe_id_from_cert(s.cert) == sid("orders")
    assert m.ca.verify_chain(s.cert, m.clock.now()) == (True, "ok")


def test_attacker_cannot_attest():
    m = mk()
    with pytest.raises(AttestationError):
        m.ca.fetch_svid(m.pods[ATTACKER].workload)


def test_untrusted_node_fails_node_attestation():
    from zeromesh.ca import Workload
    m = mk()
    with pytest.raises(AttestationError):
        m.ca.fetch_svid(Workload("x", "rogue-node", "shop", "frontend"))


def test_svid_expires_and_is_rejected():
    m = mk()
    s = m.pods["frontend-0"].svid
    m.clock.advance(31)
    assert m.ca.verify_chain(s.cert, m.clock.now())[1] == "expired"
    assert m.call("frontend-0", "orders", "GET", "/orders").reason == "mtls:expired"
    m.tick()  # workload renews
    assert m.call("frontend-0", "orders", "GET", "/orders").status == 200


def test_renewal_refused_for_quarantined_identity():
    m = mk()
    m.controller.quarantine(sid("frontend"))
    with pytest.raises(RenewalRefused):
        m.ca.fetch_svid(m.pods["frontend-0"].workload)


def test_cert_from_foreign_ca_rejected():
    a, b = mk(), mk()
    ev = a.call("evil-0", "orders", "GET", "/orders", creds=b.pods["frontend-0"].svid)
    assert (ev.status, ev.reason) == (401, "mtls:untrusted-issuer")


def test_cert_without_key_possession_rejected():
    from dataclasses import replace
    m = mk()
    victim, other = m.pods["frontend-0"].svid, m.pods["orders-0"].svid
    forged = replace(victim, key=other.key)      # right cert, wrong private key
    ev = m.call("evil-0", "orders", "GET", "/orders", creds=forged)
    assert (ev.status, ev.reason) == (401, "mtls:pop-failed")


# ---- policy -------------------------------------------------------------------
def test_glob_does_not_cross_slash():
    assert glob_match("/orders/*", "/orders/17")
    assert not glob_match("/orders/*", "/orders/17/x")


def test_default_deny_and_least_privilege():
    m = mk(detection=False)
    assert m.call("frontend-0", "orders", "GET", "/orders/5").status == 200
    assert m.call("frontend-0", "payments", "POST", "/charge").reason == "no-matching-allow-rule"
    assert m.call("orders-0", "payments", "POST", "/charge").status == 200
    assert m.call("orders-0", "payments", "POST", "/admin/refund").status == 403


def test_no_credentials_rejected_but_baseline_open():
    z, b = mk(detection=False), mk(zeromesh=False)
    assert z.call(ATTACKER, "payments", "GET", "/admin/ledger", creds=None).status == 401
    assert b.call(ATTACKER, "payments", "GET", "/admin/ledger", creds=None).status == 200


def test_policy_update_applies_to_sidecars_and_keeps_revocations():
    import copy
    m = mk(detection=False)
    m.controller.quarantine(sid("orders"))
    doc = copy.deepcopy(m.policy_doc)
    doc["rules"] = [r for r in doc["rules"] if r["id"] != "frontend-reads-orders"]
    m.update_policy(doc)
    assert m.call("frontend-0", "orders", "GET", "/orders").status == 403
    assert sid("orders") in m.sidecars["payments"].policy.denied_ids


# ---- end-to-end attack behaviour ---------------------------------------------------
def run_attack(**kw):
    m = Mesh(clock=VirtualClock(), svid_ttl=600, learn_seconds=60, **kw)
    r = Simulation(m, seed=7).run(130, replay_scan(), attack_at=70)
    return m, r


def test_stolen_svid_passes_mtls_but_is_blocked_by_least_privilege():
    m, r = run_attack(detection=False)
    assert r["attack_200"] == 2                      # only what the victim may do
    assert r["attack_policy_denied"] > 30
    assert m.controller.actions == []


def test_detector_quarantines_and_blocks_replay():
    m, r = run_attack()
    assert r["first_alert_t"] is not None
    assert r["first_alert_t"] - r["attack_first_t"] < 2.0
    assert r["attack_revoked"] > 30
    assert sid("frontend") in m.controller.quarantined
    assert m.ca.revoked_ids == {sid("frontend")}
    assert r["false_alerts"] == 0


def test_identity_scope_has_collateral_serial_scope_does_not():
    _, ri = run_attack(scope="identity")
    _, rs = run_attack(scope="serial")
    assert ri["legit_blocked_after_attack"] > 50
    assert rs["legit_blocked_after_attack"] <= 2
    assert rs["attack_revoked"] > 30                 # attacker still blocked


def test_reinstate_restores_service():
    m, _ = run_attack()
    assert m.call("frontend-0", "orders", "GET", "/orders").status == 403
    assert m.controller.reinstate(sid("frontend"))
    m.tick()
    assert m.call("frontend-0", "orders", "GET", "/orders").status == 200


def test_unauthenticated_scan_blocked_without_detector():
    m = Mesh(clock=VirtualClock(), svid_ttl=600, learn_seconds=60, detection=False)
    r = Simulation(m, seed=1).run(130, PLANS["unauth_scan"](), attack_at=70)
    assert r["attack_200"] == 0 and r["attack_401"] == r["attack_calls"]


def test_no_false_positives_on_steady_traffic():
    m = Mesh(clock=VirtualClock(), svid_ttl=600, learn_seconds=120)
    m.act_on_alerts = False
    r = Simulation(m, seed=3).run(120 + 900)
    assert r["alerts_total"] == 0


def test_mimic_attack_is_a_known_blind_spot():
    m = Mesh(clock=VirtualClock(), svid_ttl=600, learn_seconds=60)
    r = Simulation(m, seed=2).run(60 + 20 + 70 + 10, PLANS["mimic"](), attack_at=80)
    assert r["alerts_total"] == 0 and r["attack_200"] == r["attack_calls"]
