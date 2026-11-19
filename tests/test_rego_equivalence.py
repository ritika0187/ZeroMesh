"""The Python policy engine and the Rego policy must agree on every input."""
import json, os, random, shutil, subprocess
from pathlib import Path

import pytest

from zeromesh.policy import PolicyEngine, load_policy
from zeromesh.topology import sid

ROOT = Path(__file__).resolve().parent.parent
OPA = os.environ.get("OPA_BIN") or shutil.which("opa") or ("/tmp/opa" if Path("/tmp/opa").exists() else None)
pytestmark = pytest.mark.skipif(not OPA, reason="opa binary not found (set OPA_BIN)")


def cases(n=3000, seed=5):
    rng = random.Random(seed)
    callers = [sid(x) for x in ("frontend", "orders", "inventory", "payments", "default")] + ["spiffe://evil.org/ns/shop/sa/frontend", "spiffe://zeromesh.local/ns/other/sa/frontend"]
    targets = ["orders", "inventory", "payments", "frontend"]
    paths = ["/orders", "/orders/17", "/orders/17/status", "/orders/17/x/y", "/stock/3", "/stock/3/reserve", "/charge", "/admin/dump", "/", "/admin/refund"]
    for _ in range(n):
        yield {"caller": rng.choice(callers), "target": rng.choice(targets), "method": rng.choice(["GET", "POST", "DELETE"]),
               "path": rng.choice(paths), "serial": rng.choice([1000, 1001, 1002]), "svid_age_s": rng.choice([0, 10, 5000]), "attrs": {}}


@pytest.mark.parametrize("revoked", [[], [sid("frontend")]])
def test_python_matches_rego(revoked):
    doc = load_policy()
    doc["denied_ids"] = revoked
    doc["denied_serials"] = [1002]
    eng = PolicyEngine(doc)
    cs = list(cases())
    q = "[x | some c in input.cases; x := data.zeromesh.authz.allow with input as c]"
    (ROOT / "results").mkdir(exist_ok=True)
    data_file, input_file = ROOT / "results" / "_d.json", ROOT / "results" / "_i.json"
    data_file.write_text(json.dumps(doc)); input_file.write_text(json.dumps({"cases": cs}))
    out = subprocess.run([OPA, "eval", "-d", str(ROOT / "policies" / "zeromesh.rego"), "-d", str(data_file),
                          "-i", str(input_file), "-f", "json", q], capture_output=True, text=True, check=True)
    rego = json.loads(out.stdout)["result"][0]["expressions"][0]["value"]
    data_file.unlink(); input_file.unlink()
    assert len(rego) == len(cs)
    for c, r in zip(cs, rego):
        assert eng.evaluate(c).allow == r, c
    assert any(rego) and not all(rego)
