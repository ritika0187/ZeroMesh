"""Policy decision point. Semantics are identical to policies/zeromesh.rego
(the Rego that would run in an OPA sidecar on a real cluster); the same
policies/rules.json is the data document for both implementations."""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .topology import glob_match, parse_sid

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policies" / "rules.json"


def load_policy(path: Path | str | None = None) -> dict:
    with open(path or DEFAULT_POLICY_PATH) as f:
        return json.load(f)


@dataclass
class Decision:
    allow: bool
    reason: str
    rule_id: Optional[str] = None


def validate_policy(doc: dict) -> None:
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
        raise ValueError("policy must be an object with a 'rules' list")
    for r in doc["rules"]:
        for k in ("id", "caller", "target", "methods", "paths"):
            if k not in r:
                raise ValueError(f"rule {r.get('id', '?')} is missing '{k}'")
        if not isinstance(r["methods"], list) or not isinstance(r["paths"], list):
            raise ValueError(f"rule {r['id']}: methods/paths must be lists")


class PolicyEngine:
    """One instance per sidecar. `denied_*` is the pushed revocation data."""

    def __init__(self, doc: dict):
        self.load(doc)
        self.version = 1

    def load(self, doc: dict) -> None:
        validate_policy(doc)
        doc = copy.deepcopy(doc)
        self.rules = doc["rules"]
        self.max_svid_age_s = doc.get("max_svid_age_s", 3600)
        self.denied_ids: set[str] = set(doc.get("denied_ids", []))
        self.denied_serials: set[int] = set(doc.get("denied_serials", []))

    def evaluate(self, inp: dict) -> Decision:
        if inp["caller"] in self.denied_ids:
            return Decision(False, "identity-revoked")
        if inp["serial"] in self.denied_serials:
            return Decision(False, "serial-revoked")
        if inp["svid_age_s"] > self.max_svid_age_s:
            return Decision(False, "svid-too-old")
        ns, _ = parse_sid(inp["caller"])
        attrs = {"caller_ns": ns, **inp.get("attrs", {})}
        for r in self.rules:
            if r["caller"] != inp["caller"] or r["target"] != inp["target"]:
                continue
            if inp["method"] not in r["methods"]:
                continue
            if not any(glob_match(p, inp["path"]) for p in r["paths"]):
                continue
            if all(attrs.get(k) == v for k, v in r.get("when", {}).items()):
                return Decision(True, "allowed", r["id"])
        return Decision(False, "no-matching-allow-rule")
