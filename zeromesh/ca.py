"""Mini-SPIRE: a trust-domain CA that attests workloads and issues short-lived
X.509-SVIDs (real ECDSA P-256 certificates with the SPIFFE ID in the URI SAN).

Real SPIRE does node attestation (SPIRE agent <-> server) and workload
attestation (kubelet/Unix selectors). Here both are modelled as selector checks
against registration entries, but the certificates and signatures are real.
"""
from __future__ import annotations

import datetime as dt
import itertools
from dataclasses import dataclass
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .clock import Clock


class AttestationError(Exception):
    """Node or workload could not be attested."""


class RenewalRefused(Exception):
    """CA refuses to (re)issue an SVID for a revoked/quarantined identity."""


@dataclass(frozen=True)
class Workload:
    pod: str
    node: str
    namespace: str
    service_account: str


@dataclass
class SVID:
    spiffe_id: str
    cert: x509.Certificate
    key: ec.EllipticCurvePrivateKey
    serial: int
    issued_at: float
    not_after: float

    def expires_in(self, now: float) -> float:
        return self.not_after - now


def _utc(ts: float) -> dt.datetime:
    return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc)


def spiffe_id_from_cert(cert: x509.Certificate) -> Optional[str]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        uris = san.get_values_for_type(x509.UniformResourceIdentifier)
        return uris[0] if uris else None
    except x509.ExtensionNotFound:
        return None


class TrustDomainCA:
    def __init__(self, clock: Clock, trust_domain: str, svid_ttl: float = 60.0):
        self.clock = clock
        self.trust_domain = trust_domain
        self.svid_ttl = svid_ttl
        self._serial = itertools.count(1000)
        self.trusted_nodes: set[str] = set()
        self.entries: dict[str, dict] = {}      # spiffe_id -> selectors
        self.revoked_ids: set[str] = set()      # identities refused renewal
        self.issued_count = 0
        self._root_key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"ZeroMesh CA {trust_domain}")])
        now = clock.now()
        self.root_cert = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(self._root_key.public_key())
            .serial_number(1)
            .not_valid_before(_utc(int(now) - 60))
            .not_valid_after(_utc(int(now) + 10 * 365 * 86400))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False, key_agreement=False,
                encipher_only=False, decipher_only=False), critical=True)
            .sign(self._root_key, hashes.SHA256())
        )

    # --- registration / attestation -------------------------------------
    def add_node(self, node: str) -> None:
        self.trusted_nodes.add(node)

    def register(self, spiffe_id: str, namespace: str, service_account: str) -> None:
        self.entries[spiffe_id] = {"namespace": namespace, "service_account": service_account}

    def attest(self, w: Workload) -> str:
        """Node attestation + workload attestation -> SPIFFE ID."""
        if w.node not in self.trusted_nodes:
            raise AttestationError(f"node {w.node} failed node attestation")
        for sid_, sel in self.entries.items():
            if sel["namespace"] == w.namespace and sel["service_account"] == w.service_account:
                return sid_
        raise AttestationError(
            f"pod {w.pod} (ns={w.namespace}, sa={w.service_account}) matches no registration entry")

    # --- issuance ---------------------------------------------------------
    def fetch_svid(self, w: Workload) -> SVID:
        spiffe_id = self.attest(w)
        if spiffe_id in self.revoked_ids:
            raise RenewalRefused(f"{spiffe_id} is quarantined; SVID renewal refused")
        now = self.clock.now()
        key = ec.generate_private_key(ec.SECP256R1())
        serial = next(self._serial)
        not_before, not_after = int(now) - 1, int(now) + int(self.svid_ttl)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SPIRE")]))
            .issuer_name(self.root_cert.subject)
            .public_key(key.public_key())
            .serial_number(serial)
            .not_valid_before(_utc(not_before))
            .not_valid_after(_utc(not_after))
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_id)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(self._root_key, hashes.SHA256())
        )
        self.issued_count += 1
        return SVID(spiffe_id, cert, key, serial, now, float(not_after))

    # --- verification (what a peer's sidecar does) ----------------------
    def verify_chain(self, cert: x509.Certificate, now: float) -> tuple[bool, str]:
        try:
            cert.verify_directly_issued_by(self.root_cert)
        except Exception:
            return False, "untrusted-issuer"
        if now < cert.not_valid_before_utc.timestamp():
            return False, "not-yet-valid"
        if now >= cert.not_valid_after_utc.timestamp():
            return False, "expired"
        sid_ = spiffe_id_from_cert(cert)
        if not sid_ or not sid_.startswith(f"spiffe://{self.trust_domain}/"):
            return False, "bad-spiffe-id"
        return True, "ok"
