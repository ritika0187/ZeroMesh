"""The sample application: four services in namespace `shop`, plus an
attacker pod that lands on the same cluster."""
import re

TRUST_DOMAIN = "zeromesh.local"
NAMESPACE = "shop"


def sid(service_account: str) -> str:
    return f"spiffe://{TRUST_DOMAIN}/ns/{NAMESPACE}/sa/{service_account}"


def parse_sid(spiffe_id: str):
    """-> (namespace, service_account) or (None, None)."""
    m = re.match(r"spiffe://[^/]+/ns/([^/]+)/sa/([^/]+)$", spiffe_id or "")
    return (m.group(1), m.group(2)) if m else (None, None)


# service -> endpoints that really exist (method, glob pattern)
SERVICES = {
    "frontend": [("GET", "/")],
    "orders": [
        ("GET", "/orders"), ("GET", "/orders/*"), ("GET", "/orders/*/status"),
        ("POST", "/orders"), ("GET", "/admin/export"),
    ],
    "inventory": [
        ("GET", "/stock/*"), ("POST", "/stock/*/reserve"), ("GET", "/admin/dump"),
    ],
    "payments": [
        ("POST", "/charge"), ("POST", "/admin/refund"), ("GET", "/admin/ledger"),
    ],
}

# pod -> (service account, node)
PODS = {
    "frontend-0": ("frontend", "node-1"),
    "orders-0": ("orders", "node-1"),
    "inventory-0": ("inventory", "node-2"),
    "payments-0": ("payments", "node-2"),
    # attacker: lands on a trusted node but has NO registration entry
    "evil-0": ("default", "node-2"),
}

# Legitimate traffic: (source pod, target, method, path template, calls/second)
FLOWS = [
    ("frontend-0", "orders", "GET", "/orders", 1.5),
    ("frontend-0", "orders", "GET", "/orders/{id}", 2.5),
    ("frontend-0", "orders", "POST", "/orders", 1.0),
    ("orders-0", "inventory", "GET", "/stock/{id}", 2.5),
    ("orders-0", "inventory", "POST", "/stock/{id}/reserve", 0.7),
    ("orders-0", "payments", "POST", "/charge", 1.0),
]

# Wordlist an attacker uses for lateral scanning of internal endpoints
SCAN_PATHS = [
    ("GET", "/admin"), ("GET", "/admin/dump"), ("GET", "/admin/export"),
    ("GET", "/admin/ledger"), ("POST", "/admin/refund"),
    ("GET", "/internal/config"), ("GET", "/metrics"), ("GET", "/debug/vars"),
    ("GET", "/health"), ("GET", "/secrets"),
]
SCAN_TARGETS = ["orders", "inventory", "payments", "frontend"]


def glob_match(pattern: str, path: str) -> bool:
    """Segment-wise glob where '*' never crosses '/'. Mirrors Rego's
    glob.match(pattern, ["/"], path) used in policies/zeromesh.rego."""
    import fnmatch
    ps, xs = pattern.split("/"), path.split("/")
    return len(ps) == len(xs) and all(fnmatch.fnmatchcase(x, p) for p, x in zip(ps, xs))


def endpoint_exists(service: str, method: str, path: str) -> bool:
    return any(m == method and glob_match(p, path) for m, p in SERVICES.get(service, []))


def normalise_path(path: str) -> str:
    return re.sub(r"/\d+", "/{id}", path)
