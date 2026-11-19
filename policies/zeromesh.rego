# ZeroMesh authorization policy (OPA sidecar, Rego v1).
#
# Data document: policies/rules.json  (rules + revocation data pushed by the controller)
# Input document (built by the sidecar from the verified mTLS peer + request):
#   {
#     "caller":      "spiffe://zeromesh.local/ns/shop/sa/frontend",   # from the peer's X.509-SVID
#     "serial":      1004,                                            # SVID serial number
#     "svid_age_s":  12.3,                                            # seconds since the SVID was issued
#     "target":      "orders",
#     "method":      "GET",
#     "path":        "/orders/17",
#     "attrs":       {}                                               # extra runtime attributes
#   }
package zeromesh.authz

import rego.v1

default allow := false

allow if {
	count(deny_reasons) == 0
	some rule in data.rules
	rule.caller == input.caller
	rule.target == input.target
	input.method in rule.methods
	path_allowed(rule)
	attrs_ok(rule)
}

# --- revocation: data pushed by the controller when the detector fires ---
deny_reasons contains "identity-revoked" if input.caller in data.denied_ids

deny_reasons contains "serial-revoked" if input.serial in data.denied_serials

deny_reasons contains "svid-too-old" if input.svid_age_s > data.max_svid_age_s

# '*' never crosses '/', so "/orders/*" matches "/orders/17" but not "/orders/17/x"
path_allowed(rule) if {
	some p in rule.paths
	glob.match(p, ["/"], input.path)
}

# runtime attributes: the caller's namespace comes from its SPIFFE ID
caller_ns := ns if {
	parts := regex.find_all_string_submatch_n(`^spiffe://[^/]+/ns/([^/]+)/sa/[^/]+$`, input.caller, 1)
	ns := parts[0][1]
}

attrs := object.union({"caller_ns": caller_ns}, object.get(input, "attrs", {}))

attrs_ok(rule) if {
	every k, v in object.get(rule, "when", {}) {
		attrs[k] == v
	}
}

# human-readable explanation for audit logs
reason := r if {
	allow
	r := "allowed"
} else := r if {
	some r in deny_reasons
} else := "no-matching-allow-rule"
