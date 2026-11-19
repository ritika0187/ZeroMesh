# Adapter for a real cluster: the opa-envoy-plugin hands OPA an Envoy ext_authz
# request. This maps it onto the input shape that zeromesh.rego expects, so the
# same rules.json / zeromesh.rego run unchanged in the sidecar.
#
# Limitations (see README, "Moving to a real cluster"):
#   * svid_age_s and serial are not part of ext_authz attributes; they are set to
#     neutral values here. Serial-scoped revocation needs the XFCC header parsed.
#   * data.service must name the service this sidecar fronts (set in the OPA config).
package envoy.authz

import rego.v1

import data.zeromesh.authz

default allow := false

allow if {
	authz.allow with input as zm_input
}

zm_input := {
	"caller": input.attributes.source.principal,
	"serial": 0,
	"svid_age_s": 0,
	"target": data.service,
	"method": input.attributes.request.http.method,
	"path": input.attributes.request.http.path,
	"attrs": {},
}
