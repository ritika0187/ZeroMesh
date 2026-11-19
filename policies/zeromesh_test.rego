package zeromesh.authz_test

import rego.v1

import data.zeromesh.authz

fe := "spiffe://zeromesh.local/ns/shop/sa/frontend"

orders := "spiffe://zeromesh.local/ns/shop/sa/orders"

base := {"caller": fe, "serial": 1, "svid_age_s": 5, "target": "orders", "method": "GET", "path": "/orders/17", "attrs": {}}

test_frontend_can_read_order if authz.allow with input as base

test_default_deny_unknown_endpoint if not authz.allow with input as object.union(base, {"path": "/admin/export"})

test_frontend_cannot_call_payments if not authz.allow with input as object.union(base, {"target": "payments", "method": "POST", "path": "/charge"})

test_orders_can_charge if authz.allow with input as {"caller": orders, "serial": 2, "svid_age_s": 1, "target": "payments", "method": "POST", "path": "/charge", "attrs": {}}

test_star_does_not_cross_slash if not authz.allow with input as object.union(base, {"path": "/orders/17/x/y"})

test_revoked_identity_denied if not authz.allow with input as base with data.denied_ids as [fe]

test_revoked_serial_denied if not authz.allow with input as base with data.denied_serials as [1]

test_stale_svid_denied if not authz.allow with input as object.union(base, {"svid_age_s": 99999})

test_reason_for_revoked if authz.reason == "identity-revoked" with input as base with data.denied_ids as [fe]
