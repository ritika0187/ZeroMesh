package envoy.authz_test

import rego.v1

import data.envoy.authz

req(principal, method, path) := {"attributes": {
	"source": {"principal": principal},
	"request": {"http": {"method": method, "path": path}},
}}

test_envoy_frontend_reads_orders if authz.allow with input as req("spiffe://zeromesh.local/ns/shop/sa/frontend", "GET", "/orders/9") with data.service as "orders"

test_envoy_frontend_denied_admin if not authz.allow with input as req("spiffe://zeromesh.local/ns/shop/sa/frontend", "GET", "/admin/export") with data.service as "orders"

test_envoy_revoked if not authz.allow with input as req("spiffe://zeromesh.local/ns/shop/sa/frontend", "GET", "/orders") with data.service as "orders" with data.denied_ids as ["spiffe://zeromesh.local/ns/shop/sa/frontend"]
