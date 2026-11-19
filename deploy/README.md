# Moving ZeroMesh from the local prototype to k3s (not tested in this repo)

The local prototype (`zeromesh/`) implements and evaluates the mechanisms. This folder
holds the pieces that carry over to a real Kubernetes cluster. **Nothing here has been run
against a live cluster yet** - treat the commands as a starting point and check them
against the current SPIRE and OPA-Envoy docs.

| Prototype component | Real-cluster counterpart |
|---|---|
| `zeromesh/ca.py` (CA, attestation, SVIDs) | SPIRE server + agents (trust domain `zeromesh.local`) |
| `Sidecar.handshake` (chain + proof of possession) | Envoy mTLS using SPIRE SDS certificates |
| `zeromesh/policy.py` | OPA with `policies/zeromesh.rego` + `envoy_adapter.rego` (tested with `opa test`) |
| `zeromesh/detector.py`, `controller.py` | A collector reading Envoy access logs / OPA decision logs, and a controller that (a) deletes the ClusterSPIFFEID or workload entry so renewal is refused and (b) pushes `denied_ids` to OPA through its bundle or REST data API |

## Steps
1. `curl -sfL https://get.k3s.io | sh -` (or k3d) for a local cluster.
2. Install SPIRE with the hardened Helm charts, trust domain `zeromesh.local`
   (`helm upgrade --install spire-crds spire-crds` then `spire`, repo `https://spiffe.github.io/helm-charts-hardened/`).
3. `kubectl apply -f deploy/k8s/00-namespace.yaml -f deploy/k8s/clusterspiffeid.yaml`
4. Load the policy: `kubectl -n shop create configmap zeromesh-policy --from-file=policies/zeromesh.rego --from-file=policies/envoy_adapter.rego --from-file=policies/rules.json`
5. Run each service with an Envoy sidecar (SPIRE SDS, `require_client_certificate: true`) and an
   `opa-envoy-plugin` sidecar using `envoy.authz.allow` as the decision path.

## Known gaps to close on a real cluster
* `serial` and `svid_age_s` are not in Envoy's ext_authz attributes: parse `x-forwarded-client-cert`.
* Measure real deny-rule propagation delay (the prototype pushes instantly).
* SPIRE has no CRL; an already-issued SVID stays cryptographically valid until it expires, which is
  why the deny rule is pushed to sidecars and SVIDs are short-lived.
