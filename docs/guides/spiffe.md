# SPIFFE Identity for SecretStores

*Alpha feature.* The SPIFFE Broker API integration lets a `SecretStore` or
`ClusterSecretStore` authenticate to a backend with **its own SPIFFE identity**
instead of a stored credential or a ServiceAccount token. It is built on the
[SPIFFE Broker API](https://spiffe.io/docs/latest/spiffe-specs/spiffe_broker_api/),
which an authorized component (here: the ESO controller) can use to fetch SVIDs
for Kubernetes objects that are not running workloads.

The controller acts as a *SPIFFE Broker*:

1. At startup it obtains its own X509-SVID from the SPIFFE Workload API
   (normally mounted through the SPIFFE CSI driver). This identity is **only**
   used for mTLS to the Broker API endpoint — it is never presented to a
   backend.
2. When a store declares `spiffe` auth, the controller asks the SPIFFE Broker
   API for a JWT-SVID on behalf of the store object, sending a
   `KubernetesObjectReference` (group, resource, namespace, name and UID).
3. The SPIFFE runtime (e.g. SPIRE) decides whether the controller may act for
   that object and which SPIFFE ID the store receives. ESO has no say in the
   result: tenancy is enforced in the runtime's registration and
   authorization, with the store's namespace as the boundary.
4. The provider exchanges the JWT-SVID with the backend exactly as it
   exchanges any other JWT (Vault JWT login).

## When to use it

- You run a SPIFFE runtime (e.g. SPIRE with the Broker API enabled) and want
  no Vault credential stored in the cluster at all.
- You want identities for stores managed in one place, next to your workload
  identities.
- You want each store to have its own short-lived identity instead of sharing
  one ServiceAccount.

Non-goals: X509-SVIDs for stores, per-ExternalSecret identities, generators,
and replacing ServiceAccount token auth (it stays supported).

## Enabling the controller

The feature is alpha and off by default. Enabling needs the alpha feature
flag, the two broker settings and the Workload API socket:

| Setting | Purpose |
| --- | --- |
| `--experimental-enable-spiffe-broker` | Alpha feature flag |
| `--spiffe-broker-endpoint` | gRPC target of the Broker API, e.g. `dns:///spire-agent.spire-system.svc:443` |
| `--spiffe-broker-id` (repeatable) | SPIFFE ID, or ID prefix ending with `/`, that the broker server must present |
| `SPIFFE_ENDPOINT_SOCKET` (env) | Workload API socket, normally mounted through the SPIFFE CSI driver |

With flags set, the controller waits (bounded) for its own X509-SVID at
startup and fails to start if the Workload API is unreachable, rather than
running half-configured.

With the Helm chart:

```yaml
spiffe:
  enabled: true
  brokerEndpoint: dns:///spire-agent.spire-system.svc:443
  brokerIDs:
    # ID prefix (trailing slash) for all SPIRE agents in a cluster:
    - spiffe://example.org/spire/agent/k8s_psat/my-cluster/pod/
  workloadAPISocket: unix:///spiffe-workload-api/spire-agent.sock
  workloadAPIVolume:
    name: spiffe-workload-api
    csi:
      driver: csi.spiffe.io
      readOnly: true
```

## Using it in a store (Vault)

Add `spiffe` to the Vault JWT auth block. Exactly one of `secretRef`,
`kubernetesServiceAccountToken` or `spiffe` may be set:

```yaml
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata:
  name: team-a
  namespace: team-a
spec:
  provider:
    vault:
      server: https://vault.example.com
      path: secret
      auth:
        jwt:
          path: jwt
          role: team-a
          spiffe:
            audiences: [vault]
```

The JWT-SVID is exchanged with Vault's JWT auth method like any other token.
On the Vault side, configure the JWT auth backend to trust the SPIFFE
runtime's JWT bundle and create a role that binds the store's SPIFFE ID (or
its namespace) to a policy.

A `ClusterSecretStore` gets a single identity of its own; tenants who need
their own identity use a namespaced `SecretStore`.

## Behavior and troubleshooting

- **Feature off / controller not configured**: a store that sets `spiffe`
  becomes *not ready* with reason `SPIFFENotConfigured`. There is never a
  silent fallback to another credential.
- **Permission denied**: reason `SPIFFEPermissionDenied` — the controller is
  not authorized to act for that store (check the runtime's registration and
  the `impersonate-via-spire` RBAC verb), or the store is not entitled to an
  identity.
- **Broker unreachable**: reason `SPIFFEBrokerUnavailable` — transient
  errors are retried with backoff (30s cap per fetch); cached tokens cover
  short outages.
- **Store recreated**: a new UID is a new subject and a new cache key.
- **TLS handshake to broker fails**: `--spiffe-broker-id` does not match the
  SPIFFE ID the server presented (the controller log shows the mismatch).

The bound identity handle is hygiene, not a security boundary: providers
share the controller's process. The SPIFFE runtime's authorization is the
real boundary. Real separation arrives with out-of-process providers.

## Metrics

| Metric | Meaning |
| --- | --- |
| `spiffe_broker_fetches_total{result,code}` | Broker API fetches by outcome |
| `spiffe_broker_fetch_duration_seconds{result}` | Fetch latency |
| `spiffe_broker_cache_total{result}` | Cache hits and misses |
| `spiffe_broker_cache_entries` | Number of cached JWT-SVIDs |
| `spiffe_broker_controller_svid_expiry_seconds` | Unix time the controller's own SVID expires |
