# aksmig Safety Model

aksmig runs against customer production clusters during migrations. Its rule is
simple: **it must not disturb the source or the target environment.** This page
defines what that means and how it's enforced.

## Access tiers

| Tier | Status | What it may do | How to enable |
|---|---|---|---|
| **0 · Observe** | **Implemented (default)** | get / list / watch / discovery, plus SelfSubject*Reviews (they persist nothing) | Default for every command |
| 1 · Verify (ephemeral) | Planned (I2) | Additionally create **only** aksmig-labelled, read-only scanner pods or snapshot clones in scoped namespaces, then delete them | `--allow-ephemeral` per run, plus a separate RBAC role |
| 2 · Database checks | Planned (I5) | Read-only, snapshot-isolated queries with statement timeouts against named databases | `--allow-db-read` + explicit `databases.yaml` |

Higher tiers are never enabled implicitly, never cover more than the namespaces
named in the run, and report every object they create and delete.

## Enforcement in observe mode

Every Kubernetes request goes through [`pkg/safety`](../pkg/safety/guard.go). This guard is
the outermost HTTP transport layer, so a refused request never reaches the network.

| Rule | Why |
|---|---|
| Only `GET`/`HEAD` (plus SelfSubjectAccess/RulesReview `POST`) | Nothing is created, updated, patched, scaled or deleted |
| `exec`, `attach`, `portforward` refused | The tool never enters a workload container |
| All `proxy` paths refused (services, pods, nodes) | The tool never sends traffic to customer applications or kubelets |
| `pods/log` refused unless explicitly enabled | Avoids kubelet load and log exposure |
| Secrets readable **only as metadata** (`PartialObjectMetadata`); full-object fallbacks stripped from `Accept`; the response is verified and discarded if it contains Secret data | Secret values never enter the process |
| Namespace allowlist: out-of-scope namespaces and cluster-wide reads of namespaced resources are refused | The tool doesn't touch other teams' or tenants' workloads |
| Non-resource paths allowlisted (`/version`, `/healthz`, `/livez`, `/readyz`, `/openapi`) | No access to `/logs`, `/debug`, metrics endpoints, etc. |
| Footprint counters (reads, watches, reviews, writes = 0, blocked + samples) | Every run prints its exact API footprint, as proof for the customer |

## Load on the API server

- **Watch, don't poll:** one initial LIST per resource type per namespace, then WATCH. Resync period 0, so no periodic relists.
- **Rate limited:** 5 QPS / burst 10 per cluster by default (client-go's own default); hard caps of 50 / 100 on the flags.
- **Scoped:** `--namespaces` is mandatory. Reading a whole cluster requires an explicit `--all-namespaces`.
- **Small surface:** only pods, PVCs, events, deployments, statefulsets, endpointslices and, if installed, Velero CRs. No ConfigMaps or Secrets.
- **Identifiable:** User-Agent `aksmig/<version> (observe; read-only)`, so the customer's API audit log shows exactly which calls came from aksmig.

## Defense in depth: a read-only identity

The guard protects against bugs in aksmig. A read-only identity protects against
*everything else*. For customer clusters, run aksmig as an identity that can only read:

```bash
aksmig safety rbac -n shop,catalog --subject Group:<entra-group-object-id>   # prints Role/RoleBinding YAML
# review it, then apply it yourself (aksmig never applies anything)
aksmig safety check --context aks-prod -n shop,catalog                       # verifies reads, warns on excess privilege
```

`safety check` uses SelfSubjectAccessReview / SelfSubjectRulesReview. It
reports missing read permissions (non-zero exit), write permissions the identity
holds, and whether it can read Secret contents.

## Dashboard (`aksmig serve`)

| Property | Implementation |
|---|---|
| Read-only toward clusters | No endpoint can change anything on a cluster. The only `POST`s (`/api/setup/check`, `/api/session/start`, `/api/session/stop`) control the local monitoring session or run the read-only safety check; they exist only on the setup screen (not in `--demo`). Everything else is `GET`/`HEAD`, otherwise `405` |
| CSRF-safe | `POST`s require the `X-Aksmig-Request: 1` header (forces a CORS preflight that's never granted), a JSON body ≤64 KB, and a same-origin `Origin` |
| Safe start | The setup screen runs the safety check before every start and refuses to start with missing read permissions |
| Local by default | Binds `127.0.0.1:8484`. Non-loopback addresses are refused unless both `--allow-remote` and TLS are given |
| Authenticated | A random 256-bit token in the printed URL is exchanged for an `HttpOnly`, `SameSite=Strict` cookie (and removed from the URL). API clients use `Authorization: Bearer`. Comparison is constant-time |
| DNS-rebinding safe | The `Host` header must be loopback or an explicitly allowed host |
| No external code or calls | Plain HTML/CSS/JS embedded in the binary; strict CSP (`default-src 'none'`, `script-src 'self'`, `connect-src 'self'`); a test asserts the assets have no external URLs, `innerHTML` or `eval` |
| XSS-safe rendering | All cluster data is inserted with `textContent` |
| Bounded | ≤20 live streams, 512-event buffer per client (slow clients are dropped and resume via `Last-Event-ID`), 5,000-event replay ring |

## Data handling

- Secret values are never requested. Inventories record only Secret key names.
- Event and status messages pass through `pkg/redact` (passwords, tokens, keys, connection strings, JWTs, PEM keys, SAS signatures).
- `--events-file` is created with owner-only permissions. No credentials, kubeconfig contents or tokens are ever written.

## Leaves nothing behind

Observe mode creates no objects, so there is nothing to clean up. Tier 1 (planned)
will label every object with `aksmig.io/run=<id>`, set `activeDeadlineSeconds`
and `ttlSecondsAfterFinished`, record each object in the run ledger, and provide
`aksmig cleanup --run <id>` with a dry-run listing first.

## Tests that guard these guarantees

| Test | Proves |
|---|---|
| `pkg/safety` `TestObservePolicy` | Every write, exec, port-forward, proxy, log, Secret and out-of-scope path is refused |
| `pkg/safety` `TestWritesNeverReachServer` | Real client-go create/delete/scale calls never reach a (fake) API server, which only ever sees GETs |
| `pkg/safety` `TestSecretContentsRejected` | A server that ignores metadata-only and returns Secret data is caught, and the data is discarded |
| `pkg/watch` `TestMonitorEmitsChangesAndStaysReadOnly` | The monitor issues only list/watch, ignores out-of-scope namespaces and redacts messages |
| `internal/cli` `TestSafetyRBACIsReadOnly` | Generated RBAC has only get/list/watch, no Secrets/ConfigMaps, no cluster-wide objects |
| `pkg/inventory` `TestNoCanaryLeaks` | Planted secrets never reach inventories or logs |
