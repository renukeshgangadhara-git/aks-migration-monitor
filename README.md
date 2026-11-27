# aksmig

Assess and automate Kubernetes migrations to Azure Kubernetes Service (AKS) from
EKS, GKE, on-prem/vanilla Kubernetes, OpenShift and older AKS clusters.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the design and phased roadmap.

## Status

Priority: **live migration monitoring that never disturbs the source or target
cluster.** See [docs/SAFETY.md](docs/SAFETY.md).

| Phase | Scope | State |
|---|---|---|
| 0 | Foundation: CLI skeleton, inventory schema, redaction, fixtures, CI | done |
| M0 | Safety guard (observe mode), `aksmig monitor` (pods, PVCs, workloads, endpoints, warning events, Velero progress), `aksmig safety rbac/check` | done |
| M1 | Object parity, read-only (I1): source vs target object diff with Velero restore reasons | next |
| M2 | Live dashboard (I4): `aksmig serve`, SSE, per-namespace red/green, `--demo` | built, needs a test run |
| M3 | pv-migrate / rsync / Azure Backup progress trackers (I3) | planned |
| M4 | Opt-in Tier 1: read-only PVC file verification (I2) | planned |
| M5 | Opt-in Tier 2: database parity (I5), cutover guardrails (I6) | planned |
| 1–8 | Static assessment, transform, IaC, images (see ARCHITECTURE.md) | after monitoring |

## Quick start (monitoring)

```bash
# 1. Optional but recommended: give aksmig a read-only identity
aksmig safety rbac -n shop,catalog --subject Group:<group-id> > aksmig-rbac.yaml   # review, then apply yourself
aksmig safety check --context aks-prod -n shop,catalog

# 2. Watch the migration on both sides (terminal)
aksmig monitor --source-context eks-prod --target-context aks-prod -n shop,catalog \
  --events-file migration-events.ndjson

# 3. Or in the browser: same read-only monitor plus a live dashboard
aksmig serve --source-context eks-prod --target-context aks-prod -n shop,catalog
# prints http://127.0.0.1:8484/?token=..., so open it locally

# Preview the dashboard with a simulated migration (no cluster, no kubeconfig)
aksmig serve --demo
```

## Try it in GitHub Codespaces

1. On the repository page: **Code → Codespaces → Create codespace on main**. Go is set up and `bin/aksmig` is built automatically.
2. In the codespace terminal:
   ```bash
   go build -o bin/aksmig ./cmd/aksmig   # only if bin/aksmig is missing
   go test ./...                         # full test suite
   ./bin/aksmig serve --demo             # simulated migration, no cluster needed
   ```
3. Open the **`Codespaces: https://…/?token=…`** link it prints. Port 8484 stays private to your GitHub account; don't make it public.

### Test with throwaway clusters (kind)

Two local kind clusters stand in for a migration's source and target. Only the codespace is affected.

```bash
./hack/kind-env.sh up          # create kind-aksmig-source + kind-aksmig-target, deploy sample apps on the source
./bin/aksmig serve             # setup screen: pick the two contexts and namespaces shop, catalog, then Start

# in a second terminal, simulate the migration and its problems:
./hack/kind-env.sh migrate       # apps appear on the target
./hack/kind-env.sh bad-image     # ImagePullBackOff on target (fix-image to recover)
./hack/kind-env.sh crash         # CrashLoopBackOff on target (fix-crash to recover)
./hack/kind-env.sh pvc-pending   # PVC waiting for an AKS-only StorageClass
./hack/kind-env.sh unschedulable # pod that can't be scheduled
./hack/kind-env.sh cutover       # drain the source (rollback to undo)
./hack/kind-env.sh down          # delete both clusters
```

Leave Velero namespace empty on the setup screen (kind has no Velero), or install Velero yourself to see transfers.

### Test with your real clusters

Make their contexts available in the codespace terminal, then run `./bin/aksmig serve` and pick them on the setup screen:

```bash
az login --use-device-code && az aks get-credentials -g <rg> -n <aks-name>        # AKS
aws configure sso && aws eks update-kubeconfig --name <eks-name> --region <rg>    # EKS (needs the aws CLI)
```

Credentials then live in your codespace: use a read-only identity (`aksmig safety rbac`), and delete the codespace when you're done.

## Build & test

Requires Go 1.23+.

```bash
go build -o bin/aksmig ./cmd/aksmig   # or: make build
go test ./...                          # or: make test
make canary                            # secret-leak gate only
```

**Windows with Application Control / Smart App Control:** `go test` may fail
with *"An Application Control policy has blocked this file"* because freshly
built, unsigned test binaries are blocked. This comes from the OS, not a test
failure. Rerun, ask your administrator for a policy exception for Go
development, or run the tests in CI, WSL or a dev container.

## Layout

```
cmd/aksmig/          entrypoint
internal/cli/        cobra commands
internal/config/     mapping.yaml loader/validator
internal/logging/    redacting slog setup
internal/buildinfo/  version metadata
pkg/inventory/       versioned data model (resources, images, findings)
pkg/redact/          secret scrubbing for strings, objects and logs
testdata/<platform>/ fixtures with planted CANARY secrets
examples/            sample mapping.yaml
```

## Secret handling

- Secret `data`/`stringData` values are dropped when a resource enters the
  inventory; only key names are kept (`secretKeys`).
- Every other string is scanned. Sensitive keys (`*password`, `*token`,
  `*secret`, …), env `name/value` pairs, PEM private keys, JWTs, bearer tokens,
  AWS key IDs, URL passwords and SAS signatures are replaced with `[REDACTED]`.
  Redacted field paths are recorded so analyzers can flag plaintext credentials.
- All logging goes through `redact.Handler`.
- `TestNoCanaryLeaks` builds inventories and logs from every fixture and fails
  if any planted `CANARY-…` value (raw or base64) appears in the output.
