# aksmig Integrity & Live Migration Monitor (Blueprint)

Extends [aksmig](../ARCHITECTURE.md) with real-time migration monitoring and a
data-integrity engine that answers one question with evidence:
**did anything get lost or corrupted, and exactly what?**

**Decisions:** same Go binary · all PVC types (RWO block, RWX file, local/hostPath, and Block-mode volumes) · Velero (Kopia/Restic file-system backup and the CSI data mover), pv-migrate, raw rsync, Azure Backup for AKS · PostgreSQL, MySQL/MariaDB, MongoDB, Redis · SQLite audit store (PostgreSQL optional) · React dashboard embedded in the binary, live updates over SSE.

---

## 1. The four verification layers

| Layer | How data gets lost | Detection | Output granularity |
|---|---|---|---|
| **L1 Objects** | Removed APIs, failed restores, RBAC, webhooks, and skipped CRDs silently drop objects | Fingerprint source objects, then diff the target against the *expected* target (source + aksmig transforms). Velero restore results are joined to each missing item. | `Kind/Namespace/Name` + reason + field paths |
| **L2 Volumes** | Interrupted uploads, locked or unreadable files, permission failures, truncation | A read-only agent writes a file manifest per PVC on both sides, and the two manifests are diffed by path | Exact file path, size, hash, category |
| **L3 Drift** | Source keeps writing after T0 (split-brain) | Write-activity probes, mtime > T0, quiesce checks, live watch of source replicas | Paths changed after T0, writers by pod |
| **L4 Databases** | Unflushed WAL, crash-consistent snapshots, missed final sync | Row counts, PK ranges and chunked checksums, bisected down to exact rows | Table + PK values (never row contents) |

Every finding is tagged `LOSS`, `CORRUPTION`, `DRIFT` (at risk, explainable by live writes), `EXPECTED` (intended transform) or `NOISE` (excluded or tolerated). Only `LOSS` and `CORRUPTION` fail a verification.

---

## 2. Component view

```
                         ┌─────────────────────────── aksmig (operator machine / CI runner) ───────────────────────────┐
                         │                                                                                             │
 source cluster ◄──watch─┤  Watcher (informers: Pods, PVCs, EndpointSlices, Events, workloads, Velero CRs)            │
   (EKS/GKE/...)         │       │                                                                                     │
       ▲                 │       ▼                                                                                     │
       │ port-forward    │  Event bus ──► Audit store (SQLite/Postgres: runs, objects, manifests, db_checks, events)  │
       │                 │       │                   ▲                                                                 │
  ┌────┴─────┐           │       │                   │                                                                 │
  │ agent pod│──manifest─┤  Verifier (L1 objects, L2 files, L3 drift, L4 DB) ──► Diff auditor ──► Reports JSON/CSV/HTML │
  │ (RO PVC) │  stream   │       │                                                                                     │
  └──────────┘           │       ▼                                                                                     │
       │                 │  Guardrails (ingress metrics, probes, Azure Monitor) ──► alerts / optional auto-rollback    │
 target AKS ◄──watch─────┤       │                                                                                     │
  ┌──────────┐           │       ▼                                                                                     │
  │ agent pod│──────────►│  HTTP server: REST + SSE ──► embedded React dashboard (127.0.0.1, token-auth)               │
  └──────────┘           └─────────────────────────────────────────────────────────────────────────────────────────────┘
```

### Tech stack additions

| Concern | Choice |
|---|---|
| Watching | `client-go` shared informers (typed) + dynamic informers for Velero CRDs; one factory per cluster, namespace-scoped |
| Agent | `cmd/aksmig-agent`: static Go binary on a distroless image (amd64/arm64), cosign-signed |
| Agent transport | client-go **port-forward** to the agent pod, resumable chunked NDJSON (zstd) stream. Pod logs aren't used because kubelet log rotation truncates them. |
| Audit store | `modernc.org/sqlite` (pure Go, WAL mode), embedded migrations; `pgx` for shared Postgres |
| DB drivers | `pgx/v5`, `go-sql-driver/mysql`, `mongo-driver/v2`, `go-redis/v9` |
| Server | `net/http` (Go 1.22+ routing), SSE with `Last-Event-ID` resume |
| Dashboard | **Changed (2026-11-27):** dependency-free HTML/CSS/JS in `pkg/server/assets`, `go:embed`ded. No npm, no CDN, works air-gapped, strict CSP. React/Vite remains an option if the UI outgrows this (e.g. million-row file tables in I2). |
| Metrics | Prometheus HTTP API (App Routing NGINX, Azure Managed Prometheus), Azure Monitor metrics (`azquery`) for AGC / Front Door / Traffic Manager |

---

## 3. Runs, T0 and the audit store

Everything belongs to a **run** (one migration wave). The run fixes the source and target contexts, the namespace scope and mapping, and the **T0** timestamps (one per PVC, database and object snapshot).

```sql
runs(id, name, source_ctx, target_ctx, mapping_sha, created_at, state)
object_snapshots(run_id, side, ref, uid, resource_version, spec_hash, normalized_json_zstd, taken_at)
pvc_scans(id, run_id, side, namespace, pvc, pv, access_mode, volume_mode, strategy, mode, t0, finished_at, root_digest, status)
files(scan_id, path BLOB, type, size, mtime_ns, mode, uid, gid, link_target, sha256, dir_digest)  -- PK(scan_id, path)
db_checks(id, run_id, side, engine, target, object, metric, value, chunk_lo, chunk_hi, digest, taken_at)
findings(id, run_id, layer, category, class, ref, path, detail_json, created_at)
events(seq, run_id, ts, cluster, kind, ref, payload_json, prev_hash, hash)  -- append-only, hash-chained
```

- `path` is stored as raw bytes (POSIX filenames aren't guaranteed to be UTF-8) and shown escaped.
- The event log is hash-chained (`hash = sha256(prev_hash || payload)`), so `aksmig report` can prove the audit trail wasn't edited.
- The DB file is created with owner-only permissions. Secret values, DB row contents and credentials are never stored.

---

## 4. L1: Kubernetes object fingerprint & diff

**Baseline:** live discovery (Phase 3) → normalizer (strips `uid`, `resourceVersion`, `status`, `managedFields`, and defaults the API server would fill in) → `spec_hash = sha256(canonical JSON)`. The source `uid` and `resourceVersion` are recorded for traceability. Secrets: by default only type and key names are fingerprinted. With `--secret-hmac`, values are HMAC-SHA256'd in memory using a key from an environment variable or Key Vault, so values can be compared without being stored.

**Verify:** for every source object, compute the **expected target** by applying the run's mapping/transform (storage class, ingress class, images, identity annotations). Then compare it with the actual target:

| Category | Meaning |
|---|---|
| `OK` | Target matches expected |
| `EXPECTED_CHANGE` | Differs from source exactly as transforms dictate |
| `UNEXPECTED_MUTATION` | Field-level diff (`spec.template.spec.containers[0].env[3]`) not explained by transforms, admission defaults or a configurable ignore list |
| `MISSING` | Not on target. The reason is joined from Velero `RestoreResults` (fetched via a `DownloadRequest`), `Restore.status` warnings/errors, apply logs, and target `Events` (admission webhook / quota / PSS denials) |
| `SKIPPED_BY_DESIGN` | Excluded by run scope, or a known-unmappable kind (e.g. `SecurityGroupPolicy`) |
| `EXTRA` | Present on target only (informational) |

Until Phase 4 (transform) exists, expected target = source, using a built-in ignore list for well-known cloud annotations.

---

## 5. L2: PVC file manifests

### 5.1 Agent

`aksmig-agent scan --root /data --mode fast|strict --exclude ... --t0 <ts>` walks the volume, using a bounded worker pool for hashing and an I/O rate limit (MB/s and IOPS caps protect production). It writes NDJSON records `{path,type,size,mtime_ns,mode,uid,gid,link,sha256}` to an emptyDir and serves them on localhost for the CLI to pull over port-forward. The CLI acknowledges the stream, then the agent exits. `activeDeadlineSeconds` and `ttlSecondsAfterFinished` guarantee cleanup.

It also emits a **Merkle digest per directory**. If source and target root digests match, the PVC is verified without a row-by-row diff. If they differ, only the subtrees that differ are compared.

**Read-only guarantees (enforced by the agent pod template; violations fail creation):**
- `volumes[].persistentVolumeClaim.readOnly: true` **and** `volumeMounts[].readOnly: true`
- `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities: drop [ALL], add [DAC_OVERRIDE]` (DAC_OVERRIDE is in the Pod Security Standards Baseline profile), `automountServiceAccountToken: false`
- A deny-all `NetworkPolicy` on agent pods (port-forward goes through the kubelet, so it still works)
- In namespaces enforcing PSS *Restricted*, the agent runs as the workload's own `runAsUser`/`fsGroup`. Files it can't read are reported as `UNREADABLE`, never as missing.

### 5.2 Scheduling strategy (chosen per PVC, overridable)

| Order | Strategy | When | Notes |
|---|---|---|---|
| 1 | **Snapshot clone** | A CSI `VolumeSnapshotClass` exists for the driver | Snapshot → PVC from snapshot → scan the clone. Point-in-time consistent, no RWO conflict, zero impact on the live volume. **Preferred.** |
| 2 | **Parallel RO mount** | RWX / ROX (EFS, Filestore, NFS, Azure Files) | Any node, many PVCs in parallel |
| 3 | **Co-located** | RWO, consumer pod running | `nodeAffinity` to the consumer pod's node (RWO is per-node, so a second pod on the same node can mount it) |
| 4 | **Detached** | RWO with no consumer (e.g. workload scaled to 0) | Schedules anywhere; the attach happens on the agent's node |
| 5 | **After scale-down** | `ReadWriteOncePod`, or co-location impossible (node full or tainted) | Waits for the quiesce gate, then runs as Detached |
| 6 | **Node-pinned** | local PV / hostPath | Pinned to the PV's node; hostPath is mounted `readOnly` |

**Block-mode PVCs** (`volumeMode: Block`): the device is hashed in 64 MiB chunks, so corruption is reported as exact byte-offset ranges. **Windows/NTFS disks** are flagged unsupported for file scanning; they get object-level and size checks only.

### 5.3 Fast and Strict modes

- **Fast:** path + type + size + mtime (+ mode/uid/gid). Minutes even for very large volumes.
- **Strict:** full SHA-256 of every file.
- **Adaptive (default):** run Fast, then fully hash every *suspect* file (same size, different mtime, or vice versa), plus a random sample (default 1% and at least 1,000 files) and every file under 1 MiB. This catches silent corruption without hashing 2 TB at cutover. The default switches to Strict below a configurable volume size (50 GiB).

### 5.4 Diff categories (Data Loss Report)

| Category | Rule | Class |
|---|---|---|
| `MISSING_FILES` | On source, not on target, not excluded | LOSS |
| `CORRUPTED_FILES` | On both, but size or SHA-256 differs (or block chunk digest differs) | CORRUPTION |
| `EXTRA_FILES` | On target only | NOISE / review |
| `TYPE_MISMATCH` | File ↔ symlink ↔ dir, or a different symlink target | CORRUPTION |
| `METADATA_MISMATCH` | Mode/uid/gid differ, or mtime beyond tolerance | Warning, often expected on EFS→Azure Files SMB; ignore rules per storage pair |
| `STALE_DATA_AT_RISK` | Source mtime > T0, or the file changed between baseline and final source pass | DRIFT |
| `UNREADABLE` | Agent lacked permission or hit an I/O error | Warning; must be resolved before sign-off |
| `EXCLUDED` | Matched an exclude glob | Counted only |

**Default excludes** (overridable): `lost+found/**`, `**/*.tmp`, `**/*.swp`, `**/*.lock`, `**/.nfs*`, `**/pg_wal/**`, `**/pg_stat_tmp/**`, `**/*.pid`, `**/mysql-bin.*` (DB volumes are verified at L4 instead).

**mtime tolerance** defaults to 1 s, because Azure Files, NFS and ext4 store timestamps at different precisions.

---

## 6. L3: Live-write drift and quiesce gates

- **Write-activity probe:** two Fast passes N seconds apart over the source volume. Any change means active writes, which raises a `SPLIT_BRAIN_RISK` with the paths involved.
- **Quiesce check** (`aksmig quiesce check`) for every PVC in scope: consumer pods on source, workload replica counts, CronJobs not suspended, and Jobs running. It also checks endpoints still receiving traffic (EndpointSlices + ingress metrics). The verdict is **green** only when every writer is at 0 or in declared maintenance mode.
- **Final pass:** strict/adaptive verification is only meaningful after the gate is green. If it runs earlier, every source-newer-than-T0 file is classified `DRIFT`, not `LOSS`, and the report says so prominently.
- **Live watch:** after the gate passes, the watcher keeps checking. If a source pod mounting a migrated PVC comes back, a red dashboard banner shows plus an alert, because writes are landing on the old side.

---

## 7. L4: Database parity

Configured in `databases.yaml`. Credentials are referenced, never inlined:

```yaml
databases:
  - name: orders-pg
    engine: postgres
    source: { service: shop/orders-pg, port: 5432, database: orders,
              credentials: { secretRef: { namespace: shop, name: orders-pg-ro, userKey: user, passwordKey: password } } }
    target: { service: shop/orders-pg, port: 5432, database: orders,
              credentials: { keyVault: { name: kv-orders-prod, secret: orders-pg-ro } } }
    mode: adaptive            # counts | adaptive | strict
    watermark: { column: updated_at }   # rows newer than T0 are DRIFT, not LOSS
    exclude: [audit_log_*]
```

- The CLI connects through a client-go port-forward to the DB service. Credentials are read into memory only, from a Secret (`--allow-secret-read` limited to the named secrets) or Key Vault. They're never logged or persisted.
- Every check runs in a **read-only, snapshot-consistent transaction**.

| Engine | Snapshot | Checks | Pinpointing |
|---|---|---|---|
| PostgreSQL | `REPEATABLE READ, READ ONLY` | Schema hash (columns, types, indexes, constraints), `count(*)`, min/max PK, **sequence values**, chunked `md5(string_agg(md5(row::text) ORDER BY pk))` over PK ranges | Mismatched chunks are bisected down to individual PKs |
| MySQL/MariaDB | `START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY` | Schema hash, counts, `AUTO_INCREMENT`, chunked `BIT_XOR(CRC32(CONCAT_WS(...)))` with canonical casts | Bisection to PKs |
| MongoDB | `readConcern: snapshot` | `countDocuments`, min/max `_id`, indexes, client-side chunked hashes over `_id` ranges; `dbHash` optional on quiesced secondaries | Bisection to `_id` |
| Redis | Point-in-time `SCAN` (best effort) | `DBSIZE` per db, type distribution, canonical per-type digests (sorted members/fields), sampled or full | Exact missing/different keys |

**Findings:** `ROW_COUNT_DELTA`, `CHUNK_CHECKSUM_MISMATCH` (→ `MISSING_ROWS` / `EXTRA_ROWS` / `CHANGED_ROWS` with PK values), `SCHEMA_DRIFT`, and **`SEQUENCE_BEHIND`** (target sequence/AUTO_INCREMENT below the source maximum would cause duplicate-key failures after cutover). Tables without a primary key are checked by count plus a whole-table sorted digest, with a cost warning. PK values may be PII, so `--redact-keys` replaces them with HMACs in reports.

---

## 8. Live watcher

| Source | What's tracked |
|---|---|
| Pods (both clusters) | Phase, container waiting reasons (`ImagePullBackOff`, `CrashLoopBackOff`, `CreateContainerConfigError`), restarts, readiness, node |
| PVC/PV | `Pending → Bound`, attach errors from Events, resize |
| EndpointSlices | Ready endpoints per Service, source vs target |
| Workloads | Desired/ready/updated replicas, rollout stalls |
| Velero | `Backup`/`Restore` phase + `progress.itemsBackedUp/totalItems`, `PodVolumeBackup`/`PodVolumeRestore` `bytesDone/totalBytes`, `DataUpload`/`DataDownload` (CSI data mover), warnings/errors (detail via `DownloadRequest`) |
| pv-migrate / rsync | Job/pod state + log parsing of `rsync --info=progress2 --itemize-changes --out-format` (structured). aksmig's own rsync Job template emits machine-readable lines |
| Azure Backup for AKS | Backup/restore job state and progress via the `armdataprotection` jobs API |

Watch streams are converted to typed events. Throughput (bytes/s) and ETA are computed per transfer. Events are persisted (hash-chained) and fanned out to the terminal monitor and the dashboard SSE stream. Informers resync and resume after network blips, and the event store makes the dashboard replayable after a restart.

---

## 9. Cutover guardrails

`guardrails.yaml` declares signals and thresholds:

```yaml
signals:
  - name: shop-5xx
    prometheus: { url: https://<amw-endpoint>, query: 'sum(rate(nginx_ingress_controller_requests{namespace="shop",status=~"5.."}[1m])) / sum(rate(nginx_ingress_controller_requests{namespace="shop"}[1m]))' }
    threshold: { above: 0.02, for: 2m }
  - name: shop-p95
    probe: { url: https://orders.example.com/healthz, interval: 10s }
    threshold: { latencyP95Above: 800ms, for: 3m }
gates:
  dataIntegrity: required        # any LOSS/CORRUPTION finding → breach
actions:
  alert: [ { teamsWebhook: ${TEAMS_WEBHOOK} } ]
  rollback: { script: ./out/cutover/rollback.sh, auto: false }   # auto requires --auto-rollback
```

- The guard evaluates continuously during each weight-shift step. A breach freezes progression, alerts, and, if `--auto-rollback` is set, runs the generated Traffic Manager/Front Door rollback, then verifies traffic moved back.
- Sources: App Routing NGINX / Azure Managed Prometheus, Azure Monitor metrics for AGC and Front Door, and built-in synthetic probes.

---

## 10. Dashboard

`aksmig serve --run prod-wave-1` binds to `127.0.0.1` by default and prints a one-time-token URL (paths and findings can be sensitive). Binding elsewhere requires `--listen` plus TLS flags.

| View | Content |
|---|---|
| Run overview | Red/amber/green tiles per namespace for L1–L4 + quiesce gate + guardrails; overall verdict |
| Namespace | Objects table (OK / expected / mutated / missing + reasons), workloads source vs target readiness |
| PVC | Transfer progress (bytes, throughput, ETA), scan status, file-category counts, a virtualized file table with path filter and server-side pagination (millions of rows), and a directory tree colored by Merkle mismatch |
| Databases | Per-table counts and deltas, checksum chunk status, sequence warnings |
| Cutover | Live error rate/latency charts with threshold lines, step timeline, rollback state |
| Timeline | Live event stream (filterable), persisted and replayable |

API: `GET /api/runs/{id}/summary`, `/objects`, `/pvcs`, `/pvcs/{id}/files?category=&q=&cursor=`, `/databases`, `/findings`, `GET /api/runs/{id}/events` (SSE). The CLI and the UI use the same API, so everything is scriptable.

---

## 11. CLI surface

```bash
aksmig run create  --name prod-wave-1 --source-context eks-prod --target-context aks-prod \
                   --namespaces shop,catalog --mapping mapping.yaml       # → ./aksmig-audit.db
aksmig baseline objects --run prod-wave-1
aksmig baseline pvcs    --run prod-wave-1 --mode adaptive --exclude '**/cache/**' --max-io 100MB/s
aksmig baseline db      --run prod-wave-1 --config databases.yaml
aksmig monitor          --run prod-wave-1                 # live terminal view (headless-friendly)
aksmig serve            --run prod-wave-1                 # dashboard
aksmig quiesce check    --run prod-wave-1
aksmig verify all       --run prod-wave-1                 # objects + pvcs + db on target, then diff
aksmig guard            --run prod-wave-1 --config guardrails.yaml [--auto-rollback]
aksmig report           --run prod-wave-1 --format json,csv,html -o ./report
aksmig agent rbac       --run prod-wave-1                 # prints least-privilege RBAC to apply
```

**Exit codes:** `0` parity · `1` error · `2` pending changes (transform `--check`) · `3` LOSS/CORRUPTION found · `4` only DRIFT/UNREADABLE (not signed off).

**CSV reports:** `missing_files.csv`, `corrupted_files.csv`, `extra_files.csv`, `stale_at_risk.csv`, `missing_objects.csv`, `mutated_objects.csv`, `db_deltas.csv`. **JSON:** one schema-versioned `integrity-report.json` with a SHA-256 digest of the event chain head.

---

## 12. Security & safety summary

1. Agents can't write: read-only PVC + read-only mount + read-only rootfs, verified before creation.
2. Agents run at low priority with I/O caps, deadlines and TTL cleanup. `aksmig agent cleanup` removes anything left by label.
3. Least-privilege RBAC is generated per run: read/watch on resources, `create` pods + `pods/portforward` only in scoped namespaces, `volumesnapshots` only if the snapshot strategy is used, `get` on explicitly named secrets only.
4. Secrets: names only by default; optional HMAC comparison; DB credentials stay in memory.
5. Reports contain paths, sizes, hashes and PKs, never file contents or rows. `--hash-paths` / `--redact-keys` cover sensitive estates.
6. Audit trail: hash-chained events, report digests, owner-only file permissions. Everything passes through `pkg/redact`.

---

## 13. New packages

```
cmd/aksmig-agent/          scanner binary (distroless image)
pkg/audit/                 store interface, sqlite + postgres impls, migrations, hash chain
pkg/run/                   run lifecycle, T0 bookkeeping
pkg/fingerprint/           canonical JSON + spec hashing, expected-target computation
pkg/agent/                 pod templates, strategy chooser, port-forward client, stream protocol
pkg/scan/                  walker, hashing, merkle, block-device chunking (shared by agent)
pkg/integrity/{objects,files,drift,db}/   diff auditors + finding classification
pkg/dbcheck/{postgres,mysql,mongo,redis}/
pkg/watch/                 informer manager, Velero/pv-migrate/rsync/AzureBackup trackers, event bus
pkg/guard/                 signal sources, threshold evaluation, actions
pkg/server/                REST + SSE + token auth + embedded assets
web/                       React + TS + Vite dashboard
```

---

## 14. Phases (merged into the aksmig roadmap)

**Priority update (2026-11-27):** monitoring comes first, and the tool must never disturb either cluster. See [SAFETY.md](SAFETY.md). The read-only work (watcher, object parity, dashboard) is pulled ahead of static assessment. Everything that creates objects or queries databases (I2, I5) becomes an explicit opt-in tier. Delivery order: **M0** guard + `monitor` (done) → I1 → I4 → I3 trackers → I2 (Tier 1) → I5/I6 (Tier 2). The required parts of the normalizer and live discovery get built inside I1.

| Phase | Scope | Exit criteria |
|---|---|---|
| **I1. Audit store + L1 objects** | `pkg/audit`, runs, object baseline/verify, Velero restore-result join, JSON/CSV reports | kind→kind e2e: deleting an object on target yields `MISSING` with the reason |
| **I2. Agent + L2 files** | Agent image, strategies 1–6, fast/strict/adaptive, Merkle, block mode, file diff report | e2e on kind: injected missing/corrupted/extra files reported with exact paths; agent pod proven read-only (write attempt fails) |
| **I3. L3 drift + watcher** | Quiesce gate, write probe, informers, Velero/pv-migrate/rsync/Azure Backup trackers, `aksmig monitor` | Live progress for a Velero FSB restore; split-brain warning when a source writer is scaled back up |
| **I4. Dashboard** | `aksmig serve`, REST/SSE, React views | Live run in the browser; 1M-file PVC table stays responsive |
| **I5. L4 databases** | Postgres + MySQL first, then MongoDB + Redis | Deleted/modified rows found with exact PKs in testcontainers-based tests; `SEQUENCE_BEHIND` detected |
| **I6. Guardrails** | Signals, thresholds, alerts, optional auto-rollback (merges with Phase 7 cutover) | Simulated 5xx spike triggers alert + rollback in a test environment |

Phases I1 and I2 alone already deliver the core promise: an exact list of the objects and files that didn't make it.
