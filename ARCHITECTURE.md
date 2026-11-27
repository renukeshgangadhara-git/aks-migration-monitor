# aksmig: AKS Migration Automation & Assessment Tool (Architecture Blueprint)

**Decisions:** Go · CLI-first with self-contained HTML + JSON (+ SARIF) reports · Sources: EKS, GKE, on-prem/vanilla K8s (incl. OpenShift), legacy AKS · IaC: Terraform **and** Bicep (pluggable generators).

---

## 1. Tech stack

| Concern | Choice | Why |
|---|---|---|
| Language / build | Go 1.23+, single static binary, GoReleaser | Same ecosystem as kubectl/Helm/Velero; easy distribution (Windows/Linux/macOS) |
| CLI | `spf13/cobra` + `spf13/viper` | Subcommands, config file + env + flags |
| Live discovery | `k8s.io/client-go` (dynamic client + discovery client) | Enumerates *every* served resource incl. CRDs without generated types |
| Static discovery | `helm.sh/helm/v3` SDK (template rendering), `sigs.k8s.io/kustomize/api` (krusty), `sigs.k8s.io/yaml` | Render charts/overlays in-process, no shelling out |
| YAML editing | `sigs.k8s.io/kustomize/kyaml` | Comment- and order-preserving patches → minimal, reviewable diffs |
| Rule engine | Built-in Go rules + embedded YAML rule packs; custom rules in **CEL** (`google/cel-go`) | Fast core rules, user-extensible without recompiling |
| API deprecations | Embedded versions dataset (Pluto-style: `apiVersion`, `kind`, deprecatedIn, removedIn, replacement) | Offline, deterministic checks against `--target-version` |
| Azure | `azidentity` (DefaultAzureCredential), `armcontainerservice`, `armcontainerregistry` | Version lookup, ACR import with no local pull, never handles raw creds |
| Diff | `sergi/go-diff` / unified diff + HTML side-by-side | Plain-text patch for Git, HTML view for review |
| Reports | `html/template` + `embed` (inline CSS/JS, single file), JSON schema, SARIF 2.1 | Shareable offline report; CI-friendly output |
| Logging | `log/slog` with a redacting handler | Secret-safe by construction |
| Tests | Go unit + golden-file tests, `kind` for live e2e, optional AKS e2e | Fixtures per source platform |

---

## 2. Pipeline

```
 discover ──► normalize ──► analyze ──► transform ──► plan ──────────► validate
 (live/static)  (strip       (rules,      (patches,     (IaC, images,     (dry-run,
                 runtime      findings,    mapping,      Velero, cutover)  snapshot
                 fields)      scores)      diff)                           compare)
     │             │             │            │             │                  │
 inventory.json    │       assessment.json  out/manifests  out/iac,scripts  validation.json
                   │       report.html      out/diff.patch                  compare.html
```

Every stage reads/writes versioned JSON artifacts, so stages can run separately (e.g. discover in a locked-down network, assess on a laptop, validate from a pipeline).

---

## 3. Folder structure

```
aksmig/
├── cmd/aksmig/main.go
├── internal/
│   ├── cli/                  # cobra commands (discover, assess, transform, iac, images, data, validate, cutover)
│   └── config/               # target.yaml / mapping.yaml loading + validation
├── pkg/
│   ├── inventory/            # core model: Resource, Workload, Source, Inventory (versioned schema)
│   ├── discovery/
│   │   ├── live/             # client-go dynamic + discovery; per-GVR pagination; RBAC-aware
│   │   └── static/           # raw YAML, Helm (values overlays), Kustomize loaders
│   ├── normalize/            # strip uid/resourceVersion/status/managedFields/ownerRefs; group into workloads
│   ├── platform/             # source detection (EKS/GKE/OpenShift/AKS/vanilla) from nodes, annotations, CRDs
│   ├── rules/
│   │   ├── engine.go         # registry, execution, CEL evaluator
│   │   └── builtin/          # deprecation, storage, network, identity, compute, security, registry, platform
│   ├── score/                # per-workload + cluster readiness scoring
│   ├── transform/            # idempotent patchers driven by mapping.yaml
│   ├── diff/                 # unified + side-by-side HTML
│   ├── iac/
│   │   ├── generator.go      # interface Generator{ Generate(TargetSpec) ([]File, error) }
│   │   ├── terraform/templates/
│   │   └── bicep/templates/
│   ├── images/               # registry rewrite map, `az acr import` script gen, SDK ImportImage executor
│   ├── data/velero/          # BSL/VSL, Backup, Restore, storage-class change ConfigMap
│   ├── secrets/              # Secret → Key Vault CSI (SecretProviderClass) conversion, placeholders only
│   ├── validate/
│   │   ├── preflight/        # server-side dry-run, quota / version / addon checks
│   │   └── snapshot/         # pod health, endpoints, metrics snapshots + compare
│   ├── cutover/              # Traffic Manager / Front Door weight-shift scripts, health gates
│   ├── report/{html,json,sarif}/
│   └── redact/               # slog handler + value scrubbers
├── rules/                    # embedded YAML rule packs + deprecations dataset
├── testdata/{eks,gke,onprem,openshift,aks-legacy}/
├── docs/
├── Makefile · .goreleaser.yaml · go.mod
```

---

## 4. CLI surface

```bash
aksmig discover --kubeconfig ~/.kube/config --context eks-prod -o inventory.json
aksmig discover --path ./deploy --helm-values values-prod.yaml -o inventory.json

aksmig assess   -i inventory.json --target-version <x.y> --profile standard|automatic \
                --report html,json,sarif -o ./assessment

aksmig transform -i inventory.json --mapping mapping.yaml -o ./out   # writes manifests + diff.patch + diff.html
aksmig transform ... --check                                         # exit 1 if changes pending (CI)

aksmig iac generate --format terraform|bicep --target target.yaml -o ./out/iac
aksmig images plan  -i inventory.json --acr myacr -o ./out/images   # script + rewrite map
aksmig images sync  --plan ./out/images/plan.json                   # executes ACR import via SDK
aksmig data plan    -i inventory.json --storage-account <name> -o ./out/velero

aksmig validate preflight --context aks-target --manifests ./out/manifests
aksmig validate snapshot  --context eks-prod   -o before.json
aksmig validate compare   --before before.json --after after.json --report html
aksmig cutover plan --method trafficmanager|frontdoor --steps 10,25,50,100
```

---

## 5. Core data model (abridged)

```go
type Resource struct {
    GVK       schema.GroupVersionKind
    Namespace, Name string
    Origin    Origin            // Live{Cluster} | Static{File, Chart, Overlay}
    Object    *unstructured.Unstructured // Secret .data/.stringData is NEVER populated
}

type Workload struct {          // Deployment/StatefulSet/DaemonSet/CronJob/Job + its graph
    Root     ResourceRef
    Related  []ResourceRef      // Services, Ingress, PVCs, ConfigMaps, Secrets (refs), SA, HPA, PDB, NetPol
    Images   []ImageRef
}

type Finding struct {
    RuleID      string          // e.g. STO001
    Severity    Severity        // Blocker | Warning | Info
    Target      ResourceRef
    Message, Remediation string
    AutoFix     bool            // transform can fix it
    Evidence    map[string]string // redacted
}
```

**Readiness score (per workload):** start at 100; −30 per Blocker, −10 per Warning, −2 per Info; floor 0. Status = `Blocked` if any non-auto-fixable Blocker, `Ready-after-transform` if all Blockers are auto-fixable, else `Ready`. Cluster score = workload scores weighted by replica count. Weights are configurable.

---

## 6. Rule catalog (initial)

| ID | Area | Detects | AKS mapping / remediation | AutoFix |
|---|---|---|---|---|
| DEP001 | APIs | `apiVersion` deprecated/removed at target version | Rewrite to replacement API | ✔ (when schema-compatible) |
| VER001 | Platform | Target version not offered by AKS in region | Query `armcontainerservice` / offline list | – |
| STO001 | Storage | `ebs.csi.aws.com`, `kubernetes.io/aws-ebs`, `gp2/gp3/io1` | `managed-csi` / `managed-csi-premium` | ✔ |
| STO002 | Storage | `efs.csi.aws.com` | `azurefile-csi` / `azurefile-csi-premium` (RWX) | ✔ |
| STO003 | Storage | `pd.csi.storage.gke.io`, `standard-rwo`, `premium-rwo`, Filestore | Azure Disk / Azure Files CSI | ✔ |
| STO004 | Storage | NFS, Ceph/Rook, Longhorn, hostPath, local PVs | Azure Files NFS / Azure NetApp Files / Container Storage; manual | – |
| NET001 | Network | `service.beta.kubernetes.io/aws-load-balancer-*`, GKE `cloud.google.com/*` LB annotations | `service.beta.kubernetes.io/azure-load-balancer-*` equivalents (internal, PIP) | ✔ partial |
| NET002 | Network | `ingressClassName: alb`, `alb.ingress.kubernetes.io/*` | App Routing (managed NGINX) or Application Gateway for Containers | ✔ |
| NET003 | Network | GCE ingress, `BackendConfig`, `ManagedCertificate`, `FrontendConfig` | AGC / App Routing + cert-manager or Key Vault certs | ✔ partial |
| NET004 | Network | Hardcoded `loadBalancerIP`, static IP names | Pre-created Azure Public IP + annotation | – |
| NET005 | Network | OpenShift `Route` | Ingress / Gateway API `HTTPRoute` | ✔ |
| NET006 | Network | CNI assumptions (Calico-only policies, pod IP ranges, `hostNetwork`) | Azure CNI Overlay + Cilium / network policy engine | – |
| ID001 | Identity | `eks.amazonaws.com/role-arn` (IRSA) | `azure.workload.identity/client-id` + pod label `azure.workload.identity/use: "true"` | ✔ (client-id from mapping) |
| ID002 | Identity | `iam.gke.io/gcp-service-account` | Entra Workload ID (same as above) | ✔ |
| ID003 | Identity | AAD Pod Identity (`aadpodidbinding`, `AzureIdentity` CRDs) | Entra Workload ID | ✔ |
| SEC001 | Secrets | Native Secrets / external-secrets / AWS Secrets Manager / GCP SM CSI | Key Vault CSI `SecretProviderClass` | ✔ (refs only) |
| IMG001 | Images | Non-ACR registries (ECR, GCR/AR, Docker Hub, Quay, internal) | `az acr import` + image rewrite | ✔ |
| IMG002 | Images | `:latest` / untagged / digest-less images | Pin tag/digest | – |
| CMP001 | Compute | Cloud-specific node selectors (`eks.amazonaws.com/nodegroup`, `cloud.google.com/gke-nodepool`, instance types) | `kubernetes.azure.com/agentpool`, VM SKU mapping | ✔ |
| CMP002 | Compute | `arm64`-only images/affinity | Arm64 node pool (Dpsv5/Dpsv6) | – |
| CMP003 | Compute | Windows workloads, gMSA, IIS/.NET Framework | Windows node pool (Windows Server 2022+), gMSA on AKS | – |
| CMP004 | Compute | Spot/preemptible tolerations and selectors | `kubernetes.azure.com/scalesetpriority=spot` taint/label | ✔ |
| CMP005 | Compute | GPU resources / vendor device plugins | GPU node pool SKU mapping | – |
| CRD001 | Platform | Cloud-vendor CRDs (TargetGroupBinding, SecurityGroupPolicy, ENIConfig, Karpenter AWS NodeClass, OpenShift SCC/DeploymentConfig) | Mapped equivalent or manual (Karpenter → AKS Node Auto-Provisioning) | partial |
| PSS001 | Security | Pod Security Standards violations (privileged, hostPath, hostNetwork, capabilities) | Required for **AKS Automatic** | – |
| SAF001 | Safeguards | Missing requests/limits, probes, PDBs; anti-affinity gaps | AKS Deployment Safeguards | ✔ (defaults, opt-in) |

---

## 7. Transformer design (idempotency & diffs)

- Each patcher is a pure function `func(obj, mapping) (changed bool, err)` that **checks the desired state first**: if the object already matches, it does nothing. Running `transform` twice yields an empty diff. A golden test asserts this for every fixture.
- Patches are recorded per rule ID, so the diff can be filtered and every change traced to a finding.
- Static sources are patched **at the source** where possible (Helm `values.yaml` keys, Kustomize patches), and rendered output is patched only as a fallback. Live-cluster exports become clean, normalized manifests.
- Output: `out/manifests/…`, `out/diff.patch` (git-applyable), `out/diff.html` (side-by-side), `out/changes.json`.

Example `mapping.yaml`:

```yaml
storageClasses:
  gp3: managed-csi-premium
  gp2: managed-csi
  efs-sc: azurefile-csi-premium
  standard-rwo: managed-csi
ingress:
  alb: webapprouting.kubernetes.azure.com   # or: azure-alb-external (AGC)
registries:
  123456789012.dkr.ecr.eu-west-1.amazonaws.com: myacr.azurecr.io
  gcr.io/my-project: myacr.azurecr.io/my-project
identities:                                # source identity → Entra client ID
  arn:aws:iam::123456789012:role/orders-api: 00000000-0000-0000-0000-000000000000
nodePools:
  eks.amazonaws.com/nodegroup=general: kubernetes.azure.com/agentpool=userpool1
keyVault:
  name: kv-orders-prod
  tenantId: ${AZURE_TENANT_ID}
```

---

## 8. IaC generation

`TargetSpec` (from `target.yaml`, prefilled from assessment results such as node pools, Windows/arm64 needs, storage types, ingress choice) feeds both generators:

- **Terraform:** Azure Verified Modules (`avm-res-containerservice-managedcluster`, `avm-res-containerregistry-registry`, `avm-res-network-virtualnetwork`, `avm-res-operationalinsights-workspace`, `avm-res-keyvault-vault`), plus federated identity credentials per mapped workload and AcrPull role assignment.
- **Bicep:** `br/public:avm/res/...` equivalents with the same parameters.
- Baseline settings: Azure CNI Overlay, OIDC issuer + Workload Identity, Key Vault CSI add-on, App Routing or AGC, Container Insights, Azure Policy add-on, system + user node pools sized from source inventory.
- Generated files are deterministic (sorted, stable formatting via `terraform fmt` / `bicep format` if available).

---

## 9. Image & data migration

- **Images:** build a deduplicated image list from the inventory → `plan.json` + `import-images.sh` / `.ps1` using `az acr import` (server-side copy, no local pull). `images sync` executes through the `armcontainerregistry` ImportImage API with bounded concurrency, retries, and resume. Source registry credentials are referenced by env var or Key Vault secret name and passed straight to the API, never written to disk.
- **Stateful data:** generate Velero install values (Azure plugin, Blob BSL, managed-disk VSL or File System Backup/Kopia for cross-cloud volumes), per-namespace `Backup`/`Restore`, and the `change-storage-class-config` ConfigMap from the storage mapping. Also an Azure Backup for AKS option for AKS→AKS migrations. Cross-cloud volume snapshots aren't portable, so the plan defaults to file-system backup for EKS/GKE/on-prem and flags volumes too large for that approach.

---

## 10. Validation & cutover

- **Preflight:** `kubectl apply --dry-run=server` equivalent (dynamic client, `DryRun: All`) for every manifest against the target. Also checks that namespaces, CRDs, StorageClasses, and IngressClasses exist; that Workload ID federated credentials and ACR pull rights are in place; and that vCPU quota covers the planned node pools.
- **Snapshot/compare:** per-workload ready replicas, restart counts, endpoint counts, and CPU/memory (metrics.k8s.io), plus optional HTTP probes against declared health endpoints. `compare` reports regressions against configurable thresholds.
- **Cutover:** generated Traffic Manager weighted-routing or Front Door origin-weight scripts (10→25→50→100), a health gate between steps (error rate/latency from probes or Azure Monitor query), and a generated rollback script that restores the previous weights.

---

## 11. Security guarantees

1. Secret `.data`/`.stringData` is never read into the inventory. Live discovery lists Secrets as **metadata + key names only** (using a field-stripping decoder).
2. The redacting slog handler scrubs known secret patterns (tokens, connection strings, `password=`, PEM blocks, kubeconfig auth fields) from every log line and report.
3. Credentials come only from kubeconfig auth providers and `DefaultAzureCredential`. Nothing is cached or persisted by aksmig.
4. Secret→Key Vault migration generates `SecretProviderClass` plus a script with **placeholders**. An opt-in `secrets sync` (later phase) streams values source→Key Vault in memory, never touching disk or logs.
5. Reports and JSON outputs pass a final redaction check before they're written, and CI runs a test that greps fixture outputs for planted canary secrets.

---

## 12. Phased plan

| Phase | Scope | Exit criteria |
|---|---|---|
| **0. Foundation** | Repo, cobra skeleton, config, redacting logger, inventory schema, fixtures for EKS/GKE/on-prem/AKS-legacy | `aksmig version`, CI green, canary-secret test in place |
| **1. Static discovery** | YAML, Helm, Kustomize loaders, normalizer, workload grouping | `discover --path` produces inventory.json for all fixtures |
| **2. Assess (MVP)** | Rule engine, DEP/STO/NET/ID/IMG/CMP rules, scoring, HTML/JSON/SARIF report | Readiness report for every fixture; golden tests |
| **3. Live discovery** | client-go dynamic discovery, platform detection, RBAC-limited mode | Works against `kind` + a real cluster with read-only RBAC |
| **4. Transform** | Patchers, mapping.yaml, source-level Helm/Kustomize patching, diffs, `--check` | Second run yields an empty diff on all fixtures |
| **5. IaC** | Terraform + Bicep generators from TargetSpec | `terraform validate` / `bicep build` pass in CI |
| **6. Images & data** | ACR import plan/sync, Velero plan, Key Vault CSI conversion | End-to-end image sync to a test ACR; Velero restore in kind→AKS test |
| **7. Validate & cutover** | Preflight dry-run, snapshot/compare, traffic-shift scripts | Preflight passes against a test AKS cluster; compare report |
| **8. Hardening** | CEL custom rules, PSS/AKS Automatic profile, docs, GoReleaser, signed binaries | v1.0 release |

Phases 1–2 need no cluster or Azure access, so the first usable deliverable (static repo → readiness report) arrives early.

**Integrity & live monitoring:** see [docs/INTEGRITY-MONITOR.md](docs/INTEGRITY-MONITOR.md). Its phases I1–I6 (object/file/DB parity, drift, live watcher, dashboard, guardrails) follow Phase 3 and replace the snapshot/compare part of Phase 7.
