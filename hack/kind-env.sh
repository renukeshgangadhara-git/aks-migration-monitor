#!/usr/bin/env bash
# Throwaway test environment for aksmig: two local kind clusters that stand in
# for a migration's source and target. Everything here runs inside your
# Codespace (or any machine with Docker). No real environment is touched.
#
# NOTE: this script changes the *kind* clusters on purpose to simulate
# migration problems. aksmig itself stays read-only.
set -euo pipefail

SRC=aksmig-source
DST=aksmig-target
SRC_CTX=kind-$SRC
DST_CTX=kind-$DST
DIR="$(cd "$(dirname "$0")" && pwd)"
APP="$DIR/kind/app.yaml"
PATH="$PATH:$(go env GOPATH 2>/dev/null)/bin"

need() { command -v "$1" >/dev/null || { echo "missing '$1' ($2)"; exit 1; }; }
src() { kubectl --context "$SRC_CTX" "$@"; }
dst() { kubectl --context "$DST_CTX" "$@"; }
say() { printf '\n==> %s\n' "$*"; }

usage() {
  cat <<EOF
Usage: hack/kind-env.sh <command>

Environment
  up            create source + target kind clusters, deploy sample apps on the source
  down          delete both clusters
  status        show pods and PVCs on both clusters

Migration scenarios (watch them in: ./bin/aksmig serve)
  migrate       deploy the sample apps on the target (simulates a restore)
  bad-image     target: catalog uses an image that doesn't exist  -> ImagePullBackOff
  fix-image     target: restore the catalog image                 -> recovers
  crash         target: orders-db crash-loops                      -> CrashLoopBackOff
  fix-crash     target: restore orders-db                          -> recovers
  pvc-pending   target: PVC with an AKS StorageClass missing here  -> PVC stays Pending
  unschedulable target: pod requesting 64 CPUs                     -> Unschedulable
  cutover       source: scale every workload to 0                  -> source drained
  rollback      source: scale back up
  reset-target  delete the sample namespaces on the target
EOF
}

up() {
  need docker "Docker is required"
  need kind "go install sigs.k8s.io/kind@v0.27.0"
  need kubectl "install kubectl"
  for c in $SRC $DST; do
    if kind get clusters 2>/dev/null | grep -qx "$c"; then
      echo "cluster $c already exists"
    else
      say "creating kind cluster $c"
      kind create cluster --name "$c" --wait 120s
    fi
  done
  say "deploying sample apps on the source"
  src apply -f "$APP"
  src -n shop rollout status deploy/orders-api --timeout=180s
  src -n catalog rollout status deploy/catalog --timeout=180s
  say "ready"
  cat <<EOF
Contexts: $SRC_CTX (source), $DST_CTX (target)

Next:
  ./bin/aksmig serve       # pick $SRC_CTX / $DST_CTX and namespaces shop,catalog in the browser
  ./hack/kind-env.sh migrate
EOF
}

case "${1:-}" in
  up) up ;;
  down)
    kind delete cluster --name $SRC || true
    kind delete cluster --name $DST || true ;;
  status)
    for c in $SRC_CTX $DST_CTX; do
      say "$c"
      kubectl --context "$c" get pods,pvc -n shop 2>/dev/null || true
      kubectl --context "$c" get pods,pvc -n catalog 2>/dev/null || true
    done ;;
  migrate)
    say "deploying sample apps on the target"
    dst apply -f "$APP" ;;
  bad-image)
    dst -n catalog set image deploy/catalog catalog=europe-west1-docker.pkg.dev/my-project/apps/catalog:1.9.0 ;;
  fix-image)
    dst -n catalog set image deploy/catalog catalog=nginx:1.27-alpine ;;
  crash)
    dst -n shop patch statefulset orders-db --type=json \
      -p='[{"op":"replace","path":"/spec/template/spec/containers/0/command","value":["sh","-c","echo connecting to database; exit 1"]}]' ;;
  fix-crash)
    dst -n shop patch statefulset orders-db --type=json \
      -p='[{"op":"replace","path":"/spec/template/spec/containers/0/command","value":["sh","-c","echo ready > /data/state; sleep 365d"]}]'
    dst -n shop delete pod orders-db-0 --wait=false ;;
  pvc-pending)
    dst apply -f - <<'EOF'
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: reports-archive
  namespace: shop
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: managed-csi-premium
  resources:
    requests: { storage: 5Gi }
---
apiVersion: v1
kind: Pod
metadata:
  name: reports-job
  namespace: shop
spec:
  containers:
    - name: job
      image: busybox:1.36
      command: ["sleep", "3600"]
      volumeMounts: [{ name: archive, mountPath: /archive }]
  volumes:
    - name: archive
      persistentVolumeClaim: { claimName: reports-archive }
EOF
    ;;
  unschedulable)
    dst -n catalog run cpu-hog --image=busybox:1.36 --restart=Never \
      --overrides='{"spec":{"containers":[{"name":"cpu-hog","image":"busybox:1.36","command":["sleep","3600"],"resources":{"requests":{"cpu":"64"}}}]}}' ;;
  cutover)
    src -n shop scale deploy/orders-api statefulset/orders-db --replicas=0
    src -n catalog scale deploy/catalog --replicas=0 ;;
  rollback)
    src -n shop scale deploy/orders-api --replicas=3
    src -n shop scale statefulset/orders-db --replicas=1
    src -n catalog scale deploy/catalog --replicas=2 ;;
  reset-target)
    dst delete namespace shop catalog --ignore-not-found --wait=false ;;
  ""|-h|--help|help) usage ;;
  *) echo "unknown command: $1"; usage; exit 1 ;;
esac
