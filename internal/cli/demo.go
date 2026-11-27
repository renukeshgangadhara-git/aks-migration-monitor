package cli

import (
	"context"
	"fmt"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakediscovery "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"

	"aksmig/internal/buildinfo"
	"aksmig/pkg/server"
	"aksmig/pkg/watch"
)

// The demo runs the real monitor pipeline against in-memory fake clusters and
// scripts a migration: backup on the source, restore on the target, a bad
// image, a crash-looping database that recovers, then cutover. It reads no
// kubeconfig and makes no network calls.

const demoStep = 2 * time.Second

var demoListKinds = map[schema.GroupVersionResource]string{
	{Group: "velero.io", Version: "v1", Resource: "backups"}:             "BackupList",
	{Group: "velero.io", Version: "v1", Resource: "restores"}:            "RestoreList",
	{Group: "velero.io", Version: "v1", Resource: "podvolumebackups"}:    "PodVolumeBackupList",
	{Group: "velero.io", Version: "v1", Resource: "podvolumerestores"}:   "PodVolumeRestoreList",
	{Group: "velero.io", Version: "v2alpha1", Resource: "datauploads"}:   "DataUploadList",
	{Group: "velero.io", Version: "v2alpha1", Resource: "datadownloads"}: "DataDownloadList",
}

type demoCluster struct {
	cs  *fake.Clientset
	dyn *dynamicfake.FakeDynamicClient
}

func newDemoCluster() demoCluster {
	cs := fake.NewClientset()
	cs.Discovery().(*fakediscovery.FakeDiscovery).Resources = []*metav1.APIResourceList{{
		GroupVersion: "velero.io/v1",
		APIResources: []metav1.APIResource{{Name: "backups"}, {Name: "restores"}, {Name: "podvolumebackups"}, {Name: "podvolumerestores"}},
	}}
	return demoCluster{cs: cs, dyn: dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), demoListKinds)}
}

func newDemo() ([]watch.Target, func(context.Context), server.Info) {
	src, dst := newDemoCluster(), newDemoCluster()
	ns := []string{"catalog", "shop"}
	targets := []watch.Target{
		{Name: "source", Client: src.cs, Dynamic: src.dyn, Namespaces: ns, VeleroNamespace: "velero"},
		{Name: "target", Client: dst.cs, Dynamic: dst.dyn, Namespaces: ns, VeleroNamespace: "velero"},
	}
	info := server.Info{
		Mode: "demo", Namespaces: ns, Velero: "velero", StartedAt: time.Now().UTC(),
		Version: buildinfo.Get().Version, Demo: true,
		Clusters: []server.ClusterInfo{
			{Name: "source", Context: "demo-eks-prod", Server: "simulated", QPS: 5, Burst: 10},
			{Name: "target", Context: "demo-aks-prod", Server: "simulated", QPS: 5, Burst: 10},
		},
	}
	seedSource(src)
	return targets, func(ctx context.Context) { runDemoScript(ctx, src, dst) }, info
}

// ---- object builders ----

func demoPod(ns, name, app string, ready bool) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: map[string]string{"app": app}},
		Status:     corev1.PodStatus{Phase: corev1.PodPending},
	}
	if ready {
		p.Status.Phase = corev1.PodRunning
		p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
		p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: app, Ready: true}}
	}
	return p
}

func waitingPod(p *corev1.Pod, reason, msg string, restarts int32, lastTerm string) *corev1.Pod {
	p = p.DeepCopy()
	p.Status.Phase = corev1.PodRunning
	p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}}
	cs := corev1.ContainerStatus{Name: p.Labels["app"], RestartCount: restarts,
		State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: reason, Message: msg}}}
	if lastTerm != "" {
		cs.LastTerminationState.Terminated = &corev1.ContainerStateTerminated{Reason: lastTerm, ExitCode: 137}
	}
	if reason == "ImagePullBackOff" {
		p.Status.Phase = corev1.PodPending
	}
	p.Status.ContainerStatuses = []corev1.ContainerStatus{cs}
	return p
}

func demoDeploy(ns, name string, desired, ready int32) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec:       appsv1.DeploymentSpec{Replicas: &desired},
		Status:     appsv1.DeploymentStatus{ReadyReplicas: ready, UpdatedReplicas: desired},
	}
}

func demoSTS(ns, name string, desired, ready int32) *appsv1.StatefulSet {
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec:       appsv1.StatefulSetSpec{Replicas: &desired},
		Status:     appsv1.StatefulSetStatus{ReadyReplicas: ready, UpdatedReplicas: desired},
	}
}

func demoPVC(ns, name, sc string, bound bool) *corev1.PersistentVolumeClaim {
	c := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec:       corev1.PersistentVolumeClaimSpec{StorageClassName: &sc},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending},
	}
	if bound {
		c.Spec.VolumeName = "pv-" + name
		c.Status.Phase = corev1.ClaimBound
	}
	return c
}

func demoSlice(ns, svc string, ready int) *discoveryv1.EndpointSlice {
	s := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Name: svc + "-abc", Namespace: ns, Labels: map[string]string{discoveryv1.LabelServiceName: svc}},
		AddressType: discoveryv1.AddressTypeIPv4,
	}
	t := true
	for i := 0; i < ready; i++ {
		s.Endpoints = append(s.Endpoints, discoveryv1.Endpoint{Addresses: []string{fmt.Sprintf("10.0.0.%d", i+10)}, Conditions: discoveryv1.EndpointConditions{Ready: &t}})
	}
	return s
}

func demoVelero(kind, name string, status map[string]any, spec map[string]any) *unstructured.Unstructured {
	obj := map[string]any{
		"apiVersion": "velero.io/v1", "kind": kind,
		"metadata": map[string]any{"name": name, "namespace": "velero"},
		"status":   status,
	}
	if spec != nil {
		obj["spec"] = spec
	}
	return &unstructured.Unstructured{Object: obj}
}

const gib = int64(1) << 30

// ---- scenario ----

func seedSource(c demoCluster) {
	ctx := context.Background()
	core, apps, disc := c.cs.CoreV1(), c.cs.AppsV1(), c.cs.DiscoveryV1()
	for i := 0; i < 3; i++ {
		core.Pods("shop").Create(ctx, demoPod("shop", fmt.Sprintf("orders-api-7d9f-%d", i), "orders-api", true), metav1.CreateOptions{})
	}
	core.Pods("shop").Create(ctx, demoPod("shop", "orders-db-0", "orders-db", true), metav1.CreateOptions{})
	core.Pods("catalog").Create(ctx, demoPod("catalog", "catalog-5c4b-0", "catalog", true), metav1.CreateOptions{})
	core.Pods("catalog").Create(ctx, demoPod("catalog", "catalog-5c4b-1", "catalog", true), metav1.CreateOptions{})
	apps.Deployments("shop").Create(ctx, demoDeploy("shop", "orders-api", 3, 3), metav1.CreateOptions{})
	apps.StatefulSets("shop").Create(ctx, demoSTS("shop", "orders-db", 1, 1), metav1.CreateOptions{})
	apps.Deployments("catalog").Create(ctx, demoDeploy("catalog", "catalog", 2, 2), metav1.CreateOptions{})
	core.PersistentVolumeClaims("shop").Create(ctx, demoPVC("shop", "data-orders-db-0", "gp3", true), metav1.CreateOptions{})
	core.PersistentVolumeClaims("catalog").Create(ctx, demoPVC("catalog", "catalog-cache", "efs-sc", true), metav1.CreateOptions{})
	disc.EndpointSlices("shop").Create(ctx, demoSlice("shop", "orders-api", 3), metav1.CreateOptions{})
	disc.EndpointSlices("catalog").Create(ctx, demoSlice("catalog", "catalog", 2), metav1.CreateOptions{})

	c.dyn.Resource(demoGVR("backups")).Namespace("velero").Create(ctx,
		demoVelero("Backup", "wave-1", map[string]any{"phase": "InProgress", "progress": map[string]any{"itemsBackedUp": int64(0), "totalItems": int64(120)}}, nil), metav1.CreateOptions{})
	c.dyn.Resource(demoGVR("podvolumebackups")).Namespace("velero").Create(ctx,
		demoVelero("PodVolumeBackup", "wave-1-orders-db-data", map[string]any{"phase": "InProgress", "progress": map[string]any{"bytesDone": int64(0), "totalBytes": 8 * gib}},
			map[string]any{"pod": map[string]any{"namespace": "shop", "name": "orders-db-0"}, "volume": "data"}), metav1.CreateOptions{})
}

func demoGVR(resource string) schema.GroupVersionResource {
	return schema.GroupVersionResource{Group: "velero.io", Version: "v1", Resource: resource}
}

func runDemoScript(ctx context.Context, src, dst demoCluster) {
	bg := context.Background()
	upd := metav1.UpdateOptions{}
	crt := metav1.CreateOptions{}
	velero := func(c demoCluster, res string, obj *unstructured.Unstructured, create bool) {
		r := c.dyn.Resource(demoGVR(res)).Namespace("velero")
		if create {
			r.Create(bg, obj, crt)
		} else {
			r.Update(bg, obj, upd)
		}
	}
	warn := func(c demoCluster, ns, kind, name, reason, msg string) {
		c.cs.CoreV1().Events(ns).Create(bg, &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Name: fmt.Sprintf("%s.%d", name, time.Now().UnixNano()), Namespace: ns},
			InvolvedObject: corev1.ObjectReference{Kind: kind, Namespace: ns, Name: name},
			Type:           corev1.EventTypeWarning, Reason: reason, Message: msg, Count: 1,
		}, crt)
	}
	pvbSpec := map[string]any{"pod": map[string]any{"namespace": "shop", "name": "orders-db-0"}, "volume": "data"}
	dpod := func(ns, name, app string) *corev1.Pod { return demoPod(ns, name, app, false) }

	var steps []func()
	// Source backup progresses.
	for i := 1; i <= 8; i++ {
		i := int64(i)
		steps = append(steps, func() {
			velero(src, "backups", demoVelero("Backup", "wave-1", map[string]any{"phase": "InProgress",
				"progress": map[string]any{"itemsBackedUp": i * 15, "totalItems": int64(120)}}, nil), false)
			velero(src, "podvolumebackups", demoVelero("PodVolumeBackup", "wave-1-orders-db-data", map[string]any{"phase": "InProgress",
				"progress": map[string]any{"bytesDone": i * gib, "totalBytes": 8 * gib}}, pvbSpec), false)
		})
	}
	steps = append(steps,
		func() {
			velero(src, "backups", demoVelero("Backup", "wave-1", map[string]any{"phase": "Completed",
				"progress": map[string]any{"itemsBackedUp": int64(120), "totalItems": int64(120)}}, nil), false)
			velero(src, "podvolumebackups", demoVelero("PodVolumeBackup", "wave-1-orders-db-data", map[string]any{"phase": "Completed",
				"progress": map[string]any{"bytesDone": 8 * gib, "totalBytes": 8 * gib}}, pvbSpec), false)
		},
		// Target restore starts; objects appear.
		func() {
			velero(dst, "restores", demoVelero("Restore", "wave-1-restore", map[string]any{"phase": "InProgress",
				"progress": map[string]any{"itemsRestored": int64(0), "totalItems": int64(120)}}, nil), true)
			velero(dst, "podvolumerestores", demoVelero("PodVolumeRestore", "wave-1-restore-orders-db-data", map[string]any{"phase": "InProgress",
				"progress": map[string]any{"bytesDone": int64(0), "totalBytes": 8 * gib}}, pvbSpec), true)
		},
		func() {
			core, apps := dst.cs.CoreV1(), dst.cs.AppsV1()
			core.PersistentVolumeClaims("shop").Create(bg, demoPVC("shop", "data-orders-db-0", "managed-csi-premium", false), crt)
			core.PersistentVolumeClaims("catalog").Create(bg, demoPVC("catalog", "catalog-cache", "azurefile-csi-premium", false), crt)
			apps.Deployments("shop").Create(bg, demoDeploy("shop", "orders-api", 3, 0), crt)
			apps.StatefulSets("shop").Create(bg, demoSTS("shop", "orders-db", 1, 0), crt)
			apps.Deployments("catalog").Create(bg, demoDeploy("catalog", "catalog", 2, 0), crt)
			for i := 0; i < 3; i++ {
				core.Pods("shop").Create(bg, dpod("shop", fmt.Sprintf("orders-api-6b8c-%d", i), "orders-api"), crt)
			}
			core.Pods("shop").Create(bg, dpod("shop", "orders-db-0", "orders-db"), crt)
			core.Pods("catalog").Create(bg, dpod("catalog", "catalog-7f2a-0", "catalog"), crt)
			core.Pods("catalog").Create(bg, dpod("catalog", "catalog-7f2a-1", "catalog"), crt)
			dst.cs.DiscoveryV1().EndpointSlices("shop").Create(bg, demoSlice("shop", "orders-api", 0), crt)
			dst.cs.DiscoveryV1().EndpointSlices("catalog").Create(bg, demoSlice("catalog", "catalog", 0), crt)
		},
		func() {
			core := dst.cs.CoreV1()
			core.PersistentVolumeClaims("shop").Update(bg, demoPVC("shop", "data-orders-db-0", "managed-csi-premium", true), upd)
			core.PersistentVolumeClaims("catalog").Update(bg, demoPVC("catalog", "catalog-cache", "azurefile-csi-premium", true), upd)
		},
		func() {
			msg := `Failed to pull image "europe-west1-docker.pkg.dev/my-project/apps/catalog:1.9.0": 403 Forbidden`
			for _, n := range []string{"catalog-7f2a-0", "catalog-7f2a-1"} {
				dst.cs.CoreV1().Pods("catalog").Update(bg, waitingPod(dpod("catalog", n, "catalog"), "ImagePullBackOff", "Back-off pulling image", 0, ""), upd)
				warn(dst, "catalog", "Pod", n, "Failed", msg)
			}
		},
	)
	for i := 1; i <= 8; i++ {
		i := int64(i)
		steps = append(steps, func() {
			velero(dst, "restores", demoVelero("Restore", "wave-1-restore", map[string]any{"phase": "InProgress",
				"progress": map[string]any{"itemsRestored": i * 15, "totalItems": int64(120)}}, nil), false)
			velero(dst, "podvolumerestores", demoVelero("PodVolumeRestore", "wave-1-restore-orders-db-data", map[string]any{"phase": "InProgress",
				"progress": map[string]any{"bytesDone": i * gib, "totalBytes": 8 * gib}}, pvbSpec), false)
			switch i {
			case 2:
				for j := 0; j < 3; j++ {
					dst.cs.CoreV1().Pods("shop").Update(bg, demoPod("shop", fmt.Sprintf("orders-api-6b8c-%d", j), "orders-api", true), upd)
				}
				dst.cs.AppsV1().Deployments("shop").Update(bg, demoDeploy("shop", "orders-api", 3, 3), upd)
				dst.cs.DiscoveryV1().EndpointSlices("shop").Update(bg, demoSlice("shop", "orders-api", 3), upd)
			case 3:
				dst.cs.CoreV1().Pods("shop").Update(bg, waitingPod(dpod("shop", "orders-db-0", "orders-db"), "CrashLoopBackOff",
					"back-off 20s restarting failed container=postgres", 1, "OOMKilled"), upd)
				warn(dst, "shop", "Pod", "orders-db-0", "BackOff", "Back-off restarting failed container postgres")
			case 5:
				for _, n := range []string{"catalog-7f2a-0", "catalog-7f2a-1"} {
					dst.cs.CoreV1().Pods("catalog").Update(bg, demoPod("catalog", n, "catalog", true), upd)
				}
				dst.cs.AppsV1().Deployments("catalog").Update(bg, demoDeploy("catalog", "catalog", 2, 2), upd)
				dst.cs.DiscoveryV1().EndpointSlices("catalog").Update(bg, demoSlice("catalog", "catalog", 2), upd)
			}
		})
	}
	steps = append(steps,
		func() {
			velero(dst, "restores", demoVelero("Restore", "wave-1-restore", map[string]any{"phase": "Completed", "warnings": int64(2),
				"progress": map[string]any{"itemsRestored": int64(120), "totalItems": int64(120)}}, nil), false)
			velero(dst, "podvolumerestores", demoVelero("PodVolumeRestore", "wave-1-restore-orders-db-data", map[string]any{"phase": "Completed",
				"progress": map[string]any{"bytesDone": 8 * gib, "totalBytes": 8 * gib}}, pvbSpec), false)
		},
		func() {
			dst.cs.CoreV1().Pods("shop").Update(bg, demoPod("shop", "orders-db-0", "orders-db", true), upd)
			dst.cs.AppsV1().StatefulSets("shop").Update(bg, demoSTS("shop", "orders-db", 1, 1), upd)
		},
		// Cutover: source scaled to zero.
		func() {
			src.cs.AppsV1().Deployments("shop").Update(bg, demoDeploy("shop", "orders-api", 0, 0), upd)
			for i := 0; i < 3; i++ {
				src.cs.CoreV1().Pods("shop").Delete(bg, fmt.Sprintf("orders-api-7d9f-%d", i), metav1.DeleteOptions{})
			}
			src.cs.DiscoveryV1().EndpointSlices("shop").Update(bg, demoSlice("shop", "orders-api", 0), upd)
		},
	)

	t := time.NewTicker(demoStep)
	defer t.Stop()
	for _, step := range steps {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			step()
		}
	}
}
