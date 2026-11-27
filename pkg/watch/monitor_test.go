package watch

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakediscovery "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

type recorder struct {
	mu     sync.Mutex
	events []Event
	ch     chan Event
}

func newRecorder() *recorder { return &recorder{ch: make(chan Event, 256)} }

func (r *recorder) sink(e Event) {
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
	r.ch <- e
}

func (r *recorder) waitFor(t *testing.T, desc string, pred func(Event) bool) Event {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case e := <-r.ch:
			if pred(e) {
				return e
			}
		case <-timeout:
			r.mu.Lock()
			defer r.mu.Unlock()
			t.Fatalf("timed out waiting for %s; got %+v", desc, r.events)
		}
	}
}

func (r *recorder) all() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Event(nil), r.events...)
}

func readyPod(name string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "shop"},
		Status: corev1.PodStatus{
			Phase:             corev1.PodRunning,
			Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			ContainerStatuses: []corev1.ContainerStatus{{Name: "api", Ready: true}},
		},
	}
}

func crashing(p *corev1.Pod, restarts int32) *corev1.Pod {
	p = p.DeepCopy()
	p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}}
	p.Status.ContainerStatuses = []corev1.ContainerStatus{{
		Name: "api", RestartCount: restarts,
		State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
			Reason: "CrashLoopBackOff", Message: "back-off 10s restarting failed container; DB_PASSWORD=hunter2",
		}},
		LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", ExitCode: 137}},
	}}
	return p
}

func deployment(ready int32) *appsv1.Deployment {
	two := int32(2)
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "orders-api", Namespace: "shop"},
		Spec:       appsv1.DeploymentSpec{Replicas: &two},
		Status:     appsv1.DeploymentStatus{ReadyReplicas: ready, UpdatedReplicas: 2},
	}
}

var veleroListKinds = map[schema.GroupVersionResource]string{
	{Group: "velero.io", Version: "v1", Resource: "backups"}:             "BackupList",
	{Group: "velero.io", Version: "v1", Resource: "restores"}:            "RestoreList",
	{Group: "velero.io", Version: "v1", Resource: "podvolumebackups"}:    "PodVolumeBackupList",
	{Group: "velero.io", Version: "v1", Resource: "podvolumerestores"}:   "PodVolumeRestoreList",
	{Group: "velero.io", Version: "v2alpha1", Resource: "datauploads"}:   "DataUploadList",
	{Group: "velero.io", Version: "v2alpha1", Resource: "datadownloads"}: "DataDownloadList",
}

func pvr(done, total int64, phase string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "velero.io/v1", "kind": "PodVolumeRestore",
		"metadata": map[string]any{"name": "restore-1-abc", "namespace": "velero"},
		"spec": map[string]any{
			"pod":    map[string]any{"namespace": "shop", "name": "orders-db-0"},
			"volume": "data",
		},
		"status": map[string]any{
			"phase":    phase,
			"progress": map[string]any{"bytesDone": done, "totalBytes": total},
		},
	}}
}

func TestMonitorEmitsChangesAndStaysReadOnly(t *testing.T) {
	healthy := readyPod("orders-api-1")
	alreadyBroken := crashing(readyPod("orders-api-2"), 3)
	cs := fake.NewClientset(healthy, alreadyBroken, deployment(2),
		&corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Name: "data", Namespace: "shop"},
			Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		},
		// Outside the watched namespace: must never be seen.
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "payments"}},
	)
	cs.Discovery().(*fakediscovery.FakeDiscovery).Resources = []*metav1.APIResourceList{{
		GroupVersion: "velero.io/v1",
		APIResources: []metav1.APIResource{{Name: "restores"}, {Name: "podvolumerestores"}},
	}}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), veleroListKinds, pvr(0, 1000, "InProgress"))

	rec := newRecorder()
	now := time.Unix(1_800_000_000, 0)
	var clock sync.Mutex
	mon := New(rec.sink, Options{Now: func() time.Time { clock.Lock(); defer clock.Unlock(); return now }},
		Target{Name: "target", Client: cs, Dynamic: dyn, Namespaces: []string{"shop"}, VeleroNamespace: "velero"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- mon.Run(ctx) }()

	synced := rec.waitFor(t, "synced", func(e Event) bool { return e.Reason == "Synced" })
	if !strings.Contains(synced.Message, "podvolumerestores.velero.io") || strings.Contains(synced.Message, "backups.velero.io") {
		t.Errorf("velero resources should follow discovery: %q", synced.Message)
	}

	initial := rec.all()
	var sawBroken, sawInflight bool
	for _, e := range initial {
		if e.Name == "orders-api-1" {
			t.Errorf("healthy pod should not be reported at start: %+v", e)
		}
		if e.Name == "orders-api-2" && e.Reason == "CrashLoopBackOff" && e.Initial {
			sawBroken = true
			if strings.Contains(e.Message, "hunter2") {
				t.Errorf("event message leaked a secret: %q", e.Message)
			}
		}
		if e.Kind == "PodVolumeRestore" && e.Initial && e.Reason == "InProgress" {
			sawInflight = true
		}
	}
	if !sawBroken || !sawInflight {
		t.Errorf("missing initial problem/in-flight events: %+v", initial)
	}

	ctxb := context.Background()
	if _, err := cs.CoreV1().Pods("shop").UpdateStatus(ctxb, crashing(healthy, 1), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	rec.waitFor(t, "crashloop", func(e Event) bool {
		return e.Name == "orders-api-1" && e.Reason == "CrashLoopBackOff" && e.Severity == SeverityError && !e.Initial
	})
	rec.waitFor(t, "restart", func(e Event) bool {
		return e.Name == "orders-api-1" && e.Reason == "Restarted" && strings.Contains(e.Message, "OOMKilled")
	})

	if _, err := cs.AppsV1().Deployments("shop").UpdateStatus(ctxb, deployment(0), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	rec.waitFor(t, "deployment down", func(e Event) bool {
		return e.Kind == "Deployment" && e.Severity == SeverityError && strings.Contains(e.Message, "ready 0/2")
	})

	pvrGVR := schema.GroupVersionResource{Group: "velero.io", Version: "v1", Resource: "podvolumerestores"}
	clock.Lock()
	now = now.Add(10 * time.Second)
	clock.Unlock()
	if _, err := dyn.Resource(pvrGVR).Namespace("velero").Update(ctxb, pvr(500, 1000, "InProgress"), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	prog := rec.waitFor(t, "progress", func(e Event) bool { return e.Reason == "Progress" })
	if !strings.Contains(prog.Message, "50%") || !strings.Contains(prog.Message, "/s") || !strings.Contains(prog.Message, "pod=shop/orders-db-0") {
		t.Errorf("unexpected progress message %q", prog.Message)
	}
	if _, err := dyn.Resource(pvrGVR).Namespace("velero").Update(ctxb, pvr(900, 1000, "Failed"), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	rec.waitFor(t, "transfer failed", func(e Event) bool {
		return e.Kind == "PodVolumeRestore" && e.Reason == "Failed" && e.Severity == SeverityError
	})

	sum := mon.Summary()
	var shop *NamespaceSummary
	for i := range sum {
		if sum[i].Namespace == "payments" {
			t.Errorf("namespace outside scope appeared in summary: %+v", sum[i])
		}
		if sum[i].Namespace == "shop" {
			shop = &sum[i]
		}
	}
	if shop == nil || shop.Pods != 2 || shop.PodsProblem != 2 || shop.WorkloadsDown != 1 || shop.PVCsBound != 1 || shop.Health != SeverityError {
		t.Errorf("unexpected shop summary %+v", shop)
	}

	// Recover the crashing pod: its incident must be resolved but kept.
	if _, err := cs.CoreV1().Pods("shop").UpdateStatus(ctxb, healthy, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	rec.waitFor(t, "recovered", func(e Event) bool { return e.Name == "orders-api-1" && e.Reason == "Ready" })
	var resolved, startProblem, transferFailed bool
	for _, inc := range mon.Incidents() {
		switch {
		case inc.Name == "orders-api-1":
			resolved = inc.ResolvedAt != nil && inc.Resolution == "Ready" && !inc.PresentAtStart &&
				strings.Join(inc.Reasons, ",") == "CrashLoopBackOff"
		case inc.Name == "orders-api-2":
			startProblem = inc.PresentAtStart && inc.ResolvedAt == nil
		case inc.Kind == "PodVolumeRestore":
			transferFailed = inc.Severity == SeverityError && inc.ResolvedAt == nil
		}
	}
	if !resolved || !startProblem || !transferFailed {
		t.Errorf("unexpected incidents (resolved=%v startProblem=%v transferFailed=%v): %+v",
			resolved, startProblem, transferFailed, mon.Incidents())
	}
	if inc := mon.Incidents(); len(inc) == 0 || inc[0].ResolvedAt != nil {
		t.Error("open incidents must be listed first")
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// The monitor itself must only list and watch. The UpdateStatus calls
	// above are the test simulating the cluster, so they are excluded.
	for _, a := range cs.Actions() {
		if a.GetVerb() == "update" {
			continue
		}
		if v := a.GetVerb(); v != "list" && v != "watch" && v != "get" {
			t.Errorf("monitor issued non-read action %s %s", v, a.GetResource().Resource)
		}
	}
	for _, a := range dyn.Actions() {
		if _, ok := a.(k8stesting.UpdateAction); ok {
			continue
		}
		if v := a.GetVerb(); v != "list" && v != "watch" {
			t.Errorf("monitor issued non-read dynamic action %s", v)
		}
	}
}

func TestTransferStatus(t *testing.T) {
	tr := transferStatus(pvr(512*1024*1024, 2*1024*1024*1024, "InProgress"))
	if tr.Reason != "InProgress" || tr.Severity != SeverityInfo || !strings.Contains(tr.Detail, "25% (512.0 MiB / 2.0 GiB)") {
		t.Errorf("unexpected %+v", tr)
	}
	restore := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "velero.io/v1", "kind": "Restore",
		"metadata": map[string]any{"name": "r1", "namespace": "velero"},
		"status": map[string]any{"phase": "PartiallyFailed", "errors": int64(2), "warnings": int64(5),
			"progress": map[string]any{"itemsRestored": int64(40), "totalItems": int64(42)}},
	}}
	tr = transferStatus(restore)
	if tr.Severity != SeverityError || !strings.Contains(tr.Detail, "errors=2 warnings=5") || !strings.Contains(tr.Detail, "40 / 42 items") {
		t.Errorf("unexpected %+v", tr)
	}
}

func TestPodStatusReasons(t *testing.T) {
	p := readyPod("x")
	if st := podStatus(p); st.Reason != "Ready" || st.Severity != SeverityInfo {
		t.Errorf("ready pod: %+v", st)
	}
	pending := &corev1.Pod{Status: corev1.PodStatus{Phase: corev1.PodPending, Conditions: []corev1.PodCondition{{
		Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Message: "0/3 nodes are available: 3 Insufficient cpu",
	}}}}
	if st := podStatus(pending); st.Reason != "Unschedulable" || st.Severity != SeverityWarning {
		t.Errorf("unschedulable pod: %+v", st)
	}
	pull := &corev1.Pod{Status: corev1.PodStatus{Phase: corev1.PodPending, ContainerStatuses: []corev1.ContainerStatus{{
		Name: "api", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}},
	}}}}
	if st := podStatus(pull); st.Reason != "ImagePullBackOff" || st.Severity != SeverityError {
		t.Errorf("image pull pod: %+v", st)
	}
}

func TestHumanBytes(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 5 << 30: "5.0 GiB"} {
		if got := HumanBytes(n); got != want {
			t.Errorf("HumanBytes(%d) = %q, want %q", n, got, want)
		}
	}
}
