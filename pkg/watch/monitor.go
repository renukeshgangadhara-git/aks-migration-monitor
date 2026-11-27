package watch

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

// Target is one cluster to observe.
type Target struct {
	// Name is the role label shown in events ("source", "target").
	Name    string
	Client  kubernetes.Interface
	Dynamic dynamic.Interface
	// Namespaces to watch. Empty means all namespaces.
	Namespaces []string
	// VeleroNamespace enables Velero CR tracking when set and the CRDs exist.
	VeleroNamespace string
}

// veleroResources are tracked when served by the cluster.
var veleroResources = []schema.GroupVersionResource{
	{Group: "velero.io", Version: "v1", Resource: "backups"},
	{Group: "velero.io", Version: "v1", Resource: "restores"},
	{Group: "velero.io", Version: "v1", Resource: "podvolumebackups"},
	{Group: "velero.io", Version: "v1", Resource: "podvolumerestores"},
	{Group: "velero.io", Version: "v2alpha1", Resource: "datauploads"},
	{Group: "velero.io", Version: "v2alpha1", Resource: "datadownloads"},
}

// Options tune a Monitor.
type Options struct {
	Logger *slog.Logger
	// EventRepeatInterval suppresses repeats of the same Kubernetes Warning
	// event (same object and reason) within this window. Default 1 minute.
	EventRepeatInterval time.Duration
	// ProgressStep is the percentage step between transfer progress events. Default 10.
	ProgressStep int
	Now          func() time.Time
}

// Monitor watches targets and emits Events for state changes.
type Monitor struct {
	targets []Target
	sink    func(Event)
	opts    Options

	mu        sync.Mutex
	status    map[string]map[string]Status // cluster -> key -> status
	restarts  map[string]int32
	slices    map[string]map[string]int // cluster/ns/service -> slice -> ready
	epReady   map[string]int
	progress  map[string]progressMark
	lastEvent map[string]time.Time
	tracked   map[string][]string // cluster -> watched resource descriptions
	incidents []*Incident
	open      map[string]*Incident // cluster/kind/ns/name -> open incident
	synced    bool
}

type progressMark struct {
	bucket int
	done   int64
	at     time.Time
	errs   int64
	warns  int64
}

// New creates a monitor. sink is called for every event; it must not block for long.
func New(sink func(Event), opts Options, targets ...Target) *Monitor {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.EventRepeatInterval == 0 {
		opts.EventRepeatInterval = time.Minute
	}
	if opts.ProgressStep <= 0 {
		opts.ProgressStep = 10
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Monitor{
		targets: targets, sink: sink, opts: opts,
		status:    map[string]map[string]Status{},
		restarts:  map[string]int32{},
		slices:    map[string]map[string]int{},
		epReady:   map[string]int{},
		progress:  map[string]progressMark{},
		lastEvent: map[string]time.Time{},
		tracked:   map[string][]string{},
		open:      map[string]*Incident{},
	}
}

// Run starts all watches, waits for the initial sync, then blocks until ctx ends.
func (m *Monitor) Run(ctx context.Context) error {
	var syncs []cache.InformerSynced
	for _, t := range m.targets {
		s, err := m.start(ctx, t)
		if err != nil {
			return fmt.Errorf("%s: %w", t.Name, err)
		}
		syncs = append(syncs, s...)
	}
	if !cache.WaitForCacheSync(ctx.Done(), syncs...) {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("watch caches did not sync")
	}
	m.mu.Lock()
	m.synced = true
	m.mu.Unlock()
	for _, t := range m.targets {
		m.emit(Event{Cluster: t.Name, Kind: "Monitor", Name: t.Name, Reason: "Synced", Severity: SeverityInfo,
			Message: fmt.Sprintf("watching %s", joinSorted(m.trackedFor(t.Name)))})
	}
	<-ctx.Done()
	return nil
}

func (m *Monitor) trackedFor(cluster string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.tracked[cluster]...)
}

func (m *Monitor) start(ctx context.Context, t Target) ([]cache.InformerSynced, error) {
	namespaces := t.Namespaces
	if len(namespaces) == 0 {
		namespaces = []string{metav1.NamespaceAll}
	}
	var syncs []cache.InformerSynced
	for _, ns := range namespaces {
		// Resync period 0: no periodic relists, only watch events.
		f := informers.NewSharedInformerFactoryWithOptions(t.Client, 0, informers.WithNamespace(ns))
		add := func(inf cache.SharedIndexInformer, h cache.ResourceEventHandler) error {
			if _, err := inf.AddEventHandler(h); err != nil {
				return err
			}
			syncs = append(syncs, inf.HasSynced)
			return nil
		}
		handlers := []struct {
			inf cache.SharedIndexInformer
			h   cache.ResourceEventHandler
		}{
			{f.Core().V1().Pods().Informer(), m.podHandler(t.Name)},
			{f.Core().V1().PersistentVolumeClaims().Informer(), m.pvcHandler(t.Name)},
			{f.Apps().V1().Deployments().Informer(), m.workloadHandler(t.Name)},
			{f.Apps().V1().StatefulSets().Informer(), m.workloadHandler(t.Name)},
			{f.Discovery().V1().EndpointSlices().Informer(), m.endpointHandler(t.Name)},
			{f.Core().V1().Events().Informer(), m.k8sEventHandler(t.Name)},
		}
		for _, h := range handlers {
			if err := add(h.inf, h.h); err != nil {
				return nil, err
			}
		}
		f.Start(ctx.Done())
	}
	m.mu.Lock()
	m.tracked[t.Name] = append(m.tracked[t.Name], "pods", "persistentvolumeclaims", "deployments", "statefulsets", "endpointslices", "events")
	m.mu.Unlock()

	if t.VeleroNamespace != "" && t.Dynamic != nil {
		gvrs := m.servedVelero(t)
		if len(gvrs) > 0 {
			df := dynamicinformer.NewFilteredDynamicSharedInformerFactory(t.Dynamic, 0, t.VeleroNamespace, nil)
			for _, gvr := range gvrs {
				inf := df.ForResource(gvr).Informer()
				if _, err := inf.AddEventHandler(m.transferHandler(t.Name)); err != nil {
					return nil, err
				}
				syncs = append(syncs, inf.HasSynced)
				m.mu.Lock()
				m.tracked[t.Name] = append(m.tracked[t.Name], gvr.Resource+"."+gvr.Group)
				m.mu.Unlock()
			}
			df.Start(ctx.Done())
		}
	}
	return syncs, nil
}

// servedVelero returns the Velero resources the cluster actually serves, using
// read-only discovery.
func (m *Monitor) servedVelero(t Target) []schema.GroupVersionResource {
	served := map[string]bool{}
	for _, gv := range []string{"velero.io/v1", "velero.io/v2alpha1"} {
		list, err := t.Client.Discovery().ServerResourcesForGroupVersion(gv)
		if err != nil {
			if !apierrors.IsNotFound(err) {
				m.opts.Logger.Warn("velero discovery failed", "cluster", t.Name, "groupVersion", gv, "err", err)
			}
			continue
		}
		for _, r := range list.APIResources {
			served[gv+"/"+r.Name] = true
		}
	}
	var out []schema.GroupVersionResource
	for _, gvr := range veleroResources {
		if served[gvr.GroupVersion().String()+"/"+gvr.Resource] {
			out = append(out, gvr)
		}
	}
	if len(out) == 0 {
		m.opts.Logger.Info("velero CRDs not found; transfer tracking disabled", "cluster", t.Name)
	}
	return out
}

func (m *Monitor) emit(e Event) {
	if e.Time.IsZero() {
		e.Time = m.opts.Now()
	}
	m.sink(e)
}

// setStatus records st and returns the previous status, if any.
func (m *Monitor) setStatus(cluster string, st Status) (prev Status, existed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	byKey := m.status[cluster]
	if byKey == nil {
		byKey = map[string]Status{}
		m.status[cluster] = byKey
	}
	key := st.Kind + "/" + st.Namespace + "/" + st.Name
	prev, existed = byKey[key]
	byKey[key] = st
	m.trackIncident(cluster, st, !existed)
	return prev, existed
}

func (m *Monitor) deleteStatus(cluster, kind, ns, name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.status[cluster], kind+"/"+ns+"/"+name)
	if inc := m.open[cluster+"/"+kind+"/"+ns+"/"+name]; inc != nil {
		m.resolve(inc, "deleted")
	}
}

// maxIncidents bounds memory; the oldest resolved incidents are dropped first.
const maxIncidents = 2000

// trackIncident opens, updates or resolves the incident for an object.
// Caller holds m.mu.
func (m *Monitor) trackIncident(cluster string, st Status, firstSight bool) {
	key := cluster + "/" + st.Kind + "/" + st.Namespace + "/" + st.Name
	inc := m.open[key]
	now := m.opts.Now()
	if st.Severity == SeverityInfo {
		if inc != nil {
			m.resolve(inc, st.Reason)
		}
		return
	}
	if inc == nil {
		inc = &Incident{Cluster: cluster, Kind: st.Kind, Namespace: st.Namespace, Name: st.Name,
			FirstSeen: now, PresentAtStart: firstSight && !m.synced}
		m.open[key] = inc
		m.incidents = append(m.incidents, inc)
		m.trimIncidents()
	}
	inc.LastSeen = now
	inc.Detail = st.Detail
	if st.Severity.rank() > inc.Severity.rank() {
		inc.Severity = st.Severity
	}
	if n := len(inc.Reasons); n == 0 || inc.Reasons[n-1] != st.Reason {
		inc.Reasons = append(inc.Reasons, st.Reason)
	}
}

func (m *Monitor) resolve(inc *Incident, how string) {
	now := m.opts.Now()
	inc.ResolvedAt = &now
	inc.Resolution = how
	delete(m.open, inc.Cluster+"/"+inc.Kind+"/"+inc.Namespace+"/"+inc.Name)
}

func (m *Monitor) trimIncidents() {
	for len(m.incidents) > maxIncidents {
		drop := -1
		for i, inc := range m.incidents {
			if inc.ResolvedAt != nil {
				drop = i
				break
			}
		}
		if drop < 0 {
			drop = 0
		}
		m.incidents = append(m.incidents[:drop], m.incidents[drop+1:]...)
	}
}

// Incidents returns copies of all incidents: open ones first, then resolved,
// each group newest first.
func (m *Monitor) Incidents() []Incident {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Incident, 0, len(m.incidents))
	for _, inc := range m.incidents {
		c := *inc
		c.Reasons = append([]string(nil), inc.Reasons...)
		if inc.ResolvedAt != nil {
			t := *inc.ResolvedAt
			c.ResolvedAt = &t
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ai, aj := out[i].ResolvedAt == nil, out[j].ResolvedAt == nil
		if ai != aj {
			return ai
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out
}

func statusEvent(cluster string, st Status, initial bool) Event {
	return Event{Cluster: cluster, Kind: st.Kind, Namespace: st.Namespace, Name: st.Name,
		Reason: st.Reason, Severity: st.Severity, Message: st.Detail, Initial: initial}
}

// observe emits on change. During the initial list only non-info states are
// reported, so monitoring a healthy cluster starts quietly.
// Pod details (e.g. back-off timers) change constantly, so pods only report
// reason changes; other kinds also report detail changes such as "ready 2/3".
func (m *Monitor) observe(cluster string, st Status, initial bool) {
	prev, existed := m.setStatus(cluster, st)
	changed := !existed || prev.Reason != st.Reason || (st.Kind != "Pod" && prev.Detail != st.Detail)
	if !changed || (initial && st.Severity == SeverityInfo) {
		return
	}
	m.emit(statusEvent(cluster, st, initial))
}

func detailed(add func(obj any, initial bool), update func(old, obj any), del func(obj any)) cache.ResourceEventHandler {
	return cache.ResourceEventHandlerDetailedFuncs{
		AddFunc:    add,
		UpdateFunc: update,
		DeleteFunc: func(obj any) {
			if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				obj = d.Obj
			}
			del(obj)
		},
	}
}

func (m *Monitor) podHandler(cluster string) cache.ResourceEventHandler {
	handle := func(obj any, initial bool) {
		p, ok := obj.(*corev1.Pod)
		if !ok {
			return
		}
		m.observe(cluster, podStatus(p), initial)
		key := cluster + "/" + p.Namespace + "/" + p.Name
		n := podRestarts(p)
		m.mu.Lock()
		prev, seen := m.restarts[key]
		m.restarts[key] = n
		m.mu.Unlock()
		if seen && n > prev {
			msg := fmt.Sprintf("restarts %d -> %d", prev, n)
			if lt := lastTermination(p); lt != "" {
				msg += "; " + lt
			}
			m.emit(Event{Cluster: cluster, Kind: "Pod", Namespace: p.Namespace, Name: p.Name,
				Reason: "Restarted", Severity: SeverityWarning, Message: clean(msg)})
		}
	}
	return detailed(handle, func(_, obj any) { handle(obj, false) }, func(obj any) {
		p, ok := obj.(*corev1.Pod)
		if !ok {
			return
		}
		m.deleteStatus(cluster, "Pod", p.Namespace, p.Name)
		m.mu.Lock()
		delete(m.restarts, cluster+"/"+p.Namespace+"/"+p.Name)
		m.mu.Unlock()
		m.emit(Event{Cluster: cluster, Kind: "Pod", Namespace: p.Namespace, Name: p.Name, Reason: "Deleted", Severity: SeverityInfo})
	})
}

func (m *Monitor) pvcHandler(cluster string) cache.ResourceEventHandler {
	handle := func(obj any, initial bool) {
		if c, ok := obj.(*corev1.PersistentVolumeClaim); ok {
			m.observe(cluster, pvcStatus(c), initial)
		}
	}
	return detailed(handle, func(_, obj any) { handle(obj, false) }, func(obj any) {
		if c, ok := obj.(*corev1.PersistentVolumeClaim); ok {
			m.deleteStatus(cluster, "PersistentVolumeClaim", c.Namespace, c.Name)
			m.emit(Event{Cluster: cluster, Kind: "PersistentVolumeClaim", Namespace: c.Namespace, Name: c.Name,
				Reason: "Deleted", Severity: SeverityWarning})
		}
	})
}

func (m *Monitor) workloadHandler(cluster string) cache.ResourceEventHandler {
	status := func(obj any) (Status, bool) {
		switch w := obj.(type) {
		case *appsv1.Deployment:
			return deploymentStatus(w), true
		case *appsv1.StatefulSet:
			return statefulSetStatus(w), true
		}
		return Status{}, false
	}
	handle := func(obj any, initial bool) {
		if st, ok := status(obj); ok {
			m.observe(cluster, st, initial)
		}
	}
	return detailed(handle, func(_, obj any) { handle(obj, false) }, func(obj any) {
		if st, ok := status(obj); ok {
			m.deleteStatus(cluster, st.Kind, st.Namespace, st.Name)
			m.emit(Event{Cluster: cluster, Kind: st.Kind, Namespace: st.Namespace, Name: st.Name, Reason: "Deleted", Severity: SeverityWarning})
		}
	})
}

func (m *Monitor) endpointHandler(cluster string) cache.ResourceEventHandler {
	update := func(obj any, initial bool, deleted bool) {
		s, ok := obj.(*discoveryv1.EndpointSlice)
		if !ok {
			return
		}
		svc := s.Labels[discoveryv1.LabelServiceName]
		if svc == "" {
			return
		}
		key := cluster + "/" + s.Namespace + "/" + svc
		m.mu.Lock()
		bySlice := m.slices[key]
		if bySlice == nil {
			bySlice = map[string]int{}
			m.slices[key] = bySlice
		}
		if deleted {
			delete(bySlice, s.Name)
		} else {
			bySlice[s.Name] = readyEndpoints(s)
		}
		total := 0
		for _, n := range bySlice {
			total += n
		}
		prev, seen := m.epReady[key]
		m.epReady[key] = total
		m.mu.Unlock()
		if initial || (seen && prev == total) {
			return
		}
		sev := SeverityInfo
		if total == 0 {
			sev = SeverityWarning
		}
		m.emit(Event{Cluster: cluster, Kind: "Service", Namespace: s.Namespace, Name: svc, Reason: "Endpoints",
			Severity: sev, Message: fmt.Sprintf("ready endpoints %d -> %d", prev, total)})
	}
	return detailed(
		func(obj any, initial bool) { update(obj, initial, false) },
		func(_, obj any) { update(obj, false, false) },
		func(obj any) { update(obj, false, true) },
	)
}

// k8sEventHandler forwards new Warning events (admission denials, attach
// failures, failed mounts, image pulls) with repeat suppression.
func (m *Monitor) k8sEventHandler(cluster string) cache.ResourceEventHandler {
	handle := func(obj any, initial bool) {
		e, ok := obj.(*corev1.Event)
		if !ok || initial || e.Type != corev1.EventTypeWarning {
			return
		}
		io := e.InvolvedObject
		key := cluster + "/" + io.Kind + "/" + e.Namespace + "/" + io.Name + "/" + e.Reason
		now := m.opts.Now()
		m.mu.Lock()
		last, seen := m.lastEvent[key]
		if seen && now.Sub(last) < m.opts.EventRepeatInterval {
			m.mu.Unlock()
			return
		}
		m.lastEvent[key] = now
		m.mu.Unlock()
		msg := e.Message
		if e.Count > 1 {
			msg = fmt.Sprintf("%s (x%d)", msg, e.Count)
		}
		m.emit(Event{Cluster: cluster, Kind: io.Kind, Namespace: e.Namespace, Name: io.Name,
			Reason: e.Reason, Severity: SeverityWarning, Message: clean(msg)})
	}
	return detailed(handle, func(_, obj any) { handle(obj, false) }, func(any) {})
}

func (m *Monitor) transferHandler(cluster string) cache.ResourceEventHandler {
	handle := func(obj any, initial bool) {
		u, ok := obj.(*unstructured.Unstructured)
		if !ok {
			return
		}
		t := transferStatus(u)
		prevSt, existed := m.setStatus(cluster, t.Status)
		key := cluster + "/" + t.Kind + "/" + t.Namespace + "/" + t.Name
		now := m.opts.Now()

		m.mu.Lock()
		prev, seen := m.progress[key]
		bucket := -1
		if t.total > 0 {
			bucket = int(t.done*100/t.total) / m.opts.ProgressStep
		}
		mark := progressMark{bucket: bucket, done: t.done, at: now, errs: t.errors, warns: t.warnings}
		m.progress[key] = mark
		m.mu.Unlock()

		if initial {
			// Report in-flight and failed transfers that predate monitoring,
			// but not the history of completed ones.
			if !t.terminal || t.Severity == SeverityError {
				m.emit(statusEvent(cluster, t.Status, true))
			}
			return
		}
		phaseChanged := !existed || prevSt.Reason != t.Reason
		switch {
		case seen && t.errors > prev.errs:
			m.emit(Event{Cluster: cluster, Kind: t.Kind, Namespace: t.Namespace, Name: t.Name, Reason: "Errors",
				Severity: SeverityError, Message: t.Detail})
		case seen && t.warnings > prev.warns:
			m.emit(Event{Cluster: cluster, Kind: t.Kind, Namespace: t.Namespace, Name: t.Name, Reason: "Warnings",
				Severity: SeverityWarning, Message: t.Detail})
		case phaseChanged:
			m.emit(statusEvent(cluster, t.Status, false))
		case seen && bucket > prev.bucket && !t.terminal:
			msg := t.Detail
			if t.unit == "bytes" && now.After(prev.at) && t.done > prev.done {
				rate := float64(t.done-prev.done) / now.Sub(prev.at).Seconds()
				msg += fmt.Sprintf(" at %s/s", HumanBytes(int64(rate)))
			}
			m.emit(Event{Cluster: cluster, Kind: t.Kind, Namespace: t.Namespace, Name: t.Name, Reason: "Progress",
				Severity: SeverityInfo, Message: msg})
		}
	}
	return detailed(handle, func(_, obj any) { handle(obj, false) }, func(obj any) {
		if u, ok := obj.(*unstructured.Unstructured); ok {
			m.deleteStatus(cluster, u.GetKind(), u.GetNamespace(), u.GetName())
		}
	})
}

// Clusters returns the monitored cluster role names in order.
func (m *Monitor) Clusters() []string {
	out := make([]string, len(m.targets))
	for i, t := range m.targets {
		out[i] = t.Name
	}
	return out
}

// Statuses returns the latest status of every tracked object, sorted.
func (m *Monitor) Statuses(cluster string) []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Status, 0, len(m.status[cluster]))
	for _, s := range m.status[cluster] {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Name < b.Name
	})
	return out
}

// Summary aggregates statuses per cluster and namespace.
func (m *Monitor) Summary() []NamespaceSummary {
	byKey := map[string]*NamespaceSummary{}
	var keys []string
	for _, t := range m.targets {
		for _, st := range m.Statuses(t.Name) {
			k := t.Name + "/" + st.Namespace
			s := byKey[k]
			if s == nil {
				s = &NamespaceSummary{Cluster: t.Name, Namespace: st.Namespace, Health: SeverityInfo}
				byKey[k] = s
				keys = append(keys, k)
			}
			if st.Severity.rank() > s.Health.rank() {
				s.Health = st.Severity
			}
			bad := st.Severity != SeverityInfo
			switch st.Kind {
			case "Pod":
				s.Pods++
				if st.Reason == "Ready" || st.Reason == "Completed" {
					s.PodsReady++
				}
				if bad {
					s.PodsProblem++
				}
			case "Deployment", "StatefulSet":
				s.Workloads++
				if bad {
					s.WorkloadsDown++
				}
			case "PersistentVolumeClaim":
				s.PVCs++
				if st.Reason == "Bound" {
					s.PVCsBound++
				}
				if bad {
					s.PVCsProblem++
				}
			default:
				s.Transfers++
				if st.Severity == SeverityError {
					s.TransfersBad++
				}
			}
		}
	}
	sort.Strings(keys)
	out := make([]NamespaceSummary, 0, len(keys))
	for _, k := range keys {
		out = append(out, *byKey[k])
	}
	return out
}

func joinSorted(s []string) string {
	s = append([]string(nil), s...)
	sort.Strings(s)
	out := ""
	for i, v := range s {
		if i > 0 {
			out += ", "
		}
		out += v
	}
	return out
}
