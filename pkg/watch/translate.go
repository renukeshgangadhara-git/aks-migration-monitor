package watch

import (
	"fmt"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"aksmig/pkg/redact"
)

const maxMessage = 300

func clean(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxMessage {
		s = s[:maxMessage] + "…"
	}
	return redact.String(s)
}

// problemWaitingReasons are container waiting reasons that indicate failure.
var problemWaitingReasons = map[string]bool{
	"ImagePullBackOff":           true,
	"ErrImagePull":               true,
	"InvalidImageName":           true,
	"CrashLoopBackOff":           true,
	"CreateContainerConfigError": true,
	"CreateContainerError":       true,
	"RunContainerError":          true,
	"ErrImageNeverPull":          true,
}

// podStatus derives a single reason for a pod.
func podStatus(p *corev1.Pod) Status {
	st := Status{Kind: "Pod", Namespace: p.Namespace, Name: p.Name}
	set := func(reason string, sev Severity, detail string) Status {
		st.Reason, st.Severity, st.Detail = reason, sev, clean(detail)
		return st
	}
	if p.DeletionTimestamp != nil {
		return set("Terminating", SeverityInfo, "")
	}
	all := append(append([]corev1.ContainerStatus{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...)
	for _, cs := range all {
		if w := cs.State.Waiting; w != nil && problemWaitingReasons[w.Reason] {
			return set(w.Reason, SeverityError, fmt.Sprintf("container %s: %s", cs.Name, w.Message))
		}
	}
	switch p.Status.Phase {
	case corev1.PodFailed:
		return set("Failed", SeverityError, p.Status.Reason+" "+p.Status.Message)
	case corev1.PodSucceeded:
		return set("Completed", SeverityInfo, "")
	case corev1.PodPending:
		for _, c := range p.Status.Conditions {
			if c.Type == corev1.PodScheduled && c.Status == corev1.ConditionFalse {
				return set("Unschedulable", SeverityWarning, c.Message)
			}
		}
		return set("Pending", SeverityInfo, "")
	}
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			if c.Status == corev1.ConditionTrue {
				return set("Ready", SeverityInfo, "")
			}
			return set("NotReady", SeverityWarning, c.Message)
		}
	}
	return set(string(p.Status.Phase), SeverityInfo, "")
}

func podRestarts(p *corev1.Pod) int32 {
	var n int32
	for _, cs := range p.Status.ContainerStatuses {
		n += cs.RestartCount
	}
	return n
}

// lastTermination returns the most recent termination reason, e.g. OOMKilled.
func lastTermination(p *corev1.Pod) string {
	for _, cs := range p.Status.ContainerStatuses {
		if t := cs.LastTerminationState.Terminated; t != nil && t.Reason != "" {
			return fmt.Sprintf("container %s last terminated: %s (exit %d)", cs.Name, t.Reason, t.ExitCode)
		}
	}
	return ""
}

func pvcStatus(c *corev1.PersistentVolumeClaim) Status {
	st := Status{Kind: "PersistentVolumeClaim", Namespace: c.Namespace, Name: c.Name, Reason: string(c.Status.Phase)}
	sc := ""
	if c.Spec.StorageClassName != nil {
		sc = *c.Spec.StorageClassName
	}
	switch c.Status.Phase {
	case corev1.ClaimLost:
		st.Severity = SeverityError
	default:
		st.Severity = SeverityInfo
	}
	if st.Reason == "" {
		st.Reason = "Pending"
	}
	st.Detail = clean(fmt.Sprintf("storageClass=%s volume=%s", sc, c.Spec.VolumeName))
	return st
}

func replicaStatus(kind, ns, name string, desired, ready, updated int32) Status {
	st := Status{Kind: kind, Namespace: ns, Name: name, Reason: "Replicas",
		Detail: fmt.Sprintf("ready %d/%d (updated %d)", ready, desired, updated)}
	switch {
	case desired == 0:
		st.Reason, st.Severity = "ScaledToZero", SeverityInfo
	case ready == 0:
		st.Severity = SeverityError
	case ready < desired:
		st.Severity = SeverityWarning
	default:
		st.Severity = SeverityInfo
	}
	return st
}

func deploymentStatus(d *appsv1.Deployment) Status {
	return replicaStatus("Deployment", d.Namespace, d.Name, replicas(d.Spec.Replicas), d.Status.ReadyReplicas, d.Status.UpdatedReplicas)
}

func statefulSetStatus(s *appsv1.StatefulSet) Status {
	return replicaStatus("StatefulSet", s.Namespace, s.Name, replicas(s.Spec.Replicas), s.Status.ReadyReplicas, s.Status.UpdatedReplicas)
}

func replicas(p *int32) int32 {
	if p == nil {
		return 1
	}
	return *p
}

func readyEndpoints(s *discoveryv1.EndpointSlice) int {
	n := 0
	for _, e := range s.Endpoints {
		if e.Conditions.Ready == nil || *e.Conditions.Ready {
			n++
		}
	}
	return n
}

// transferStatus reads Velero Backup/Restore/PodVolume*/DataUpload/DataDownload objects.
type transfer struct {
	Status
	done, total int64 // bytes or items
	unit        string
	errors      int64
	warnings    int64
	terminal    bool
}

var failedPhases = map[string]bool{"Failed": true, "PartiallyFailed": true, "FailedValidation": true, "Canceled": true}
var terminalPhases = map[string]bool{"Completed": true, "Failed": true, "PartiallyFailed": true, "FailedValidation": true, "Canceled": true, "Deleting": true}

func transferStatus(u *unstructured.Unstructured) transfer {
	t := transfer{Status: Status{Kind: u.GetKind(), Namespace: u.GetNamespace(), Name: u.GetName()}}
	phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
	if phase == "" {
		phase = "New"
	}
	t.Reason = phase
	t.terminal = terminalPhases[phase]
	t.Severity = SeverityInfo
	if failedPhases[phase] {
		t.Severity = SeverityError
	}
	switch u.GetKind() {
	case "Backup":
		t.done, t.total, t.unit = num(u, "status", "progress", "itemsBackedUp"), num(u, "status", "progress", "totalItems"), "items"
	case "Restore":
		t.done, t.total, t.unit = num(u, "status", "progress", "itemsRestored"), num(u, "status", "progress", "totalItems"), "items"
	default:
		t.done, t.total, t.unit = num(u, "status", "progress", "bytesDone"), num(u, "status", "progress", "totalBytes"), "bytes"
	}
	if t.total > 0 {
		t.Progress = &Progress{Done: t.done, Total: t.total, Unit: t.unit}
	}
	t.errors = num(u, "status", "errors")
	t.warnings = num(u, "status", "warnings")
	var target string
	switch u.GetKind() {
	case "PodVolumeBackup", "PodVolumeRestore":
		pns, _, _ := unstructured.NestedString(u.Object, "spec", "pod", "namespace")
		pn, _, _ := unstructured.NestedString(u.Object, "spec", "pod", "name")
		vol, _, _ := unstructured.NestedString(u.Object, "spec", "volume")
		target = fmt.Sprintf("pod=%s/%s volume=%s", pns, pn, vol)
	case "DataUpload":
		pvc, _, _ := unstructured.NestedString(u.Object, "spec", "sourcePVC")
		ns, _, _ := unstructured.NestedString(u.Object, "spec", "sourceNamespace")
		target = fmt.Sprintf("pvc=%s/%s", ns, pvc)
	case "DataDownload":
		pvc, _, _ := unstructured.NestedString(u.Object, "spec", "targetVolume", "pvc")
		ns, _, _ := unstructured.NestedString(u.Object, "spec", "targetVolume", "namespace")
		target = fmt.Sprintf("pvc=%s/%s", ns, pvc)
	}
	parts := []string{}
	if target != "" {
		parts = append(parts, target)
	}
	if t.total > 0 {
		parts = append(parts, progressText(t.done, t.total, t.unit))
	}
	if t.errors > 0 || t.warnings > 0 {
		parts = append(parts, fmt.Sprintf("errors=%d warnings=%d", t.errors, t.warnings))
	}
	if msg, _, _ := unstructured.NestedString(u.Object, "status", "message"); msg != "" {
		parts = append(parts, msg)
	}
	if reason, _, _ := unstructured.NestedString(u.Object, "status", "failureReason"); reason != "" {
		parts = append(parts, reason)
	}
	t.Detail = clean(strings.Join(parts, " "))
	return t
}

func num(u *unstructured.Unstructured, fields ...string) int64 {
	v, ok, _ := unstructured.NestedFieldNoCopy(u.Object, fields...)
	if !ok {
		return 0
	}
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case int32:
		return int64(n)
	case float64:
		return int64(n)
	}
	return 0
}

func progressText(done, total int64, unit string) string {
	pct := float64(done) / float64(total) * 100
	if unit == "bytes" {
		return fmt.Sprintf("%.0f%% (%s / %s)", pct, HumanBytes(done), HumanBytes(total))
	}
	return fmt.Sprintf("%.0f%% (%d / %d %s)", pct, done, total, unit)
}

// HumanBytes formats a byte count with binary units.
func HumanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
