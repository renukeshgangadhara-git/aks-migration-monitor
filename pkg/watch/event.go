// Package watch streams live migration state from source and target clusters
// using Kubernetes watches only (one initial LIST per resource, then WATCH;
// no polling and no periodic resync). It never creates or changes anything.
package watch

import (
	"time"
)

// Severity of a monitor event.
type Severity string

const (
	SeverityInfo    Severity = "info"
	SeverityWarning Severity = "warning"
	SeverityError   Severity = "error"
)

func (s Severity) rank() int {
	switch s {
	case SeverityError:
		return 2
	case SeverityWarning:
		return 1
	}
	return 0
}

// Event is one observed state change.
type Event struct {
	Time      time.Time `json:"time"`
	Cluster   string    `json:"cluster"`
	Kind      string    `json:"kind"`
	Namespace string    `json:"namespace,omitempty"`
	Name      string    `json:"name"`
	Reason    string    `json:"reason"`
	Severity  Severity  `json:"severity"`
	Message   string    `json:"message,omitempty"`
	// Initial is true for problems that already existed when monitoring started.
	Initial bool `json:"initial,omitempty"`
}

// Status is the latest known state of one object, used for summaries.
type Status struct {
	Kind      string   `json:"kind"`
	Namespace string   `json:"namespace,omitempty"`
	Name      string   `json:"name"`
	Reason    string   `json:"reason"`
	Severity  Severity `json:"severity"`
	Detail    string   `json:"detail,omitempty"`
	// Progress is set for transfers (Velero backups, restores, volume copies).
	Progress *Progress `json:"progress,omitempty"`
}

// Progress of a transfer in bytes or items.
type Progress struct {
	Done  int64  `json:"done"`
	Total int64  `json:"total"`
	Unit  string `json:"unit"`
}

// Incident is one problem episode of one object: it opens when the object
// enters a warning/error state and resolves when it returns to a healthy
// state or is deleted. Incidents are kept for the whole session, so problems
// that recovered during a migration are still on record.
type Incident struct {
	Cluster   string   `json:"cluster"`
	Kind      string   `json:"kind"`
	Namespace string   `json:"namespace,omitempty"`
	Name      string   `json:"name"`
	Severity  Severity `json:"severity"`
	// Reasons lists each distinct reason in order, e.g. [Pending, ImagePullBackOff].
	Reasons []string `json:"reasons"`
	Detail  string   `json:"detail,omitempty"`
	// PresentAtStart is true if the problem already existed when monitoring began.
	PresentAtStart bool       `json:"presentAtStart,omitempty"`
	FirstSeen      time.Time  `json:"firstSeen"`
	LastSeen       time.Time  `json:"lastSeen"`
	ResolvedAt     *time.Time `json:"resolvedAt,omitempty"`
	// Resolution is the healthy reason that closed it (Ready, Bound, Completed) or "deleted".
	Resolution string `json:"resolution,omitempty"`
}

// NamespaceSummary aggregates object states for one cluster namespace.
type NamespaceSummary struct {
	Cluster       string `json:"cluster"`
	Namespace     string `json:"namespace"`
	Pods          int    `json:"pods"`
	PodsReady     int    `json:"podsReady"`
	PodsProblem   int    `json:"podsProblem"`
	Workloads     int    `json:"workloads"`
	WorkloadsDown int    `json:"workloadsDegraded"`
	PVCs          int    `json:"pvcs"`
	PVCsBound     int    `json:"pvcsBound"`
	PVCsProblem   int    `json:"pvcsProblem"`
	Transfers     int    `json:"transfers"`
	TransfersBad  int    `json:"transfersFailed"`
	// Health is the worst severity across the namespace.
	Health Severity `json:"health"`
}
