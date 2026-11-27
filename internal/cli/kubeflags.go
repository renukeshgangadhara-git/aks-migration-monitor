package cli

import (
	"fmt"
	"regexp"
	"sort"

	"github.com/spf13/cobra"
)

// scopeFlags are shared by commands that talk to clusters.
type scopeFlags struct {
	kubeconfig      string
	namespaces      []string
	allNamespaces   bool
	veleroNamespace string
	qps             float32
	burst           int
}

func (s *scopeFlags) register(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&s.kubeconfig, "kubeconfig", "", "path to kubeconfig (default: $KUBECONFIG or ~/.kube/config)")
	f.StringSliceVarP(&s.namespaces, "namespaces", "n", nil, "namespaces to observe (comma-separated); required unless --all-namespaces")
	f.BoolVar(&s.allNamespaces, "all-namespaces", false, "observe every namespace (cluster-wide read access)")
	f.StringVar(&s.veleroNamespace, "velero-namespace", "velero", `namespace where Velero runs; "" disables Velero tracking`)
	f.Float32Var(&s.qps, "qps", 0, "max API requests per second per cluster (default 5)")
	f.IntVar(&s.burst, "burst", 0, "API request burst per cluster (default 10)")
}

var nsName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

// validate enforces an explicit scope: aksmig never reads a whole cluster
// unless asked to.
func (s *scopeFlags) validate() error {
	if s.allNamespaces && len(s.namespaces) > 0 {
		return fmt.Errorf("use either --namespaces or --all-namespaces, not both")
	}
	if !s.allNamespaces && len(s.namespaces) == 0 {
		return fmt.Errorf("--namespaces is required (or pass --all-namespaces explicitly)")
	}
	for _, n := range append(append([]string{}, s.namespaces...), s.veleroNamespace) {
		if n != "" && (len(n) > 63 || !nsName.MatchString(n)) {
			return fmt.Errorf("invalid namespace name %q", n)
		}
	}
	if s.qps < 0 || s.qps > 50 {
		return fmt.Errorf("--qps must be between 0 and 50")
	}
	if s.burst < 0 || s.burst > 100 {
		return fmt.Errorf("--burst must be between 0 and 100")
	}
	return nil
}

// workloadNamespaces returns the observed namespaces (nil = all).
func (s *scopeFlags) workloadNamespaces() []string {
	if s.allNamespaces {
		return nil
	}
	return dedupeSorted(s.namespaces)
}

// guardScope is the namespace allowlist for the safety guard: the observed
// namespaces plus the Velero namespace. nil means unrestricted.
func (s *scopeFlags) guardScope() []string {
	if s.allNamespaces {
		return nil
	}
	ns := append([]string{}, s.namespaces...)
	if s.veleroNamespace != "" {
		ns = append(ns, s.veleroNamespace)
	}
	return dedupeSorted(ns)
}

func dedupeSorted(in []string) []string {
	set := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !set[s] {
			set[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
