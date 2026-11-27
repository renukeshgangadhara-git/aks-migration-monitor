package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"aksmig/pkg/safety"
	"aksmig/pkg/server"
	"aksmig/pkg/watch"
)

type monitorOptions struct {
	scope           scopeFlags
	sourceContext   string
	targetContext   string
	output          string
	summaryInterval time.Duration
	duration        time.Duration
	eventsFile      string
	minSeverity     string
	demo            bool
}

const monitorSafetyText = `Safety: observe mode. One LIST per resource type, then only WATCH, at most
5 requests/second per cluster. Nothing is created, changed or deleted; no exec,
attach or port-forward into pods; no proxying to workloads; Secret contents are
never read. Every request is checked by the safety guard before it leaves the
process, and the exact API footprint is printed on exit.`

func (o *monitorOptions) register(cmd *cobra.Command, defaultMinSeverity string) {
	o.scope.register(cmd)
	f := cmd.Flags()
	f.StringVar(&o.sourceContext, "source-context", "", "kubeconfig context of the source cluster")
	f.StringVar(&o.targetContext, "target-context", "", "kubeconfig context of the target AKS cluster")
	f.StringVarP(&o.output, "output", "o", "text", "terminal event output: text or json (NDJSON)")
	f.DurationVar(&o.summaryInterval, "summary-interval", 60*time.Second, "print a per-namespace summary at this interval (0 disables)")
	f.DurationVar(&o.duration, "duration", 0, "stop after this long (default: until Ctrl+C)")
	f.StringVar(&o.eventsFile, "events-file", "", "also append events as NDJSON to this file (created with owner-only permissions)")
	f.StringVar(&o.minSeverity, "min-severity", defaultMinSeverity, "lowest severity to print in the terminal: info, warning, error")
}

func newMonitorCommand() *cobra.Command {
	o := &monitorOptions{}
	cmd := &cobra.Command{
		Use:   "monitor",
		Short: "Watch a migration live on the source and/or target cluster (read-only)",
		Long: `Streams live migration state from the source and target clusters: pod
failures (CrashLoopBackOff, ImagePullBackOff, OOMKilled, unschedulable), PVC
binding, workload readiness, Service endpoints, Kubernetes warning events, and
Velero backup/restore/volume transfer progress, errors and throughput.

` + monitorSafetyText,
		Example: `  aksmig monitor --source-context eks-prod --target-context aks-prod -n shop,catalog
  aksmig monitor --target-context aks-prod -n shop --output json --events-file events.ndjson`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := newSession(Logger(cmd), cmd.OutOrStdout(), o, nil)
			if err != nil {
				return err
			}
			defer s.close()
			printBanner(cmd.ErrOrStderr(), s.info, o.scope)
			return runSession(cmd.Context(), s, o)
		},
	}
	o.register(cmd, "info")
	return cmd
}

// runSession runs the monitor with periodic terminal summaries and prints the
// final summary and API footprint.
func runSession(parent context.Context, s *session, o *monitorOptions) error {
	ctx := parent
	if o.duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.duration)
		defer cancel()
	}
	if o.summaryInterval > 0 {
		go func() {
			t := time.NewTicker(o.summaryInterval)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					s.out.summary(s.Summary())
				}
			}
		}()
	}
	err := s.run(ctx)
	s.out.summary(s.Summary())
	s.out.footprints(s.Footprints())
	return err
}

func parseSeverity(s string) (watch.Severity, error) {
	switch watch.Severity(s) {
	case watch.SeverityInfo, watch.SeverityWarning, watch.SeverityError:
		return watch.Severity(s), nil
	}
	return "", fmt.Errorf("invalid severity %q (want info, warning or error)", s)
}

func sevRank(s watch.Severity) int {
	switch s {
	case watch.SeverityError:
		return 2
	case watch.SeverityWarning:
		return 1
	}
	return 0
}

func printBanner(w io.Writer, info server.Info, scope scopeFlags) {
	if info.Demo {
		fmt.Fprintln(w, "aksmig: DEMO MODE. Simulated clusters only; no kubeconfig is read and no network calls are made.")
		fmt.Fprintln(w)
		return
	}
	ns := "all namespaces"
	if len(info.Namespaces) > 0 {
		ns = strings.Join(info.Namespaces, ", ")
	}
	fmt.Fprintln(w, "aksmig: OBSERVE MODE (read-only)")
	fmt.Fprintln(w, "  allowed:  get, list, watch, discovery; nothing is created, changed or deleted")
	fmt.Fprintln(w, "  blocked:  writes, exec/attach/port-forward, proxy, Secret contents, out-of-scope namespaces")
	fmt.Fprintf(w, "  scope:    %s", ns)
	if scope.veleroNamespace != "" {
		fmt.Fprintf(w, " (+ Velero in %q)", scope.veleroNamespace)
	}
	fmt.Fprintln(w)
	for _, c := range info.Clusters {
		fmt.Fprintf(w, "  %-7s   context=%s server=%s rate=%.0f qps/%d burst\n", c.Name+":", c.Context, c.Server, c.QPS, c.Burst)
	}
	fmt.Fprintln(w)
}

// eventWriter serializes output from concurrent informer callbacks.
type eventWriter struct {
	mu   sync.Mutex
	w    io.Writer
	json bool
	min  watch.Severity
	file *json.Encoder
}

func (e *eventWriter) write(ev watch.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.file != nil {
		_ = e.file.Encode(ev)
	}
	if sevRank(ev.Severity) < sevRank(e.min) {
		return
	}
	if e.json {
		_ = json.NewEncoder(e.w).Encode(struct {
			Type string `json:"type"`
			watch.Event
		}{"event", ev})
		return
	}
	sev := strings.ToUpper(string(ev.Severity))
	obj := ev.Name
	if ev.Namespace != "" {
		obj = ev.Namespace + "/" + ev.Name
	}
	msg := ev.Message
	if ev.Initial {
		msg = "(already present at start) " + msg
	}
	fmt.Fprintf(e.w, "%s %-6s %-7s %s %s %s  %s\n", ev.Time.Local().Format("15:04:05"), ev.Cluster, sev, ev.Kind, obj, ev.Reason, msg)
}

func (e *eventWriter) summary(rows []watch.NamespaceSummary) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.json {
		_ = json.NewEncoder(e.w).Encode(map[string]any{"type": "summary", "time": time.Now().UTC(), "namespaces": rows})
		return
	}
	tw := tabwriter.NewWriter(e.w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "\n--- summary %s ---\n", time.Now().Format("15:04:05"))
	fmt.Fprintln(tw, "CLUSTER\tNAMESPACE\tHEALTH\tPODS READY\tPOD PROBLEMS\tWORKLOADS DEGRADED\tPVCS BOUND\tTRANSFERS FAILED")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d/%d\t%d\t%d/%d\t%d/%d\t%d/%d\n", r.Cluster, r.Namespace, strings.ToUpper(string(r.Health)),
			r.PodsReady, r.Pods, r.PodsProblem, r.WorkloadsDown, r.Workloads, r.PVCsBound, r.PVCs, r.TransfersBad, r.Transfers)
	}
	tw.Flush()
	fmt.Fprintln(e.w)
}

func (e *eventWriter) footprints(fps map[string]safety.Footprint) {
	e.mu.Lock()
	defer e.mu.Unlock()
	names := make([]string, 0, len(fps))
	for n := range fps {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fp := fps[n]
		if e.json {
			_ = json.NewEncoder(e.w).Encode(map[string]any{"type": "footprint", "cluster": n, "footprint": fp})
			continue
		}
		fmt.Fprintf(e.w, "API footprint (%s): writes=%d reads=%d watches=%d self-reviews=%d blocked=%d\n",
			n, fp.Writes, fp.Reads, fp.Watches, fp.Reviews, fp.Blocked)
		for _, s := range fp.Samples {
			fmt.Fprintf(e.w, "  blocked: %s\n", s)
		}
	}
}
