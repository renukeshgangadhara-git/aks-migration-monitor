package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"aksmig/internal/buildinfo"
	"aksmig/pkg/kube"
	"aksmig/pkg/redact"
	"aksmig/pkg/safety"
	"aksmig/pkg/server"
	"aksmig/pkg/watch"
)

// session is one monitoring run shared by `monitor` and `serve`.
type session struct {
	clusters []*kube.Cluster
	mon      *watch.Monitor
	out      *eventWriter
	info     server.Info
	closers  []func()
	// driver runs alongside the monitor (demo scenario); nil for real clusters.
	driver func(ctx context.Context)
	// demoFootprints replaces guard footprints in demo mode.
	demoFootprints map[string]safety.Footprint
}

func (s *session) close() {
	for i := len(s.closers) - 1; i >= 0; i-- {
		s.closers[i]()
	}
}

func (s *session) Info() server.Info                 { return s.info }
func (s *session) Summary() []watch.NamespaceSummary { return s.mon.Summary() }
func (s *session) Incidents() []watch.Incident       { return s.mon.Incidents() }

func (s *session) Statuses() map[string][]watch.Status {
	out := map[string][]watch.Status{}
	for _, c := range s.mon.Clusters() {
		out[c] = s.mon.Statuses(c)
	}
	return out
}

func (s *session) Footprints() map[string]safety.Footprint {
	if s.demoFootprints != nil {
		return s.demoFootprints
	}
	out := map[string]safety.Footprint{}
	for _, c := range s.clusters {
		out[c.Name] = c.Guard.Footprint()
	}
	return out
}

// validateMonitorOptions checks flags before anything connects.
func validateMonitorOptions(o *monitorOptions) (watch.Severity, error) {
	if !o.demo {
		if err := o.scope.validate(); err != nil {
			return "", err
		}
		if o.sourceContext == "" && o.targetContext == "" {
			return "", fmt.Errorf("pass --source-context, --target-context, or both")
		}
		if o.sourceContext != "" && o.sourceContext == o.targetContext {
			return "", fmt.Errorf("--source-context and --target-context are the same context")
		}
	}
	if o.output != "text" && o.output != "json" {
		return "", fmt.Errorf("--output must be text or json")
	}
	return parseSeverity(o.minSeverity)
}

// newSession connects guarded clients (or builds the demo) and wires event
// output. extra receives every event in addition to the terminal/file writer.
func newSession(log *slog.Logger, stdout io.Writer, o *monitorOptions, extra func(watch.Event)) (*session, error) {
	minSev, err := validateMonitorOptions(o)
	if err != nil {
		return nil, err
	}
	s := &session{}
	s.out = &eventWriter{w: stdout, json: o.output == "json", min: minSev}
	if o.eventsFile != "" {
		f, err := os.OpenFile(o.eventsFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, err
		}
		s.closers = append(s.closers, func() { f.Close() })
		s.out.file = json.NewEncoder(f)
	}
	sink := s.out.write
	if extra != nil {
		sink = func(e watch.Event) {
			s.out.write(e)
			extra(e)
		}
	}
	if o.demo {
		targets, driver, info := newDemo()
		s.mon = watch.New(sink, watch.Options{Logger: log}, targets...)
		s.driver = driver
		s.info = info
		s.demoFootprints = map[string]safety.Footprint{}
		for _, c := range info.Clusters {
			s.demoFootprints[c.Name] = safety.Footprint{}
		}
		return s, nil
	}

	policy := safety.Policy{Mode: safety.ModeObserve, Namespaces: o.scope.guardScope()}
	for _, c := range []struct{ role, ctx string }{{"source", o.sourceContext}, {"target", o.targetContext}} {
		if c.ctx == "" {
			continue
		}
		cl, err := kube.Connect(c.role, kube.Options{Kubeconfig: o.scope.kubeconfig, Context: c.ctx, QPS: o.scope.qps, Burst: o.scope.burst}, policy, log)
		if err != nil {
			s.close()
			return nil, fmt.Errorf("%s cluster: %w", c.role, err)
		}
		s.clusters = append(s.clusters, cl)
	}
	targets := make([]watch.Target, 0, len(s.clusters))
	s.info = server.Info{
		Mode:       string(safety.ModeObserve),
		Namespaces: o.scope.workloadNamespaces(),
		Velero:     o.scope.veleroNamespace,
		StartedAt:  time.Now().UTC(),
		Version:    buildinfo.Get().Version,
	}
	for _, c := range s.clusters {
		targets = append(targets, watch.Target{Name: c.Name, Client: c.Typed, Dynamic: c.Dynamic,
			Namespaces: o.scope.workloadNamespaces(), VeleroNamespace: o.scope.veleroNamespace})
		s.info.Clusters = append(s.info.Clusters, server.ClusterInfo{Name: c.Name, Context: c.Context,
			Server: redact.String(c.Host), QPS: c.Config.QPS, Burst: c.Config.Burst})
	}
	s.mon = watch.New(sink, watch.Options{Logger: log}, targets...)
	return s, nil
}

// run starts the optional driver and blocks in the monitor until ctx ends.
func (s *session) run(ctx context.Context) error {
	if s.driver != nil {
		go s.driver(ctx)
	}
	return s.mon.Run(ctx)
}
