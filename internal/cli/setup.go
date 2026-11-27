package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"aksmig/pkg/kube"
	"aksmig/pkg/redact"
	"aksmig/pkg/safety"
	"aksmig/pkg/server"
)

// setupController implements server.Setup: it lets the browser pick
// clusters and namespaces, run the safety check, and start/stop sessions.
// Every cluster call it makes goes through the observe-mode guard.
type setupController struct {
	base   monitorOptions
	log    *slog.Logger
	stdout io.Writer
	stderr io.Writer
	hub    *server.Hub
	srv    *server.Server
	parent context.Context

	mu  sync.Mutex
	cur *activeSession
}

type activeSession struct {
	s      *session
	cancel context.CancelFunc
	done   chan struct{}
}

var _ server.Setup = (*setupController)(nil)

func (c *setupController) Contexts() ([]server.KubeContext, error) {
	list, err := kube.ListContexts(c.base.scope.kubeconfig)
	if err != nil {
		return nil, err
	}
	out := make([]server.KubeContext, 0, len(list))
	for _, k := range list {
		out = append(out, server.KubeContext{Name: k.Name, Cluster: k.Cluster, Server: redact.String(k.Server), Current: k.Current})
	}
	return out, nil
}

func (c *setupController) connect(role, kubeContext string, scope []string) (*kube.Cluster, error) {
	if kubeContext == "" {
		return nil, fmt.Errorf("no context selected")
	}
	return kube.Connect(role, kube.Options{Kubeconfig: c.base.scope.kubeconfig, Context: kubeContext, QPS: c.base.scope.qps, Burst: c.base.scope.burst},
		safety.Policy{Mode: safety.ModeObserve, Namespaces: scope}, c.log)
}

// Namespaces lists namespace names (a read of cluster-scoped Namespace
// objects). Identities with namespace-scoped read-only RBAC can't do this;
// the UI then falls back to typing names.
func (c *setupController) Namespaces(ctx context.Context, kubeContext string) ([]string, error) {
	cl, err := c.connect("probe", kubeContext, nil)
	if err != nil {
		return nil, err
	}
	list, err := cl.Typed.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if apierrors.IsForbidden(err) {
		return nil, fmt.Errorf("this identity may not list namespaces (expected with namespace-scoped read-only RBAC); type the namespace names instead")
	}
	if err != nil {
		return nil, fmt.Errorf("list namespaces in %s: %w", kubeContext, err)
	}
	out := make([]string, 0, len(list.Items))
	for _, n := range list.Items {
		out = append(out, n.Name)
	}
	return out, nil
}

// options turns a setup request into validated monitor options.
func (c *setupController) options(req server.SessionRequest) (monitorOptions, error) {
	o := c.base
	o.demo = false
	o.sourceContext = strings.TrimSpace(req.SourceContext)
	o.targetContext = strings.TrimSpace(req.TargetContext)
	o.scope.allNamespaces = false
	o.scope.namespaces = nil
	for _, n := range req.Namespaces {
		for _, part := range strings.Split(n, ",") {
			if p := strings.TrimSpace(part); p != "" {
				o.scope.namespaces = append(o.scope.namespaces, p)
			}
		}
	}
	o.scope.veleroNamespace = strings.TrimSpace(req.VeleroNamespace)
	if _, err := validateMonitorOptions(&o); err != nil {
		return o, err
	}
	return o, nil
}

func (c *setupController) Check(ctx context.Context, req server.SessionRequest) ([]server.CheckRow, error) {
	o, err := c.options(req)
	if err != nil {
		return nil, err
	}
	return c.check(ctx, o)
}

func (c *setupController) check(ctx context.Context, o monitorOptions) ([]server.CheckRow, error) {
	var rows []server.CheckRow
	for _, role := range []struct{ name, ctx string }{{"source", o.sourceContext}, {"target", o.targetContext}} {
		if role.ctx == "" {
			continue
		}
		cl, err := c.connect(role.name, role.ctx, o.scope.guardScope())
		if err != nil {
			return rows, fmt.Errorf("%s: %w", role.name, err)
		}
		res, err := checkRows(ctx, cl, o.scope)
		if err != nil {
			return rows, fmt.Errorf("%s (%s): %w", role.name, role.ctx, err)
		}
		for _, r := range res {
			rows = append(rows, server.CheckRow{Cluster: role.name, Context: role.ctx, Namespace: r.ns,
				Missing: r.missing, Writes: r.writes, CanReadSecrets: r.secrets, Incomplete: r.incomplete})
		}
	}
	return rows, nil
}

func (c *setupController) Start(ctx context.Context, req server.SessionRequest) ([]server.CheckRow, error) {
	o, err := c.options(req)
	if err != nil {
		return nil, err
	}
	return c.start(ctx, o)
}

// start runs the safety check, then the session. Monitoring never starts
// with missing read permissions, because the watch would never sync.
func (c *setupController) start(ctx context.Context, o monitorOptions) ([]server.CheckRow, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur != nil {
		return nil, server.ErrSessionRunning
	}
	rows, err := c.check(ctx, o)
	if err != nil {
		return rows, err
	}
	var missing []string
	for _, r := range rows {
		for _, m := range r.Missing {
			missing = append(missing, fmt.Sprintf("%s/%s: %s", r.Cluster, r.Namespace, m))
		}
	}
	if len(missing) > 0 {
		return rows, fmt.Errorf("missing read permissions, so monitoring was not started: %s (see `aksmig safety rbac`)", strings.Join(missing, "; "))
	}

	s, err := newSession(c.log, c.stdout, &o, c.hub.Publish)
	if err != nil {
		return rows, err
	}
	c.srv.SetSource(s)
	printBanner(c.stderr, s.info, o.scope)

	sctx, cancel := context.WithCancel(c.parent)
	a := &activeSession{s: s, cancel: cancel, done: make(chan struct{})}
	c.cur = a
	go func() {
		err := runSession(sctx, s, &o)
		s.close()
		if err != nil {
			c.log.Error("monitoring session ended with an error", "err", err)
		}
		close(a.done)
		c.mu.Lock()
		if c.cur == a {
			c.cur = nil
			c.srv.SetSource(nil)
		}
		c.mu.Unlock()
	}()
	return rows, nil
}

func (c *setupController) Stop() error {
	c.mu.Lock()
	a := c.cur
	c.cur = nil
	c.mu.Unlock()
	if a == nil {
		return nil
	}
	a.cancel()
	select {
	case <-a.done:
	case <-time.After(15 * time.Second):
		return fmt.Errorf("monitoring session did not stop within 15s")
	}
	c.srv.SetSource(nil)
	return nil
}
