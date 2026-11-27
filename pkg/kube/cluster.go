// Package kube builds Kubernetes clients for aksmig. Every client created
// here routes through the safety guard and uses conservative rate limits so
// monitoring never adds noticeable load to a customer's API server.
package kube

import (
	"fmt"
	"log/slog"
	"net/http"
	"sort"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"aksmig/internal/buildinfo"
	"aksmig/pkg/safety"
)

// Default client-side rate limits. client-go's own defaults are QPS 5 /
// burst 10; aksmig stays at or below that and relies on watches, not polling.
const (
	DefaultQPS   = 5
	DefaultBurst = 10
)

// Options selects a cluster from kubeconfig.
type Options struct {
	Kubeconfig string // empty: KUBECONFIG / ~/.kube/config
	Context    string // empty: current-context
	QPS        float32
	Burst      int
}

// Cluster bundles guarded clients for one cluster.
type Cluster struct {
	Name     string // role label: "source" or "target"
	Context  string
	Host     string
	Config   *rest.Config
	Typed    kubernetes.Interface
	Dynamic  dynamic.Interface
	Metadata metadata.Interface
	Guard    *safety.Guard
}

// RESTConfig loads kubeconfig without prompting. Credentials stay inside the
// returned config; aksmig never writes or logs them.
func RESTConfig(o Options) (*rest.Config, string, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if o.Kubeconfig != "" {
		rules.ExplicitPath = o.Kubeconfig
	}
	overrides := &clientcmd.ConfigOverrides{CurrentContext: o.Context}
	cc := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides)
	raw, err := cc.RawConfig()
	if err != nil {
		return nil, "", fmt.Errorf("load kubeconfig: %w", err)
	}
	ctxName := o.Context
	if ctxName == "" {
		ctxName = raw.CurrentContext
	}
	if _, ok := raw.Contexts[ctxName]; !ok {
		return nil, "", fmt.Errorf("kubeconfig context %q not found", ctxName)
	}
	cfg, err := cc.ClientConfig()
	if err != nil {
		return nil, "", fmt.Errorf("build client config for context %q: %w", ctxName, err)
	}
	return cfg, ctxName, nil
}

// ContextInfo describes a kubeconfig context without any credentials.
type ContextInfo struct {
	Name    string
	Cluster string
	Server  string
	Current bool
}

// ListContexts returns kubeconfig contexts sorted by name.
func ListContexts(kubeconfig string) ([]ContextInfo, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		rules.ExplicitPath = kubeconfig
	}
	raw, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{}).RawConfig()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}
	out := make([]ContextInfo, 0, len(raw.Contexts))
	for name, c := range raw.Contexts {
		ci := ContextInfo{Name: name, Cluster: c.Cluster, Current: name == raw.CurrentContext}
		if cl, ok := raw.Clusters[c.Cluster]; ok {
			ci.Server = cl.Server
		}
		out = append(out, ci)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Connect builds guarded clients for a kubeconfig context.
func Connect(name string, o Options, p safety.Policy, log *slog.Logger) (*Cluster, error) {
	cfg, ctxName, err := RESTConfig(o)
	if err != nil {
		return nil, err
	}
	c, err := NewCluster(name, cfg, p, log.With("cluster", name, "context", ctxName))
	if err != nil {
		return nil, err
	}
	c.Context = ctxName
	if o.QPS > 0 {
		c.Config.QPS = o.QPS
	}
	if o.Burst > 0 {
		c.Config.Burst = o.Burst
	}
	return c, c.rebuild()
}

// NewCluster wraps an existing rest.Config with the guard and rate limits.
func NewCluster(name string, cfg *rest.Config, p safety.Policy, log *slog.Logger) (*Cluster, error) {
	guard, err := safety.NewGuard(p, log)
	if err != nil {
		return nil, err
	}
	cfg = rest.CopyConfig(cfg)
	cfg.QPS = DefaultQPS
	cfg.Burst = DefaultBurst
	// Identify aksmig in the customer's API audit logs.
	cfg.UserAgent = fmt.Sprintf("aksmig/%s (%s; read-only)", buildinfo.Get().Version, p.Mode)
	prev := cfg.WrapTransport
	cfg.WrapTransport = func(rt http.RoundTripper) http.RoundTripper {
		if prev != nil {
			rt = prev(rt)
		}
		// The guard is outermost, so nothing it refuses ever reaches the network.
		return guard.Wrap(rt)
	}
	c := &Cluster{Name: name, Host: cfg.Host, Config: cfg, Guard: guard}
	return c, c.rebuild()
}

func (c *Cluster) rebuild() error {
	var err error
	if c.Typed, err = kubernetes.NewForConfig(c.Config); err != nil {
		return err
	}
	if c.Dynamic, err = dynamic.NewForConfig(c.Config); err != nil {
		return err
	}
	if c.Metadata, err = metadata.NewForConfig(c.Config); err != nil {
		return err
	}
	return nil
}
