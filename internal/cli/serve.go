package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/spf13/cobra"

	"aksmig/pkg/server"
)

type serveOptions struct {
	monitor     monitorOptions
	listen      string
	allowRemote bool
	tlsCert     string
	tlsKey      string
	hosts       []string
}

func newServeCommand() *cobra.Command {
	o := &serveOptions{}
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Live migration dashboard in the browser (read-only)",
		Long: `Serves a live dashboard in the browser: red/amber/green health per namespace
for source and target, active and resolved problems, Velero transfer progress,
a live event feed, and each cluster's API footprint.

Three ways to start:
  aksmig serve                       open a setup screen: pick kubeconfig contexts
                                     and namespaces, run the safety check, start
  aksmig serve --target-context ...  start monitoring immediately (same flags as monitor)
  aksmig serve --demo                simulated migration, no cluster or kubeconfig

The dashboard binds to 127.0.0.1 by default and is protected by a one-time
token in the printed URL. It loads nothing from the internet. Nothing in it
can change a cluster; the only POST requests start or stop the local
monitoring session.

` + monitorSafetyText,
		Example: `  aksmig serve
  aksmig serve --source-context eks-prod --target-context aks-prod -n shop,catalog
  aksmig serve --demo`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runServe(cmd, o) },
	}
	o.monitor.register(cmd, "warning")
	f := cmd.Flags()
	f.StringVar(&o.listen, "listen", "127.0.0.1:8484", "address for the dashboard")
	f.BoolVar(&o.allowRemote, "allow-remote", false, "allow a non-loopback --listen address (requires --tls-cert and --tls-key)")
	f.StringVar(&o.tlsCert, "tls-cert", "", "TLS certificate file")
	f.StringVar(&o.tlsKey, "tls-key", "", "TLS private key file")
	f.StringSliceVar(&o.hosts, "allowed-host", nil, "extra Host header names to accept (for remote access)")
	f.BoolVar(&o.monitor.demo, "demo", false, "simulate a migration instead of connecting to clusters")
	return cmd
}

func runServe(cmd *cobra.Command, o *serveOptions) error {
	host, port, err := net.SplitHostPort(o.listen)
	if err != nil {
		return fmt.Errorf("invalid --listen %q: %w", o.listen, err)
	}
	loopback := host == "localhost"
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		loopback = true
	}
	useTLS := o.tlsCert != "" || o.tlsKey != ""
	if useTLS && (o.tlsCert == "" || o.tlsKey == "") {
		return fmt.Errorf("--tls-cert and --tls-key must be used together")
	}
	if !loopback && (!o.allowRemote || !useTLS) {
		return fmt.Errorf("refusing to expose the dashboard on %q: non-loopback addresses require --allow-remote and TLS", o.listen)
	}
	m := &o.monitor
	direct := m.sourceContext != "" || m.targetContext != ""
	if !m.demo && !direct && (len(m.scope.namespaces) > 0 || m.scope.allNamespaces) {
		return fmt.Errorf("--namespaces needs --source-context and/or --target-context (or run `aksmig serve` without flags to use the setup screen)")
	}
	if direct && !m.demo {
		// Fail fast on flag errors before opening a port.
		if _, err := validateMonitorOptions(m); err != nil {
			return err
		}
	}

	// GitHub Codespaces forwards ports through https://<name>-<port>.<domain>.
	// Accept exactly that host (the port stays private to your GitHub account
	// unless you change its visibility).
	var codespaceURL string
	if loopback && os.Getenv("CODESPACES") == "true" {
		name, domain := os.Getenv("CODESPACE_NAME"), os.Getenv("GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN")
		if name != "" && domain != "" && port != "0" {
			fwd := fmt.Sprintf("%s-%s.%s", name, port, domain)
			o.hosts = append(o.hosts, fwd)
			codespaceURL = "https://" + fwd
		}
	}

	ctx, cancel := context.WithCancel(cmd.Context())
	defer cancel()
	log := Logger(cmd)
	stderr := cmd.ErrOrStderr()
	hub := server.NewHub(5000)
	token, err := server.NewToken()
	if err != nil {
		return err
	}
	cfg := server.Config{Token: token, AllowedHosts: o.hosts, TLS: useTLS}

	var (
		srv        *server.Server
		demo       *session
		controller *setupController
	)
	if m.demo {
		demo, err = newSession(log, cmd.OutOrStdout(), m, hub.Publish)
		if err != nil {
			return err
		}
		defer demo.close()
		demo.info.Demo = true
		if srv, err = server.New(cfg, hub, demo, nil, log); err != nil {
			return err
		}
		printBanner(stderr, demo.info, m.scope)
	} else {
		controller = &setupController{base: *m, log: log, stdout: cmd.OutOrStdout(), stderr: stderr, hub: hub, parent: ctx}
		if srv, err = server.New(cfg, hub, nil, controller, log); err != nil {
			return err
		}
		controller.srv = srv
		defer controller.Stop()
		if direct {
			rows, err := controller.start(ctx, *m)
			if err != nil {
				for _, r := range rows {
					if len(r.Missing) > 0 {
						fmt.Fprintf(stderr, "  %s/%s missing: %v\n", r.Cluster, r.Namespace, r.Missing)
					}
				}
				return err
			}
		}
	}

	ln, err := net.Listen("tcp", o.listen)
	if err != nil {
		return err
	}
	httpSrv := &http.Server{
		Handler: srv.Handler(),
		// Request contexts end with the command, so open SSE streams close on shutdown.
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	urlHost := ln.Addr().String()
	if loopback {
		urlHost = net.JoinHostPort("127.0.0.1", portOf(ln.Addr()))
	}
	if !m.demo && !direct {
		fmt.Fprintln(stderr, "aksmig: setup screen. Choose clusters and namespaces in the browser.")
		fmt.Fprintln(stderr, "  All cluster access is read-only (observe mode), enforced by the safety guard.")
	}
	fmt.Fprintf(stderr, "Dashboard: %s://%s/?token=%s\n", scheme, urlHost, token)
	if codespaceURL != "" {
		fmt.Fprintf(stderr, "Codespaces: %s/?token=%s\n", codespaceURL, token)
	}
	fmt.Fprintln(stderr, "  The token is exchanged for a session cookie. Don't share this URL. Ctrl+C to stop.")
	fmt.Fprintln(stderr)

	serveErr := make(chan error, 1)
	go func() {
		var err error
		if useTLS {
			err = httpSrv.ServeTLS(ln, o.tlsCert, o.tlsKey)
		} else {
			err = httpSrv.Serve(ln)
		}
		if !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
		}
		close(serveErr)
	}()
	go func() {
		if err, ok := <-serveErr; ok && err != nil {
			log.Error("dashboard server failed", "err", err)
			cancel()
		}
	}()

	var runErr error
	if demo != nil {
		runErr = runSession(ctx, demo, m)
	} else {
		wait := ctx
		if m.duration > 0 {
			var c context.CancelFunc
			wait, c = context.WithTimeout(ctx, m.duration)
			defer c()
		}
		<-wait.Done()
		runErr = controller.Stop()
	}
	cancel()

	shutdownCtx, done := context.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	_ = httpSrv.Shutdown(shutdownCtx)
	return runErr
}

func portOf(a net.Addr) string {
	_, p, _ := net.SplitHostPort(a.String())
	return p
}
