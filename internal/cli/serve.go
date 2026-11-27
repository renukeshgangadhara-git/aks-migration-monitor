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
		Long: `Runs the same read-only monitor as "aksmig monitor" and serves a live dashboard:
red/amber/green health per namespace for source and target, problem objects,
Velero transfer progress, a live event feed, and each cluster's API footprint.

The dashboard binds to 127.0.0.1 by default and is protected by a one-time
token in the printed URL. It only serves GET requests and loads nothing from
the internet, so it works air-gapped. Use --demo to preview it with simulated
clusters (no kubeconfig is read and nothing is contacted).

` + monitorSafetyText,
		Example: `  aksmig serve --source-context eks-prod --target-context aks-prod -n shop,catalog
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
	host, _, err := net.SplitHostPort(o.listen)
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

	// GitHub Codespaces forwards ports through https://<name>-<port>.<domain>.
	// Accept exactly that host (the port stays private to your GitHub account
	// unless you change its visibility).
	var codespaceURL string
	if loopback && os.Getenv("CODESPACES") == "true" {
		name, domain := os.Getenv("CODESPACE_NAME"), os.Getenv("GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN")
		_, port, _ := net.SplitHostPort(o.listen)
		if name != "" && domain != "" && port != "0" {
			fwd := fmt.Sprintf("%s-%s.%s", name, port, domain)
			o.hosts = append(o.hosts, fwd)
			codespaceURL = "https://" + fwd
		}
	}

	hub := server.NewHub(5000)
	s, err := newSession(cmd, &o.monitor, hub.Publish)
	if err != nil {
		return err
	}
	defer s.close()
	s.info.Demo = o.monitor.demo

	token, err := server.NewToken()
	if err != nil {
		return err
	}
	srv, err := server.New(server.Config{Token: token, AllowedHosts: o.hosts, TLS: useTLS}, hub, s, Logger(cmd))
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", o.listen)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(cmd.Context())
	defer cancel()
	httpSrv := &http.Server{
		Handler: srv.Handler(),
		// Request contexts end with the session, so open SSE streams close on shutdown.
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	stderr := cmd.ErrOrStderr()
	printBanner(stderr, s.info, o.monitor.scope)
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	urlHost := ln.Addr().String()
	if loopback {
		urlHost = net.JoinHostPort("127.0.0.1", portOf(ln.Addr()))
	}
	fmt.Fprintf(stderr, "Dashboard: %s://%s/?token=%s\n", scheme, urlHost, token)
	if codespaceURL != "" {
		fmt.Fprintf(stderr, "Codespaces: %s/?token=%s\n", codespaceURL, token)
	}
	fmt.Fprintln(stderr, "  The token is single-use per browser, exchanged for a session cookie. Don't share this URL.")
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
			Logger(cmd).Error("dashboard server failed", "err", err)
			cancel()
		}
	}()
	runErr := runSession(ctx, s, &o.monitor)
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
