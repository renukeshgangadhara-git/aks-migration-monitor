// Package server serves the live migration dashboard.
//
// Security properties:
//   - read-only toward clusters: no endpoint can change anything on a
//     cluster. The only POST endpoints control the local session (start,
//     stop, run the read-only safety check) and exist only in setup mode;
//   - one-time token: the URL printed at startup carries a random token that
//     is exchanged for an HttpOnly, SameSite=Strict cookie and removed from
//     the address bar; API clients may use "Authorization: Bearer <token>";
//   - CSRF-safe: POSTs require a custom header (forcing a CORS preflight
//     that is never granted), a JSON body and a same-origin Origin header;
//   - DNS-rebinding protection: the Host header must be an allowed host;
//   - strict Content-Security-Policy, self-hosted assets, no external
//     requests of any kind (works air-gapped, leaks nothing);
//   - bounded resources: capped SSE clients, per-client buffers, body size.
package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"aksmig/pkg/safety"
	"aksmig/pkg/watch"
)

//go:embed assets
var assets embed.FS

const (
	cookieName    = "aksmig_session"
	requestHeader = "X-Aksmig-Request"
	maxBody       = 64 << 10
)

// ClusterInfo describes a monitored cluster for the dashboard header.
type ClusterInfo struct {
	Name    string  `json:"name"`
	Context string  `json:"context"`
	Server  string  `json:"server"`
	QPS     float32 `json:"qps"`
	Burst   int     `json:"burst"`
}

// Info is static session metadata.
type Info struct {
	Mode       string        `json:"mode"`
	Namespaces []string      `json:"namespaces"`
	Velero     string        `json:"veleroNamespace,omitempty"`
	Clusters   []ClusterInfo `json:"clusters"`
	StartedAt  time.Time     `json:"startedAt"`
	Version    string        `json:"version"`
	Demo       bool          `json:"demo,omitempty"`
}

// Source provides live state of a running monitoring session.
type Source interface {
	Info() Info
	Summary() []watch.NamespaceSummary
	Statuses() map[string][]watch.Status
	Incidents() []watch.Incident
	Footprints() map[string]safety.Footprint
}

// KubeContext is a kubeconfig context offered on the setup screen. It never
// carries credentials.
type KubeContext struct {
	Name    string `json:"name"`
	Cluster string `json:"cluster"`
	Server  string `json:"server"`
	Current bool   `json:"current"`
}

// SessionRequest is what the setup screen submits.
type SessionRequest struct {
	SourceContext   string   `json:"sourceContext"`
	TargetContext   string   `json:"targetContext"`
	Namespaces      []string `json:"namespaces"`
	VeleroNamespace string   `json:"veleroNamespace"`
}

// CheckRow is one line of the safety check.
type CheckRow struct {
	Cluster        string   `json:"cluster"`
	Context        string   `json:"context"`
	Namespace      string   `json:"namespace"`
	Missing        []string `json:"missing,omitempty"`
	Writes         []string `json:"writes,omitempty"`
	CanReadSecrets bool     `json:"canReadSecrets"`
	Incomplete     bool     `json:"incomplete,omitempty"`
}

// Setup lets the dashboard configure and control monitoring sessions.
// Implementations must only perform read-only cluster calls.
type Setup interface {
	Contexts() ([]KubeContext, error)
	Namespaces(ctx context.Context, kubeContext string) ([]string, error)
	Check(ctx context.Context, req SessionRequest) ([]CheckRow, error)
	// Start validates (including the safety check) and starts a session.
	Start(ctx context.Context, req SessionRequest) ([]CheckRow, error)
	Stop() error
}

// Config tunes the server.
type Config struct {
	// Token authenticates the browser and API clients. Use NewToken.
	Token string
	// AllowedHosts are accepted Host header names in addition to loopback names.
	AllowedHosts []string
	// TLS marks the session cookie Secure.
	TLS bool
	// MaxClients caps concurrent SSE streams. Default 20.
	MaxClients int
	// SummaryInterval is how often SSE streams push changed summaries. Default 2s.
	SummaryInterval time.Duration
	// Heartbeat keeps idle SSE connections alive. Default 15s.
	Heartbeat time.Duration
}

// Server is the dashboard HTTP handler.
type Server struct {
	cfg   Config
	hub   *Hub
	setup Setup
	log   *slog.Logger
	hosts map[string]bool
	mux   *http.ServeMux

	mu  sync.RWMutex
	src Source
}

// NewToken returns a random 256-bit hex token.
func NewToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// New builds the dashboard server. src may be nil when setup is provided
// (the dashboard then starts on the setup screen).
func New(cfg Config, hub *Hub, src Source, setup Setup, log *slog.Logger) (*Server, error) {
	if len(cfg.Token) < 32 {
		return nil, fmt.Errorf("dashboard token is too short")
	}
	if src == nil && setup == nil {
		return nil, fmt.Errorf("server needs a session source or a setup controller")
	}
	if cfg.MaxClients <= 0 {
		cfg.MaxClients = 20
	}
	if cfg.SummaryInterval <= 0 {
		cfg.SummaryInterval = 2 * time.Second
	}
	if cfg.Heartbeat <= 0 {
		cfg.Heartbeat = 15 * time.Second
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Server{cfg: cfg, hub: hub, src: src, setup: setup, log: log, hosts: map[string]bool{
		"localhost": true, "127.0.0.1": true, "::1": true,
	}}
	for _, h := range cfg.AllowedHosts {
		s.hosts[strings.ToLower(h)] = true
	}
	static, err := fs.Sub(assets, "assets")
	if err != nil {
		return nil, err
	}
	files := http.FileServerFS(static)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.index)
	mux.Handle("GET /app.js", s.auth(files))
	mux.Handle("GET /app.css", s.auth(files))
	mux.Handle("GET /api/state", s.auth(http.HandlerFunc(s.state)))
	mux.Handle("GET /api/info", s.auth(s.running(s.info)))
	mux.Handle("GET /api/summary", s.auth(s.running(s.summary)))
	mux.Handle("GET /api/statuses", s.auth(s.running(s.statuses)))
	mux.Handle("GET /api/incidents", s.auth(s.running(s.incidents)))
	mux.Handle("GET /api/events", s.auth(http.HandlerFunc(s.recent)))
	mux.Handle("GET /api/stream", s.auth(s.running(s.stream)))
	if setup != nil {
		mux.Handle("GET /api/setup/contexts", s.auth(http.HandlerFunc(s.setupContexts)))
		mux.Handle("GET /api/setup/namespaces", s.auth(http.HandlerFunc(s.setupNamespaces)))
		mux.Handle("POST /api/setup/check", s.auth(s.post(s.setupCheck)))
		mux.Handle("POST /api/session/start", s.auth(s.post(s.sessionStart)))
		mux.Handle("POST /api/session/stop", s.auth(s.post(s.sessionStop)))
	}
	s.mux = mux
	return s, nil
}

// SetSource switches the dashboard to a running session (nil = setup screen).
// The event history is cleared so a new session starts clean.
func (s *Server) SetSource(src Source) {
	s.mu.Lock()
	s.src = src
	s.mu.Unlock()
	s.hub.Reset()
}

func (s *Server) source() Source {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.src
}

// Handler returns the hardened handler chain.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")

		if !s.hostAllowed(r.Host) {
			http.Error(w, "host not allowed", http.StatusMisdirectedRequest)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
		case http.MethodPost:
			if s.setup == nil || !strings.HasPrefix(r.URL.Path, "/api/setup/") && !strings.HasPrefix(r.URL.Path, "/api/session/") {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "the aksmig dashboard is read-only", http.StatusMethodNotAllowed)
				return
			}
		default:
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "the aksmig dashboard is read-only", http.StatusMethodNotAllowed)
			return
		}
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) hostAllowed(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	return s.hosts[host]
}

func (s *Server) tokenOK(t string) bool {
	return t != "" && subtle.ConstantTimeCompare([]byte(t), []byte(s.cfg.Token)) == 1
}

func (s *Server) authenticated(r *http.Request) bool {
	if c, err := r.Cookie(cookieName); err == nil && s.tokenOK(c.Value) {
		return true
	}
	if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
		return s.tokenOK(strings.TrimPrefix(a, "Bearer "))
	}
	return false
}

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.authenticated(r) {
			http.Error(w, "unauthorized: open the URL printed by `aksmig serve`", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// running rejects session endpoints while the setup screen is active.
func (s *Server) running(h func(http.ResponseWriter, *http.Request, Source)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		src := s.source()
		if src == nil {
			w.WriteHeader(http.StatusConflict)
			writeJSON(w, map[string]string{"phase": "setup", "error": "no monitoring session is running"})
			return
		}
		h(w, r, src)
	})
}

// post enforces CSRF protections on the local session-control endpoints.
func (s *Server) post(h func(http.ResponseWriter, *http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(requestHeader) != "1" {
			http.Error(w, "missing "+requestHeader+" header", http.StatusForbidden)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "content type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			u, err := url.Parse(o)
			if err != nil || !strings.EqualFold(u.Host, r.Host) {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		h(w, r)
	})
}

// index exchanges ?token= for a cookie (then redirects to drop it from the
// URL and history) or serves the app to an authenticated browser.
func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	if t := r.URL.Query().Get("token"); t != "" {
		if !s.tokenOK(t) {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: cookieName, Value: s.cfg.Token, Path: "/",
			HttpOnly: true, Secure: s.cfg.TLS, SameSite: http.SameSiteStrictMode,
		})
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if !s.authenticated(r) {
		http.Error(w, "unauthorized: open the URL printed by `aksmig serve`", http.StatusUnauthorized)
		return
	}
	b, err := assets.ReadFile("assets/index.html")
	if err != nil {
		http.Error(w, "missing asset", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(b)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, code int, err error, extra map[string]any) {
	body := map[string]any{"error": err.Error()}
	for k, v := range extra {
		body[k] = v
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func (s *Server) state(w http.ResponseWriter, _ *http.Request) {
	phase := "running"
	if s.source() == nil {
		phase = "setup"
	}
	writeJSON(w, map[string]any{"phase": phase, "setup": s.setup != nil})
}

func (s *Server) info(w http.ResponseWriter, _ *http.Request, src Source) { writeJSON(w, src.Info()) }

type summaryPayload struct {
	Time       time.Time                   `json:"time"`
	Namespaces []watch.NamespaceSummary    `json:"namespaces"`
	Footprints map[string]safety.Footprint `json:"footprints"`
	Clients    int                         `json:"clients"`
}

func (s *Server) summaryPayload(src Source) summaryPayload {
	return summaryPayload{Time: time.Now().UTC(), Namespaces: src.Summary(), Footprints: src.Footprints(), Clients: s.hub.Subscribers()}
}

func (s *Server) summary(w http.ResponseWriter, _ *http.Request, src Source) {
	writeJSON(w, s.summaryPayload(src))
}

func (s *Server) statuses(w http.ResponseWriter, r *http.Request, src Source) {
	all := src.Statuses()
	q := r.URL.Query()
	cluster, ns, minSev := q.Get("cluster"), q.Get("namespace"), q.Get("severity")
	out := map[string][]watch.Status{}
	for c, list := range all {
		if cluster != "" && c != cluster {
			continue
		}
		var keep []watch.Status
		for _, st := range list {
			if ns != "" && st.Namespace != ns {
				continue
			}
			if minSev == "problem" && st.Severity == watch.SeverityInfo {
				continue
			}
			keep = append(keep, st)
		}
		out[c] = keep
	}
	writeJSON(w, out)
}

func (s *Server) incidents(w http.ResponseWriter, _ *http.Request, src Source) {
	writeJSON(w, src.Incidents())
}

func (s *Server) recent(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if n <= 0 || n > 1000 {
		n = 500
	}
	writeJSON(w, s.hub.Recent(n))
}

// ---- setup endpoints (local session control; read-only toward clusters) ----

func (s *Server) setupContexts(w http.ResponseWriter, _ *http.Request) {
	ctxs, err := s.setup.Contexts()
	if err != nil {
		writeError(w, http.StatusBadRequest, err, nil)
		return
	}
	writeJSON(w, ctxs)
}

func (s *Server) setupNamespaces(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	ns, err := s.setup.Namespaces(ctx, r.URL.Query().Get("context"))
	if err != nil {
		writeError(w, http.StatusBadGateway, err, nil)
		return
	}
	writeJSON(w, ns)
}

func decodeRequest(r *http.Request) (SessionRequest, error) {
	var req SessionRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, fmt.Errorf("invalid request: %w", err)
	}
	return req, nil
}

func (s *Server) setupCheck(w http.ResponseWriter, r *http.Request) {
	req, err := decodeRequest(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err, nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	rows, err := s.setup.Check(ctx, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err, map[string]any{"rows": rows})
		return
	}
	writeJSON(w, map[string]any{"rows": rows})
}

func (s *Server) sessionStart(w http.ResponseWriter, r *http.Request) {
	req, err := decodeRequest(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err, nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	rows, err := s.setup.Start(ctx, req)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, ErrSessionRunning) {
			code = http.StatusConflict
		}
		writeError(w, code, err, map[string]any{"rows": rows})
		return
	}
	writeJSON(w, map[string]any{"started": true, "rows": rows})
}

func (s *Server) sessionStop(w http.ResponseWriter, _ *http.Request) {
	if err := s.setup.Stop(); err != nil {
		writeError(w, http.StatusInternalServerError, err, nil)
		return
	}
	writeJSON(w, map[string]any{"stopped": true})
}

// ErrSessionRunning is returned by Setup.Start when a session is active.
var ErrSessionRunning = errors.New("a monitoring session is already running; stop it first")

// stream is a Server-Sent Events endpoint: `event: event` for each monitor
// event (id = sequence, resumable with Last-Event-ID) and `event: summary`
// whenever the aggregate state changes. It ends when the session stops.
func (s *Server) stream(w http.ResponseWriter, r *http.Request, src Source) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	if s.hub.Subscribers() >= s.cfg.MaxClients {
		http.Error(w, "too many dashboard clients", http.StatusServiceUnavailable)
		return
	}
	var after uint64
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		after, _ = strconv.ParseUint(v, 10, 64)
	} else if v := r.URL.Query().Get("after"); v != "" {
		after, _ = strconv.ParseUint(v, 10, 64)
	}
	backlog, ch, cancel := s.hub.Subscribe(after)
	defer cancel()

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, "retry: 3000\n\n")

	send := func(name string, id uint64, v any) bool {
		b, err := json.Marshal(v)
		if err != nil {
			return true
		}
		if id > 0 {
			fmt.Fprintf(w, "id: %d\n", id)
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	for _, e := range backlog {
		if !send("event", e.ID, e) {
			return
		}
	}
	lastSummary := ""
	pushSummary := func() bool {
		if s.source() != src {
			return false // session stopped or replaced
		}
		p := s.summaryPayload(src)
		key, _ := json.Marshal(struct {
			N any
			F any
		}{p.Namespaces, p.Footprints})
		if string(key) == lastSummary {
			return true
		}
		lastSummary = string(key)
		return send("summary", 0, p)
	}
	if !pushSummary() {
		return
	}
	sumTick := time.NewTicker(s.cfg.SummaryInterval)
	defer sumTick.Stop()
	beat := time.NewTicker(s.cfg.Heartbeat)
	defer beat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case e, ok := <-ch:
			if !ok {
				// Too slow, or the session changed: the browser reconnects.
				return
			}
			if !send("event", e.ID, e) {
				return
			}
		case <-sumTick.C:
			if !pushSummary() {
				return
			}
		case <-beat.C:
			if _, err := fmt.Fprint(w, ": keep-alive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
