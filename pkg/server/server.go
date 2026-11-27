// Package server serves the read-only live migration dashboard.
//
// Security properties:
//   - read-only: only GET/HEAD; there is no endpoint that changes anything,
//     locally or on a cluster;
//   - one-time token: the URL printed at startup carries a random token that
//     is exchanged for an HttpOnly, SameSite=Strict cookie and removed from
//     the address bar; API clients may use "Authorization: Bearer <token>";
//   - DNS-rebinding protection: the Host header must be an allowed host;
//   - strict Content-Security-Policy, self-hosted assets, no external
//     requests of any kind (works air-gapped, leaks nothing);
//   - bounded resources: capped SSE clients and per-client buffers.
package server

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"aksmig/pkg/safety"
	"aksmig/pkg/watch"
)

//go:embed assets
var assets embed.FS

const cookieName = "aksmig_session"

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

// Source provides live state to the dashboard.
type Source interface {
	Info() Info
	Summary() []watch.NamespaceSummary
	Statuses() map[string][]watch.Status
	Footprints() map[string]safety.Footprint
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
	src   Source
	log   *slog.Logger
	hosts map[string]bool
	mux   *http.ServeMux
}

// NewToken returns a random 256-bit hex token.
func NewToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// New builds the dashboard server.
func New(cfg Config, hub *Hub, src Source, log *slog.Logger) (*Server, error) {
	if len(cfg.Token) < 32 {
		return nil, fmt.Errorf("dashboard token is too short")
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
	s := &Server{cfg: cfg, hub: hub, src: src, log: log, hosts: map[string]bool{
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
	mux.Handle("GET /api/info", s.auth(http.HandlerFunc(s.info)))
	mux.Handle("GET /api/summary", s.auth(http.HandlerFunc(s.summary)))
	mux.Handle("GET /api/statuses", s.auth(http.HandlerFunc(s.statuses)))
	mux.Handle("GET /api/events", s.auth(http.HandlerFunc(s.recent)))
	mux.Handle("GET /api/stream", s.auth(http.HandlerFunc(s.stream)))
	s.mux = mux
	return s, nil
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
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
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

func (s *Server) info(w http.ResponseWriter, _ *http.Request) { writeJSON(w, s.src.Info()) }

type summaryPayload struct {
	Time       time.Time                   `json:"time"`
	Namespaces []watch.NamespaceSummary    `json:"namespaces"`
	Footprints map[string]safety.Footprint `json:"footprints"`
	Clients    int                         `json:"clients"`
}

func (s *Server) summaryPayload() summaryPayload {
	return summaryPayload{Time: time.Now().UTC(), Namespaces: s.src.Summary(), Footprints: s.src.Footprints(), Clients: s.hub.Subscribers()}
}

func (s *Server) summary(w http.ResponseWriter, _ *http.Request) { writeJSON(w, s.summaryPayload()) }

func (s *Server) statuses(w http.ResponseWriter, r *http.Request) {
	all := s.src.Statuses()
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

func (s *Server) recent(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if n <= 0 || n > 1000 {
		n = 500
	}
	writeJSON(w, s.hub.Recent(n))
}

// stream is a Server-Sent Events endpoint: `event: event` for each monitor
// event (id = sequence, resumable with Last-Event-ID) and `event: summary`
// whenever the aggregate state changes.
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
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
		p := s.summaryPayload()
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
				// Too slow: the browser reconnects with Last-Event-ID.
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
