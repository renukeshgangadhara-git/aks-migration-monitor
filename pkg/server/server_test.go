package server

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"aksmig/pkg/safety"
	"aksmig/pkg/watch"
)

type fakeSource struct{}

func (fakeSource) Info() Info {
	return Info{Mode: "observe", Namespaces: []string{"shop"}, Clusters: []ClusterInfo{{Name: "target", Context: "aks"}}}
}
func (fakeSource) Summary() []watch.NamespaceSummary {
	return []watch.NamespaceSummary{{Cluster: "target", Namespace: "shop", Pods: 3, PodsReady: 2, Health: watch.SeverityWarning}}
}
func (fakeSource) Statuses() map[string][]watch.Status {
	return map[string][]watch.Status{"target": {
		{Kind: "Pod", Namespace: "shop", Name: "a", Reason: "Ready", Severity: watch.SeverityInfo},
		{Kind: "Pod", Namespace: "shop", Name: "b", Reason: "CrashLoopBackOff", Severity: watch.SeverityError},
	}}
}
func (fakeSource) Footprints() map[string]safety.Footprint {
	return map[string]safety.Footprint{"target": {Reads: 6, Watches: 6}}
}
func (fakeSource) Incidents() []watch.Incident {
	return []watch.Incident{{Cluster: "target", Kind: "Pod", Name: "b", Reasons: []string{"CrashLoopBackOff"}, Severity: watch.SeverityError}}
}

type fakeSetup struct {
	srv     *Server
	started *SessionRequest
	stopped bool
}

func (f *fakeSetup) Contexts() ([]KubeContext, error) {
	return []KubeContext{{Name: "kind-src", Current: true}, {Name: "kind-dst"}}, nil
}
func (f *fakeSetup) Namespaces(context.Context, string) ([]string, error) {
	return []string{"default", "shop"}, nil
}
func (f *fakeSetup) Check(_ context.Context, req SessionRequest) ([]CheckRow, error) {
	return []CheckRow{{Cluster: "target", Context: req.TargetContext, Namespace: "shop"}}, nil
}
func (f *fakeSetup) Start(_ context.Context, req SessionRequest) ([]CheckRow, error) {
	if f.started != nil {
		return nil, ErrSessionRunning
	}
	f.started = &req
	f.srv.SetSource(fakeSource{})
	return nil, nil
}
func (f *fakeSetup) Stop() error {
	f.stopped = true
	f.srv.SetSource(nil)
	return nil
}

func post(path, body string, mods ...func(*http.Request)) func(*http.Request) {
	return func(r *http.Request) {
		bearer(r)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(requestHeader, "1")
		for _, m := range mods {
			m(r)
		}
	}
}

func doBody(t *testing.T, h http.Handler, method, target, body string, mod func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "http://127.0.0.1:8484"+target, strings.NewReader(body))
	req.Host = "127.0.0.1:8484"
	if mod != nil {
		mod(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestSetupFlow(t *testing.T) {
	setup := &fakeSetup{}
	s, err := New(Config{Token: testToken}, NewHub(10), nil, setup, nil)
	if err != nil {
		t.Fatal(err)
	}
	setup.srv = s
	h := s.Handler()

	state := do(t, h, "GET", "/api/state", bearer)
	if !strings.Contains(state.Body.String(), `"phase":"setup"`) {
		t.Fatalf("state: %s", state.Body.String())
	}
	if rec := do(t, h, "GET", "/api/summary", bearer); rec.Code != http.StatusConflict {
		t.Errorf("summary during setup: %d, want 409", rec.Code)
	}
	if rec := do(t, h, "GET", "/api/setup/contexts", bearer); rec.Code != 200 || !strings.Contains(rec.Body.String(), "kind-dst") {
		t.Errorf("contexts: %d %s", rec.Code, rec.Body.String())
	}

	body := `{"sourceContext":"kind-src","targetContext":"kind-dst","namespaces":["shop"],"veleroNamespace":""}`
	// CSRF protections.
	if rec := doBody(t, h, "POST", "/api/session/start", body, func(r *http.Request) { bearer(r); r.Header.Set("Content-Type", "application/json") }); rec.Code != http.StatusForbidden {
		t.Errorf("missing custom header: %d", rec.Code)
	}
	if rec := doBody(t, h, "POST", "/api/session/start", body, post("", "", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") })); rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("wrong content type: %d", rec.Code)
	}
	if rec := doBody(t, h, "POST", "/api/session/start", body, post("", "", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") })); rec.Code != http.StatusForbidden {
		t.Errorf("cross origin: %d", rec.Code)
	}
	if rec := doBody(t, h, "POST", "/api/session/start", `{"bogus":1}`, post("", "")); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown field: %d", rec.Code)
	}
	if rec := doBody(t, h, "POST", "/api/session/start", body, func(r *http.Request) {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(requestHeader, "1")
	}); rec.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated start: %d", rec.Code)
	}
	if rec := doBody(t, h, "POST", "/api/summary", body, post("", "")); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST outside setup paths: %d", rec.Code)
	}

	check := doBody(t, h, "POST", "/api/setup/check", body, post("", ""))
	if check.Code != 200 || !strings.Contains(check.Body.String(), `"namespace":"shop"`) {
		t.Errorf("check: %d %s", check.Code, check.Body.String())
	}
	start := doBody(t, h, "POST", "/api/session/start", body, post("", "", func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:8484") }))
	if start.Code != 200 || setup.started == nil || setup.started.TargetContext != "kind-dst" {
		t.Fatalf("start: %d %s", start.Code, start.Body.String())
	}
	if rec := do(t, h, "GET", "/api/incidents", bearer); rec.Code != 200 || !strings.Contains(rec.Body.String(), "CrashLoopBackOff") {
		t.Errorf("incidents while running: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doBody(t, h, "POST", "/api/session/start", body, post("", "")); rec.Code != http.StatusConflict {
		t.Errorf("second start: %d, want 409", rec.Code)
	}
	if rec := doBody(t, h, "POST", "/api/session/stop", `{}`, post("", "")); rec.Code != 200 || !setup.stopped {
		t.Errorf("stop: %d", rec.Code)
	}
	if rec := do(t, h, "GET", "/api/state", bearer); !strings.Contains(rec.Body.String(), `"phase":"setup"`) {
		t.Errorf("after stop: %s", rec.Body.String())
	}
}

func TestNoSetupMeansNoPost(t *testing.T) {
	s, _ := newTestServer(t)
	rec := doBody(t, s.Handler(), "POST", "/api/session/start", `{}`, post("", ""))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST without setup controller: %d, want 405", rec.Code)
	}
}

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func newTestServer(t *testing.T) (*Server, *Hub) {
	t.Helper()
	hub := NewHub(100)
	s, err := New(Config{Token: testToken, SummaryInterval: 20 * time.Millisecond}, hub, fakeSource{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s, hub
}

func do(t *testing.T, h http.Handler, method, target string, mod func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "http://127.0.0.1:8484"+target, nil)
	req.Host = "127.0.0.1:8484"
	if mod != nil {
		mod(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func bearer(r *http.Request) { r.Header.Set("Authorization", "Bearer "+testToken) }

func TestAuthAndTokenExchange(t *testing.T) {
	s, _ := newTestServer(t)
	h := s.Handler()

	for _, p := range []string{"/", "/app.js", "/api/summary", "/api/stream"} {
		if rec := do(t, h, "GET", p, nil); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without auth: %d", p, rec.Code)
		}
	}
	if rec := do(t, h, "GET", "/?token=wrong", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong token: %d", rec.Code)
	}
	if rec := do(t, h, "GET", "/api/summary", func(r *http.Request) { r.Header.Set("Authorization", "Bearer nope") }); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong bearer: %d", rec.Code)
	}

	rec := do(t, h, "GET", "/?token="+testToken, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("token exchange: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie not hardened: %+v", cookies)
	}
	withCookie := func(r *http.Request) { r.AddCookie(cookies[0]) }
	page := do(t, h, "GET", "/", withCookie)
	if page.Code != 200 || !strings.Contains(page.Body.String(), "aksmig live monitor") {
		t.Errorf("index with cookie: %d", page.Code)
	}
	if js := do(t, h, "GET", "/app.js", withCookie); js.Code != 200 || !strings.Contains(js.Header().Get("Content-Type"), "javascript") {
		t.Errorf("app.js: %d %s", js.Code, js.Header().Get("Content-Type"))
	}
}

func TestReadOnlyAndHardening(t *testing.T) {
	s, _ := newTestServer(t)
	h := s.Handler()
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if rec := do(t, h, m, "/api/summary", bearer); rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d, want 405", m, rec.Code)
		}
	}
	// DNS rebinding: a foreign Host header is rejected even with a valid token.
	rec := do(t, h, "GET", "/api/summary", func(r *http.Request) { bearer(r); r.Host = "evil.example:8484" })
	if rec.Code != http.StatusMisdirectedRequest {
		t.Errorf("foreign host: %d", rec.Code)
	}
	ok := do(t, h, "GET", "/api/summary", bearer)
	if ok.Code != 200 {
		t.Fatalf("summary: %d", ok.Code)
	}
	csp := ok.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "connect-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP missing %q: %s", want, csp)
		}
	}
	if ok.Header().Get("X-Content-Type-Options") != "nosniff" || ok.Header().Get("Cache-Control") != "no-store" {
		t.Error("missing hardening headers")
	}
	var p summaryPayload
	if err := json.Unmarshal(ok.Body.Bytes(), &p); err != nil || len(p.Namespaces) != 1 || p.Footprints["target"].Writes != 0 {
		t.Errorf("summary payload: %+v %v", p, err)
	}
}

func TestStatusesFilter(t *testing.T) {
	s, _ := newTestServer(t)
	rec := do(t, s.Handler(), "GET", "/api/statuses?severity=problem", bearer)
	var got map[string][]watch.Status
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got["target"]) != 1 || got["target"][0].Name != "b" {
		t.Errorf("problem filter: %+v", got)
	}
}

func TestAssetsHaveNoExternalReferences(t *testing.T) {
	for _, name := range []string{"assets/index.html", "assets/app.js", "assets/app.css"} {
		b, err := assets.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		for _, bad := range []string{"http://", "https://", "//cdn", "innerHTML", "eval(", "<script>"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s contains %q", name, bad)
			}
		}
	}
}

type sseMsg struct{ id, event, data string }

func readSSE(t *testing.T, sc *bufio.Scanner, want int) []sseMsg {
	t.Helper()
	var out []sseMsg
	cur := sseMsg{}
	for len(out) < want && sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if cur.event != "" {
				out = append(out, cur)
			}
			cur = sseMsg{}
		case strings.HasPrefix(line, "id: "):
			cur.id = strings.TrimPrefix(line, "id: ")
		case strings.HasPrefix(line, "event: "):
			cur.event = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			cur.data = strings.TrimPrefix(line, "data: ")
		}
	}
	return out
}

func TestStreamBacklogLiveAndResume(t *testing.T) {
	s, hub := newTestServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	hub.Publish(watch.Event{Cluster: "target", Kind: "Pod", Name: "a", Reason: "CrashLoopBackOff", Severity: watch.SeverityError})
	hub.Publish(watch.Event{Cluster: "target", Kind: "Pod", Name: "b", Reason: "Ready", Severity: watch.SeverityInfo})

	open := func(lastID string) (*bufio.Scanner, func()) {
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/stream", nil)
		bearer(req)
		if lastID != "" {
			req.Header.Set("Last-Event-ID", lastID)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
			t.Fatalf("stream: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		return bufio.NewScanner(resp.Body), func() { cancel(); resp.Body.Close() }
	}

	sc, closeFn := open("")
	msgs := readSSE(t, sc, 3) // 2 backlog events + first summary
	if msgs[0].id != "1" || msgs[1].id != "2" || msgs[0].event != "event" || msgs[2].event != "summary" {
		t.Fatalf("unexpected backlog: %+v", msgs)
	}
	hub.Publish(watch.Event{Cluster: "target", Kind: "Pod", Name: "c", Reason: "Restarted", Severity: watch.SeverityWarning})
	live := readSSE(t, sc, 1)
	if live[0].id != "3" || !strings.Contains(live[0].data, `"name":"c"`) {
		t.Fatalf("live event: %+v", live)
	}
	closeFn()

	sc2, close2 := open("2")
	defer close2()
	resumed := readSSE(t, sc2, 1)
	if resumed[0].id != "3" {
		t.Errorf("resume after id 2 should start at 3: %+v", resumed)
	}
}

func TestSlowSubscriberIsDropped(t *testing.T) {
	hub := NewHub(10)
	_, ch, cancel := hub.Subscribe(0)
	defer cancel()
	for i := 0; i < subscriberBuffer+5; i++ {
		hub.Publish(watch.Event{Name: "x"})
	}
	if hub.Subscribers() != 0 {
		t.Error("slow subscriber should be dropped")
	}
	n := 0
	for range ch {
		n++
	}
	if n != subscriberBuffer {
		t.Errorf("drained %d, want %d", n, subscriberBuffer)
	}
	if got := len(hub.Recent(0)); got != 10 {
		t.Errorf("ring holds %d, want 10", got)
	}
}

func TestTokenTooShort(t *testing.T) {
	if _, err := New(Config{Token: "short"}, NewHub(1), fakeSource{}, nil, nil); err == nil {
		t.Error("expected error")
	}
	tok, err := NewToken()
	if err != nil || len(tok) != 64 {
		t.Errorf("NewToken: %q %v", tok, err)
	}
}
