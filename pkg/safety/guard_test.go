package safety_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"

	"aksmig/pkg/safety"
)

func TestParseRequest(t *testing.T) {
	cases := []struct {
		method, path string
		want         safety.Request
	}{
		{"GET", "/api/v1/namespaces/shop/pods", safety.Request{Version: "v1", Namespace: "shop", Resource: "pods"}},
		{"GET", "/api/v1/namespaces/shop/pods/api-0/log", safety.Request{Version: "v1", Namespace: "shop", Resource: "pods", Name: "api-0", Subresource: "log"}},
		{"GET", "/api/v1/namespaces/shop", safety.Request{Version: "v1", Resource: "namespaces", Name: "shop"}},
		{"PUT", "/api/v1/namespaces/shop/finalize", safety.Request{Version: "v1", Resource: "namespaces", Name: "shop", Subresource: "finalize"}},
		{"GET", "/apis/apps/v1/namespaces/shop/deployments/api", safety.Request{Group: "apps", Version: "v1", Namespace: "shop", Resource: "deployments", Name: "api"}},
		{"GET", "/apis/storage.k8s.io/v1/storageclasses", safety.Request{Group: "storage.k8s.io", Version: "v1", Resource: "storageclasses"}},
		{"GET", "/k8s/clusters/c-1/api/v1/nodes", safety.Request{Version: "v1", Resource: "nodes"}},
		{"GET", "/api/v1/watch/namespaces/shop/pods", safety.Request{Version: "v1", Namespace: "shop", Resource: "pods", Watch: true}},
		{"GET", "/apis/apps/v1", safety.Request{Group: "apps", Version: "v1", Discovery: true}},
		{"GET", "/version", safety.Request{NonResource: true}},
	}
	for _, c := range cases {
		u, _ := url.Parse(c.path)
		got := safety.ParseRequest(c.method, u)
		c.want.Method, c.want.Path = c.method, u.Path
		if got != c.want {
			t.Errorf("%s %s\n got %+v\nwant %+v", c.method, c.path, got, c.want)
		}
	}
}

func check(t *testing.T, g *safety.Guard, method, target, accept string) error {
	t.Helper()
	req := httptest.NewRequest(method, "https://k8s.example"+target, nil)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	rt := g.Wrap(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 404, Body: http.NoBody, Header: http.Header{}}, nil
	}))
	resp, err := rt.RoundTrip(req)
	if err == nil {
		resp.Body.Close()
	}
	return err
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const metaAccept = "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1,application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1,application/json"

func TestObservePolicy(t *testing.T) {
	g, err := safety.NewGuard(safety.Policy{Namespaces: []string{"shop", "velero"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	allowed := []struct{ method, path, accept string }{
		{"GET", "/api/v1/namespaces/shop/pods", ""},
		{"GET", "/api/v1/namespaces/shop/pods?watch=true", ""},
		{"GET", "/apis/velero.io/v1/namespaces/velero/restores", ""},
		{"GET", "/api/v1/nodes", ""},
		{"GET", "/apis/storage.k8s.io/v1/storageclasses", ""},
		{"GET", "/api", ""},
		{"GET", "/apis/apps/v1", ""},
		{"GET", "/version", ""},
		{"GET", "/api/v1/namespaces/shop/secrets", metaAccept},
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews", ""},
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", ""},
	}
	for _, a := range allowed {
		if err := check(t, g, a.method, a.path, a.accept); err != nil {
			t.Errorf("%s %s should be allowed: %v", a.method, a.path, err)
		}
	}
	blocked := []struct{ method, path, accept string }{
		{"POST", "/api/v1/namespaces/shop/pods", ""},
		{"PUT", "/apis/apps/v1/namespaces/shop/deployments/api", ""},
		{"PATCH", "/apis/apps/v1/namespaces/shop/deployments/api/scale", ""},
		{"DELETE", "/api/v1/namespaces/shop/pods/api-0", ""},
		{"DELETE", "/api/v1/namespaces/shop/pods", ""},
		{"POST", "/api/v1/namespaces/shop/pods/api-0/exec", ""},
		{"GET", "/api/v1/namespaces/shop/pods/api-0/exec", ""},
		{"POST", "/api/v1/namespaces/shop/pods/api-0/portforward", ""},
		{"GET", "/api/v1/namespaces/shop/pods/api-0/attach", ""},
		{"GET", "/api/v1/namespaces/shop/services/api:80/proxy/admin", ""},
		{"GET", "/api/v1/nodes/node-1/proxy/stats/summary", ""},
		{"GET", "/api/v1/namespaces/shop/pods/api-0/log", ""},
		{"GET", "/api/v1/namespaces/shop/secrets", ""},
		{"GET", "/api/v1/namespaces/shop/secrets/db", "application/json"},
		{"GET", "/api/v1/namespaces/payments/pods", ""},
		{"GET", "/api/v1/pods", ""},
		{"GET", "/logs/kube-apiserver.log", ""},
		{"POST", "/apis/authorization.k8s.io/v1/namespaces/shop/localsubjectaccessreviews", ""},
	}
	for _, b := range blocked {
		err := check(t, g, b.method, b.path, b.accept)
		if !errors.Is(err, safety.ErrBlocked) {
			t.Errorf("%s %s should be blocked, got %v", b.method, b.path, err)
		}
	}
	fp := g.Footprint()
	if fp.Writes != 0 || fp.Blocked != int64(len(blocked)) || fp.Watches != 1 || fp.Reviews != 2 {
		t.Errorf("unexpected footprint %+v", fp)
	}
}

func TestPodLogsOptIn(t *testing.T) {
	g, _ := safety.NewGuard(safety.Policy{AllowPodLogs: true}, nil)
	if err := check(t, g, "GET", "/api/v1/namespaces/shop/pods/api-0/log", ""); err != nil {
		t.Errorf("pod logs should be allowed with AllowPodLogs: %v", err)
	}
	if err := check(t, g, "GET", "/api/v1/pods", ""); err != nil {
		t.Errorf("unscoped policy should allow cluster-wide reads: %v", err)
	}
}

func TestUnsupportedMode(t *testing.T) {
	if _, err := safety.NewGuard(safety.Policy{Mode: "admin"}, nil); err == nil {
		t.Error("expected error for unsupported mode")
	}
}

// fakeAPIServer records every request it receives.
type fakeAPIServer struct {
	mu       sync.Mutex
	requests []string
	// secretBody is returned for GET secrets.
	secretBody string
}

func (s *fakeAPIServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.requests = append(s.requests, r.Method+" "+r.URL.Path+" accept="+r.Header.Get("Accept"))
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case strings.HasSuffix(r.URL.Path, "/secrets"):
		w.Write([]byte(s.secretBody))
	default:
		w.Write([]byte(`{"kind":"PodList","apiVersion":"v1","metadata":{},"items":[]}`))
	}
}

func (s *fakeAPIServer) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

func guardedConfig(t *testing.T, srv *httptest.Server, g *safety.Guard) *rest.Config {
	t.Helper()
	return &rest.Config{
		Host:          srv.URL,
		WrapTransport: g.Wrap,
		QPS:           -1,
	}
}

// TestWritesNeverReachServer drives real client-go clients through the guard
// and proves the API server only ever sees reads.
func TestWritesNeverReachServer(t *testing.T) {
	api := &fakeAPIServer{secretBody: `{"kind":"PartialObjectMetadataList","apiVersion":"meta.k8s.io/v1","metadata":{},"items":[]}`}
	srv := httptest.NewServer(api)
	defer srv.Close()

	g, _ := safety.NewGuard(safety.Policy{}, nil)
	cs, err := kubernetes.NewForConfig(guardedConfig(t, srv, g))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if _, err := cs.CoreV1().Pods("shop").List(ctx, metav1.ListOptions{}); err != nil {
		t.Fatalf("list pods: %v", err)
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: "shop"}}
	if _, err := cs.CoreV1().Pods("shop").Create(ctx, pod, metav1.CreateOptions{}); !errors.Is(err, safety.ErrBlocked) {
		t.Errorf("create: got %v, want ErrBlocked", err)
	}
	if err := cs.CoreV1().Pods("shop").Delete(ctx, "x", metav1.DeleteOptions{}); !errors.Is(err, safety.ErrBlocked) {
		t.Errorf("delete: got %v, want ErrBlocked", err)
	}
	if _, err := cs.AppsV1().Deployments("shop").Patch(ctx, "api", types.MergePatchType, []byte(`{"spec":{"replicas":0}}`), metav1.PatchOptions{}, "scale"); !errors.Is(err, safety.ErrBlocked) {
		t.Errorf("scale patch: got %v, want ErrBlocked", err)
	}
	if _, err := cs.CoreV1().Secrets("shop").List(ctx, metav1.ListOptions{}); !errors.Is(err, safety.ErrBlocked) {
		t.Errorf("typed secret list: got %v, want ErrBlocked", err)
	}

	mc, err := metadata.NewForConfig(guardedConfig(t, srv, g))
	if err != nil {
		t.Fatal(err)
	}
	secrets := schema.GroupVersionResource{Version: "v1", Resource: "secrets"}
	if _, err := mc.Resource(secrets).Namespace("shop").List(ctx, metav1.ListOptions{}); err != nil {
		t.Errorf("metadata secret list should be allowed: %v", err)
	}

	for _, r := range api.seen() {
		if !strings.HasPrefix(r, "GET ") {
			t.Errorf("server received a non-read request: %s", r)
		}
		if strings.Contains(r, "/secrets") && (strings.Contains(r, "protobuf") || strings.HasSuffix(r, ",application/json")) {
			t.Errorf("secret request kept a full-object fallback: %s", r)
		}
	}
	if fp := g.Footprint(); fp.Writes != 0 || fp.Blocked < 3 {
		t.Errorf("footprint %+v", fp)
	}
}

// TestSecretContentsRejected covers a server that ignores the metadata-only
// Accept header and returns full Secrets.
func TestSecretContentsRejected(t *testing.T) {
	api := &fakeAPIServer{secretBody: `{"kind":"SecretList","apiVersion":"v1","metadata":{},"items":[{"metadata":{"name":"db"},"data":{"password":"Q0FOQVJZ"}}]}`}
	srv := httptest.NewServer(api)
	defer srv.Close()

	g, _ := safety.NewGuard(safety.Policy{}, nil)
	mc, err := metadata.NewForConfig(guardedConfig(t, srv, g))
	if err != nil {
		t.Fatal(err)
	}
	secrets := schema.GroupVersionResource{Version: "v1", Resource: "secrets"}
	_, err = mc.Resource(secrets).Namespace("shop").List(context.Background(), metav1.ListOptions{})
	if err == nil || !strings.Contains(err.Error(), "secret contents") {
		t.Fatalf("expected secret contents to be rejected, got %v", err)
	}
	if strings.Contains(err.Error(), "Q0FOQVJZ") {
		t.Error("error message leaked secret data")
	}
}
