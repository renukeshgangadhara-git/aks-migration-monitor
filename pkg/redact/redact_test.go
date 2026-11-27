package redact

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestIsSensitiveKey(t *testing.T) {
	cases := map[string]bool{
		"password":                     true,
		"DB_PASSWORD":                  true,
		"clientSecret":                 true,
		"client-secret":                true,
		"API_KEY":                      true,
		"AccountKey":                   true,
		"github_token":                 true,
		"client-key-data":              true,
		"auth":                         true,
		"connectionString":             true,
		"secretName":                   false,
		"tokenUrl":                     false,
		"passwordFile":                 false,
		"provisioner-secret-namespace": false,
		"expirationSeconds":            false,
		"image":                        false,
		"name":                         false,
		"":                             false,
	}
	for key, want := range cases {
		if got := IsSensitiveKey(key); got != want {
			t.Errorf("IsSensitiveKey(%q) = %v, want %v", key, got, want)
		}
	}
}

func TestString(t *testing.T) {
	cases := []struct{ in, want string }{
		{"password=hunter2", "password=" + Placeholder},
		{"DB_PASSWORD: s3cr3t", "DB_PASSWORD: " + Placeholder},
		{`{"clientSecret":"abc123"}`, `{"clientSecret":"` + Placeholder + `"}`},
		{"secretName=db-creds", "secretName=db-creds"},
		{"Server=x;User ID=sa;Password=P@ss;", "Server=x;User ID=sa;Password=" + Placeholder + ";"},
		{"Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123", "Authorization: Bearer " + Placeholder},
		{"key AKIAABCDEFGHIJKLMNOP here", "key " + Placeholder + " here"},
		{"postgres://app:pa55@db:5432/x", "postgres://app:" + Placeholder + "@db:5432/x"},
		{"https://a.blob.core.windows.net/c?sv=2022&sig=abc%2Fdef&se=1", "https://a.blob.core.windows.net/c?sv=2022&sig=" + Placeholder + "&se=1"},
		{"-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----", Placeholder},
		{"tok eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl end", "tok " + Placeholder + " end"},
		{"image: nginx:1.27", "image: nginx:1.27"},
		{"basic authentication is enabled", "basic authentication is enabled"},
	}
	for _, c := range cases {
		got := String(c.in)
		if got != c.want {
			t.Errorf("String(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
		if again := String(got); again != got {
			t.Errorf("String not idempotent for %q: %q -> %q", c.in, got, again)
		}
	}
}

func TestObjectSecret(t *testing.T) {
	obj := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]any{
			"name": "db",
			"annotations": map[string]any{
				lastAppliedAnnotation: `{"data":{"config.json":"c2VjcmV0"}}`,
			},
		},
		"data":       map[string]any{"config.json": "c2VjcmV0"},
		"stringData": map[string]any{"user": "admin"},
	}
	paths := Object(obj)
	if obj["data"].(map[string]any)["config.json"] != Placeholder {
		t.Errorf("secret data not redacted")
	}
	if obj["stringData"].(map[string]any)["user"] != Placeholder {
		t.Errorf("secret stringData not redacted")
	}
	ann := obj["metadata"].(map[string]any)["annotations"].(map[string]any)
	if ann[lastAppliedAnnotation] != Placeholder {
		t.Errorf("last-applied annotation not redacted")
	}
	if len(paths) != 3 {
		t.Errorf("paths = %v, want 3 entries", paths)
	}
	if again := Object(obj); len(again) != 0 {
		t.Errorf("Object not idempotent, second pass changed %v", again)
	}
}

func TestObjectWorkload(t *testing.T) {
	obj := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name": "api",
			"annotations": map[string]any{
				"nginx.ingress.kubernetes.io/auth-secret": "ns/basic-auth",
			},
		},
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"containers": []any{map[string]any{
				"name":  "api",
				"image": "nginx:1.27",
				"env": []any{
					map[string]any{"name": "API_TOKEN", "value": "plain"},
					map[string]any{"name": "LOG_LEVEL", "value": "debug"},
					map[string]any{"name": "DB_PASSWORD", "valueFrom": map[string]any{
						"secretKeyRef": map[string]any{"name": "db", "key": "password"},
					}},
				},
				"args": []any{"--password=inline"},
			}},
		}}},
	}
	Object(obj)
	c := obj["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
	env := c["env"].([]any)
	if env[0].(map[string]any)["value"] != Placeholder {
		t.Errorf("sensitive env value not redacted")
	}
	if env[1].(map[string]any)["value"] != "debug" {
		t.Errorf("non-sensitive env value changed")
	}
	ref := env[2].(map[string]any)["valueFrom"].(map[string]any)["secretKeyRef"].(map[string]any)
	if ref["name"] != "db" || ref["key"] != "password" {
		t.Errorf("secretKeyRef was modified: %v", ref)
	}
	if c["args"].([]any)[0] != "--password="+Placeholder {
		t.Errorf("inline arg not redacted: %v", c["args"])
	}
	ann := obj["metadata"].(map[string]any)["annotations"].(map[string]any)
	if ann["nginx.ingress.kubernetes.io/auth-secret"] != "ns/basic-auth" {
		t.Errorf("annotation secret reference should be preserved")
	}
}

func TestHandler(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(NewHandler(slog.NewJSONHandler(&buf, nil)))

	log.With("token", "tok-1").Info("connecting with password=msg-2",
		"clientSecret", "attr-3",
		"err", errors.New("auth failed: password=err-4"),
		slog.Group("azure", "accountKey", "grp-5"),
		"object", map[string]any{"apiVersion": "v1", "kind": "Secret", "data": map[string]any{"x": "obj-6"}},
		"user", "alice",
	)

	out := buf.String()
	for _, leaked := range []string{"tok-1", "msg-2", "attr-3", "err-4", "grp-5", "obj-6"} {
		if strings.Contains(out, leaked) {
			t.Errorf("log output leaked %q: %s", leaked, out)
		}
	}
	if !strings.Contains(out, "alice") {
		t.Errorf("non-sensitive attribute was lost: %s", out)
	}
}
