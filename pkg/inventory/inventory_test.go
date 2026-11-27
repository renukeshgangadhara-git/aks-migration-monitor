package inventory_test

import (
	"bytes"
	"encoding/base64"
	"log/slog"
	"strings"
	"testing"

	"aksmig/internal/testutil"
	"aksmig/pkg/inventory"
	"aksmig/pkg/redact"
)

// The base64 payloads in fixtures hide canaries the raw-text scan can't see.
var encodedCanaries = []string{
	"CANARY-EKS-SECRET-DATA-01",
	"CANARY-ONPREM-DOCKERCFG-01",
}

func buildInventory(t *testing.T, platform string) *inventory.Inventory {
	t.Helper()
	inv := inventory.New()
	if err := inv.AddSource(inventory.Source{ID: platform, Type: inventory.SourceStatic, Path: "testdata/" + platform}); err != nil {
		t.Fatal(err)
	}
	for _, d := range testutil.LoadFixtures(t, platform) {
		if _, err := inv.Add(d.Obj, inventory.Origin{SourceID: platform, File: d.File, DocIndex: d.Index}); err != nil {
			t.Fatalf("%s#%d: %v", d.File, d.Index, err)
		}
	}
	return inv
}

// TestNoCanaryLeaks is the Phase 0 security gate: planted secrets in every
// fixture must not survive into inventory files or log output.
func TestNoCanaryLeaks(t *testing.T) {
	for _, platform := range testutil.FixturePlatforms(t) {
		t.Run(platform, func(t *testing.T) {
			canaries := append(testutil.Canaries(t, platform), encodedCanaries...)
			if len(testutil.Canaries(t, platform)) == 0 {
				t.Fatalf("fixture %s plants no canaries", platform)
			}

			var out bytes.Buffer
			if err := buildInventory(t, platform).Write(&out); err != nil {
				t.Fatal(err)
			}

			// Logging raw, unsanitized objects must also be safe.
			var logs bytes.Buffer
			log := slog.New(redact.NewHandler(slog.NewJSONHandler(&logs, nil)))
			for _, d := range testutil.LoadFixtures(t, platform) {
				log.Info("discovered object", "file", d.File, "object", d.Obj)
			}

			for name, text := range map[string]string{"inventory": out.String(), "logs": logs.String()} {
				for _, c := range canaries {
					if strings.Contains(text, c) {
						t.Errorf("%s leaked canary %q", name, c)
					}
					if enc := base64.StdEncoding.EncodeToString([]byte(c)); strings.Contains(text, enc) {
						t.Errorf("%s leaked base64 canary %q", name, c)
					}
				}
				if m := testutil.CanaryPattern.FindString(text); m != "" {
					t.Errorf("%s contains canary-like value %q", name, m)
				}
			}
		})
	}
}

func TestSecretValuesAreDropped(t *testing.T) {
	inv := buildInventory(t, "eks")
	var secret *inventory.Resource
	for i := range inv.Resources {
		if inv.Resources[i].Ref.IsSecret() {
			secret = &inv.Resources[i]
		}
	}
	if secret == nil {
		t.Fatal("no secret in eks fixtures")
	}
	if _, ok := secret.Object["data"]; ok {
		t.Error("secret data was kept")
	}
	if _, ok := secret.Object["stringData"]; ok {
		t.Error("secret stringData was kept")
	}
	want := []string{"conn", "password", "username"}
	if strings.Join(secret.SecretKeys, ",") != strings.Join(want, ",") {
		t.Errorf("SecretKeys = %v, want %v", secret.SecretKeys, want)
	}
}

func TestRedactedPathsRecorded(t *testing.T) {
	inv := buildInventory(t, "eks")
	for _, r := range inv.Resources {
		if r.Ref.Kind == "ConfigMap" {
			joined := strings.Join(r.Redacted, ",")
			if !strings.Contains(joined, "data.DB_PASSWORD") || !strings.Contains(joined, "data.app.properties") {
				t.Errorf("ConfigMap redactions = %v", r.Redacted)
			}
			if r.Object["data"].(map[string]any)["LOG_LEVEL"] != "info" {
				t.Error("non-sensitive ConfigMap value changed")
			}
			return
		}
	}
	t.Fatal("no ConfigMap in eks fixtures")
}

func TestRoundTripIsStable(t *testing.T) {
	for _, platform := range testutil.FixturePlatforms(t) {
		t.Run(platform, func(t *testing.T) {
			var first bytes.Buffer
			if err := buildInventory(t, platform).Write(&first); err != nil {
				t.Fatal(err)
			}
			inv, err := inventory.Read(bytes.NewReader(first.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			var second bytes.Buffer
			if err := inv.Write(&second); err != nil {
				t.Fatal(err)
			}
			if first.String() != second.String() {
				t.Error("inventory changed after a read/write round trip")
			}
		})
	}
}

func TestReadRejectsBadSchema(t *testing.T) {
	cases := map[string]string{
		"kind":    `{"apiVersion":"aksmig.io/v1alpha1","kind":"Nope","generatedAt":"2026-01-01T00:00:00Z","sources":[],"resources":[]}`,
		"version": `{"apiVersion":"aksmig.io/v9","kind":"Inventory","generatedAt":"2026-01-01T00:00:00Z","sources":[],"resources":[]}`,
		"unknown": `{"apiVersion":"aksmig.io/v1alpha1","kind":"Inventory","extra":1,"generatedAt":"2026-01-01T00:00:00Z","sources":[],"resources":[]}`,
		"refMismatch": `{"apiVersion":"aksmig.io/v1alpha1","kind":"Inventory","generatedAt":"2026-01-01T00:00:00Z","sources":[],"resources":[
			{"ref":{"apiVersion":"v1","kind":"ConfigMap","name":"a"},"origin":{"sourceId":"x"},"object":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"b"}}}]}`,
	}
	for name, doc := range cases {
		if _, err := inventory.Read(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestRefOf(t *testing.T) {
	ref, err := inventory.RefOf(map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": "api", "namespace": "shop"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ref.String() != "deployment.apps/shop/api" || ref.Group() != "apps" || ref.Version() != "v1" {
		t.Errorf("unexpected ref %+v (%s)", ref, ref)
	}
	if _, err := inventory.RefOf(map[string]any{"kind": "Pod"}); err == nil {
		t.Error("expected error for incomplete object")
	}
}

func TestParseImage(t *testing.T) {
	cases := []struct {
		raw                         string
		registry, repo, tag, digest string
		implicit, acr               bool
	}{
		{"nginx", "docker.io", "library/nginx", "latest", "", true, false},
		{"redis:7", "docker.io", "library/redis", "7", "", false, false},
		{"bitnami/redis:7.2", "docker.io", "bitnami/redis", "7.2", "", false, false},
		{"123456789012.dkr.ecr.eu-west-1.amazonaws.com/orders-api:2.4.1", "123456789012.dkr.ecr.eu-west-1.amazonaws.com", "orders-api", "2.4.1", "", false, false},
		{"europe-west1-docker.pkg.dev/my-project/apps/catalog:1.9.0", "europe-west1-docker.pkg.dev", "my-project/apps/catalog", "1.9.0", "", false, false},
		{"registry.corp.local:5000/inventory/svc:3.1", "registry.corp.local:5000", "inventory/svc", "3.1", "", false, false},
		{"localhost/app", "localhost", "app", "latest", "", true, false},
		{"myacr.azurecr.io/app@sha256:abc", "myacr.azurecr.io", "app", "", "sha256:abc", false, true},
		{"index.docker.io/library/busybox:1.36@sha256:def", "docker.io", "library/busybox", "1.36", "sha256:def", false, false},
	}
	for _, c := range cases {
		img, err := inventory.ParseImage(c.raw)
		if err != nil {
			t.Errorf("%s: %v", c.raw, err)
			continue
		}
		if img.Registry != c.registry || img.Repository != c.repo || img.Tag != c.tag ||
			img.Digest != c.digest || img.ImplicitTag != c.implicit || img.IsACR() != c.acr {
			t.Errorf("ParseImage(%q) = %+v", c.raw, img)
		}
	}
	for _, bad := range []string{"", "a b", "app:", "app@nodigest"} {
		if _, err := inventory.ParseImage(bad); err == nil {
			t.Errorf("ParseImage(%q): expected error", bad)
		}
	}
}

func TestSeverityJSON(t *testing.T) {
	for _, s := range []inventory.Severity{inventory.SeverityInfo, inventory.SeverityWarning, inventory.SeverityBlocker} {
		b, err := s.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		var back inventory.Severity
		if err := back.UnmarshalJSON(b); err != nil || back != s {
			t.Errorf("round trip %v -> %s -> %v (%v)", s, b, back, err)
		}
	}
}
