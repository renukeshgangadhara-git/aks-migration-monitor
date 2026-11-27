package cli

import (
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

func TestSafetyRBACIsReadOnly(t *testing.T) {
	code, out, errOut := run("safety", "rbac", "-n", "shop,catalog", "--subject", "Group:abc")
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	docs := strings.Split(out, "\n---\n")
	var roles, bindings int
	for _, d := range docs[1:] {
		var obj map[string]any
		if err := yaml.Unmarshal([]byte(d), &obj); err != nil {
			t.Fatalf("invalid YAML: %v\n%s", err, d)
		}
		switch obj["kind"] {
		case "Role":
			roles++
			for _, r := range obj["rules"].([]any) {
				rule := r.(map[string]any)
				for _, v := range rule["verbs"].([]any) {
					if v != "get" && v != "list" && v != "watch" {
						t.Errorf("non-read verb %v in generated RBAC", v)
					}
				}
				for _, res := range rule["resources"].([]any) {
					if res == "secrets" || res == "configmaps" || res == "*" {
						t.Errorf("generated RBAC grants %v", res)
					}
				}
			}
		case "RoleBinding":
			bindings++
		default:
			t.Errorf("unexpected kind %v (no cluster-wide objects allowed)", obj["kind"])
		}
	}
	// shop, catalog, velero
	if roles != 3 || bindings != 3 {
		t.Errorf("roles=%d bindings=%d, want 3 each", roles, bindings)
	}
}

func TestSafetyRBACSubjects(t *testing.T) {
	if code, out, _ := run("safety", "rbac", "-n", "shop", "--subject", "ServiceAccount:aksmig/observer", "--velero-namespace", ""); code != ExitOK ||
		!strings.Contains(out, "kind: ServiceAccount") || !strings.Contains(out, "namespace: aksmig") || strings.Contains(out, "velero.io") {
		t.Errorf("code=%d out=%s", code, out)
	}
	for _, bad := range []string{"Robot:x", "Group:", "ServiceAccount:nonamespace"} {
		if code, _, _ := run("safety", "rbac", "-n", "shop", "--subject", bad); code != ExitError {
			t.Errorf("subject %q should be rejected", bad)
		}
	}
}

func TestMonitorRequiresExplicitScope(t *testing.T) {
	cases := map[string][]string{
		"no namespaces":   {"monitor", "--target-context", "aks"},
		"both scopes":     {"monitor", "--target-context", "aks", "-n", "shop", "--all-namespaces"},
		"no cluster":      {"monitor", "-n", "shop"},
		"same context":    {"monitor", "--source-context", "x", "--target-context", "x", "-n", "shop"},
		"bad namespace":   {"monitor", "--target-context", "aks", "-n", "Shop_1"},
		"excessive qps":   {"monitor", "--target-context", "aks", "-n", "shop", "--qps", "500"},
		"bad output":      {"monitor", "--target-context", "aks", "-n", "shop", "-o", "yaml"},
		"missing context": {"monitor", "--target-context", "does-not-exist", "-n", "shop", "--kubeconfig", "testdata-none.yaml"},
	}
	for name, args := range cases {
		if code, _, _ := run(args...); code != ExitError {
			t.Errorf("%s: code=%d, want %d", name, code, ExitError)
		}
	}
}

func TestServeFlagValidation(t *testing.T) {
	cases := map[string][]string{
		"namespaces without context": {"serve", "-n", "shop"},
		"public listen without tls":  {"serve", "--demo", "--listen", "0.0.0.0:0"},
		"allow-remote without tls":   {"serve", "--demo", "--listen", "0.0.0.0:0", "--allow-remote"},
		"half tls":                   {"serve", "--demo", "--tls-cert", "x.pem"},
		"bad listen":                 {"serve", "--demo", "--listen", "nope"},
	}
	for name, args := range cases {
		if code, _, _ := run(args...); code != ExitError {
			t.Errorf("%s: code=%d, want %d", name, code, ExitError)
		}
	}
}

func TestGuardScopeIncludesVelero(t *testing.T) {
	s := scopeFlags{namespaces: []string{"shop", "catalog", "shop"}, veleroNamespace: "velero"}
	if got := strings.Join(s.guardScope(), ","); got != "catalog,shop,velero" {
		t.Errorf("guardScope = %s", got)
	}
	if got := strings.Join(s.workloadNamespaces(), ","); got != "catalog,shop" {
		t.Errorf("workloadNamespaces = %s", got)
	}
	all := scopeFlags{allNamespaces: true, veleroNamespace: "velero"}
	if all.guardScope() != nil || all.workloadNamespaces() != nil {
		t.Error("all-namespaces should not restrict the guard")
	}
}
