package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestExampleMappingIsValid(t *testing.T) {
	t.Setenv("AZURE_TENANT_ID", "22222222-2222-2222-2222-222222222222")
	_, file, _, _ := runtime.Caller(0)
	m, err := LoadMapping(filepath.Join(filepath.Dir(file), "..", "..", "examples", "mapping.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if m.StorageClasses["gp3"] != "managed-csi-premium" {
		t.Errorf("unexpected storage mapping %v", m.StorageClasses)
	}
	if m.KeyVault == nil || m.KeyVault.TenantID != "22222222-2222-2222-2222-222222222222" {
		t.Errorf("env expansion failed: %+v", m.KeyVault)
	}
}

func TestParseMappingErrors(t *testing.T) {
	os.Unsetenv("AKSMIG_TEST_UNSET")
	cases := map[string]struct{ doc, want string }{
		"unknown field":  {"storageClass: {}", "unknown field"},
		"unset env":      {"keyVault: {name: '${AKSMIG_TEST_UNSET}'}", "AKSMIG_TEST_UNSET"},
		"env in comment": {"# ${AKSMIG_TEST_UNSET}\nstorageClasses: {gp3: BAD}", "not a valid StorageClass"},
		"bad sc":         {"storageClasses: {gp3: Managed_CSI}", "not a valid StorageClass"},
		"bad guid":       {"identities: {'arn:aws:iam::1:role/x': not-a-guid}", "GUID"},
		"bad nodepool":   {"nodePools: {general: userpool}", "label=value"},
		"bad kv":         {"keyVault: {name: a}", "keyVault.name"},
		"bad registry":   {"registries: {'gcr.io/x': 'my acr'}", "registry prefix"},
	}
	for name, c := range cases {
		_, err := ParseMapping([]byte(c.doc))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want containing %q", name, err, c.want)
		}
	}
}

func TestValidateReportsAllErrors(t *testing.T) {
	m := &Mapping{
		StorageClasses: map[string]string{"gp3": "BAD"},
		Identities:     map[string]string{"x": "y"},
	}
	err := m.Validate()
	if err == nil || !strings.Contains(err.Error(), "storageClasses") || !strings.Contains(err.Error(), "identities") {
		t.Errorf("expected both errors, got %v", err)
	}
}
