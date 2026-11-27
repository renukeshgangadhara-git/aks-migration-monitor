// Package config loads and validates user-supplied aksmig configuration files.
package config

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"
)

// Mapping tells the transformer how source-platform constructs map to AKS.
type Mapping struct {
	// StorageClasses maps source StorageClass names to AKS StorageClass names.
	StorageClasses map[string]string `json:"storageClasses,omitempty"`
	// Ingress maps source ingress class names to AKS ingress class names.
	Ingress map[string]string `json:"ingress,omitempty"`
	// Registries maps source registry prefixes to ACR prefixes.
	Registries map[string]string `json:"registries,omitempty"`
	// Identities maps a source identity (IAM role ARN, GCP SA email, Azure
	// pod identity name) to an Entra workload identity client ID.
	Identities map[string]string `json:"identities,omitempty"`
	// NodePools maps "label=value" node selectors to AKS equivalents.
	NodePools map[string]string `json:"nodePools,omitempty"`
	KeyVault  *KeyVault         `json:"keyVault,omitempty"`
}

// KeyVault configures Azure Key Vault CSI conversion.
type KeyVault struct {
	Name     string `json:"name"`
	TenantID string `json:"tenantId,omitempty"`
}

var (
	envRef     = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)
	dns1123    = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	guid       = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	kvName     = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9-]{1,22}[a-zA-Z0-9]$`)
	labelPair  = regexp.MustCompile(`^([a-zA-Z0-9.\-_/]+)=([a-zA-Z0-9.\-_]*)$`)
	registryRe = regexp.MustCompile(`^[a-zA-Z0-9.\-]+(:[0-9]+)?(/[a-z0-9._\-/]+)?$`)
)

// LoadMapping reads a mapping file. ${VAR} references in keys and values are
// expanded from the environment (comments are ignored); an unset variable is
// an error. Unknown fields are rejected.
func LoadMapping(path string) (*Mapping, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseMapping(raw)
}

// ParseMapping parses and validates mapping YAML.
func ParseMapping(raw []byte) (*Mapping, error) {
	var m Mapping
	if err := yaml.UnmarshalStrict(raw, &m); err != nil {
		return nil, fmt.Errorf("parse mapping: %w", err)
	}
	if err := m.expandEnv(); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

func (m *Mapping) expandEnv() error {
	missing := map[string]struct{}{}
	expand := func(s string) string {
		return envRef.ReplaceAllStringFunc(s, func(ref string) string {
			name := envRef.FindStringSubmatch(ref)[1]
			v, ok := os.LookupEnv(name)
			if !ok {
				missing[name] = struct{}{}
			}
			return v
		})
	}
	expandMap := func(in map[string]string) map[string]string {
		if in == nil {
			return nil
		}
		out := make(map[string]string, len(in))
		for k, v := range in {
			out[expand(k)] = expand(v)
		}
		return out
	}
	m.StorageClasses = expandMap(m.StorageClasses)
	m.Ingress = expandMap(m.Ingress)
	m.Registries = expandMap(m.Registries)
	m.Identities = expandMap(m.Identities)
	m.NodePools = expandMap(m.NodePools)
	if m.KeyVault != nil {
		m.KeyVault.Name = expand(m.KeyVault.Name)
		m.KeyVault.TenantID = expand(m.KeyVault.TenantID)
	}
	if len(missing) > 0 {
		names := make([]string, 0, len(missing))
		for n := range missing {
			names = append(names, n)
		}
		sort.Strings(names)
		return fmt.Errorf("mapping references unset environment variables: %s", strings.Join(names, ", "))
	}
	return nil
}

// Validate checks every mapping entry and returns all problems at once.
func (m *Mapping) Validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	for _, k := range sortedKeys(m.StorageClasses) {
		v := m.StorageClasses[k]
		if k == "" || v == "" {
			add("storageClasses: empty source or target in %q -> %q", k, v)
		} else if !dns1123.MatchString(v) {
			add("storageClasses[%s]: %q is not a valid StorageClass name", k, v)
		}
	}
	for _, k := range sortedKeys(m.Ingress) {
		if k == "" || m.Ingress[k] == "" {
			add("ingress: empty source or target in %q -> %q", k, m.Ingress[k])
		}
	}
	for _, k := range sortedKeys(m.Registries) {
		v := m.Registries[k]
		if !registryRe.MatchString(k) {
			add("registries: %q is not a registry prefix", k)
		}
		if !registryRe.MatchString(v) {
			add("registries[%s]: %q is not a registry prefix", k, v)
		}
	}
	for _, k := range sortedKeys(m.Identities) {
		if k == "" {
			add("identities: empty source identity")
		}
		if !guid.MatchString(m.Identities[k]) {
			add("identities[%s]: %q is not an Entra client ID (GUID)", k, m.Identities[k])
		}
	}
	for _, k := range sortedKeys(m.NodePools) {
		if !labelPair.MatchString(k) {
			add("nodePools: key %q must be label=value", k)
		}
		if !labelPair.MatchString(m.NodePools[k]) {
			add("nodePools[%s]: %q must be label=value", k, m.NodePools[k])
		}
	}
	if kv := m.KeyVault; kv != nil {
		if !kvName.MatchString(kv.Name) || strings.Contains(kv.Name, "--") {
			add("keyVault.name: %q must be 3-24 characters, start with a letter, and contain only letters, digits and single hyphens", kv.Name)
		}
		if kv.TenantID != "" && !guid.MatchString(kv.TenantID) {
			add("keyVault.tenantId: %q is not a GUID", kv.TenantID)
		}
	}
	return errors.Join(errs...)
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
