// Package inventory defines the versioned data model shared by every aksmig
// stage: discovered resources, workload groupings, images and findings.
package inventory

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"aksmig/pkg/redact"
)

const (
	// APIVersion identifies the inventory file schema.
	APIVersion = "aksmig.io/v1alpha1"
	// Kind is the inventory document kind.
	Kind = "Inventory"
)

// SourceType says how resources were collected.
type SourceType string

const (
	SourceLive   SourceType = "live"
	SourceStatic SourceType = "static"
)

// Platform is the detected or declared source platform.
type Platform string

const (
	PlatformUnknown   Platform = "unknown"
	PlatformEKS       Platform = "eks"
	PlatformGKE       Platform = "gke"
	PlatformAKS       Platform = "aks"
	PlatformOpenShift Platform = "openshift"
	PlatformVanilla   Platform = "vanilla"
)

// Source describes one discovery input. It never contains credentials: only
// the kubeconfig context name or the scanned path.
type Source struct {
	ID                string     `json:"id"`
	Type              SourceType `json:"type"`
	Platform          Platform   `json:"platform"`
	Context           string     `json:"context,omitempty"`
	Path              string     `json:"path,omitempty"`
	KubernetesVersion string     `json:"kubernetesVersion,omitempty"`
}

// Origin records where a resource came from.
type Origin struct {
	SourceID string `json:"sourceId"`
	File     string `json:"file,omitempty"`
	DocIndex int    `json:"docIndex,omitempty"`
	Chart    string `json:"chart,omitempty"`
	Overlay  string `json:"overlay,omitempty"`
}

// Inventory is the output of `aksmig discover`.
type Inventory struct {
	APIVersion  string     `json:"apiVersion"`
	Kind        string     `json:"kind"`
	GeneratedAt time.Time  `json:"generatedAt"`
	Sources     []Source   `json:"sources"`
	Resources   []Resource `json:"resources"`
	Workloads   []Workload `json:"workloads,omitempty"`
}

// New returns an empty inventory stamped with the current schema and time.
func New() *Inventory {
	return &Inventory{
		APIVersion:  APIVersion,
		Kind:        Kind,
		GeneratedAt: time.Now().UTC().Truncate(time.Second),
	}
}

// AddSource registers a source; IDs must be unique.
func (inv *Inventory) AddSource(s Source) error {
	if s.ID == "" {
		return errors.New("source id is required")
	}
	for _, existing := range inv.Sources {
		if existing.ID == s.ID {
			return fmt.Errorf("duplicate source id %q", s.ID)
		}
	}
	if s.Platform == "" {
		s.Platform = PlatformUnknown
	}
	inv.Sources = append(inv.Sources, s)
	return nil
}

// Add builds a sanitized Resource from a decoded object and appends it.
func (inv *Inventory) Add(obj map[string]any, origin Origin) (*Resource, error) {
	r, err := NewResource(obj, origin)
	if err != nil {
		return nil, err
	}
	inv.Resources = append(inv.Resources, r)
	return &inv.Resources[len(inv.Resources)-1], nil
}

// Sort orders resources and workloads deterministically so that output files
// are stable across runs (required for idempotent diffs).
func (inv *Inventory) Sort() {
	sort.SliceStable(inv.Resources, func(i, j int) bool {
		a, b := inv.Resources[i], inv.Resources[j]
		if ka, kb := a.Ref.SortKey(), b.Ref.SortKey(); ka != kb {
			return ka < kb
		}
		if a.Origin.SourceID != b.Origin.SourceID {
			return a.Origin.SourceID < b.Origin.SourceID
		}
		if a.Origin.File != b.Origin.File {
			return a.Origin.File < b.Origin.File
		}
		return a.Origin.DocIndex < b.Origin.DocIndex
	})
	sort.SliceStable(inv.Workloads, func(i, j int) bool {
		return inv.Workloads[i].Root.SortKey() < inv.Workloads[j].Root.SortKey()
	})
	sort.SliceStable(inv.Sources, func(i, j int) bool {
		return inv.Sources[i].ID < inv.Sources[j].ID
	})
}

// Write sanitizes (again, as defense in depth), sorts and encodes the
// inventory as indented JSON.
func (inv *Inventory) Write(w io.Writer) error {
	if inv.APIVersion == "" {
		inv.APIVersion = APIVersion
	}
	if inv.Kind == "" {
		inv.Kind = Kind
	}
	for i := range inv.Resources {
		inv.Resources[i].sanitize()
	}
	inv.Sort()
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(inv)
}

// WriteFile writes the inventory to path with owner-only permissions.
func (inv *Inventory) WriteFile(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := inv.Write(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Read decodes and validates an inventory, re-sanitizing every resource in
// case the file was edited by hand.
func Read(r io.Reader) (*Inventory, error) {
	var inv Inventory
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&inv); err != nil {
		return nil, fmt.Errorf("decode inventory: %w", err)
	}
	if inv.Kind != Kind {
		return nil, fmt.Errorf("unexpected kind %q, want %q", inv.Kind, Kind)
	}
	if inv.APIVersion != APIVersion {
		return nil, fmt.Errorf("unsupported inventory apiVersion %q, want %q", inv.APIVersion, APIVersion)
	}
	for i := range inv.Resources {
		r := &inv.Resources[i]
		ref, err := RefOf(r.Object)
		if err != nil {
			return nil, fmt.Errorf("resource %d: %w", i, err)
		}
		if ref != r.Ref {
			return nil, fmt.Errorf("resource %d: ref %s does not match object %s", i, r.Ref, ref)
		}
		r.sanitize()
	}
	return &inv, nil
}

// ReadFile reads an inventory from disk.
func ReadFile(path string) (*Inventory, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Read(f)
}

// Resource is one sanitized Kubernetes object.
type Resource struct {
	Ref    ResourceRef `json:"ref"`
	Origin Origin      `json:"origin"`
	// SecretKeys lists the data keys of a Secret. Values are never stored.
	SecretKeys []string `json:"secretKeys,omitempty"`
	// Redacted lists field paths whose values were scrubbed. Analyzers use it
	// to flag plaintext credentials (e.g. passwords in ConfigMaps).
	Redacted []string       `json:"redacted,omitempty"`
	Object   map[string]any `json:"object"`
}

// NewResource deep-copies and sanitizes obj. The caller's map is not modified.
func NewResource(obj map[string]any, origin Origin) (Resource, error) {
	ref, err := RefOf(obj)
	if err != nil {
		return Resource{}, err
	}
	r := Resource{
		Ref:    ref,
		Origin: origin,
		Object: redact.DeepCopy(obj).(map[string]any),
	}
	r.sanitize()
	return r, nil
}

// sanitize strips Secret values entirely and scrubs everything else. It is
// idempotent.
func (r *Resource) sanitize() {
	if r.Object == nil {
		return
	}
	if r.Ref.IsSecret() {
		keys := map[string]struct{}{}
		for _, k := range r.SecretKeys {
			keys[k] = struct{}{}
		}
		for _, field := range []string{"data", "stringData"} {
			if m, ok := r.Object[field].(map[string]any); ok {
				for k := range m {
					keys[k] = struct{}{}
				}
				delete(r.Object, field)
			}
		}
		r.SecretKeys = sortedKeys(keys)
	}
	r.Redacted = mergeSorted(r.Redacted, redact.Object(r.Object))
}

// ResourceRef identifies a Kubernetes object.
type ResourceRef struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
}

// RefOf extracts the identity of a decoded object.
func RefOf(obj map[string]any) (ResourceRef, error) {
	if obj == nil {
		return ResourceRef{}, errors.New("empty object")
	}
	apiVersion, _ := obj["apiVersion"].(string)
	kind, _ := obj["kind"].(string)
	md, _ := obj["metadata"].(map[string]any)
	name, _ := md["name"].(string)
	if name == "" {
		// generateName objects (e.g. Jobs from CronJobs) are still useful.
		if gn, _ := md["generateName"].(string); gn != "" {
			name = gn + "*"
		}
	}
	ns, _ := md["namespace"].(string)
	var missing []string
	if apiVersion == "" {
		missing = append(missing, "apiVersion")
	}
	if kind == "" {
		missing = append(missing, "kind")
	}
	if name == "" {
		missing = append(missing, "metadata.name")
	}
	if len(missing) > 0 {
		return ResourceRef{}, fmt.Errorf("object is missing %s", strings.Join(missing, ", "))
	}
	return ResourceRef{APIVersion: apiVersion, Kind: kind, Namespace: ns, Name: name}, nil
}

// Group returns the API group ("" for core).
func (r ResourceRef) Group() string {
	if g, _, ok := strings.Cut(r.APIVersion, "/"); ok {
		return g
	}
	return ""
}

// Version returns the API version without the group.
func (r ResourceRef) Version() string {
	if _, v, ok := strings.Cut(r.APIVersion, "/"); ok {
		return v
	}
	return r.APIVersion
}

// IsSecret reports whether the ref is a core/v1 Secret.
func (r ResourceRef) IsSecret() bool {
	return r.Kind == "Secret" && r.APIVersion == "v1"
}

// String renders kubectl-style: deployment.apps/shop/orders-api
func (r ResourceRef) String() string {
	kind := strings.ToLower(r.Kind)
	if g := r.Group(); g != "" {
		kind += "." + g
	}
	if r.Namespace == "" {
		return kind + "/" + r.Name
	}
	return kind + "/" + r.Namespace + "/" + r.Name
}

// SortKey orders refs by namespace, then kind, then name, then apiVersion.
func (r ResourceRef) SortKey() string {
	return r.Namespace + "\x00" + r.Group() + "\x00" + r.Kind + "\x00" + r.Name + "\x00" + r.APIVersion
}

// Workload is a pod-owning controller plus the resources it depends on.
// Populated by the normalizer (Phase 1).
type Workload struct {
	Root    ResourceRef   `json:"root"`
	Related []ResourceRef `json:"related,omitempty"`
	Images  []ImageRef    `json:"images,omitempty"`
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func mergeSorted(a, b []string) []string {
	if len(b) == 0 {
		return a
	}
	set := make(map[string]struct{}, len(a)+len(b))
	for _, s := range a {
		set[s] = struct{}{}
	}
	for _, s := range b {
		set[s] = struct{}{}
	}
	return sortedKeys(set)
}
