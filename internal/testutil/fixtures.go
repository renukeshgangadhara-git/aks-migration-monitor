// Package testutil provides helpers shared by tests.
package testutil

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// Doc is one YAML document from a fixture file.
type Doc struct {
	File  string
	Index int
	Obj   map[string]any
}

var docSeparator = regexp.MustCompile(`(?m)^---[ \t]*$`)

// RepoRoot returns the repository root (the directory containing go.mod).
func RepoRoot(t testing.TB) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot determine caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

// FixturePlatforms lists the testdata directories, one per source platform.
func FixturePlatforms(t testing.TB) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(RepoRoot(t), "testdata"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// LoadFixtures decodes every YAML document under testdata/<platform>.
func LoadFixtures(t testing.TB, platform string) []Doc {
	t.Helper()
	dir := filepath.Join(RepoRoot(t), "testdata", platform)
	var docs []Doc
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(RepoRoot(t), path)
		for i, part := range docSeparator.Split(string(raw), -1) {
			js, err := yaml.YAMLToJSON([]byte(part))
			if err != nil {
				t.Fatalf("%s doc %d: %v", rel, i, err)
			}
			if string(js) == "null" {
				continue
			}
			var obj map[string]any
			if err := json.Unmarshal(js, &obj); err != nil {
				t.Fatalf("%s doc %d: %v", rel, i, err)
			}
			docs = append(docs, Doc{File: filepath.ToSlash(rel), Index: i, Obj: obj})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) == 0 {
		t.Fatalf("no fixtures found in %s", dir)
	}
	return docs
}

// CanaryPattern matches planted secret values in fixtures.
var CanaryPattern = regexp.MustCompile(`CANARY-[A-Z0-9-]+`)

// Canaries returns every distinct canary value planted in the raw fixture
// files of a platform, including base64-encoded ones.
func Canaries(t testing.TB, platform string) []string {
	t.Helper()
	dir := filepath.Join(RepoRoot(t), "testdata", platform)
	set := map[string]struct{}{}
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range CanaryPattern.FindAllString(string(raw), -1) {
			set[m] = struct{}{}
		}
		return nil
	})
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
