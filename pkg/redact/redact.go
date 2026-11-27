// Package redact scrubs credentials and other sensitive values from strings,
// structured Kubernetes objects and log records.
//
// Redaction is deliberately conservative: over-redacting a harmless value is
// acceptable, leaking a secret is not.
package redact

import (
	"regexp"
	"sort"
	"strings"
)

// Placeholder replaces every redacted value.
const Placeholder = "[REDACTED]"

// sensitiveKeySuffixes are matched against a normalized key (lower-case,
// alphanumerics only). A key ending in one of these holds a secret value.
var sensitiveKeySuffixes = []string{
	"password", "passwd", "pwd", "passphrase",
	"secret", "token", "apikey", "accesskey", "secretkey", "accountkey",
	"privatekey", "keydata", "connectionstring", "connstr",
	"authorization", "credential", "credentials", "sastoken", "auth",
}

// referenceSuffixes mark keys that *refer to* a secret rather than contain one
// (secretName, tokenUrl, passwordFile, ...). They win over sensitive suffixes.
var referenceSuffixes = []string{
	"name", "names", "namespace", "ref", "refs", "path", "file", "url", "uri",
	"endpoint", "type", "version", "kind", "seconds", "ttl", "expiration",
}

// IsSensitiveKey reports whether a field, env var or attribute name is likely
// to hold a secret value.
func IsSensitiveKey(key string) bool {
	n := normalize(key)
	if n == "" {
		return false
	}
	for _, s := range referenceSuffixes {
		if strings.HasSuffix(n, s) {
			return false
		}
	}
	for _, s := range sensitiveKeySuffixes {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

func normalize(key string) string {
	var b strings.Builder
	b.Grow(len(key))
	for _, r := range strings.ToLower(key) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

type valuePattern struct {
	re      *regexp.Regexp
	replace string
}

// valuePatterns detect secrets by shape, regardless of the surrounding key.
var valuePatterns = []valuePattern{
	// PEM private keys (RSA, EC, OPENSSH, ENCRYPTED, PKCS#8).
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), Placeholder},
	// JSON Web Tokens (service account tokens, OIDC id tokens).
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`), Placeholder},
	// HTTP Authorization header values.
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/]{16,}=*`), "$1 " + Placeholder},
	// AWS access key IDs.
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), Placeholder},
	// Passwords embedded in URLs: scheme://user:pass@host
	{regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.\-]*://[^\s:/@]+):[^\s@/]+@`), "$1:" + Placeholder + "@"},
	// Azure SAS signatures.
	{regexp.MustCompile(`(?i)([?&]sig=)[^&\s"']+`), "${1}" + Placeholder},
}

// keyValuePattern finds key=value / key: value / "key":"value" pairs whose key
// mentions a secret-ish word. The key itself is then checked with IsSensitiveKey
// so that references such as secretName=foo survive.
var keyValuePattern = regexp.MustCompile(
	`(?i)([A-Za-z0-9_.\-]*(?:password|passwd|pwd|passphrase|secret|token|api[_\-]?key|account[_\-]?key|access[_\-]?key|private[_\-]?key|connection[_\-]?string)[A-Za-z0-9_.\-]*)` +
		`("?\s*[=:]\s*)` +
		`("[^"]*"|'[^']*'|[^\s;,&"']+)`)

// String returns s with every detected secret replaced by Placeholder.
// It is idempotent: String(String(s)) == String(s).
func String(s string) string {
	if s == "" {
		return s
	}
	for _, p := range valuePatterns {
		s = p.re.ReplaceAllString(s, p.replace)
	}
	return replaceKeyValues(s)
}

func replaceKeyValues(s string) string {
	matches := keyValuePattern.FindAllStringSubmatchIndex(s, -1)
	if matches == nil {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range matches {
		key := s[m[2]:m[3]]
		val := s[m[6]:m[7]]
		if !IsSensitiveKey(key) || strings.Trim(val, `"'`) == Placeholder {
			continue
		}
		b.WriteString(s[last:m[6]])
		switch {
		case strings.HasPrefix(val, `"`):
			b.WriteString(`"` + Placeholder + `"`)
		case strings.HasPrefix(val, `'`):
			b.WriteString(`'` + Placeholder + `'`)
		default:
			b.WriteString(Placeholder)
		}
		last = m[7]
	}
	b.WriteString(s[last:])
	return b.String()
}

// Object redacts a decoded Kubernetes object (map[string]any as produced by
// encoding/json or sigs.k8s.io/yaml) in place and returns the sorted list of
// field paths that were changed.
//
// Rules:
//   - Secret objects: every value under data/stringData is replaced (keys are
//     kept) and the last-applied-configuration annotation is replaced.
//   - Any string field whose key is sensitive (outside metadata labels and
//     annotations, which commonly hold secret *references*).
//   - {name: X, value: Y} pairs (container env, Helm --set lists) where X is
//     a sensitive name.
//   - Every string leaf is scanned for secret-shaped values.
func Object(obj map[string]any) []string {
	if obj == nil {
		return nil
	}
	var paths []string
	if isSecret(obj) {
		paths = append(paths, redactSecret(obj)...)
	}
	walkMap(obj, "", false, &paths)
	sort.Strings(paths)
	return dedupe(paths)
}

const lastAppliedAnnotation = "kubectl.kubernetes.io/last-applied-configuration"

func isSecret(obj map[string]any) bool {
	kind, _ := obj["kind"].(string)
	apiVersion, _ := obj["apiVersion"].(string)
	return kind == "Secret" && apiVersion == "v1"
}

func redactSecret(obj map[string]any) []string {
	var paths []string
	for _, field := range []string{"data", "stringData"} {
		m, ok := obj[field].(map[string]any)
		if !ok {
			continue
		}
		for k, v := range m {
			if v != Placeholder {
				m[k] = Placeholder
				paths = append(paths, field+"."+k)
			}
		}
	}
	if md, ok := obj["metadata"].(map[string]any); ok {
		if ann, ok := md["annotations"].(map[string]any); ok {
			if v, ok := ann[lastAppliedAnnotation]; ok && v != Placeholder {
				ann[lastAppliedAnnotation] = Placeholder
				paths = append(paths, "metadata.annotations."+lastAppliedAnnotation)
			}
		}
	}
	return paths
}

func walkMap(m map[string]any, path string, inMetadataMap bool, paths *[]string) {
	// {name: SECRET_NAME, value: "..."} pairs.
	if name, ok := m["name"].(string); ok && IsSensitiveKey(name) {
		if v, ok := m["value"].(string); ok && v != "" && v != Placeholder {
			m["value"] = Placeholder
			*paths = append(*paths, join(path, "value"))
		}
	}
	for k, child := range m {
		p := join(path, k)
		if s, ok := child.(string); ok {
			if !inMetadataMap && IsSensitiveKey(k) && s != "" && s != Placeholder {
				m[k] = Placeholder
				*paths = append(*paths, p)
				continue
			}
			if r := String(s); r != s {
				m[k] = r
				*paths = append(*paths, p)
			}
			continue
		}
		childIsMetadataMap := (k == "annotations" || k == "labels") && strings.HasSuffix(path, "metadata")
		walkValue(child, p, childIsMetadataMap, paths)
	}
}

func walkValue(v any, path string, inMetadataMap bool, paths *[]string) {
	switch t := v.(type) {
	case map[string]any:
		walkMap(t, path, inMetadataMap, paths)
	case []any:
		for i, item := range t {
			p := path + "[" + itoa(i) + "]"
			if s, ok := item.(string); ok {
				if r := String(s); r != s {
					t[i] = r
					*paths = append(*paths, p)
				}
				continue
			}
			walkValue(item, p, false, paths)
		}
	}
}

// DeepCopy copies a decoded JSON/YAML value so it can be redacted without
// mutating the caller's data.
func DeepCopy(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, c := range t {
			out[k] = DeepCopy(c)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, c := range t {
			out[i] = DeepCopy(c)
		}
		return out
	default:
		return v
	}
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}

func dedupe(sorted []string) []string {
	if len(sorted) < 2 {
		return sorted
	}
	out := sorted[:1]
	for _, s := range sorted[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}
