package inventory

import (
	"fmt"
	"strings"
)

// DefaultRegistry is used for image references without a registry host.
const DefaultRegistry = "docker.io"

// ImageRef is a parsed container image reference.
type ImageRef struct {
	Raw        string `json:"raw"`
	Registry   string `json:"registry"`
	Repository string `json:"repository"`
	Tag        string `json:"tag,omitempty"`
	Digest     string `json:"digest,omitempty"`
	// ImplicitTag is true when neither tag nor digest was given (resolves to "latest").
	ImplicitTag bool `json:"implicitTag,omitempty"`
}

// ParseImage parses a reference using Docker's normalization rules:
//
//	nginx                      -> docker.io/library/nginx:latest (implicit)
//	bitnami/redis:7            -> docker.io/bitnami/redis:7
//	123.dkr.ecr.eu-west-1.amazonaws.com/app:1.2
//	localhost:5000/app@sha256:...
func ParseImage(raw string) (ImageRef, error) {
	ref := ImageRef{Raw: raw}
	s := strings.TrimSpace(raw)
	if s == "" {
		return ref, fmt.Errorf("empty image reference")
	}
	if strings.ContainsAny(s, " \t\n") {
		return ref, fmt.Errorf("invalid image reference %q", raw)
	}

	if name, digest, ok := strings.Cut(s, "@"); ok {
		if !strings.Contains(digest, ":") {
			return ref, fmt.Errorf("invalid digest in image reference %q", raw)
		}
		ref.Digest = digest
		s = name
	}

	// The tag is after the last ':' that follows the last '/'.
	lastSlash := strings.LastIndex(s, "/")
	if i := strings.LastIndex(s, ":"); i > lastSlash {
		ref.Tag = s[i+1:]
		s = s[:i]
		if ref.Tag == "" {
			return ref, fmt.Errorf("empty tag in image reference %q", raw)
		}
	}

	first, rest, hasSlash := strings.Cut(s, "/")
	if hasSlash && (strings.ContainsAny(first, ".:") || first == "localhost") {
		ref.Registry = strings.ToLower(first)
		ref.Repository = rest
	} else {
		ref.Registry = DefaultRegistry
		ref.Repository = s
		if !hasSlash {
			ref.Repository = "library/" + s
		}
	}
	if ref.Registry == "index.docker.io" || ref.Registry == "registry-1.docker.io" {
		ref.Registry = DefaultRegistry
	}
	if ref.Repository == "" {
		return ref, fmt.Errorf("empty repository in image reference %q", raw)
	}
	if ref.Tag == "" && ref.Digest == "" {
		ref.Tag = "latest"
		ref.ImplicitTag = true
	}
	return ref, nil
}

// String returns the fully qualified reference.
func (i ImageRef) String() string {
	s := i.Registry + "/" + i.Repository
	if i.Tag != "" {
		s += ":" + i.Tag
	}
	if i.Digest != "" {
		s += "@" + i.Digest
	}
	return s
}

// IsACR reports whether the image is hosted in Azure Container Registry.
func (i ImageRef) IsACR() bool {
	return strings.HasSuffix(i.Registry, ".azurecr.io") ||
		strings.HasSuffix(i.Registry, ".azurecr.cn") ||
		strings.HasSuffix(i.Registry, ".azurecr.us")
}

// IsMutable reports whether the reference can change underneath a deployment
// (no digest and a "latest" or implicit tag).
func (i ImageRef) IsMutable() bool {
	return i.Digest == "" && (i.ImplicitTag || i.Tag == "latest")
}
