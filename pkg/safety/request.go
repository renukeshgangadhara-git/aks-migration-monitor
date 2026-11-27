package safety

import (
	"net/url"
	"strings"
)

// Request is a Kubernetes API request decoded from its HTTP method and path.
type Request struct {
	Method      string
	Path        string
	Group       string
	Version     string
	Namespace   string
	Resource    string
	Name        string
	Subresource string
	Watch       bool
	// Discovery is true for API discovery paths (/api, /apis/<group>/<version>).
	Discovery bool
	// NonResource is true for paths outside /api and /apis (/version, /healthz, ...).
	NonResource bool
}

// ParseRequest decodes a Kubernetes API path. A cluster proxy prefix
// (e.g. /k8s/clusters/c-123/api/v1/...) is tolerated.
func ParseRequest(method string, u *url.URL) Request {
	r := Request{Method: strings.ToUpper(method), Path: u.Path}
	q := u.Query()
	r.Watch = q.Get("watch") == "true" || q.Get("watch") == "1"

	segs := splitPath(u.Path)
	start := -1
	for i, s := range segs {
		if s == "api" || s == "apis" {
			start = i
			break
		}
	}
	if start < 0 {
		r.NonResource = true
		return r
	}
	segs = segs[start:]

	var rest []string
	switch segs[0] {
	case "api":
		if len(segs) < 2 {
			r.Discovery = true
			return r
		}
		r.Version = segs[1]
		rest = segs[2:]
	case "apis":
		if len(segs) < 3 {
			r.Discovery = true
			return r
		}
		r.Group, r.Version = segs[1], segs[2]
		rest = segs[3:]
	}
	if len(rest) == 0 {
		r.Discovery = true
		return r
	}

	// Legacy watch paths: /api/v1/watch/namespaces/x/pods
	if rest[0] == "watch" {
		r.Watch = true
		rest = rest[1:]
		if len(rest) == 0 {
			return r
		}
	}

	if rest[0] == "namespaces" && len(rest) >= 2 {
		switch {
		case len(rest) == 2:
			r.Resource, r.Name = "namespaces", rest[1]
			return r
		case len(rest) == 3 && (rest[2] == "status" || rest[2] == "finalize"):
			r.Resource, r.Name, r.Subresource = "namespaces", rest[1], rest[2]
			return r
		}
		r.Namespace = rest[1]
		rest = rest[2:]
	}
	r.Resource = rest[0]
	if len(rest) > 1 {
		r.Name = rest[1]
	}
	if len(rest) > 2 {
		r.Subresource = strings.Join(rest[2:], "/")
	}
	return r
}

func splitPath(p string) []string {
	var out []string
	for _, s := range strings.Split(p, "/") {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// GroupResource returns "resource" for core and "resource.group" otherwise.
func (r Request) GroupResource() string {
	if r.Group == "" {
		return r.Resource
	}
	return r.Resource + "." + r.Group
}

// clusterScoped lists the cluster-scoped resources aksmig may read. Any other
// request without a namespace is treated as namespaced (a cluster-wide read)
// and is refused when the policy is scoped to namespaces.
var clusterScoped = map[string]bool{
	"namespaces":                                     true,
	"nodes":                                          true,
	"persistentvolumes":                              true,
	"storageclasses.storage.k8s.io":                  true,
	"csidrivers.storage.k8s.io":                      true,
	"csinodes.storage.k8s.io":                        true,
	"volumeattachments.storage.k8s.io":               true,
	"volumesnapshotclasses.snapshot.storage.k8s.io":  true,
	"volumesnapshotcontents.snapshot.storage.k8s.io": true,
	"ingressclasses.networking.k8s.io":               true,
	"customresourcedefinitions.apiextensions.k8s.io": true,
	"priorityclasses.scheduling.k8s.io":              true,
	"runtimeclasses.node.k8s.io":                     true,
	"apiservices.apiregistration.k8s.io":             true,
}

func (r Request) isClusterScoped() bool {
	return clusterScoped[r.GroupResource()]
}
