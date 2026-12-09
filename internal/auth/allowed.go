package auth

import "strings"

// A pattern is an allowed registry host and repository path. With prefix it
// allows every repository under the path; without, only the path.
type pattern struct {
	host   string // lower case, with its port if it has one
	path   string
	prefix bool
}

// patterns reads a token's claim of allowed images. A claim that is not a list
// allows nothing; entries that are not strings, or not patterns, are ignored.
//
// @spec API-AUTHZ-002, API-AUTHZ-003, API-AUTHZ-004, API-AUTHZ-005
func patterns(claim any) []pattern {
	list, ok := claim.([]any)
	if !ok {
		return nil
	}
	var out []pattern
	for _, entry := range list {
		s, ok := entry.(string)
		if !ok {
			continue
		}
		if p, ok := parsePattern(s); ok {
			out = append(out, p)
		}
	}
	return out
}

// parsePattern accepts "host/path" and "host/path/*", where host and path are
// not empty, the path does not end in a slash, and no other "*" appears.
func parsePattern(s string) (pattern, bool) {
	prefix := strings.HasSuffix(s, "/*")
	if prefix {
		s = strings.TrimSuffix(s, "/*")
	}
	if strings.Contains(s, "*") {
		return pattern{}, false
	}
	host, path, found := strings.Cut(s, "/")
	if !found || host == "" || path == "" || strings.HasSuffix(path, "/") || strings.ContainsAny(s, " \t") {
		return pattern{}, false
	}
	return pattern{host: strings.ToLower(host), path: path, prefix: prefix}, true
}

// MayUse reports whether the caller is allowed the repository at the registry.
//
// @spec API-AUTHZ-001, API-AUTHZ-007
func (c Caller) MayUse(registry, repository string) bool {
	registry = strings.ToLower(registry)
	if registry == "" || repository == "" {
		return false
	}
	for _, p := range c.allowed {
		if p.host != registry {
			continue
		}
		if !p.prefix && repository == p.path {
			return true
		}
		if rest, ok := strings.CutPrefix(repository, p.path+"/"); p.prefix && ok && rest != "" {
			return true
		}
	}
	return false
}
