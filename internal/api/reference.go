package api

import (
	"regexp"
	"strings"
)

const maxReference = 1024

var (
	hostLabel  = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$`)
	repoPart   = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)
	tagForm    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	digestForm = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	platform   = regexp.MustCompile(`^[a-z0-9._-]+/[a-z0-9._-]+(?:/[a-z0-9._-]+)?$`)
)

// parseReference takes an image reference apart. A reference names its registry
// and a tag or a digest in full; nothing is assumed for one that omits either.
// The registry's host is made lower case and its port kept.
//
// @spec API-REF-001, API-REF-002, API-REF-003
func parseReference(s string) (Reference, bool) {
	if len(s) > maxReference {
		return Reference{}, false
	}
	for _, c := range []byte(s) {
		if c <= ' ' || c >= 0x7f {
			return Reference{}, false
		}
	}
	host, rest, found := strings.Cut(s, "/")
	if !found {
		return Reference{}, false
	}
	registry, ok := parseRegistry(host)
	if !ok {
		return Reference{}, false
	}
	rest, digest, hasDigest := strings.Cut(rest, "@")
	if hasDigest && !digestForm.MatchString(digest) {
		return Reference{}, false
	}
	var tag string
	if i := strings.LastIndex(rest, ":"); i > strings.LastIndex(rest, "/") {
		tag, rest = rest[i+1:], rest[:i]
		if !tagForm.MatchString(tag) {
			return Reference{}, false
		}
	}
	if tag == "" && !hasDigest {
		return Reference{}, false
	}
	for _, part := range strings.Split(rest, "/") {
		if !repoPart.MatchString(part) {
			return Reference{}, false
		}
	}
	return Reference{Registry: registry, Repository: rest, Tag: tag, Digest: digest}, true
}

// parseRegistry accepts a host name with an optional port, which must name a
// registry: it has a dot or a port, or is localhost.
func parseRegistry(s string) (string, bool) {
	name, port, hasPort := strings.Cut(s, ":")
	if hasPort {
		if port == "" || len(port) > 5 || strings.Trim(port, "0123456789") != "" {
			return "", false
		}
	}
	for _, label := range strings.Split(name, ".") {
		if !hostLabel.MatchString(label) {
			return "", false
		}
	}
	name = strings.ToLower(name)
	if !hasPort && !strings.Contains(name, ".") && name != "localhost" {
		return "", false
	}
	if hasPort {
		return name + ":" + port, true
	}
	return name, true
}

// String is the reference as the job records it.
func (r Reference) String() string {
	s := r.Registry + "/" + r.Repository
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}
