package logging

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/tgrecojr/whalewatch/internal/result"
)

const (
	maxValue  = 512
	maxDetail = 500
	removed   = "[removed]"
)

// tokenPattern matches bearer credentials and JWT or JWE shaped strings.
var tokenPattern = regexp.MustCompile(
	`(?i:\bbearer(?:\s|%20|\+)+\S)|eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]`)

// secretPattern also matches user information and URL queries and fragments. It
// errs toward matching, since the whole value is replaced rather than trimmed.
var secretPattern = regexp.MustCompile(`(?s)` +
	`://.*[@?#]` + // user information, query, or fragment of a URL
	`|//[^/]*@` + // user information without a scheme
	`|:.*@` + // user:password@ without a scheme
	`|\?.*=`) // a query without a scheme

// redact replaces a free-text value that looks as if it holds a secret.
//
// @spec OBS-SAFE-006
func redact(s string) string {
	if tokenPattern.MatchString(s) || secretPattern.MatchString(s) {
		return removed
	}
	return s
}

// truncate shortens s to at most n characters.
//
// @spec OBS-SAFE-007
func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

const (
	hostLabel = `[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?`
	hostName  = hostLabel + `(?:\.` + hostLabel + `)*(?::[0-9]+)?`
	repoPart  = `[a-z0-9]+(?:(?:\.|__?|-+)[a-z0-9]+)*`
	repoPath  = repoPart + `(?:/` + repoPart + `)*`
	imageTag  = `[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`
	imageHash = `[a-z0-9]+(?:[+._-][a-z0-9]+)*:[0-9a-fA-F]{32,}`
	// A registry host holds a dot or a port, which a user name before a
	// password does not.
	registryHost = `(?:` + hostLabel + `(?:\.` + hostLabel + `)+(?::[0-9]+)?|` + hostLabel + `:[0-9]+)`
)

func whole(expression string) *regexp.Regexp { return regexp.MustCompile(`^(?:` + expression + `)$`) }

// The shapes of the fields that are not drawn from a list.
var (
	referenceShape  = whole(registryHost + `/` + repoPath + `(?::` + imageTag + `)?(?:@` + imageHash + `)?`)
	hostShape       = whole(hostName)
	repositoryShape = whole(repoPath)
	digestShape     = whole(imageHash)
	platformShape   = whole(`[a-z0-9]+/[a-z0-9_]+(?:/[a-z0-9.]+)?`)
	routeShape      = whole(`/|(?:/(?:[A-Za-z0-9_.-]+|\{[A-Za-z0-9_.]+\}))+/?`)
	snapshotShape   = correlationPattern
	gapCodeShape    = whole(`[A-Z]+(?:_[A-Z]+)*`)
	operationShape  = whole(`[A-Za-z]+`)
	scannerShape    = whole(`[a-z][a-z0-9_]{0,31}`)
	siteShape       = whole(`[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*`)
	maxSite         = 64
	uuidShape       = whole(`[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}`)
)

// The values of the fields that are drawn from a list.
var (
	outcomes     = []result.Outcome{result.OutcomeVulnerable, result.OutcomeNoKnownVulnerabilities, result.OutcomeIndeterminate}
	completeness = []result.CompletenessStatus{result.Complete, result.Incomplete}
	statuses     = []result.Status{result.StatusSucceeded, result.StatusFailed, result.StatusTimedOut}
	stages       = []Stage{StagePull, StageCatalog, StageScanner, StageMerge, StageSBOMStore, StageResultStore}
	dependencies = []Dependency{DependencyPostgres, DependencyS3, DependencyGatewayKeys, DependencyRegistry}
	databases    = []string{"grype", "trivy", "trivy-java"}
	sources      = []CorrelationSource{SourceGateway, SourceGenerated}
)

// listed returns value if it is one of values, "unknown" if it is something else,
// and nothing if it is empty.
//
// @spec OBS-SAFE-011
func listed[T ~string](value T, values []T) string {
	if value == "" || slices.Contains(values, value) {
		return string(value)
	}
	return unknown
}

// shaped is listed for values that have a form rather than a list.
//
// @spec OBS-SAFE-011
func shaped(value string, shape *regexp.Regexp) string {
	if value == "" || (len(value) <= maxValue && shape.MatchString(value)) {
		return value
	}
	return unknown
}

// site returns a site name of the shape and length sites have, or "unknown".
func site(s Site) string {
	if len(s) > maxSite {
		return unknown
	}
	return shaped(string(s), siteShape)
}

// loggableReference returns an image reference only if it names a registry host,
// parses, and holds nothing token-shaped.
//
// @spec OBS-API-012
func loggableReference(ref string) string {
	if len(ref) > maxValue || !referenceShape.MatchString(ref) || tokenPattern.MatchString(ref) {
		return ""
	}
	return ref
}

// loggableScanID returns a scan ID only if it has the form of one.
//
// @spec OBS-API-013
func loggableScanID(id string) string {
	if uuidShape.MatchString(id) {
		return id
	}
	return ""
}

// errorDetail describes the error types this package recognizes, from their safe
// parts. Any other error has no detail.
//
// @spec OBS-SAFE-004
func errorDetail(err error) (detail string) {
	// Inspecting an error calls its methods; an empty or broken error value must
	// not take down the caller that is trying to report it.
	defer func() {
		if recover() != nil {
			detail = ""
		}
	}()
	var request *url.Error
	switch {
	case errors.As(err, &request):
		detail = requestDetail(request)
	case errors.Is(err, context.DeadlineExceeded):
		detail = "deadline exceeded"
	case errors.Is(err, context.Canceled):
		detail = "canceled"
	}
	return truncate(redact(detail), maxDetail)
}

// requestDetail names the operation, scheme, and host, and whether it timed out.
// Paths, queries, and the underlying error's text are not used.
//
// @spec OBS-SAFE-012
func requestDetail(e *url.Error) string {
	what := "request"
	if operationShape.MatchString(e.Op) {
		what = e.Op
	}
	if address := schemeAndHost(e.URL); address != "" {
		what += " " + address
	}
	if e.Timeout() {
		return what + ": timed out"
	}
	return what + ": failed"
}

// schemeAndHost returns nothing for an address whose host is in doubt: an @ after
// the authority means a password may have been read as the host.
func schemeAndHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || !hostShape.MatchString(u.Host) {
		return ""
	}
	_, rest, _ := strings.Cut(raw, "://")
	if end := strings.IndexAny(rest, "/?#"); end >= 0 && strings.Contains(rest[end:], "@") {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
