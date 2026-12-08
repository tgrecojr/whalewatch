package logging

import (
	"crypto/rand"
	"net/http"
	"regexp"
)

// CorrelationSource says where a correlation ID came from.
type CorrelationSource string

// Correlation ID sources.
const (
	SourceGateway   CorrelationSource = "gateway"
	SourceGenerated CorrelationSource = "generated"
)

// DefaultCorrelationHeader is the header read when none is configured.
const DefaultCorrelationHeader = "X-Correlation-ID"

// Correlation is a request's correlation ID.
type Correlation struct {
	ID     string
	Source CorrelationSource
}

var correlationPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// CorrelationFrom takes the correlation ID from a request's headers, generating
// one when the header is missing, repeated, or invalid. An empty name means the
// default.
//
// @spec OBS-CORR-001, OBS-CORR-002, OBS-CORR-003, OBS-CORR-004, OBS-CORR-009
func CorrelationFrom(h http.Header, name string) Correlation {
	if name == "" {
		name = DefaultCorrelationHeader
	}
	if values := h.Values(name); len(values) == 1 && correlationPattern.MatchString(values[0]) {
		return Correlation{ID: values[0], Source: SourceGateway}
	}
	return Correlation{ID: rand.Text(), Source: SourceGenerated}
}
