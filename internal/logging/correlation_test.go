package logging_test

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/logging"
)

var validID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func header(name string, values ...string) http.Header {
	h := http.Header{}
	for _, v := range values {
		h.Add(name, v)
	}
	return h
}

// @spec OBS-CORR-001, OBS-CORR-002, OBS-CORR-004
func TestSuppliedCorrelationID(t *testing.T) {
	for _, id := range []string{"a", "Req-1.2_3:4", strings.Repeat("x", 128)} {
		got := logging.CorrelationFrom(header("X-Correlation-ID", id), "")
		if got != (logging.Correlation{ID: id, Source: logging.SourceGateway}) {
			t.Errorf("%q: got %+v", id, got)
		}
	}
	got := logging.CorrelationFrom(header("X-Request-Id", "abc"), "x-request-id")
	if got != (logging.Correlation{ID: "abc", Source: logging.SourceGateway}) {
		t.Errorf("configured header: got %+v", got)
	}
}

// @spec OBS-CORR-002, OBS-CORR-003, OBS-CORR-004, OBS-CORR-009
func TestGeneratedCorrelationID(t *testing.T) {
	cases := map[string]http.Header{
		"missing":    {},
		"empty":      header("X-Correlation-ID", ""),
		"too long":   header("X-Correlation-ID", strings.Repeat("x", 129)),
		"space":      header("X-Correlation-ID", "a b"),
		"newline":    header("X-Correlation-ID", "a\nb"),
		"quote":      header("X-Correlation-ID", `a"b`),
		"non-ascii":  header("X-Correlation-ID", "é"),
		"repeated":   header("X-Correlation-ID", "one", "two"),
		"same twice": header("X-Correlation-ID", "one", "one"),
	}
	seen := map[string]bool{}
	for name, h := range cases {
		got := logging.CorrelationFrom(h, "")
		if got.Source != logging.SourceGenerated || !validID.MatchString(got.ID) {
			t.Errorf("%s: got %+v", name, got)
		}
		if got.ID == h.Get("X-Correlation-ID") || seen[got.ID] {
			t.Errorf("%s: ID %q is not freshly generated", name, got.ID)
		}
		seen[got.ID] = true
	}
}
