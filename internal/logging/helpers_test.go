package logging_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
)

const (
	scanID = "0b9f6a52-7c1e-4d3a-9a55-2f6d1c8e4b10"
	digest = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
)

var (
	now = time.Date(2026, 12, 8, 14, 3, 5, 123456789, time.FixedZone("EST", -5*3600))

	starter = logging.Request{
		Correlation: logging.Correlation{ID: "corr-start", Source: logging.SourceGateway},
		Caller:      "pipeline-a",
	}
	joiner = logging.Request{
		Correlation: logging.Correlation{ID: "corr-join", Source: logging.SourceGenerated},
		Caller:      "pipeline-b",
	}
	image = logging.Image{Registry: "registry.example.com", Repository: "team/app", Digest: digest, Platform: "linux/amd64"}

	common  = []string{"ts", "level", "event", "log_schema", "service", "version", "instance"}
	request = []string{"correlation_id", "correlation_id_source", "caller"}
	imageF  = []string{"registry", "repository", "digest", "platform"}
)

// buffer collects output from concurrent writers.
type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func newLogger() (*logging.Logger, *buffer) {
	out := &buffer{}
	return logging.New(logging.Config{
		Out: out, Service: logging.ServiceWorker, Version: "1.2.3", Instance: "worker-7",
		Now: func() time.Time { return now },
	}), out
}

// lines decodes every line, requiring one flat JSON object on each.
//
// @spec OBS-LINE-001, OBS-LINE-002
func lines(t *testing.T, out string) []map[string]any {
	t.Helper()
	if out == "" {
		return nil
	}
	if !strings.HasSuffix(out, "\n") {
		t.Fatalf("output does not end with a newline: %q", out)
	}
	var all []map[string]any
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("line is not a JSON object: %v: %q", err, line)
		}
		for k, v := range m {
			switch v.(type) {
			case string, float64, bool:
			default:
				t.Errorf("field %s is not a string, number, or boolean: %v", k, v)
			}
		}
		all = append(all, m)
	}
	return all
}

// only returns the single line written.
func only(t *testing.T, out *buffer) map[string]any {
	t.Helper()
	all := lines(t, out.String())
	if len(all) != 1 {
		t.Fatalf("want 1 line, got %d: %q", len(all), out.String())
	}
	return all[0]
}

// fields requires exactly the common fields plus the given ones.
func fields(t *testing.T, line map[string]any, want ...[]string) {
	t.Helper()
	expected := slices.Concat(append([][]string{common}, want...)...)
	slices.Sort(expected)
	var got []string
	for k := range line {
		got = append(got, k)
	}
	slices.Sort(got)
	if !slices.Equal(got, expected) {
		t.Errorf("fields of %v:\n got  %v\n want %v", line["event"], got, expected)
	}
}

func want(t *testing.T, line map[string]any, values map[string]any) {
	t.Helper()
	for k, v := range values {
		if n, ok := v.(int); ok {
			v = float64(n)
		}
		if got, ok := line[k]; !ok || got != v {
			t.Errorf("%s = %#v, want %#v", k, line[k], v)
		}
	}
}

func absent(t *testing.T, line map[string]any, keys ...string) {
	t.Helper()
	for _, k := range keys {
		if v, ok := line[k]; ok {
			t.Errorf("%s should be left out, got %#v", k, v)
		}
	}
}

func ms(n int) *time.Duration {
	d := time.Duration(n) * time.Millisecond
	return &d
}
