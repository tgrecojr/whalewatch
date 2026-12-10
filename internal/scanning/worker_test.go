package scanning

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
)

// Each stage is announced before its tool starts, and a stage that does not run
// is not announced.
//
// @spec SCAN-ORDER-005
func TestStageStartsAreAnnounced(t *testing.T) {
	started := map[string]string{
		"catalog": "syft.scan.started", "grype": "grype.run.started", "trivy": "trivy.run.started",
	}
	for name, c := range map[string]struct {
		syft string
		want []string
	}{
		"all stages run":   {"", []string{"catalog", "grype", "trivy"}},
		"cataloging fails": {"exit 3", []string{"catalog", "trivy"}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStandIn(t)
			if c.syft != "" {
				s.write("syft.scan.sh", c.syft)
			}
			r := request(t)
			var mu sync.Mutex
			var got []string
			r.OnStage = func(stage logging.Stage, scanner logging.Scanner) {
				mu.Lock()
				defer mu.Unlock()
				name := string(stage)
				if stage == logging.StageScanner {
					name = string(scanner)
				}
				if s.exists(started[name]) {
					t.Errorf("%s was announced after its tool started", name)
				}
				got = append(got, name)
			}
			s.scan(t.Context(), s.config(), r)
			if len(got) == 0 || got[0] != "catalog" {
				t.Fatalf("announced %q, want catalog first", got)
			}
			slices.Sort(got)
			if !slices.Equal(got, c.want) {
				t.Errorf("announced %q, want %q", got, c.want)
			}
		})
	}
}

// addTrivyDB adds the Trivy database file, which the stand-in tools do not read.
func addTrivyDB(t *testing.T, snapshot string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(snapshot, "trivy", "db", "trivy.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// @spec SCAN-ORDER-006
func TestWorkerFault(t *testing.T) {
	damage := func(t *testing.T, path ...string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(path...), []byte(strings.Repeat("damaged ", 100)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	remove := func(t *testing.T, path ...string) {
		t.Helper()
		if err := os.Remove(filepath.Join(path...)); err != nil {
			t.Fatal(err)
		}
	}
	grypeDBFile := func(t *testing.T, snapshot string) string {
		t.Helper()
		found, err := filepath.Glob(filepath.Join(snapshot, "grype", "*", "vulnerability.db"))
		if err != nil || len(found) != 1 {
			t.Fatalf("Grype database: %v %v", found, err)
		}
		return found[0]
	}
	type arrange func(*testing.T, *standIn, *Request, *Config)
	for name, c := range map[string]struct {
		before arrange // before the tools are verified
		after  arrange // after, as a worker's disk may change under it
		want   bool
	}{
		"a healthy scan": {want: false},
		"a tool cannot be started": {after: func(t *testing.T, _ *standIn, _ *Request, config *Config) {
			remove(t, config.Grype.Path)
		}, want: true},
		"working files cannot be made": {after: func(t *testing.T, s *standIn, r *Request, _ *Config) {
			r.Scratch = filepath.Join(s.dir, "not-a-directory")
			s.write("not-a-directory", "x")
		}, want: true},
		"a Grype database this build cannot read": {after: func(t *testing.T, _ *standIn, r *Request, _ *Config) {
			trivy := filepath.Join(r.Snapshot, "trivy")
			r.Snapshot = grypeSnapshot(t, 7)
			if err := os.Rename(trivy, filepath.Join(r.Snapshot, "trivy")); err != nil {
				t.Fatal(err)
			}
		}, want: true},
		"Grype fails on a damaged database": {after: func(t *testing.T, s *standIn, r *Request, _ *Config) {
			s.write("grype.run.sh", "exit 1")
			damage(t, grypeDBFile(t, r.Snapshot))
		}, want: true},
		"Trivy fails with its database gone": {after: func(t *testing.T, s *standIn, r *Request, _ *Config) {
			s.write("trivy.run.sh", "exit 1")
			remove(t, r.Snapshot, "trivy", "db", "trivy.db")
		}, want: true},
		"Trivy fails with damaged Java metadata": {after: func(t *testing.T, s *standIn, r *Request, _ *Config) {
			s.write("trivy.run.sh", "exit 1")
			damage(t, r.Snapshot, "trivy", "java-db", "metadata.json")
		}, want: true},
		"Grype fails with a sound database": {after: func(_ *testing.T, s *standIn, _ *Request, _ *Config) {
			s.write("grype.run.sh", "exit 1")
		}, want: false},
		"Trivy fails with sound databases": {after: func(_ *testing.T, s *standIn, _ *Request, _ *Config) {
			s.write("trivy.run.sh", "exit 1")
		}, want: false},
		"Syft fails": {after: func(_ *testing.T, s *standIn, _ *Request, _ *Config) {
			s.write("syft.scan.sh", "exit 3")
		}, want: false},
		"the image cannot be read": {after: func(t *testing.T, _ *standIn, r *Request, _ *Config) {
			r.Layout = t.TempDir()
		}, want: false},
		"a tool runs out of time": {before: func(_ *testing.T, s *standIn, _ *Request, config *Config) {
			s.write("trivy.run.sh", "/bin/sleep 30")
			config.TrivyLimits.Time = 500 * time.Millisecond
		}, want: false},
		"a tool writes too much": {before: func(_ *testing.T, _ *standIn, _ *Request, config *Config) {
			config.TrivyLimits.OutputBytes = 10
		}, want: false},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStandIn(t)
			r, config := request(t), s.config()
			addTrivyDB(t, r.Snapshot)
			if c.before != nil {
				c.before(t, s, &r, &config)
			}
			scanner, err := New(config)
			if err != nil {
				t.Fatal(err)
			}
			if c.after != nil {
				c.after(t, s, &r, &config)
			}
			s.sees(r)
			if got := scanner.Scan(context.Background(), r); got.WorkerFault != c.want {
				t.Errorf("worker fault = %v, want %v: cataloger %s, adapters %+v",
					got.WorkerFault, c.want, got.Cataloger.Status, got.Adapters)
			}
		})
	}
}

// @spec SCAN-RUN-012
func TestVersionsAreKnownBeforeAnyScan(t *testing.T) {
	scanner, err := New(newStandIn(t).config())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := scanner.Versions(), (Versions{Syft: "syft-9.9", Grype: "grype-9.9", Trivy: "trivy-9.9"}); got != want {
		t.Errorf("versions %+v, want %+v", got, want)
	}
}
