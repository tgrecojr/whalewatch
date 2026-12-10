package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/worker"
)

type hung bool

func (h hung) Stuck() bool { return bool(h) }

// A worker whose attempt has outlasted every limit is restarted by its liveness
// probe, since nothing else ends it.
//
// @spec JOB-PROC-015, JOB-PROC-006
func TestHealthzFailsWhileAnAttemptIsStuck(t *testing.T) {
	env := &environment{}
	probe := func() int {
		rec := httptest.NewRecorder()
		env.probes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		return rec.Code
	}
	if got := probe(); got != 200 {
		t.Errorf("/healthz answers %d before there is a worker, want 200", got)
	}
	for stuck, want := range map[bool]int{false: 200, true: 503} {
		var w hangs = hung(stuck)
		env.worker.Store(&w)
		if got := probe(); got != want {
			t.Errorf("/healthz answers %d when the worker's attempt being stuck is %v, want %d", got, stuck, want)
		}
	}
}

// @spec JOB-PROC-014
func TestTheScratchVolumesFailuresAreTheWorkersTwo(t *testing.T) {
	r := newRig(t)
	r.sync(t)
	short := &environment{dir: r.snapshot, scratch: r.scratch, minFree: 1 << 62, confiner: unconfined{}}
	if err := short.Ready(); !errors.Is(err, worker.ErrScratchSpace) {
		t.Errorf("a volume with less free than is required: %v, want ErrScratchSpace", err)
	}
	missing := &environment{dir: r.snapshot, scratch: r.scratch + "/not-there", minFree: 1, confiner: unconfined{}}
	if err := missing.Ready(); !errors.Is(err, worker.ErrScratchUnusable) {
		t.Errorf("a volume that cannot be measured: %v, want ErrScratchUnusable", err)
	}
	fine := &environment{dir: r.snapshot, scratch: r.scratch, minFree: 1, confiner: unconfined{}}
	if err := fine.Ready(); err != nil {
		t.Errorf("a volume with room: %v", err)
	}
}

// The worker is given an SBOM store that can only put, and never a store of
// snapshots: it reads its databases from the node's directory.
//
// @spec JOB-PROC-008
func TestTheWorkerHoldsOnlyAPuttingSBOMStoreAndNoSnapshotStore(t *testing.T) {
	store := reflect.TypeOf((*worker.SBOMStore)(nil)).Elem()
	if store.NumMethod() != 1 || store.Method(0).Name != "Put" {
		t.Errorf("the worker's SBOM store has %d methods, want Put alone", store.NumMethod())
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), ".Snapshots(") || strings.Contains(string(src), "SnapshotStoreVariable") {
		t.Error("the worker process makes a snapshot store, or reads its setting")
	}
	if !strings.Contains(string(src), "SBOMs: conn.SBOMs(") {
		t.Error("the worker is not given the SBOM store")
	}
}
