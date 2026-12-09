package s3store

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
)

// @spec STORE-PROBE-001, STORE-PROBE-002
func TestProbeNamesTheConditionAServerIgnores(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*fakeS3)
		want  string
	}{
		{"create-only ignored", func(f *fakeS3) { f.IgnoreCreateOnly = true }, "create-only"},
		{"entity tag ignored", func(f *fakeS3) { f.IgnoreIfMatch = true }, "entity tag"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeS3(t)
			c.setup(f)
			err := fakeConn(t, f, Options{}).Snapshots(Location{Bucket: "bkt"}).Probe(context.Background())
			if !errors.Is(err, snapshot.ErrConditionsIgnored) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Probe: %v", err)
			}
			if left := f.Count("PUT", "/bkt/probe/"); left == 0 {
				t.Fatal("probe wrote nothing")
			}
			for p := range f.objects {
				if strings.HasPrefix(p, "bkt/probe/") {
					t.Errorf("left %s", p)
				}
			}
		})
	}
}

// @spec STORE-PROBE-001
func TestProbePassesAFaithfulServer(t *testing.T) {
	f := newFakeS3(t)
	if err := fakeConn(t, f, Options{}).Snapshots(Location{Bucket: "bkt"}).Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// A store that cannot be reached is not a store that ignores conditions.
// @spec STORE-PROBE-002
func TestProbeOfAnUnreachableStoreIsNotAVerdict(t *testing.T) {
	f := newFakeS3(t)
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool { s3Error(w, 500, "InternalError"); return true }
	err := fakeConn(t, f, Options{}).Snapshots(Location{Bucket: "bkt"}).Probe(context.Background())
	if err == nil || errors.Is(err, snapshot.ErrConditionsIgnored) {
		t.Fatalf("Probe: %v", err)
	}
}

// @spec STORE-PROBE-003
func TestConcurrentProbesDoNotShareObjects(t *testing.T) {
	c := connect(t, Options{})
	s := c.Snapshots(Location{Bucket: bucket(t)})
	var wg sync.WaitGroup
	errs := make([]error, 6)
	for i := range errs {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = s.Probe(context.Background()) }()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if left, err := s.List(context.Background(), "probe/"); err != nil || len(left) != 0 {
		t.Fatalf("left %v %v", left, err)
	}
}

// @spec STORE-PROBE-003
func TestProbeRemovesItsObjectsWhenACheckFails(t *testing.T) {
	f := newFakeS3(t)
	f.IgnoreCreateOnly = true
	s := fakeConn(t, f, Options{}).Snapshots(Location{Bucket: "bkt"})
	_ = s.Probe(context.Background())
	if f.Count("DELETE", "/bkt/probe/") == 0 {
		t.Fatalf("requests %v", f.Requests())
	}
}

// @spec STORE-PROBE-004
func TestProbeRemovesWhatAnEarlierProbeLeft(t *testing.T) {
	f := newFakeS3(t)
	f.Put("bkt/probe/old", []byte("x"), time.Now().Add(-2*time.Hour))
	f.Put("bkt/probe/recent", []byte("x"), time.Now().Add(-10*time.Minute))
	f.Put("bkt/databases/grype/keep", []byte("x"), time.Now().Add(-48*time.Hour))
	if err := fakeConn(t, f, Options{}).Snapshots(Location{Bucket: "bkt"}).Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Object("bkt/probe/old"); ok {
		t.Error("an old probe object was kept")
	}
	if _, ok := f.Object("bkt/probe/recent"); !ok {
		t.Error("a recent probe object was removed")
	}
	if _, ok := f.Object("bkt/databases/grype/keep"); !ok {
		t.Error("an object outside probe/ was removed")
	}
}
