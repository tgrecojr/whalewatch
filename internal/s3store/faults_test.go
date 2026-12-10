package s3store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/tgrecojr/whalewatch/internal/s3store/storetest"
	"github.com/tgrecojr/whalewatch/internal/snapshot"
)

func snapshotsOn(t *testing.T, f *fakeS3) *Snapshots {
	t.Helper()
	return fakeConn(t, f, Options{}).Snapshots(Location{Bucket: "bkt"})
}

// @spec STORE-TEST-004, STORE-SNAP-007, STORE-SNAP-013
func TestACutConnectionDuringAnUploadLeavesNothing(t *testing.T) {
	f := newFakeS3(t)
	parts := 0
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPut && r.URL.Query().Has("partNumber") {
			parts++
			if parts >= 2 {
				conn, _, _ := w.(http.Hijacker).Hijack()
				_ = conn.Close()
				return true
			}
		}
		return false
	}
	s := snapshotsOn(t, f)
	_, err := s.PutIfAbsent(context.Background(), "databases/x/big", &storetest.Pattern{N: storetest.LargeBody}, "")
	if err == nil {
		t.Fatal("no error")
	}
	if !sanitized(err, f.URL, strings.TrimPrefix(f.URL, "http://"), "AKIDFAKE", "fake-secret-key") {
		t.Errorf("the error holds the server's address or a credential: %v", err)
	}
	if _, ok := f.Object("bkt/databases/x/big"); ok {
		t.Error("an object was created")
	}
	if f.OpenUploads() != 0 || f.Aborts() == 0 {
		t.Errorf("open uploads %d, aborted %d", f.OpenUploads(), f.Aborts())
	}
}

// @spec STORE-TEST-004, STORE-SNAP-007
func TestAnEndedContextAbandonsTheUpload(t *testing.T) {
	f := newFakeS3(t)
	ctx, cancel := context.WithCancel(context.Background())
	parts := 0
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPut && r.URL.Query().Has("partNumber") {
			parts++
			if parts == 2 {
				cancel()
			}
		}
		return false
	}
	_, err := snapshotsOn(t, f).PutIfAbsent(ctx, "big", &storetest.Pattern{N: storetest.LargeBody}, "")
	if err == nil {
		t.Fatal("no error")
	}
	if _, ok := f.Object("bkt/big"); ok {
		t.Error("an object was created")
	}
	if f.OpenUploads() != 0 {
		t.Errorf("%d uploads left open", f.OpenUploads())
	}
}

// @spec STORE-TEST-004, STORE-SNAP-005
func TestAWrongDigestAbandonsALargeUploadBeforeItCompletes(t *testing.T) {
	f := newFakeS3(t)
	_, err := snapshotsOn(t, f).PutIfAbsent(context.Background(), "big", &storetest.Pattern{N: storetest.LargeBody}, storetest.Sum([]byte("other")))
	if err == nil {
		t.Fatal("no error")
	}
	if f.Count("POST", "/bkt/big?uploadId") != 0 {
		t.Error("the upload was completed")
	}
	if f.Aborts() != 1 {
		t.Errorf("aborted %d", f.Aborts())
	}
}

// @spec STORE-TEST-004, STORE-SNAP-006
func TestALargeBodyIsSentInPartsAtMostFourAtATime(t *testing.T) {
	f := newFakeS3(t)
	var inFlight, most atomic.Int32
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPut && r.URL.Query().Has("partNumber") {
			n := inFlight.Add(1)
			for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
			}
			time.Sleep(40 * time.Millisecond)
			inFlight.Add(-1)
		}
		return false
	}
	sum := storetest.PatternSum(storetest.LargeBody)
	made, err := snapshotsOn(t, f).PutIfAbsent(context.Background(), "big", &storetest.Pattern{N: storetest.LargeBody}, sum)
	if err != nil || !made {
		t.Fatalf("put: %v %v", made, err)
	}
	if parts := f.Count("PUT", "/bkt/big?"); parts != 3 {
		t.Errorf("%d parts for %d bytes", parts, storetest.LargeBody)
	}
	if most.Load() > 4 {
		t.Errorf("%d parts at once", most.Load())
	}
}

// @spec STORE-TEST-004, STORE-SNAP-004
func TestAConflictInProgressOnACreateIsAnError(t *testing.T) {
	f := newFakeS3(t)
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPut {
			s3Error(w, 409, "ConditionalRequestConflict")
			return true
		}
		return false
	}
	made, err := snapshotsOn(t, f).PutIfAbsent(context.Background(), "k", bytes.NewReader([]byte("x")), "")
	if err == nil || made {
		t.Fatalf("%v %v", made, err)
	}
}

// @spec STORE-TEST-004, STORE-SNAP-010
func TestAConflictInProgressOnThePointerIsAConflict(t *testing.T) {
	f := newFakeS3(t)
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPut {
			s3Error(w, 409, "ConditionalRequestConflict")
			return true
		}
		return false
	}
	for _, tag := range []string{"", "\"e1\""} {
		if err := snapshotsOn(t, f).PutPointer(context.Background(), []byte("p"), tag); !errors.Is(err, snapshot.ErrConflict) {
			t.Errorf("tag %q: %v", tag, err)
		}
	}
}

// @spec STORE-TEST-004, STORE-SNAP-010
func TestAReplacementOfAPointerThatIsGoneIsAConflict(t *testing.T) {
	f := newFakeS3(t)
	if err := snapshotsOn(t, f).PutPointer(context.Background(), []byte("p"), "\"e1\""); !errors.Is(err, snapshot.ErrConflict) {
		t.Fatal(err)
	}
}

// @spec STORE-TEST-004, STORE-SNAP-014, STORE-SNAP-013
func TestServerErrorsAreRetriedExceptForThePointer(t *testing.T) {
	f := newFakeS3(t)
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool { s3Error(w, 500, "InternalError"); return true }
	s := snapshotsOn(t, f)
	ctx := context.Background()

	_, _, err := s.Get(ctx, "k")
	if err == nil || errors.Is(err, snapshot.ErrNotFound) {
		t.Fatalf("Get: %v", err)
	}
	if !sanitized(err, f.URL, strings.TrimPrefix(f.URL, "http://")) {
		t.Errorf("the error holds the address: %v", err)
	}
	if n := f.Count("GET", "/bkt/k"); n != 3 {
		t.Errorf("Get made %d requests", n)
	}
	before := len(f.Requests())
	if err := s.PutPointer(ctx, []byte("p"), "\"e1\""); err == nil || errors.Is(err, snapshot.ErrConflict) {
		t.Fatalf("PutPointer: %v", err)
	}
	if n := len(f.Requests()) - before; n != 1 {
		t.Errorf("PutPointer made %d requests", n)
	}
}

// @spec STORE-TEST-004, STORE-SNAP-015
func TestARefusalOfAccessIsNotAMissingObject(t *testing.T) {
	f := newFakeS3(t)
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool { s3Error(w, 403, "AccessDenied"); return true }
	s := snapshotsOn(t, f)
	if _, _, err := s.Get(context.Background(), "k"); err == nil || errors.Is(err, snapshot.ErrNotFound) {
		t.Errorf("Get: %v", err)
	}
	if _, err := s.Head(context.Background(), "k"); err == nil || errors.Is(err, snapshot.ErrNotFound) {
		t.Errorf("Head: %v", err)
	}
}

// @spec STORE-TEST-004, STORE-SNAP-011
func TestAListingAcrossPagesAgainstTheFake(t *testing.T) {
	f := newFakeS3(t)
	for i := 0; i < 2300; i++ {
		f.Put("bkt/many/"+fmt.Sprintf("%05d", i), []byte("x"), time.Now())
	}
	got, err := snapshotsOn(t, f).List(context.Background(), "many/")
	if err != nil || len(got) != 2300 {
		t.Fatalf("%d objects, %v", len(got), err)
	}
	if f.Count("GET", "/bkt?") != 3 {
		t.Errorf("%d list requests", f.Count("GET", "/bkt?"))
	}
}

// @spec STORE-TEST-004, STORE-LINK-003, STORE-SBOM-002
func TestCredentialsThatCannotBeHadFailTheCall(t *testing.T) {
	f := newFakeS3(t)
	denied := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{}, errors.New("no credentials here")
	})
	c := fakeConn(t, f, Options{Credentials: denied})
	if err := c.SBOMs(Location{Bucket: "bkt"}).Put(context.Background(), "k", []byte("x")); err == nil {
		t.Error("Put succeeded")
	}
	if url, err := c.SBOMs(Location{Bucket: "bkt"}).Link(context.Background(), "k", time.Now().Add(time.Minute)); err == nil || url != "" {
		t.Errorf("Link: %q %v", url, err)
	}
	if _, _, err := c.Snapshots(Location{Bucket: "bkt"}).Get(context.Background(), "k"); err == nil {
		t.Error("Get succeeded")
	}
}
