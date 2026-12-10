package s3store

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
)

// A bucket that does not exist is a store that cannot be read, never a store
// with nothing in it.
//
// @spec STORE-SNAP-016, STORE-SNAP-002
func TestAMissingBucketIsNotAMissingObject(t *testing.T) {
	c := connect(t, Options{})
	missing := c.Snapshots(Location{Bucket: bucket(t) + "-gone", Prefix: "snapshots"})
	body, _, err := missing.Get(context.Background(), snapshot.PointerKey)
	if err == nil {
		_ = body.Close()
		t.Fatal("a read of a bucket that does not exist succeeded")
	}
	if errors.Is(err, snapshot.ErrNotFound) {
		t.Fatalf("a missing bucket reads as a missing object: %v", err)
	}
	// In a bucket that is there, a key that is not is still a missing object.
	there := c.Snapshots(Location{Bucket: bucket(t), Prefix: "snapshots"})
	if _, _, err := there.Get(context.Background(), snapshot.PointerKey); !errors.Is(err, snapshot.ErrNotFound) {
		t.Fatalf("a missing object: %v", err)
	}
}

// The same answer from a server that says so in the code alone.
//
// @spec STORE-SNAP-016
func TestTheAnswerNoSuchBucketIsAnError(t *testing.T) {
	f := newFakeS3(t)
	s := fakeConn(t, f, Options{}).Snapshots(Location{Bucket: "bkt"})
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		s3Error(w, 404, "NoSuchBucket")
		return true
	}
	if _, _, err := s.Get(context.Background(), "current.json"); err == nil || errors.Is(err, snapshot.ErrNotFound) {
		t.Fatalf("NoSuchBucket: %v", err)
	}
	f.Hook = nil
	if _, _, err := s.Get(context.Background(), "current.json"); !errors.Is(err, snapshot.ErrNotFound) {
		t.Fatalf("NoSuchKey: %v", err)
	}
}

// A link's wait for credentials ends when the request it serves does.
//
// @spec STORE-LINK-006
func TestALinkStopsWaitingWhenItsRequestEnds(t *testing.T) {
	waiting := make(chan struct{}, 1)
	slow := aws.CredentialsProviderFunc(func(ctx context.Context) (aws.Credentials, error) {
		waiting <- struct{}{}
		<-ctx.Done()
		return aws.Credentials{}, ctx.Err()
	})
	s := fakeConn(t, newFakeS3(t), Options{Credentials: slow}).SBOMs(Location{Bucket: "bkt"})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-waiting
		cancel()
	}()
	began := time.Now()
	link, err := s.Link(ctx, "k", time.Now().Add(time.Minute))
	if err == nil || link != "" {
		t.Fatalf("%q, %v", link, err)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Fatalf("the link waited %v after its request ended", took)
	}
	if linkWait != 10*time.Second {
		t.Errorf("a link waits %v for credentials with no request to end it, want 10s", linkWait)
	}
}

// A link lifetime longer than a role's session can be is refused at the start.
//
// @spec STORE-CFG-007
func TestALinkLifetimeOverTwelveHoursIsRefused(t *testing.T) {
	f := newFakeS3(t)
	creds := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: "AKIDFAKE", SecretAccessKey: "fake-secret-key"}, nil
	})
	for lifetime, want := range map[time.Duration]error{
		12 * time.Hour:             nil,
		12*time.Hour + time.Second: ErrLinkLifetime,
		7 * 24 * time.Hour:         ErrLinkLifetime,
	} {
		_, err := Connect(context.Background(), Options{Endpoint: f.URL, Credentials: creds, Region: "us-east-1", LinkLifetime: lifetime})
		if !errors.Is(err, want) || (want == nil && err != nil) {
			t.Errorf("a link lifetime of %v: %v, want %v", lifetime, err, want)
		}
	}
}
