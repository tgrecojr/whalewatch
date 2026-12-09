package s3store

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/tgrecojr/whalewatch/internal/s3store/storetest"
	"github.com/tgrecojr/whalewatch/internal/snapshot"
	"github.com/tgrecojr/whalewatch/internal/snapshot/updater"
)

// The first test against a server proves that it enforces conditional writes, so
// that a server that does not fails the run.
// @spec STORE-TEST-002
func TestAAServerEnforcesConditions(t *testing.T) {
	c := connect(t, Options{})
	if err := c.Snapshots(Location{Bucket: bucket(t)}).Probe(context.Background()); err != nil {
		t.Fatalf("the test server does not enforce conditional writes: %v", err)
	}
}

// @spec STORE-TEST-001, STORE-TEST-003
func TestSnapshotStoreContract(t *testing.T) {
	for name, prefix := range map[string]string{"bucket": "", "prefix": "snap/store"} {
		t.Run(name, func(t *testing.T) {
			c := connect(t, Options{})
			storetest.Run(t, func(t *testing.T) updater.Store {
				loc := Location{Bucket: bucket(t), Prefix: prefix}
				return c.Snapshots(loc)
			})
		})
	}
}

// @spec STORE-CFG-001
func TestAPrefixIsApplied(t *testing.T) {
	ctx := context.Background()
	c := connect(t, Options{})
	b := bucket(t)
	s := c.Snapshots(Location{Bucket: b, Prefix: "a/b"})
	other := c.Snapshots(Location{Bucket: b, Prefix: "a/c"})
	if _, err := s.PutIfAbsent(ctx, "k", strings.NewReader("x"), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := other.PutIfAbsent(ctx, "z", strings.NewReader("y"), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := rawClient(t).HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(b), Key: aws.String("a/b/k")}); err != nil {
		t.Fatalf("stored elsewhere: %v", err)
	}
	got, err := s.List(ctx, "")
	if err != nil || len(got) != 1 || got[0].Key != "k" {
		t.Fatalf("List: %+v %v", got, err)
	}
	if _, err := s.Head(ctx, "z"); err == nil {
		t.Fatal("saw the other store's object")
	}
}

// A snapshot store is read by the node sync and written by the updater.
var (
	_ snapshot.Reader = (*Snapshots)(nil)
	_ updater.Store   = (*Snapshots)(nil)
)
