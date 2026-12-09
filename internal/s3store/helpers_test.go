package s3store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// server is the S3-compatible server the tests run against. A test that needs it
// fails without it, so that none can pass unrun.
func server(t *testing.T) string {
	t.Helper()
	endpoint := os.Getenv("WHALEWATCH_TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Fatal("no S3 server: run scripts/with-s3.sh go test ./...")
	}
	return endpoint
}

// rawClient is a client of the test server that does not use the package under test.
func rawClient(t *testing.T) *s3.Client {
	t.Helper()
	cfg, err := config.LoadDefaultConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(server(t))
		o.UsePathStyle = true
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
	})
}

// bucket makes a bucket of its own on the test server, emptied when the test ends.
func bucket(t *testing.T) string {
	t.Helper()
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatal(err)
	}
	name := "t-" + hex.EncodeToString(suffix)
	c := rawClient(t)
	ctx := context.Background()
	if _, err := c.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &name}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		p := s3.NewListObjectsV2Paginator(c, &s3.ListObjectsV2Input{Bucket: &name})
		for p.HasMorePages() {
			page, err := p.NextPage(ctx)
			if err != nil {
				return
			}
			for _, o := range page.Contents {
				_, _ = c.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &name, Key: o.Key})
			}
		}
		_, _ = c.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: &name})
	})
	return name
}

// connect connects to the test server.
func connect(t *testing.T, o Options) *Conn {
	t.Helper()
	if o.Endpoint == "" {
		o.Endpoint = server(t)
	}
	c, err := Connect(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// fakeConn connects to a fake server with credentials of its own, and no waiting
// between retries.
func fakeConn(t *testing.T, f *fakeS3, o Options) *Conn {
	t.Helper()
	o.Endpoint = f.URL
	if o.Credentials == nil {
		o.Credentials = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "AKIDFAKE", SecretAccessKey: "fake-secret-key"}, nil
		})
	}
	o.Region = "us-east-1"
	if o.RetryBackoff == nil {
		o.RetryBackoff = func(int) time.Duration { return 0 }
	}
	c, err := Connect(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func sanitized(err error, forbidden ...string) bool {
	for _, f := range forbidden {
		if strings.Contains(err.Error(), f) {
			return false
		}
	}
	return true
}
