package s3store

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

const cyclonedx = "application/vnd.cyclonedx+json"

// @spec STORE-SBOM-001
func TestPutWritesAndReplacesTheSBOM(t *testing.T) {
	ctx := context.Background()
	b := bucket(t)
	s := connect(t, Options{}).SBOMs(Location{Bucket: b, Prefix: "sboms"})
	for _, body := range []string{`{"bomFormat":"CycloneDX","n":1}`, `{"bomFormat":"CycloneDX","n":2}`} {
		if err := s.Put(ctx, "scan/1/lease", []byte(body)); err != nil {
			t.Fatal(err)
		}
		out, err := rawClient(t).GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(b), Key: aws.String("sboms/scan/1/lease")})
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(out.Body)
		_ = out.Body.Close()
		if string(got) != body || aws.ToString(out.ContentType) != cyclonedx {
			t.Fatalf("stored %q as %q", got, aws.ToString(out.ContentType))
		}
	}
}

// @spec STORE-SBOM-002, STORE-TEST-004
func TestPutMakesOneAttempt(t *testing.T) {
	f := newFakeS3(t)
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool { s3Error(w, 500, "InternalError"); return true }
	err := fakeConn(t, f, Options{}).SBOMs(Location{Bucket: "bkt"}).Put(context.Background(), "k", []byte("x"))
	if err == nil {
		t.Fatal("no error")
	}
	if n := len(f.Requests()); n != 1 {
		t.Fatalf("%d requests", n)
	}
	if !sanitized(err, f.URL, strings.TrimPrefix(f.URL, "http://"), "AKIDFAKE", "fake-secret-key") {
		t.Errorf("the error holds the address or a credential: %v", err)
	}
}

// @spec STORE-SBOM-002
func TestPutStopsWhenItsContextEnds(t *testing.T) {
	f := newFakeS3(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := fakeConn(t, f, Options{}).SBOMs(Location{Bucket: "bkt"}).Put(ctx, "k", []byte("x"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Put: %v", err)
	}
}

func get(t *testing.T, link string) (int, string, http.Header) {
	t.Helper()
	resp, err := http.Get(link) //nolint:gosec,noctx // a link to the test server
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header
}

// @spec STORE-LINK-001, STORE-LINK-002, STORE-TEST-005
func TestALinkDownloadsTheSBOM(t *testing.T) {
	s := connect(t, Options{}).SBOMs(Location{Bucket: bucket(t), Prefix: "sboms"})
	if err := s.Put(context.Background(), "scan/1", []byte(`{"x":1}`)); err != nil {
		t.Fatal(err)
	}
	link, err := s.Link(context.Background(), "scan/1", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	status, body, h := get(t, link)
	if status != 200 || body != `{"x":1}` {
		t.Fatalf("%d %q", status, body)
	}
	if !strings.HasPrefix(h.Get("Content-Disposition"), "attachment") || h.Get("Content-Type") != cyclonedx {
		t.Fatalf("headers %v", h)
	}
}

// @spec STORE-TEST-005
func TestALinkFailsAfterItsExpiryAndWhenChanged(t *testing.T) {
	s := connect(t, Options{}).SBOMs(Location{Bucket: bucket(t)})
	ctx := context.Background()
	for _, k := range []string{"a", "b"} {
		if err := s.Put(ctx, k, []byte(k)); err != nil {
			t.Fatal(err)
		}
	}
	link, err := s.Link(context.Background(), "a", time.Now().Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.Link(context.Background(), "b", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if status, _, _ := get(t, link); status != 200 {
		t.Fatalf("fresh: %d", status)
	}

	u, _ := url.Parse(link)
	swapped := *u
	swapped.Path = strings.TrimSuffix(u.Path, "/a") + "/b"
	if status, _, _ := get(t, swapped.String()); status != 403 {
		t.Errorf("a changed key: %d", status)
	}
	q := u.Query()
	q.Set("X-Amz-Signature", strings.Repeat("0", 64))
	forged := *u
	forged.RawQuery = q.Encode()
	if status, _, _ := get(t, forged.String()); status != 403 {
		t.Errorf("a changed signature: %d", status)
	}
	if status, _, _ := get(t, other); status != 200 {
		t.Errorf("another link: %d", status)
	}

	time.Sleep(3 * time.Second)
	if status, _, _ := get(t, link); status != 403 {
		t.Errorf("after expiry: %d", status)
	}
}

// @spec STORE-LINK-001
func TestLinkMakesNoRequest(t *testing.T) {
	f := newFakeS3(t)
	link, err := fakeConn(t, f, Options{}).SBOMs(Location{Bucket: "bkt"}).Link(context.Background(), "k", time.Now().Add(time.Minute))
	if err != nil || link == "" {
		t.Fatalf("%q %v", link, err)
	}
	if n := len(f.Requests()); n != 0 {
		t.Fatalf("%d requests: %v", n, f.Requests())
	}
}

// @spec STORE-LINK-004
func TestLinkRefusesAnExpiryThatCannotBeHonored(t *testing.T) {
	s := fakeConn(t, newFakeS3(t), Options{}).SBOMs(Location{Bucket: "bkt"})
	now := time.Now()
	for name, expires := range map[string]time.Time{
		"past":     now.Add(-time.Minute),
		"now":      now,
		"too late": now.Add(7*24*time.Hour + time.Minute),
		"zero":     {},
	} {
		if link, err := s.Link(context.Background(), "k", expires); err == nil || link != "" {
			t.Errorf("%s: %q %v", name, link, err)
		}
	}
	if link, err := s.Link(context.Background(), "k", now.Add(7*24*time.Hour-time.Minute)); err != nil || link == "" {
		t.Errorf("just inside the limit: %q %v", link, err)
	}
}

type countingCredentials struct {
	calls   atomic.Int32
	expires time.Duration // 0 for credentials that do not expire
}

func (c *countingCredentials) Retrieve(context.Context) (aws.Credentials, error) {
	c.calls.Add(1)
	cr := aws.Credentials{AccessKeyID: "AKIDFAKE", SecretAccessKey: "fake-secret-key"}
	if c.expires > 0 {
		cr.CanExpire, cr.Expires = true, time.Now().Add(c.expires)
	}
	return cr, nil
}

// @spec STORE-LINK-003
func TestALinkIsSignedWithCredentialsThatOutliveIt(t *testing.T) {
	loc := Location{Bucket: "bkt"}
	t.Run("credentials near their end are refreshed", func(t *testing.T) {
		creds := &countingCredentials{expires: 10 * time.Minute}
		s := fakeConn(t, newFakeS3(t), Options{Credentials: creds, LinkLifetime: 15 * time.Minute}).SBOMs(loc)
		for i := 1; i <= 2; i++ {
			if _, err := s.Link(context.Background(), "k", time.Now().Add(5*time.Minute)); err != nil {
				t.Fatal(err)
			}
			if got := int(creds.calls.Load()); got != i {
				t.Fatalf("after %d links the credentials were fetched %d times", i, got)
			}
		}
	})
	t.Run("credentials that end first fail the link", func(t *testing.T) {
		creds := &countingCredentials{expires: 10 * time.Minute}
		s := fakeConn(t, newFakeS3(t), Options{Credentials: creds, LinkLifetime: 15 * time.Minute}).SBOMs(loc)
		if link, err := s.Link(context.Background(), "k", time.Now().Add(30*time.Minute)); err == nil || link != "" {
			t.Fatalf("%q %v", link, err)
		}
	})
	t.Run("credentials that do not expire are kept", func(t *testing.T) {
		creds := &countingCredentials{}
		s := fakeConn(t, newFakeS3(t), Options{Credentials: creds, LinkLifetime: 15 * time.Minute}).SBOMs(loc)
		for range 3 {
			if _, err := s.Link(context.Background(), "k", time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
		if got := creds.calls.Load(); got != 1 {
			t.Fatalf("fetched %d times", got)
		}
	})
}

// @spec STORE-LINK-005
func TestALinkErrorHoldsNoURLAndNoCredential(t *testing.T) {
	f := newFakeS3(t)
	s := fakeConn(t, f, Options{}).SBOMs(Location{Bucket: "bkt"})
	_, err := s.Link(context.Background(), "k", time.Now().Add(-time.Hour))
	if err == nil || !sanitized(err, "http", "X-Amz", "AKIDFAKE", "fake-secret-key") {
		t.Fatalf("%v", err)
	}
	denied := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{}, errors.New("no credentials here")
	})
	_, err = fakeConn(t, f, Options{Credentials: denied}).SBOMs(Location{Bucket: "bkt"}).Link(context.Background(), "k", time.Now().Add(time.Minute))
	if err == nil || !sanitized(err, "http://", "X-Amz", f.URL) {
		t.Fatalf("%v", err)
	}
}
