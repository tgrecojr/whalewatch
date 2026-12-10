// Package s3store is the platform's only speech to S3. It serves the snapshot
// store and the SBOM store over the AWS SDK; see
// docs/intent/object-storage/object-storage-design.md.
package s3store

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	smithylogging "github.com/aws/smithy-go/logging"
)

// Environment variables of the stores and the endpoint.
const (
	SnapshotStoreVariable = "WHALEWATCH_SNAPSHOT_STORE"
	SBOMStoreVariable     = "WHALEWATCH_SBOM_STORE"
	EndpointVariable      = "WHALEWATCH_S3_ENDPOINT"
)

// Location is a store: a bucket and a key prefix, with no trailing slash.
type Location struct {
	Bucket string
	Prefix string
}

// key is a store's key as it is in the bucket. The empty key is the prefix itself,
// with its slash, so that a listing of it does not match a sibling prefix.
func (l Location) key(k string) string {
	if l.Prefix == "" {
		return k
	}
	return l.Prefix + "/" + k
}

var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// ParseLocation reads a store setting, `s3://BUCKET[/PREFIX]`. An error names the
// variable and never the value, which could hold a credential.
//
// @spec STORE-CFG-001, STORE-CFG-002
func ParseLocation(variable, value string) (Location, error) {
	bad := fmt.Errorf("%s is not a bucket and an optional prefix, written s3, a colon, two slashes, the bucket, and /PREFIX", variable)
	rest, ok := strings.CutPrefix(value, "s3://")
	if !ok || strings.ContainsAny(rest, "?#@ \t\r\n") {
		return Location{}, bad
	}
	bucket, prefix, hasPrefix := strings.Cut(rest, "/")
	if !bucketName.MatchString(bucket) {
		return Location{}, bad
	}
	if hasPrefix && (prefix == "" || strings.HasPrefix(prefix, "/") || strings.HasSuffix(prefix, "/") || strings.Contains(prefix, "//")) {
		return Location{}, bad
	}
	return Location{Bucket: bucket, Prefix: prefix}, nil
}

// ParseEndpoint checks the endpoint setting: an https URL of a host and port, or
// an http one only for a loopback address. The empty setting is no endpoint.
//
// @spec STORE-CFG-005, STORE-CFG-006
func ParseEndpoint(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	bad := fmt.Errorf("%s is not a URL of a scheme, a host, and a port, and it must be over TLS unless it is a loopback address", EndpointVariable)
	u, err := url.Parse(value)
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", bad
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", bad
		}
	default:
		return "", bad
	}
	return value, nil
}

// MaxLinkLifetime is the longest link lifetime a process may be configured with:
// the longest session an AWS role can grant. A credential is refreshed whenever
// it has less than the link lifetime left, so a lifetime at or above the role's
// session length would make every credential too short as it is issued.
const MaxLinkLifetime = 12 * time.Hour

// ErrLinkLifetime is a link lifetime longer than MaxLinkLifetime.
//
// @spec STORE-CFG-007
var ErrLinkLifetime = errors.New("s3: the link lifetime is longer than 12 hours")

// Options is how to connect.
type Options struct {
	Endpoint     string        // WHALEWATCH_S3_ENDPOINT; "" for AWS
	LinkLifetime time.Duration // the longest a link is made for; 15 minutes when zero

	// For tests.
	Credentials  aws.CredentialsProvider
	Region       string
	Now          func() time.Time
	RetryBackoff func(attempt int) time.Duration
}

// Conn is a configured connection to S3, shared by the stores of one process.
type Conn struct {
	retrying *s3.Client // the SDK's standard retries
	once     *s3.Client // one attempt per call
	presign  *s3.PresignClient
	creds    aws.CredentialsProvider
	host     string // of the endpoint, to keep out of errors
	window   time.Duration
	now      func() time.Time
}

// Connect configures a connection from the AWS default configuration, which
// finds the region and the credentials; there is no setting that holds one. An
// endpoint is addressed by path.
//
// @spec STORE-CFG-003, STORE-CFG-004, STORE-CFG-006, STORE-CFG-007
func Connect(ctx context.Context, o Options) (*Conn, error) {
	endpoint, err := ParseEndpoint(o.Endpoint)
	if err != nil {
		return nil, err
	}
	if o.LinkLifetime == 0 {
		o.LinkLifetime = 15 * time.Minute
	}
	if o.LinkLifetime > MaxLinkLifetime {
		return nil, ErrLinkLifetime
	}
	loaders := []func(*config.LoadOptions) error{
		// A credential that would end before a link made with it does is refreshed.
		config.WithCredentialsCacheOptions(func(c *aws.CredentialsCacheOptions) { c.ExpiryWindow = o.LinkLifetime }),
	}
	if o.Region != "" {
		loaders = append(loaders, config.WithRegion(o.Region))
	}
	if o.Credentials != nil {
		loaders = append(loaders, config.WithCredentialsProvider(aws.NewCredentialsCache(o.Credentials,
			func(c *aws.CredentialsCacheOptions) { c.ExpiryWindow = o.LinkLifetime })))
	}
	cfg, err := config.LoadDefaultConfig(ctx, loaders...)
	if err != nil {
		return nil, fmt.Errorf("s3: the AWS configuration cannot be loaded: %w", err)
	}
	cfg.Logger = smithylogging.Nop{} // object storage logs nothing
	if cfg.Region == "" {
		if endpoint == "" {
			return nil, errors.New("s3: no region; set AWS_REGION")
		}
		cfg.Region = "us-east-1"
	}
	c := &Conn{creds: cfg.Credentials, now: o.Now, window: o.LinkLifetime}
	if c.now == nil {
		c.now = time.Now
	}
	if endpoint != "" {
		u, _ := url.Parse(endpoint) //nolint:errcheck // checked above
		c.host = u.Host
	}
	build := func(retryer func() aws.Retryer) *s3.Client {
		return s3.NewFromConfig(cfg, func(so *s3.Options) {
			if endpoint != "" {
				so.BaseEndpoint = aws.String(endpoint)
				so.UsePathStyle = true
			}
			// No checksum is asked of S3: object storage checks digests itself.
			so.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
			so.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
			so.Retryer = retryer()
		})
	}
	c.retrying = build(func() aws.Retryer {
		return retry.NewStandard(func(r *retry.StandardOptions) {
			if o.RetryBackoff != nil {
				r.Backoff = retry.BackoffDelayerFunc(func(attempt int, _ error) (time.Duration, error) {
					return o.RetryBackoff(attempt), nil
				})
			}
		})
	})
	c.once = build(func() aws.Retryer { return retry.AddWithMaxAttempts(retry.NewStandard(), 1) })
	c.presign = s3.NewPresignClient(c.once)
	return c, nil
}

var urlText = regexp.MustCompile(`https?://[^\s"']+`)

// opError is a failed call, with its text cleared of URLs and of the endpoint's
// address, since a presigned URL is a credential. The cause stays for errors.Is.
type opError struct {
	op    string
	text  string
	cause error
}

func (e *opError) Error() string { return "s3 " + e.op + ": " + e.text }
func (e *opError) Unwrap() error { return e.cause }

func (c *Conn) fail(ctx context.Context, op string, err error) error {
	text := urlText.ReplaceAllString(err.Error(), "<url>")
	if c.host != "" {
		text = strings.ReplaceAll(text, c.host, "<endpoint>")
	}
	cause := err
	if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {
		cause = errors.Join(err, ctxErr)
	}
	return &opError{op: op, text: text, cause: cause}
}

// status is the HTTP status S3 answered with, or 0.
func status(err error) int {
	var re *awshttp.ResponseError
	if errors.As(err, &re) {
		return re.HTTPStatusCode()
	}
	return 0
}
