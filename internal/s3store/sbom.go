package s3store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

const (
	sbomContentType = "application/vnd.cyclonedx+json"
	longestLink     = 7 * 24 * time.Hour // S3's limit
	linkWait        = 10 * time.Second   // for credentials
)

// SBOMs is the SBOM store.
type SBOMs struct {
	c   *Conn
	loc Location
}

// SBOMs makes the SBOM store at a location.
func (c *Conn) SBOMs(loc Location) *SBOMs { return &SBOMs{c: c, loc: loc} }

// Put stores an SBOM, replacing one under the same key. It makes one attempt.
// @spec STORE-SBOM-001, STORE-SBOM-002
func (s *SBOMs) Put(ctx context.Context, key string, sbom []byte) error {
	_, err := s.c.once.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &s.loc.Bucket, Key: aws.String(s.loc.key(key)), Body: bytes.NewReader(sbom),
		ContentType: aws.String(sbomContentType),
	})
	if err != nil {
		return s.c.fail(ctx, "PutObject", err)
	}
	return nil
}

// Link makes a link that downloads an SBOM until expires. It makes no request to
// S3; the one thing it can wait for, a refresh of the credentials, ends when ctx
// does or after 10 seconds.
// @spec STORE-LINK-001, STORE-LINK-002, STORE-LINK-003, STORE-LINK-004, STORE-LINK-005, STORE-LINK-006
func (s *SBOMs) Link(ctx context.Context, key string, expires time.Time) (string, error) {
	now := s.c.now()
	life := expires.Sub(now)
	if expires.IsZero() || life <= 0 {
		return "", errors.New("s3 link: the expiry is not in the future")
	}
	if life > longestLink {
		return "", errors.New("s3 link: the expiry is more than 7 days away")
	}
	ctx, cancel := context.WithTimeout(ctx, linkWait)
	defer cancel()
	creds, err := s.c.creds.Retrieve(ctx)
	if err != nil {
		return "", s.c.fail(ctx, "link", fmt.Errorf("no credentials: %w", err))
	}
	// The credentials cache reports an expiry earlier by its window.
	if creds.CanExpire && creds.Expires.Add(s.c.window).Before(expires) {
		return "", errors.New("s3 link: the credentials end before the link would")
	}
	signed, err := s.c.presign.PresignGetObject(ctx, &s3.GetObjectInput{
		Bucket: &s.loc.Bucket, Key: aws.String(s.loc.key(key)),
		ResponseContentDisposition: aws.String("attachment"),
		ResponseContentType:        aws.String(sbomContentType),
	}, func(po *s3.PresignOptions) {
		po.Expires = (life + time.Second - 1).Truncate(time.Second)
		po.ClientOptions = append(po.ClientOptions, func(o *s3.Options) {
			o.Credentials = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return creds, nil })
		})
	})
	if err != nil {
		return "", s.c.fail(ctx, "link", err)
	}
	return signed.URL, nil
}
