package s3store

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
)

const (
	partSize    = 32 << 20 // of a multipart upload
	partsAtOnce = 4
	metaSHA256  = "sha256"
)

// Snapshots is the snapshot store.
type Snapshots struct {
	c   *Conn
	loc Location
}

// Snapshots makes the snapshot store at a location.
func (c *Conn) Snapshots(loc Location) *Snapshots { return &Snapshots{c: c, loc: loc} }

func (s *Snapshots) object(key string, size *int64, etag *string, modified *time.Time, meta map[string]string) snapshot.Object {
	return snapshot.Object{
		Key: key, Size: aws.ToInt64(size), ETag: aws.ToString(etag), Modified: aws.ToTime(modified),
		SHA256: meta[metaSHA256],
	}
}

// Get implements snapshot.Reader.
// @spec STORE-SNAP-001, STORE-SNAP-002, STORE-SNAP-015
func (s *Snapshots) Get(ctx context.Context, key string) (io.ReadCloser, snapshot.Object, error) {
	out, err := s.c.retrying.GetObject(ctx, &s3.GetObjectInput{Bucket: &s.loc.Bucket, Key: aws.String(s.loc.key(key))})
	if err != nil {
		// A bucket that does not exist also answers 404: that is a store that
		// cannot be read, never a store with nothing in it.
		//
		// @spec STORE-SNAP-016
		if status(err) == http.StatusNotFound && !noSuchBucket(err) {
			return nil, snapshot.Object{}, snapshot.ErrNotFound
		}
		return nil, snapshot.Object{}, s.c.fail(ctx, "GetObject", err)
	}
	return out.Body, s.object(key, out.ContentLength, out.ETag, out.LastModified, out.Metadata), nil
}

// Head returns an object's description.
// @spec STORE-SNAP-001, STORE-SNAP-002, STORE-SNAP-015
func (s *Snapshots) Head(ctx context.Context, key string) (snapshot.Object, error) {
	out, err := s.c.retrying.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &s.loc.Bucket, Key: aws.String(s.loc.key(key))})
	if err != nil {
		if status(err) == http.StatusNotFound {
			return snapshot.Object{}, snapshot.ErrNotFound
		}
		return snapshot.Object{}, s.c.fail(ctx, "HeadObject", err)
	}
	return s.object(key, out.ContentLength, out.ETag, out.LastModified, out.Metadata), nil
}

// noSuchBucket says whether S3 answered that the bucket does not exist.
func noSuchBucket(err error) bool {
	var api smithy.APIError
	return errors.As(err, &api) && api.ErrorCode() == "NoSuchBucket"
}

func metadata(sum string) map[string]string {
	if sum == "" {
		return nil
	}
	return map[string]string{metaSHA256: sum}
}

// PutIfAbsent creates an object only if the key is free, and says whether it did.
// @spec STORE-SNAP-003, STORE-SNAP-004, STORE-SNAP-005, STORE-SNAP-006, STORE-SNAP-007
func (s *Snapshots) PutIfAbsent(ctx context.Context, key string, body io.Reader, sum string) (bool, error) {
	first, err := io.ReadAll(io.LimitReader(body, partSize+1))
	if err != nil {
		return false, s.c.fail(ctx, "PutObject", err)
	}
	if len(first) <= partSize {
		return s.putSmall(ctx, key, first, sum)
	}
	return s.putLarge(ctx, key, io.MultiReader(bytes.NewReader(first), body), sum)
}

func (s *Snapshots) putSmall(ctx context.Context, key string, data []byte, sum string) (bool, error) {
	if sum != "" {
		if got := sha256.Sum256(data); hex.EncodeToString(got[:]) != sum {
			return false, errors.New("s3 PutObject: the body is not the one the digest names")
		}
	}
	_, err := s.c.retrying.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &s.loc.Bucket, Key: aws.String(s.loc.key(key)), Body: bytes.NewReader(data),
		IfNoneMatch: aws.String("*"), Metadata: metadata(sum), ContentType: aws.String("application/octet-stream"),
	})
	if err != nil {
		if status(err) == http.StatusPreconditionFailed {
			return false, nil
		}
		return false, s.c.fail(ctx, "PutObject", err)
	}
	return true, nil
}

func (s *Snapshots) putLarge(ctx context.Context, key string, body io.Reader, sum string) (made bool, err error) {
	full := aws.String(s.loc.key(key))
	created, err := s.c.retrying.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: &s.loc.Bucket, Key: full, Metadata: metadata(sum), ContentType: aws.String("application/octet-stream"),
	})
	if err != nil {
		return false, s.c.fail(ctx, "CreateMultipartUpload", err)
	}
	completed := false
	defer func() {
		if completed {
			return
		}
		// The caller's context may be what ended the upload.
		abort, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_, _ = s.c.once.AbortMultipartUpload(abort, &s3.AbortMultipartUploadInput{Bucket: &s.loc.Bucket, Key: full, UploadId: created.UploadId})
	}()

	var (
		mu     sync.Mutex
		wg     sync.WaitGroup
		parts  []types.CompletedPart
		failed error
	)
	slots := make(chan struct{}, partsAtOnce)
	hash := sha256.New()
	stop := func() bool { mu.Lock(); defer mu.Unlock(); return failed != nil }
	for number := int32(1); ; number++ {
		slots <- struct{}{} // memory is bounded by the parts in flight
		if stop() {
			<-slots
			break
		}
		buf := make([]byte, partSize)
		n, readErr := io.ReadFull(body, buf)
		last := errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF)
		if readErr != nil && !last {
			mu.Lock()
			failed = readErr
			mu.Unlock()
			<-slots
			break
		}
		if n == 0 && number > 1 {
			<-slots
			break
		}
		hash.Write(buf[:n])
		wg.Add(1)
		go func(number int32, data []byte) {
			defer wg.Done()
			defer func() { <-slots }()
			defer func() {
				if recover() != nil {
					mu.Lock()
					defer mu.Unlock()
					if failed == nil {
						failed = errors.New("an upload part failed")
					}
				}
			}()
			out, err := s.c.retrying.UploadPart(ctx, &s3.UploadPartInput{
				Bucket: &s.loc.Bucket, Key: full, UploadId: created.UploadId, PartNumber: aws.Int32(number), Body: bytes.NewReader(data),
			})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if failed == nil {
					failed = s.c.fail(ctx, "UploadPart", err)
				}
				return
			}
			parts = append(parts, types.CompletedPart{ETag: out.ETag, PartNumber: aws.Int32(number)})
		}(number, buf[:n])
		if last {
			break
		}
	}
	wg.Wait()
	if failed != nil {
		var op *opError
		if !errors.As(failed, &op) {
			failed = s.c.fail(ctx, "PutObject", failed) // the body's own error
		}
		return false, failed
	}
	if sum != "" && hex.EncodeToString(hash.Sum(nil)) != sum {
		return false, errors.New("s3 PutObject: the body is not the one the digest names")
	}
	sort.Slice(parts, func(i, j int) bool { return aws.ToInt32(parts[i].PartNumber) < aws.ToInt32(parts[j].PartNumber) })
	_, err = s.c.once.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: &s.loc.Bucket, Key: full, UploadId: created.UploadId, IfNoneMatch: aws.String("*"),
		MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
	})
	if err != nil {
		if status(err) == http.StatusPreconditionFailed {
			return false, nil
		}
		return false, s.c.fail(ctx, "CompleteMultipartUpload", err)
	}
	completed = true
	return true, nil
}

// PutPointer replaces the pointer only if it is still as the caller read it.
// @spec STORE-SNAP-008, STORE-SNAP-009, STORE-SNAP-010, STORE-SNAP-014
func (s *Snapshots) PutPointer(ctx context.Context, body []byte, ifMatch string) error {
	return s.putConditional(ctx, snapshot.PointerKey, body, ifMatch)
}

// putConditional writes an object that is to be created if ifMatch is empty, and
// otherwise replaced only if its entity tag is ifMatch. It makes one attempt.
func (s *Snapshots) putConditional(ctx context.Context, key string, body []byte, ifMatch string) error {
	in := &s3.PutObjectInput{
		Bucket: &s.loc.Bucket, Key: aws.String(s.loc.key(key)), Body: bytes.NewReader(body),
		ContentType: aws.String("application/json"),
	}
	if ifMatch == "" {
		in.IfNoneMatch = aws.String("*")
	} else {
		in.IfMatch = aws.String(ifMatch)
	}
	if _, err := s.c.once.PutObject(ctx, in); err != nil {
		switch status(err) {
		case http.StatusPreconditionFailed, http.StatusConflict:
			return snapshot.ErrConflict
		case http.StatusNotFound:
			if ifMatch != "" {
				return snapshot.ErrConflict
			}
		}
		return s.c.fail(ctx, "PutObject", err)
	}
	return nil
}

// List returns the objects under a prefix, in key order.
// @spec STORE-SNAP-011
func (s *Snapshots) List(ctx context.Context, prefix string) ([]snapshot.Object, error) {
	strip := s.loc.key("")
	pages := s3.NewListObjectsV2Paginator(s.c.retrying, &s3.ListObjectsV2Input{Bucket: &s.loc.Bucket, Prefix: aws.String(s.loc.key(prefix))})
	var out []snapshot.Object
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, s.c.fail(ctx, "ListObjectsV2", err)
		}
		for _, o := range page.Contents {
			out = append(out, s.object(strings.TrimPrefix(aws.ToString(o.Key), strip), o.Size, o.ETag, o.LastModified, nil))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// Delete removes an object, and an absent one is not an error.
// @spec STORE-SNAP-012
func (s *Snapshots) Delete(ctx context.Context, key string) error {
	_, err := s.c.retrying.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &s.loc.Bucket, Key: aws.String(s.loc.key(key))})
	if err != nil && status(err) != http.StatusNotFound {
		return s.c.fail(ctx, "DeleteObject", err)
	}
	return nil
}

// Probe proves that the store enforces conditional writes, with scratch objects
// under probe/.
// @spec STORE-PROBE-001, STORE-PROBE-002, STORE-PROBE-003, STORE-PROBE-004
func (s *Snapshots) Probe(ctx context.Context) error {
	if err := s.removeStaleProbes(ctx); err != nil {
		return err
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	key := "probe/" + hex.EncodeToString(suffix)
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_ = s.Delete(cleanup, key) //nolint:errcheck // stale probes are removed by a later one
	}()
	ignored := func(what string) error { return fmt.Errorf("%w: %s", snapshot.ErrConditionsIgnored, what) }
	body := func() string {
		r, _, err := s.Get(ctx, key)
		if err != nil {
			return ""
		}
		defer func() { _ = r.Close() }()
		b, _ := io.ReadAll(r) //nolint:errcheck // compared below
		return string(b)
	}

	if made, err := s.PutIfAbsent(ctx, key, strings.NewReader("one"), ""); err != nil || !made {
		if err != nil {
			return err
		}
		return errors.New("s3 probe: a new key was refused")
	}
	if made, err := s.PutIfAbsent(ctx, key, strings.NewReader("two"), ""); err != nil {
		return err
	} else if made || body() != "one" {
		return ignored("a second create-only write was accepted")
	}
	first, err := s.Head(ctx, key)
	if err != nil {
		return err
	}
	if err := s.putConditional(ctx, key, []byte("three"), first.ETag); err != nil {
		return fmt.Errorf("s3 probe: a replacement made with the current entity tag was refused: %w", err)
	}
	if err := s.putConditional(ctx, key, []byte("four"), first.ETag); err == nil || body() != "three" {
		return ignored("a replacement made with an out-of-date entity tag was accepted")
	} else if !errors.Is(err, snapshot.ErrConflict) {
		return err
	}
	return nil
}

// removeStaleProbes removes scratch objects that a probe that died left.
func (s *Snapshots) removeStaleProbes(ctx context.Context) error {
	old, err := s.List(ctx, "probe/")
	if err != nil {
		return err
	}
	for _, o := range old {
		if s.c.now().Sub(o.Modified) > time.Hour {
			if err := s.Delete(ctx, o.Key); err != nil {
				return err
			}
		}
	}
	return nil
}

type readOnly struct{ s *Snapshots }

func (r readOnly) Get(ctx context.Context, key string) (io.ReadCloser, snapshot.Object, error) {
	return r.s.Get(ctx, key)
}

// ReadOnly is the store as a node sync may use it: it can only read.
func (s *Snapshots) ReadOnly() snapshot.Reader { return readOnly{s} }
