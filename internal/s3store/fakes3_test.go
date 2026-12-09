package s3store

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeS3 is an HTTP server that answers as S3 does for the requests object storage
// makes, and that a test can make misbehave in ways a healthy server cannot.
type fakeS3 struct {
	*httptest.Server

	mu       sync.Mutex
	objects  map[string]*fakeObject // by "bucket/key"
	uploads  map[string]*fakeUpload
	requests []string
	aborts   int
	seq      int

	// IgnoreCreateOnly and IgnoreIfMatch make the server accept a conditional
	// write and ignore its condition, as some S3-compatible servers do.
	IgnoreCreateOnly bool
	IgnoreIfMatch    bool
	// Hook sees each request first, with the server unlocked. It answers it and
	// returns true, or returns false to let the server answer.
	Hook func(w http.ResponseWriter, r *http.Request) bool
}

type fakeObject struct {
	data     []byte
	etag     string
	modified time.Time
	meta     map[string]string
	ctype    string
}

type fakeUpload struct {
	key   string
	meta  map[string]string
	ctype string
	parts map[int][]byte
}

func newFakeS3(t *testing.T) *fakeS3 {
	t.Helper()
	f := &fakeS3{objects: map[string]*fakeObject{}, uploads: map[string]*fakeUpload{}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Close)
	return f
}

// Requests is how many requests were made, as "METHOD /path".
func (f *fakeS3) Requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

// Count is how many requests started with a method and path prefix.
func (f *fakeS3) Count(method, pathPrefix string) int {
	n := 0
	for _, r := range f.Requests() {
		if strings.HasPrefix(r, method+" "+pathPrefix) {
			n++
		}
	}
	return n
}

// Aborts is how many multipart uploads were abandoned.
func (f *fakeS3) Aborts() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.aborts
}

// OpenUploads is how many multipart uploads were begun and neither completed nor abandoned.
func (f *fakeS3) OpenUploads() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.uploads)
}

// Object returns what is stored at bucket/key.
func (f *fakeS3) Object(path string) (*fakeObject, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.objects[path]
	return o, ok
}

// Put stores an object directly.
func (f *fakeS3) Put(path string, data []byte, modified time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	f.objects[path] = &fakeObject{data: data, etag: fmt.Sprintf("\"e%d\"", f.seq), modified: modified, meta: map[string]string{}}
}

func s3Error(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>%s</Message><RequestId>1</RequestId></Error>`, code, code)
}

func metaOf(h http.Header) map[string]string {
	m := map[string]string{}
	for k, v := range h {
		if rest, ok := strings.CutPrefix(strings.ToLower(k), "x-amz-meta-"); ok {
			m[rest] = v[0]
		}
	}
	return m
}

func (f *fakeS3) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
	f.mu.Unlock()
	if f.Hook != nil && f.Hook(w, r) {
		return
	}
	q := r.URL.Query()
	trimmed := strings.TrimPrefix(r.URL.Path, "/")
	bucket, key, _ := strings.Cut(trimmed, "/")
	path := bucket + "/" + key

	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && key == "" && q.Has("uploads"):
		type up struct{ Key string }
		var out struct {
			XMLName xml.Name `xml:"ListMultipartUploadsResult"`
			Upload  []up
		}
		for _, u := range f.uploads {
			out.Upload = append(out.Upload, up{Key: u.key})
		}
		_ = xml.NewEncoder(w).Encode(out)
	case r.Method == http.MethodGet && key == "":
		f.list(w, bucket, q.Get("prefix"), q.Get("continuation-token"))
	case r.Method == http.MethodPost && q.Has("uploads"):
		f.seq++
		id := "u" + strconv.Itoa(f.seq)
		f.uploads[id] = &fakeUpload{key: path, meta: metaOf(r.Header), ctype: r.Header.Get("Content-Type"), parts: map[int][]byte{}}
		_, _ = fmt.Fprintf(w, `<InitiateMultipartUploadResult><Bucket>%s</Bucket><Key>%s</Key><UploadId>%s</UploadId></InitiateMultipartUploadResult>`, bucket, key, id)
	case r.Method == http.MethodPut && q.Has("partNumber"):
		u, ok := f.uploads[q.Get("uploadId")]
		if !ok {
			s3Error(w, 404, "NoSuchUpload")
			return
		}
		n, _ := strconv.Atoi(q.Get("partNumber"))
		data, _ := io.ReadAll(r.Body)
		u.parts[n] = data
		w.Header().Set("ETag", fmt.Sprintf("\"part%d\"", n))
	case r.Method == http.MethodPost && q.Has("uploadId"):
		u, ok := f.uploads[q.Get("uploadId")]
		if !ok {
			s3Error(w, 404, "NoSuchUpload")
			return
		}
		if !f.condition(w, r, path) {
			return
		}
		var all []byte
		for i := 1; i <= len(u.parts); i++ {
			all = append(all, u.parts[i]...)
		}
		delete(f.uploads, q.Get("uploadId"))
		f.store(path, all, u.meta, u.ctype)
		_, _ = fmt.Fprintf(w, `<CompleteMultipartUploadResult><Key>%s</Key><ETag>%s</ETag></CompleteMultipartUploadResult>`, key, f.objects[path].etag)
	case r.Method == http.MethodDelete && q.Has("uploadId"):
		delete(f.uploads, q.Get("uploadId"))
		f.aborts++
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPut:
		data, _ := io.ReadAll(r.Body)
		if !f.condition(w, r, path) {
			return
		}
		f.store(path, data, metaOf(r.Header), r.Header.Get("Content-Type"))
		w.Header().Set("ETag", f.objects[path].etag)
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		o, ok := f.objects[path]
		if !ok {
			if r.Method == http.MethodHead {
				w.WriteHeader(404)
				return
			}
			s3Error(w, 404, "NoSuchKey")
			return
		}
		w.Header().Set("ETag", o.etag)
		w.Header().Set("Last-Modified", o.modified.UTC().Format(http.TimeFormat))
		w.Header().Set("Content-Length", strconv.Itoa(len(o.data)))
		if o.ctype != "" {
			w.Header().Set("Content-Type", o.ctype)
		}
		for k, v := range o.meta {
			w.Header().Set("x-amz-meta-"+k, v)
		}
		if r.Method == http.MethodGet {
			_, _ = io.Copy(w, bytes.NewReader(o.data))
		}
	case r.Method == http.MethodDelete:
		delete(f.objects, path)
		w.WriteHeader(http.StatusNoContent)
	default:
		s3Error(w, 400, "NotImplemented")
	}
}

// condition applies a write's conditions, and answers if one fails.
func (f *fakeS3) condition(w http.ResponseWriter, r *http.Request, path string) bool {
	existing, exists := f.objects[path]
	if r.Header.Get("If-None-Match") == "*" && exists && !f.IgnoreCreateOnly {
		s3Error(w, 412, "PreconditionFailed")
		return false
	}
	if tag := r.Header.Get("If-Match"); tag != "" && !f.IgnoreIfMatch {
		if !exists {
			s3Error(w, 404, "NoSuchKey")
			return false
		}
		if existing.etag != tag {
			s3Error(w, 412, "PreconditionFailed")
			return false
		}
	}
	return true
}

func (f *fakeS3) store(path string, data []byte, meta map[string]string, ctype string) {
	f.seq++
	f.objects[path] = &fakeObject{data: data, etag: fmt.Sprintf("\"e%d\"", f.seq), modified: time.Now(), meta: meta, ctype: ctype}
}

func (f *fakeS3) list(w http.ResponseWriter, bucket, prefix, token string) {
	var keys []string
	for p := range f.objects {
		if b, k, _ := strings.Cut(p, "/"); b == bucket && strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	start := 0
	if token != "" {
		start = sort.SearchStrings(keys, token)
	}
	end := min(start+1000, len(keys))
	type content struct {
		Key          string
		Size         int
		ETag         string
		LastModified string
	}
	var out struct {
		XMLName               xml.Name `xml:"ListBucketResult"`
		Name                  string
		IsTruncated           bool
		NextContinuationToken string `xml:",omitempty"`
		KeyCount              int
		Contents              []content
	}
	out.Name = bucket
	for _, k := range keys[start:end] {
		o := f.objects[bucket+"/"+k]
		out.Contents = append(out.Contents, content{Key: k, Size: len(o.data), ETag: o.etag, LastModified: o.modified.UTC().Format("2006-01-02T15:04:05.000Z")})
	}
	out.KeyCount = len(out.Contents)
	if end < len(keys) {
		out.IsTruncated, out.NextContinuationToken = true, keys[end]
	}
	w.Header().Set("Content-Type", "application/xml")
	_ = xml.NewEncoder(w).Encode(out)
}
