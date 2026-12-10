package api

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
)

var errNotAResult = errors.New("stored bytes are not a result")

// present reads a job's stored result and sets the SBOM's link, and nothing
// else. Every other field is as stored, whole.
//
// @spec API-READ-001, API-READ-002, API-READ-003, API-READ-004, API-READ-005, API-READ-006, API-READ-008
func (s *Server) present(c *call, job jobs.Job) (body []byte, outcome, completeness string, err error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(job.Result, &doc); err != nil || doc == nil {
		return nil, "", "", errNotAResult
	}
	var sbom map[string]json.RawMessage
	var status string
	if err := json.Unmarshal(doc["sbom"], &sbom); err != nil || sbom == nil {
		return nil, "", "", errNotAResult
	}
	if err := json.Unmarshal(sbom["status"], &status); err != nil {
		return nil, "", "", errNotAResult
	}
	if status == "AVAILABLE" {
		sbom = s.link(c, sbom, job)
	} else {
		delete(sbom, "url")
		delete(sbom, "url_expires_at")
	}
	if doc["sbom"], err = json.Marshal(sbom); err != nil {
		return nil, "", "", err
	}
	if body, err = json.Marshal(doc); err != nil {
		return nil, "", "", err
	}
	_ = json.Unmarshal(doc["outcome"], &outcome)
	var section struct {
		Status string `json:"status"`
	}
	_ = json.Unmarshal(doc["completeness"], &section)
	return body, outcome, section.Status, nil
}

// link sets the SBOM's download link and expiry. When no link can be made the
// SBOM is unavailable for that reason, and nothing else of it is kept.
func (s *Server) link(c *call, sbom map[string]json.RawMessage, job jobs.Job) map[string]json.RawMessage {
	now := time.Now
	if s.cfg.Now != nil {
		now = s.cfg.Now
	}
	expires := now().UTC().Add(s.cfg.LinkLifetime)
	var url string
	err := errors.New("no way to make a link")
	if s.cfg.Signer != nil && job.SBOMKey != "" {
		url, err = s.cfg.Signer.Link(c.r.Context(), job.SBOMKey, expires)
	}
	if err != nil {
		if s.cfg.Log != nil {
			s.cfg.Log.DependencyFailed(logging.DependencyFailedEvent{
				Dependency: logging.DependencyS3, ErrorCode: logging.ErrorStorageUnavailable, Err: err,
				CorrelationID: c.corr.ID, ScanID: job.ScanID,
			})
		}
		return map[string]json.RawMessage{"status": json.RawMessage(`"UNAVAILABLE"`), "reason": json.RawMessage(`"LINK_FAILED"`)}
	}
	sbom["url"], _ = json.Marshal(url)
	sbom["url_expires_at"], _ = json.Marshal(expires)
	return sbom
}

// writeResult answers with a result, compressed for a caller that accepts it.
//
// @spec API-READ-007
func writeResult(c *call, body []byte) {
	h := c.Header()
	h.Set("Content-Type", "application/json")
	h.Add("Vary", "Accept-Encoding")
	if acceptsGzip(c.r.Header.Values("Accept-Encoding")) {
		var zipped bytes.Buffer
		zw := gzip.NewWriter(&zipped)
		if _, err := zw.Write(body); err == nil && zw.Close() == nil {
			h.Set("Content-Encoding", "gzip")
			body = zipped.Bytes()
		}
	}
	c.WriteHeader(http.StatusOK)
	_, _ = c.Write(body)
}

// acceptsGzip reports whether the caller accepts gzip with a quality above 0.
func acceptsGzip(values []string) bool {
	for _, v := range values {
		for _, item := range strings.Split(v, ",") {
			coding, params, _ := strings.Cut(strings.TrimSpace(item), ";")
			if !strings.EqualFold(strings.TrimSpace(coding), "gzip") {
				continue
			}
			q := strings.ReplaceAll(strings.ToLower(params), " ", "")
			return q != "q=0" && q != "q=0.0" && q != "q=0.00" && q != "q=0.000"
		}
	}
	return false
}
