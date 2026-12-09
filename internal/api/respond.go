package api

import (
	"encoding/json"
	"net/http"
)

// Error codes, as callers see them.
const (
	codeInvalidRequest     = "INVALID_REQUEST"
	codeInvalidReference   = "INVALID_REFERENCE"
	codeUnauthenticated    = "UNAUTHENTICATED"
	codeForbidden          = "FORBIDDEN"
	codeNotFound           = "NOT_FOUND"
	codeMethodNotAllowed   = "METHOD_NOT_ALLOWED"
	codePlatformRequired   = "PLATFORM_REQUIRED"
	codePlatformUnavail    = "PLATFORM_UNAVAILABLE"
	codeRegistryUnavail    = "REGISTRY_UNAVAILABLE"
	codeImageUnsupported   = "IMAGE_UNSUPPORTED"
	codeUnavailable        = "UNAVAILABLE"
	codeScanFailed         = "SCAN_FAILED"
	codeInternal           = "INTERNAL"
	messageNotFound        = "No such scan."
	messageForbidden       = "This caller may not scan that image."
	messageUnauthenticated = "A valid bearer token is required."
)

// problem is an error answer: a status, a code, a message, and fields the code adds.
type problem struct {
	status    int
	code      string
	message   string
	scanID    string
	available []string
	allow     string
}

func (p problem) Error() string { return p.code }

func notFound() problem {
	return problem{status: http.StatusNotFound, code: codeNotFound, message: messageNotFound}
}

func invalidRequest(message string) problem {
	return problem{status: http.StatusBadRequest, code: codeInvalidRequest, message: message}
}

func unavailable() problem {
	return problem{status: http.StatusServiceUnavailable, code: codeUnavailable, message: "The service cannot take this request now. Try again."}
}

// write answers with an error. It repeats nothing of the request.
func (p problem) write(w http.ResponseWriter) {
	body := map[string]any{"code": p.code, "message": p.message}
	if p.scanID != "" {
		body["scan_id"] = p.scanID
	}
	if p.available != nil {
		body["available"] = p.available
	}
	if p.allow != "" {
		w.Header().Set("Allow", p.allow)
	}
	writeJSON(w, p.status, map[string]any{"error": body})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	b, err := json.Marshal(body)
	if err != nil {
		status, b = http.StatusInternalServerError, []byte(`{"error":{"code":"INTERNAL","message":"The answer could not be made."}}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}
