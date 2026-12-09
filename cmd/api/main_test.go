package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// logged is the log lines written, by event.
func logged(t *testing.T, out *bytes.Buffer, event string) []map[string]any {
	t.Helper()
	var lines []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["event"] == event {
			lines = append(lines, m)
		}
	}
	return lines
}

// @spec API-CFG-003, OBS-DATA-010
func TestAProcessThatCannotStartNamesWhatIsWrongAndExitsNonZero(t *testing.T) {
	var out bytes.Buffer
	if code := run(context.Background(), func(string) string { return "" }, &out); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	refused := logged(t, &out, "service.refused")
	if len(refused) != 1 {
		t.Fatalf("%d service.refused lines in %q, want 1", len(refused), out.String())
	}
	for _, name := range []string{"WHALEWATCH_DATABASE_URL", "WHALEWATCH_GATEWAY_KEYS_URL", "WHALEWATCH_GATEWAY_ISSUER", "WHALEWATCH_GATEWAY_AUDIENCE", "WHALEWATCH_REGISTRIES"} {
		if !strings.Contains(refused[0]["settings"].(string), name) {
			t.Errorf("settings %v does not name %s", refused[0]["settings"], name)
		}
	}
}

// @spec API-CORR-001, API-CFG-003, OBS-DATA-010
func TestAProcessGivenAForbiddenCorrelationHeaderOrAnUnusableJobStoreWritesNoValue(t *testing.T) {
	env := map[string]string{
		"WHALEWATCH_DATABASE_URL": "postgres://user:s3cret-password@db.test/x", "WHALEWATCH_GATEWAY_KEYS_URL": "https://gateway.test/keys",
		"WHALEWATCH_GATEWAY_ISSUER": "i", "WHALEWATCH_GATEWAY_AUDIENCE": "a", "WHALEWATCH_REGISTRIES": "registry.test",
		"WHALEWATCH_CORRELATION_HEADER": "Authorization",
	}
	var out bytes.Buffer
	if code := run(context.Background(), func(k string) string { return env[k] }, &out); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	refused := logged(t, &out, "service.refused")
	if len(refused) != 1 || refused[0]["settings"] != "WHALEWATCH_CORRELATION_HEADER" {
		t.Errorf("service.refused %v, want it to name only the correlation header", refused)
	}
	if strings.Contains(out.String(), "s3cret-password") || strings.Contains(out.String(), "Authorization") {
		t.Errorf("a setting's value was logged: %s", out.String())
	}
}
