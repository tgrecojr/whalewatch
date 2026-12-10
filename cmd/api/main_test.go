package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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
	for _, name := range []string{"WHALEWATCH_DATABASE_URL", "WHALEWATCH_GATEWAY_KEYS_URL", "WHALEWATCH_GATEWAY_ISSUER", "WHALEWATCH_GATEWAY_AUDIENCE", "WHALEWATCH_REGISTRY_CONFIG", "WHALEWATCH_SBOM_STORE"} {
		if !strings.Contains(refused[0]["settings"].(string), name) {
			t.Errorf("settings %v does not name %s", refused[0]["settings"], name)
		}
	}
}

// @spec API-CORR-001, API-CFG-003, OBS-DATA-010
func TestAProcessGivenAForbiddenCorrelationHeaderOrAnUnusableJobStoreWritesNoValue(t *testing.T) {
	env := map[string]string{
		"WHALEWATCH_DATABASE_URL": "postgres://user:s3cret-password@db.test/x", "WHALEWATCH_GATEWAY_KEYS_URL": "https://gateway.test/keys",
		"WHALEWATCH_GATEWAY_ISSUER": "i", "WHALEWATCH_GATEWAY_AUDIENCE": "a", "WHALEWATCH_REGISTRY_CONFIG": goodRegistryConfig(t),
		"WHALEWATCH_SBOM_STORE": "s3://sboms.test/sboms", "WHALEWATCH_CORRELATION_HEADER": "Authorization",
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

// goodRegistryConfig writes a registry configuration and returns its path.
func goodRegistryConfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "registries.json")
	if err := os.WriteFile(path, []byte(`{"registries":[{"host":"registry.test","kind":"anonymous"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// @spec API-CFG-003, REG-CFG-002
func TestAProcessWhoseRegistryConfigurationIsUnusableNamesTheSettingAndWritesNoValue(t *testing.T) {
	for name, path := range map[string]string{
		"missing": filepath.Join(t.TempDir(), "missing.json"),
		"not valid": func() string {
			p := filepath.Join(t.TempDir(), "bad.json")
			_ = os.WriteFile(p, []byte("{"), 0o600)
			return p
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{
				"WHALEWATCH_DATABASE_URL": "postgres://user:s3cret-password@db.test/x", "WHALEWATCH_GATEWAY_KEYS_URL": "https://gateway.test/keys",
				"WHALEWATCH_GATEWAY_ISSUER": "i", "WHALEWATCH_GATEWAY_AUDIENCE": "a", "WHALEWATCH_REGISTRY_CONFIG": path,
				"WHALEWATCH_SBOM_STORE": "s3://sboms.test/sboms",
			}
			var out bytes.Buffer
			if code := run(context.Background(), func(k string) string { return env[k] }, &out); code != 1 {
				t.Errorf("exit code %d, want 1", code)
			}
			refused := logged(t, &out, "service.refused")
			if len(refused) != 1 || refused[0]["settings"] != "WHALEWATCH_REGISTRY_CONFIG" {
				t.Errorf("service.refused %v, want it to name the registry configuration", refused)
			}
		})
	}
}

// @spec API-CFG-003, STORE-CFG-002, STORE-CFG-005, OBS-DATA-010
func TestAProcessWhoseSBOMStoreOrEndpointIsUnusableNamesTheSettingAndWritesNoValue(t *testing.T) {
	for name, c := range map[string]struct{ set, value, named string }{
		"a store that is not s3":  {"WHALEWATCH_SBOM_STORE", "http://user:hunter2@sboms.test/x", "WHALEWATCH_SBOM_STORE"},
		"a store with no bucket":  {"WHALEWATCH_SBOM_STORE", "s3:///prefix-hunter2", "WHALEWATCH_SBOM_STORE"},
		"an endpoint without TLS": {"WHALEWATCH_S3_ENDPOINT", "http://user:hunter2@s3.example.com", "WHALEWATCH_S3_ENDPOINT"},
		// @spec API-CFG-005
		"a store still the placeholder":     {"WHALEWATCH_SBOM_STORE", "s3://REPLACE_ME/hunter2", "WHALEWATCH_SBOM_STORE"},
		"an endpoint still the placeholder": {"WHALEWATCH_S3_ENDPOINT", "https://REPLACE_ME.hunter2", "WHALEWATCH_S3_ENDPOINT"},
		"a limit still the placeholder":     {"WHALEWATCH_REGISTRY_MAX_LAYERS", "REPLACE_ME", "WHALEWATCH_REGISTRY_MAX_LAYERS"},
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{
				"WHALEWATCH_DATABASE_URL": "postgres://user:s3cret-password@db.test/x", "WHALEWATCH_GATEWAY_KEYS_URL": "https://gateway.test/keys",
				"WHALEWATCH_GATEWAY_ISSUER": "i", "WHALEWATCH_GATEWAY_AUDIENCE": "a", "WHALEWATCH_REGISTRY_CONFIG": goodRegistryConfig(t),
				"WHALEWATCH_SBOM_STORE": "s3://sboms.test/sboms",
			}
			env[c.set] = c.value
			var out bytes.Buffer
			if code := run(context.Background(), func(k string) string { return env[k] }, &out); code != 1 {
				t.Errorf("exit code %d, want 1", code)
			}
			refused := logged(t, &out, "service.refused")
			if len(refused) != 1 || refused[0]["settings"] != c.named {
				t.Errorf("service.refused %v, want it to name %s", refused, c.named)
			}
			if strings.Contains(out.String(), "hunter2") || strings.Contains(out.String(), "REPLACE_ME") {
				t.Errorf("a setting's value was logged: %s", out.String())
			}
			// @spec OBS-DATA-008
			if n := len(logged(t, &out, "service.started")) + len(logged(t, &out, "service.stopping")); n != 0 {
				t.Errorf("a process that refused its settings logged a start or a stop: %s", out.String())
			}
		})
	}
}

// A link lifetime longer than a role's session can be is refused, by name.
//
// @spec STORE-CFG-007, OBS-DATA-010
func TestAProcessWhoseLinkLifetimeIsTooLongNamesTheSetting(t *testing.T) {
	env := map[string]string{
		"WHALEWATCH_DATABASE_URL": "postgres://user:s3cret-password@db.test/x", "WHALEWATCH_GATEWAY_KEYS_URL": "https://gateway.test/keys",
		"WHALEWATCH_GATEWAY_ISSUER": "i", "WHALEWATCH_GATEWAY_AUDIENCE": "a", "WHALEWATCH_REGISTRY_CONFIG": goodRegistryConfig(t),
		"WHALEWATCH_SBOM_STORE": "s3://sboms.test/sboms", "WHALEWATCH_SBOM_LINK_LIFETIME": "13h",
	}
	var out bytes.Buffer
	if code := run(context.Background(), func(k string) string { return env[k] }, &out); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	refused := logged(t, &out, "service.refused")
	if len(refused) != 1 || refused[0]["settings"] != "WHALEWATCH_SBOM_LINK_LIFETIME" {
		t.Errorf("service.refused %v, want it to name WHALEWATCH_SBOM_LINK_LIFETIME", refused)
	}
}
