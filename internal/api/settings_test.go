package api_test

import (
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/api"
)

// minimal is the least an API process is given.
func minimal() map[string]string {
	return map[string]string{
		"WHALEWATCH_DATABASE_URL":     "postgres://user:s3cret-password@db.test:5432/whalewatch",
		"WHALEWATCH_GATEWAY_KEYS_URL": "https://gateway.test/keys",
		"WHALEWATCH_GATEWAY_ISSUER":   "https://gateway.test",
		"WHALEWATCH_GATEWAY_AUDIENCE": "whalewatch",
		"WHALEWATCH_REGISTRIES":       "registry.test",
	}
}

func with(base map[string]string, set map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range set {
		if v == "-" {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return out
}

func lookup(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// @spec API-CFG-001
func TestSettingsNotSetAreTheDefaultsTheDesignGives(t *testing.T) {
	s, err := api.SettingsFromEnv(lookup(minimal()))
	if err != nil {
		t.Fatal(err)
	}
	if s.Listen != ":8080" || s.Claim != "repositories" || s.CorrelationHeader != "X-Correlation-ID" ||
		s.MaxWait != 25*time.Second || s.MaxWaiters != 2000 || s.WatchEvery != 250*time.Millisecond ||
		s.ResolveLimit != 10*time.Second || s.LinkLifetime != 15*time.Minute || s.ShutdownLimit != 30*time.Second {
		t.Errorf("defaults are %+v", s)
	}
	if s.DatabaseURL != minimal()["WHALEWATCH_DATABASE_URL"] || s.KeysURL != "https://gateway.test/keys" ||
		s.Issuer != "https://gateway.test" || s.Audience != "whalewatch" || len(s.Registries) != 1 || s.Registries[0] != "registry.test" {
		t.Errorf("required settings read as %+v", s)
	}
	if s.Jobs.Sweep != 10*time.Second || s.Jobs.Attempts != 3 {
		t.Errorf("job lifecycle settings %+v, want the job lifecycle's defaults", s.Jobs)
	}
}

// @spec API-CFG-001, API-CFG-002
func TestEachSettingCanBeSet(t *testing.T) {
	s, err := api.SettingsFromEnv(lookup(with(minimal(), map[string]string{
		"WHALEWATCH_LISTEN":               "127.0.0.1:9000",
		"WHALEWATCH_ALLOWED_IMAGES_CLAIM": "images",
		"WHALEWATCH_REGISTRIES":           "Registry.Test, reg.test:5000 ,,other.test",
		"WHALEWATCH_CORRELATION_HEADER":   "X-Request-Id",
		"WHALEWATCH_MAX_WAIT":             "20s",
		"WHALEWATCH_MAX_WAITERS":          "50",
		"WHALEWATCH_WATCH_INTERVAL":       "100ms",
		"WHALEWATCH_RESOLVE_LIMIT":        "3s",
		"WHALEWATCH_SBOM_LINK_LIFETIME":   "5m",
		"WHALEWATCH_SHUTDOWN_LIMIT":       "10s",
		"WHALEWATCH_SWEEP_INTERVAL":       "2s",
		"WHALEWATCH_ATTEMPTS":             "4",
	})))
	if err != nil {
		t.Fatal(err)
	}
	if s.Listen != "127.0.0.1:9000" || s.Claim != "images" || s.CorrelationHeader != "X-Request-Id" || s.MaxWait != 20*time.Second ||
		s.MaxWaiters != 50 || s.WatchEvery != 100*time.Millisecond || s.ResolveLimit != 3*time.Second ||
		s.LinkLifetime != 5*time.Minute || s.ShutdownLimit != 10*time.Second || s.Jobs.Sweep != 2*time.Second || s.Jobs.Attempts != 4 {
		t.Errorf("got %+v", s)
	}
	want := []string{"registry.test", "reg.test:5000", "other.test"}
	if strings.Join(s.Registries, ",") != strings.Join(want, ",") {
		t.Errorf("registries %v, want %v: lower case, trimmed, empty entries dropped", s.Registries, want)
	}
}

// @spec API-CFG-003
func TestAProcessLackingWhatItNeedsOrGivenAValueThatCannotBeRightIsRefused(t *testing.T) {
	for name, set := range map[string]map[string]string{
		"no job store URL":           {"WHALEWATCH_DATABASE_URL": "-"},
		"empty job store URL":        {"WHALEWATCH_DATABASE_URL": ""},
		"no key set URL":             {"WHALEWATCH_GATEWAY_KEYS_URL": "-"},
		"no issuer":                  {"WHALEWATCH_GATEWAY_ISSUER": "-"},
		"no audience":                {"WHALEWATCH_GATEWAY_AUDIENCE": "-"},
		"no registry":                {"WHALEWATCH_REGISTRIES": "-"},
		"only empty registries":      {"WHALEWATCH_REGISTRIES": " , ,"},
		"longest wait zero":          {"WHALEWATCH_MAX_WAIT": "0s"},
		"longest wait negative":      {"WHALEWATCH_MAX_WAIT": "-5s"},
		"longest wait unitless":      {"WHALEWATCH_MAX_WAIT": "25"},
		"waiters zero":               {"WHALEWATCH_MAX_WAITERS": "0"},
		"waiters not a number":       {"WHALEWATCH_MAX_WAITERS": "many"},
		"watcher interval zero":      {"WHALEWATCH_WATCH_INTERVAL": "0s"},
		"resolve limit zero":         {"WHALEWATCH_RESOLVE_LIMIT": "0s"},
		"link lifetime zero":         {"WHALEWATCH_SBOM_LINK_LIFETIME": "0s"},
		"link lifetime negative":     {"WHALEWATCH_SBOM_LINK_LIFETIME": "-1m"},
		"shutdown limit zero":        {"WHALEWATCH_SHUTDOWN_LIMIT": "0s"},
		"a job setting not positive": {"WHALEWATCH_LEASE": "0s"},
		"renewal not shorter":        {"WHALEWATCH_LEASE_RENEWAL": "90s"},
		"SBOM limit not shorter":     {"WHALEWATCH_SBOM_LIMIT": "2m"},
	} {
		if _, err := api.SettingsFromEnv(lookup(with(minimal(), set))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// @spec API-CFG-003
func TestWhatIsWrongIsNamedAndTheJobStoreURLIsNeverRepeated(t *testing.T) {
	_, err := api.SettingsFromEnv(lookup(with(minimal(), map[string]string{
		"WHALEWATCH_GATEWAY_ISSUER": "-", "WHALEWATCH_REGISTRIES": "-", "WHALEWATCH_MAX_WAIT": "0s",
	})))
	if err == nil {
		t.Fatal("accepted")
	}
	for _, name := range []string{"WHALEWATCH_GATEWAY_ISSUER", "WHALEWATCH_REGISTRIES", "WHALEWATCH_MAX_WAIT"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error %q does not name %s", err, name)
		}
	}
	// A URL that cannot be right is refused without being repeated.
	_, err = api.SettingsFromEnv(lookup(with(minimal(), map[string]string{"WHALEWATCH_DATABASE_URL": "://s3cret-password"})))
	if err != nil && strings.Contains(err.Error(), "s3cret-password") {
		t.Errorf("error %q repeats the job store URL", err)
	}
	if _, err := api.SettingsFromEnv(lookup(with(minimal(), map[string]string{"WHALEWATCH_MAX_WAIT": "0s"}))); err != nil && strings.Contains(err.Error(), "s3cret-password") {
		t.Errorf("error %q repeats the job store URL", err)
	}
}

// @spec API-CORR-001
func TestACorrelationHeaderTheServiceReadsForAnotherPurposeIsRefused(t *testing.T) {
	for _, header := range []string{
		"Authorization", "authorization", "AUTHORIZATION", "Content-Type", "Content-Length", "Content-Encoding",
		"Accept-Encoding", "Cookie", "cookie", "Host", "HOST",
	} {
		if _, err := api.SettingsFromEnv(lookup(with(minimal(), map[string]string{"WHALEWATCH_CORRELATION_HEADER": header}))); err == nil {
			t.Errorf("%s: accepted as the correlation ID header", header)
		}
	}
	for _, header := range []string{"X-Correlation-ID", "x-request-id", "Traceparent", "X-Amzn-Trace-Id"} {
		if _, err := api.SettingsFromEnv(lookup(with(minimal(), map[string]string{"WHALEWATCH_CORRELATION_HEADER": header}))); err != nil {
			t.Errorf("%s: refused: %v", header, err)
		}
	}
	for _, bad := range []string{"has space", "bad:name", "new\nline", "ünicode"} {
		if _, err := api.SettingsFromEnv(lookup(with(minimal(), map[string]string{"WHALEWATCH_CORRELATION_HEADER": bad}))); err == nil {
			t.Errorf("%q: accepted as a header name", bad)
		}
	}
}
