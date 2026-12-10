package jobs_test

import (
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/envconf"
	"github.com/tgrecojr/whalewatch/internal/jobs"
)

func env(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

// @spec JOB-CFG-001
func TestSettingsNotSetAreTheDefaults(t *testing.T) {
	got, err := jobs.SettingsFromEnv(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	want := jobs.DefaultSettings()
	if got.AttemptLimit != want.AttemptLimit || got.Attempts != want.Attempts || got.Lease != want.Lease ||
		got.Retention != want.Retention || len(got.RetryDelays) != len(want.RetryDelays) {
		t.Errorf("got %+v, want the defaults %+v", got, want)
	}
}

// @spec JOB-CFG-001
func TestEachSettingCanBeSetFromTheEnvironment(t *testing.T) {
	got, err := jobs.SettingsFromEnv(env(map[string]string{
		"WHALEWATCH_ATTEMPT_LIMIT":   "7m",
		"WHALEWATCH_DELIVERY_WINDOW": "50s",
		"WHALEWATCH_SBOM_LIMIT":      "20s",
		"WHALEWATCH_ABANDON_MARGIN":  "15s",
		"WHALEWATCH_ATTEMPTS":        "5",
		"WHALEWATCH_LEASE":           "90s",
		"WHALEWATCH_LEASE_RENEWAL":   "30s",
		"WHALEWATCH_AGE_LIMIT":       "2h",
		"WHALEWATCH_RETRY_DELAYS":    "1s, 2s,10s",
		"WHALEWATCH_POLL_INTERVAL":   "500ms",
		"WHALEWATCH_SWEEP_INTERVAL":  "5s",
		"WHALEWATCH_RETENTION":       "48h",

		"WHALEWATCH_AGE_CEILING":        "5h",
		"WHALEWATCH_STORE_TIME_LIMIT":   "3s",
		"WHALEWATCH_DATABASE_POOL":      "9",
		"WHALEWATCH_QUEUE_LIMIT":        "500",
		"WHALEWATCH_CALLER_SHARE":       "50",
		"WHALEWATCH_QUEUE_LOG_INTERVAL": "30s",
		"WHALEWATCH_RESULT_LIMIT":       "8MiB",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got.AgeCeiling != 5*time.Hour || got.StoreLimit != 3*time.Second || got.PoolSize != 9 || got.QueueLimit != 500 ||
		got.CallerShare != 50 || got.QueueLogEvery != 30*time.Second || got.ResultLimit != 8<<20 {
		t.Errorf("got %+v", got)
	}
	if got.AttemptLimit != 7*time.Minute || got.DeliveryWindow != 50*time.Second || got.SBOMLimit != 20*time.Second ||
		got.Margin != 15*time.Second || got.Attempts != 5 || got.Lease != 90*time.Second || got.Renewal != 30*time.Second ||
		got.AgeLimit != 2*time.Hour || got.Poll != 500*time.Millisecond || got.Sweep != 5*time.Second || got.Retention != 48*time.Hour {
		t.Errorf("got %+v", got)
	}
	if len(got.RetryDelays) != 3 || got.RetryDelays[0] != time.Second || got.RetryDelays[1] != 2*time.Second || got.RetryDelays[2] != 10*time.Second {
		t.Errorf("retry delays %v, want 1s, 2s, 10s", got.RetryDelays)
	}
}

// @spec JOB-CFG-002
func TestSettingsThatCannotBeRightAreRefusedByName(t *testing.T) {
	for name, set := range map[string]map[string]string{
		"attempt limit zero":          {"WHALEWATCH_ATTEMPT_LIMIT": "0s"},
		"delivery window negative":    {"WHALEWATCH_DELIVERY_WINDOW": "-1s"},
		"attempts zero":               {"WHALEWATCH_ATTEMPTS": "0"},
		"attempts not a number":       {"WHALEWATCH_ATTEMPTS": "three"},
		"lease not a duration":        {"WHALEWATCH_LEASE": "60"},
		"retention empty unit":        {"WHALEWATCH_RETENTION": "d"},
		"renewal not shorter":         {"WHALEWATCH_LEASE_RENEWAL": "60s"},
		"renewal longer":              {"WHALEWATCH_LEASE_RENEWAL": "2m"},
		"SBOM limit not shorter":      {"WHALEWATCH_SBOM_LIMIT": "1m"},
		"retry delay zero":            {"WHALEWATCH_RETRY_DELAYS": "5s,0s"},
		"retry delay negative":        {"WHALEWATCH_RETRY_DELAYS": "-5s"},
		"retry delay not a duration":  {"WHALEWATCH_RETRY_DELAYS": "5s,soon"},
		"retry delays with a gap":     {"WHALEWATCH_RETRY_DELAYS": "5s,,10s"},
		"store limit too long":        {"WHALEWATCH_STORE_TIME_LIMIT": "40s"},
		"age ceiling under the limit": {"WHALEWATCH_AGE_CEILING": "30m"},
		"pool zero":                   {"WHALEWATCH_DATABASE_POOL": "0"},
		"queue limit not a number":    {"WHALEWATCH_QUEUE_LIMIT": "many"},
		"caller share zero":           {"WHALEWATCH_CALLER_SHARE": "0"},
		"result limit not a size":     {"WHALEWATCH_RESULT_LIMIT": "big"},
	} {
		if _, err := jobs.SettingsFromEnv(env(set)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A refusal names the setting, not just that something is wrong.
	_, err := jobs.SettingsFromEnv(env(map[string]string{"WHALEWATCH_ATTEMPTS": "three"}))
	if err == nil || !strings.Contains(err.Error(), "WHALEWATCH_ATTEMPTS") {
		t.Errorf("error %v does not name WHALEWATCH_ATTEMPTS", err)
	}
}

// A worker and an API replica differ only in the connections they keep when the
// operator sets no number.
//
// @spec JOB-STORE-015
func TestThePoolDefaultsByProgram(t *testing.T) {
	worker := jobs.ReadSettings(envconf.New(env(nil)))
	replica := jobs.ReadSettingsWithPool(envconf.New(env(nil)), jobs.APIPool)
	if worker.PoolSize != 4 || replica.PoolSize != 16 {
		t.Errorf("a worker keeps %d and an API replica %d, want 4 and 16", worker.PoolSize, replica.PoolSize)
	}
	set := jobs.ReadSettingsWithPool(envconf.New(env(map[string]string{"WHALEWATCH_DATABASE_POOL": "7"})), jobs.APIPool)
	if set.PoolSize != 7 {
		t.Errorf("a pool set to 7 is %d", set.PoolSize)
	}
}

// @spec JOB-STORE-011
func TestPingSaysWhetherTheDatabaseAnswers(t *testing.T) {
	d := newStore(t)
	if err := d.store.Ping(t.Context()); err != nil {
		t.Errorf("a database that answers: %v", err)
	}
	d.store.Close()
	if err := d.store.Ping(t.Context()); err == nil {
		t.Error("a closed store answered a ping")
	}
}
