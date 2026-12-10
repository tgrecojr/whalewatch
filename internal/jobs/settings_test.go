package jobs_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
)

// @spec JOB-CFG-001
func TestDefaultSettings(t *testing.T) {
	want := jobs.Settings{
		AttemptLimit: 10 * time.Minute, DeliveryWindow: time.Minute, SBOMLimit: 30 * time.Second,
		Margin: 30 * time.Second, Attempts: 3, Lease: time.Minute, Renewal: 20 * time.Second,
		AgeLimit: time.Hour, AgeCeiling: 3 * time.Hour, RetryDelays: []time.Duration{5 * time.Second, 30 * time.Second},
		Poll: time.Second, Sweep: 10 * time.Second, Retention: 7 * 24 * time.Hour,
		StoreLimit: 5 * time.Second, PoolSize: 4, QueueLimit: 10_000, CallerShare: 1_000,
		QueueLogEvery: time.Minute, ResultLimit: 64 << 20,
	}
	if got := jobs.DefaultSettings(); !reflect.DeepEqual(got, want) {
		t.Errorf("defaults %+v, want %+v", got, want)
	}
	if err := jobs.DefaultSettings().Validate(); err != nil {
		t.Errorf("the defaults are refused: %v", err)
	}
}

// @spec JOB-CFG-002
func TestSettingsThatAreRefused(t *testing.T) {
	cases := map[string]func(*jobs.Settings){
		"renewal as long as the lease":                     func(s *jobs.Settings) { s.Renewal = s.Lease },
		"SBOM limit as long as window":                     func(s *jobs.Settings) { s.SBOMLimit = s.DeliveryWindow },
		"no retry delays":                                  func(s *jobs.Settings) { s.RetryDelays = nil },
		"a store limit that leaves no time to renew again": func(s *jobs.Settings) { s.StoreLimit = s.Lease - s.Renewal },
		"an age ceiling under the age limit":               func(s *jobs.Settings) { s.AgeCeiling = s.AgeLimit - time.Second },
		"a retry delay that is not one":                    func(s *jobs.Settings) { s.RetryDelays = []time.Duration{time.Second, 0} },
	}
	// Every setting, so that one added later is covered too.
	fields := reflect.TypeFor[jobs.Settings]()
	for i := range fields.NumField() {
		if fields.Field(i).Type.Kind() == reflect.Slice {
			continue
		}
		cases["zero "+fields.Field(i).Name] = func(s *jobs.Settings) { reflect.ValueOf(s).Elem().Field(i).SetZero() }
		cases["negative "+fields.Field(i).Name] = func(s *jobs.Settings) { reflect.ValueOf(s).Elem().Field(i).SetInt(-1) }
	}
	for name, change := range cases {
		settings := jobs.DefaultSettings()
		settings.RetryDelays = []time.Duration{time.Second}
		change(&settings)
		if settings.Validate() == nil {
			t.Errorf("%s was accepted", name)
		}
		if store, err := jobs.Open(t.Context(), "postgres://postgres@127.0.0.1:1/none", settings); err == nil {
			store.Close()
			t.Errorf("%s: the store opened", name)
		}
	}
}
