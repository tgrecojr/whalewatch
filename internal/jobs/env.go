package jobs

import "github.com/tgrecojr/whalewatch/internal/envconf"

// ReadSettings reads the job lifecycle's settings through r, using the default
// for each that is not set. Problems are left in r.
//
// @spec JOB-CFG-001, JOB-CFG-002
func ReadSettings(r *envconf.Reader) Settings {
	d := DefaultSettings()
	s := Settings{
		AttemptLimit:   r.Duration("WHALEWATCH_ATTEMPT_LIMIT", d.AttemptLimit),
		DeliveryWindow: r.Duration("WHALEWATCH_DELIVERY_WINDOW", d.DeliveryWindow),
		SBOMLimit:      r.Duration("WHALEWATCH_SBOM_LIMIT", d.SBOMLimit),
		Margin:         r.Duration("WHALEWATCH_ABANDON_MARGIN", d.Margin),
		Attempts:       r.Positive("WHALEWATCH_ATTEMPTS", d.Attempts),
		Lease:          r.Duration("WHALEWATCH_LEASE", d.Lease),
		Renewal:        r.Duration("WHALEWATCH_LEASE_RENEWAL", d.Renewal),
		AgeLimit:       r.Duration("WHALEWATCH_AGE_LIMIT", d.AgeLimit),
		RetryDelays:    r.Durations("WHALEWATCH_RETRY_DELAYS", d.RetryDelays),
		Poll:           r.Duration("WHALEWATCH_POLL_INTERVAL", d.Poll),
		Sweep:          r.Duration("WHALEWATCH_SWEEP_INTERVAL", d.Sweep),
		Retention:      r.Duration("WHALEWATCH_RETENTION", d.Retention),
	}
	if s.Renewal >= s.Lease {
		r.Fail("WHALEWATCH_LEASE_RENEWAL", "must be shorter than WHALEWATCH_LEASE")
	}
	if s.SBOMLimit >= s.DeliveryWindow {
		r.Fail("WHALEWATCH_SBOM_LIMIT", "must be shorter than WHALEWATCH_DELIVERY_WINDOW")
	}
	return s
}

// SettingsFromEnv reads the job lifecycle's settings from environment
// variables. It refuses settings that Validate refuses, and values that are not
// written as they should be.
func SettingsFromEnv(getenv func(string) string) (Settings, error) {
	r := envconf.New(getenv)
	s := ReadSettings(r)
	return s, r.Err()
}
