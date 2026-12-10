package jobs

import "github.com/tgrecojr/whalewatch/internal/envconf"

// ReadSettings reads the job lifecycle's settings through r, using the default
// for each that is not set. Problems are left in r.
//
// @spec JOB-CFG-001, JOB-CFG-002, JOB-STORE-015
func ReadSettings(r *envconf.Reader) Settings { return ReadSettingsWithPool(r, WorkerPool) }

// ReadSettingsWithPool is ReadSettings for a program that keeps pool connections
// when the operator sets no number.
func ReadSettingsWithPool(r *envconf.Reader, pool int) Settings {
	d := DefaultSettings()
	d.PoolSize = pool
	s := Settings{
		AttemptLimit:   r.Duration("WHALEWATCH_ATTEMPT_LIMIT", d.AttemptLimit),
		DeliveryWindow: r.Duration("WHALEWATCH_DELIVERY_WINDOW", d.DeliveryWindow),
		SBOMLimit:      r.Duration("WHALEWATCH_SBOM_LIMIT", d.SBOMLimit),
		Margin:         r.Duration("WHALEWATCH_ABANDON_MARGIN", d.Margin),
		Attempts:       r.Positive("WHALEWATCH_ATTEMPTS", d.Attempts),
		Lease:          r.Duration("WHALEWATCH_LEASE", d.Lease),
		Renewal:        r.Duration("WHALEWATCH_LEASE_RENEWAL", d.Renewal),
		AgeLimit:       r.Duration("WHALEWATCH_AGE_LIMIT", d.AgeLimit),
		AgeCeiling:     r.Duration("WHALEWATCH_AGE_CEILING", d.AgeCeiling),
		RetryDelays:    r.Durations("WHALEWATCH_RETRY_DELAYS", d.RetryDelays),
		Poll:           r.Duration("WHALEWATCH_POLL_INTERVAL", d.Poll),
		Sweep:          r.Duration("WHALEWATCH_SWEEP_INTERVAL", d.Sweep),
		Retention:      r.Duration("WHALEWATCH_RETENTION", d.Retention),
		StoreLimit:     r.Duration("WHALEWATCH_STORE_TIME_LIMIT", d.StoreLimit),
		PoolSize:       r.Positive(PoolVariable, d.PoolSize),
		QueueLimit:     r.Positive("WHALEWATCH_QUEUE_LIMIT", d.QueueLimit),
		CallerShare:    r.Positive("WHALEWATCH_CALLER_SHARE", d.CallerShare),
		QueueLogEvery:  r.Duration("WHALEWATCH_QUEUE_LOG_INTERVAL", d.QueueLogEvery),
		ResultLimit:    r.Size("WHALEWATCH_RESULT_LIMIT", d.ResultLimit),
	}
	for _, relation := range relations {
		if relation.broken(s) {
			r.Fail(relation.variable, relation.problem)
		}
	}
	return s
}

// PoolVariable sets how many connections a process keeps.
const PoolVariable = "WHALEWATCH_DATABASE_POOL"

// SettingsFromEnv reads the job lifecycle's settings from environment
// variables. It refuses settings that Validate refuses, and values that are not
// written as they should be.
func SettingsFromEnv(getenv func(string) string) (Settings, error) {
	r := envconf.New(getenv)
	s := ReadSettings(r)
	return s, r.Err()
}
