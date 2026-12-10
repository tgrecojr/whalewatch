package jobs

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// Settings are the job lifecycle's limits and intervals.
type Settings struct {
	AttemptLimit   time.Duration // for pulling and scanning
	DeliveryWindow time.Duration
	SBOMLimit      time.Duration
	Margin         time.Duration // before an overdue attempt is abandoned
	Attempts       int
	Lease          time.Duration
	Renewal        time.Duration
	AgeLimit       time.Duration // after the latest request
	AgeCeiling     time.Duration // after the job was created, whoever still asks
	RetryDelays    []time.Duration
	Poll           time.Duration
	Sweep          time.Duration
	Retention      time.Duration

	StoreLimit    time.Duration // for one call to the job store
	PoolSize      int           // connections a process keeps
	QueueLimit    int           // queued jobs before a new one is refused
	CallerShare   int           // unended jobs one caller may have started
	QueueLogEvery time.Duration // between queue.depth lines
	ResultLimit   int64         // bytes of the largest result kept
}

// The connections a process keeps when the operator sets no number.
const (
	WorkerPool = 4 // a renewal, a stage record, a write, and a read at once
	APIPool    = 16
)

// DefaultSettings are the values used where the operator sets none.
func DefaultSettings() Settings {
	return Settings{
		AttemptLimit:   10 * time.Minute,
		DeliveryWindow: time.Minute,
		SBOMLimit:      30 * time.Second,
		Margin:         30 * time.Second,
		Attempts:       3,
		Lease:          time.Minute,
		Renewal:        20 * time.Second,
		AgeLimit:       time.Hour,
		AgeCeiling:     3 * time.Hour,
		RetryDelays:    []time.Duration{5 * time.Second, 30 * time.Second},
		Poll:           time.Second,
		Sweep:          10 * time.Second,
		Retention:      7 * 24 * time.Hour,

		StoreLimit:    5 * time.Second,
		PoolSize:      WorkerPool,
		QueueLimit:    10_000,
		CallerShare:   1_000,
		QueueLogEvery: time.Minute,
		ResultLimit:   64 << 20,
	}
}

// relations are what must hold between settings, each named by the variable an
// operator would change and in words.
var relations = []struct {
	variable, problem, words string
	broken                   func(Settings) bool
}{
	{"WHALEWATCH_LEASE_RENEWAL", "must be shorter than WHALEWATCH_LEASE",
		"the lease renewal interval must be shorter than the lease",
		func(s Settings) bool { return s.Renewal >= s.Lease }},
	{"WHALEWATCH_SBOM_LIMIT", "must be shorter than WHALEWATCH_DELIVERY_WINDOW",
		"the SBOM storage limit must be shorter than the delivery window",
		func(s Settings) bool { return s.SBOMLimit >= s.DeliveryWindow }},
	{"WHALEWATCH_STORE_TIME_LIMIT", "must be shorter than WHALEWATCH_LEASE less WHALEWATCH_LEASE_RENEWAL",
		"the store time limit must be shorter than the lease less the renewal interval",
		func(s Settings) bool { return s.StoreLimit >= s.Lease-s.Renewal }},
	{"WHALEWATCH_AGE_CEILING", "must not be shorter than WHALEWATCH_AGE_LIMIT",
		"the age ceiling must not be shorter than the age limit",
		func(s Settings) bool { return s.AgeCeiling < s.AgeLimit }},
}

// Validate refuses settings under which jobs could not be run correctly.
//
// @spec JOB-CFG-002
func (s Settings) Validate() error {
	var problems []error
	for _, setting := range []struct {
		name  string
		value int64
	}{
		{"attempt time limit", int64(s.AttemptLimit)},
		{"delivery window", int64(s.DeliveryWindow)},
		{"SBOM storage limit", int64(s.SBOMLimit)},
		{"abandonment margin", int64(s.Margin)},
		{"attempts per job", int64(s.Attempts)},
		{"lease length", int64(s.Lease)},
		{"lease renewal interval", int64(s.Renewal)},
		{"age limit", int64(s.AgeLimit)},
		{"age ceiling", int64(s.AgeCeiling)},
		{"idle poll interval", int64(s.Poll)},
		{"sweep interval", int64(s.Sweep)},
		{"result retention", int64(s.Retention)},
		{"store time limit", int64(s.StoreLimit)},
		{"connection pool size", int64(s.PoolSize)},
		{"queue limit", int64(s.QueueLimit)},
		{"caller's share", int64(s.CallerShare)},
		{"queue depth interval", int64(s.QueueLogEvery)},
		{"largest result kept", s.ResultLimit},
	} {
		if setting.value <= 0 {
			problems = append(problems, fmt.Errorf("the %s must be positive", setting.name))
		}
	}
	if len(s.RetryDelays) == 0 || slices.Min(s.RetryDelays) <= 0 {
		problems = append(problems, errors.New("retry delays must be given, each positive"))
	}
	for _, r := range relations {
		if r.broken(s) {
			problems = append(problems, errors.New(r.words))
		}
	}
	return errors.Join(problems...)
}
