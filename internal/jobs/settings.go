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
	RetryDelays    []time.Duration
	Poll           time.Duration
	Sweep          time.Duration
	Retention      time.Duration
}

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
		RetryDelays:    []time.Duration{5 * time.Second, 30 * time.Second},
		Poll:           time.Second,
		Sweep:          10 * time.Second,
		Retention:      7 * 24 * time.Hour,
	}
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
		{"idle poll interval", int64(s.Poll)},
		{"sweep interval", int64(s.Sweep)},
		{"result retention", int64(s.Retention)},
	} {
		if setting.value <= 0 {
			problems = append(problems, fmt.Errorf("the %s must be positive", setting.name))
		}
	}
	if len(s.RetryDelays) == 0 || slices.Min(s.RetryDelays) <= 0 {
		problems = append(problems, errors.New("retry delays must be given, each positive"))
	}
	if s.Renewal >= s.Lease {
		problems = append(problems, errors.New("the lease renewal interval must be shorter than the lease"))
	}
	if s.SBOMLimit >= s.DeliveryWindow {
		problems = append(problems, errors.New("the SBOM storage limit must be shorter than the delivery window"))
	}
	return errors.Join(problems...)
}
