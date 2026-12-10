package envconf_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/envconf"
)

// A value the deployment's definitions ship for the operator to replace is not
// a setting, whatever kind of setting it stands in.
//
// @spec API-CFG-005
func TestASettingThatStillHoldsThePlaceholderIsRefusedByNameAlone(t *testing.T) {
	values := map[string]string{
		"A_REQUIRED": "postgres://whalewatch:REPLACE_ME@db/whalewatch",
		"A_STRING":   "REPLACE_ME",
		"A_DURATION": "REPLACE_ME",
		"A_NUMBER":   "REPLACE_ME",
		"A_SIZE":     "REPLACE_ME",
		"A_LIST":     "one,REPLACE_ME",
		"A_DELAYS":   "REPLACE_ME",
		"FINE":       "replace_me not",
	}
	r := envconf.New(func(name string) string { return values[name] })
	if got := r.Required("A_REQUIRED"); got != "" {
		t.Errorf("a required setting holding the placeholder read as %q, want it not set", got)
	}
	if got := r.String("A_STRING", "default"); got != "default" {
		t.Errorf("a string holding the placeholder read as %q, want the default", got)
	}
	if got := r.Duration("A_DURATION", time.Minute); got != time.Minute {
		t.Errorf("a duration holding the placeholder read as %v", got)
	}
	if got := r.Positive("A_NUMBER", 3); got != 3 {
		t.Errorf("a number holding the placeholder read as %d", got)
	}
	if got := r.Size("A_SIZE", 7); got != 7 {
		t.Errorf("a size holding the placeholder read as %d", got)
	}
	if got := r.List("A_LIST"); len(got) != 0 {
		t.Errorf("a list holding the placeholder read as %v", got)
	}
	if got := r.Durations("A_DELAYS", nil); got != nil {
		t.Errorf("delays holding the placeholder read as %v", got)
	}
	if got := r.String("FINE", ""); got != "replace_me not" {
		t.Errorf("a value without the placeholder read as %q", got)
	}
	// Read again, as a program that checks a setting twice does.
	_ = r.Required("A_REQUIRED")

	var bad *envconf.Error
	if !errors.As(r.Err(), &bad) {
		t.Fatalf("no error for settings holding the placeholder: %v", r.Err())
	}
	want := []string{"A_DELAYS", "A_DURATION", "A_LIST", "A_NUMBER", "A_REQUIRED", "A_SIZE", "A_STRING"}
	got := slices.Clone(bad.Names)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("settings named %v, want each once: %v", got, want)
	}
	if strings.Contains(bad.Error(), "whalewatch:") || strings.Contains(bad.Error(), "one,") {
		t.Errorf("the refusal repeats a value: %v", bad)
	}
}

// @spec API-CFG-005
func TestSettingsWithoutThePlaceholderReadAsBefore(t *testing.T) {
	values := map[string]string{"A": "x", "D": "30s", "N": "4", "S": "2MiB"}
	r := envconf.New(func(name string) string { return values[name] })
	if r.Required("A") != "x" || r.Duration("D", 0) != 30*time.Second || r.Positive("N", 0) != 4 || r.Size("S", 0) != 2<<20 {
		t.Error("a setting was not read as written")
	}
	if r.Required("MISSING") != "" {
		t.Error("a setting not set was read")
	}
	var bad *envconf.Error
	if !errors.As(r.Err(), &bad) || !slices.Equal(bad.Names, []string{"MISSING"}) {
		t.Errorf("error %v, want only the missing setting named", r.Err())
	}
}

// A setting read by code that is given only a getter is refused the same way.
//
// @spec API-CFG-005
func TestAGuardedGetterRefusesThePlaceholderAndNamesWhatHeldIt(t *testing.T) {
	values := map[string]string{"B_STORE": "s3://REPLACE_ME/x", "A_KEY": "REPLACE_ME", "FINE": "s3://bucket/x"}
	getenv, held := envconf.Guard(func(name string) string { return values[name] })
	if len(held()) != 0 {
		t.Error("a setting is held before any is read")
	}
	if getenv("B_STORE") != "" || getenv("A_KEY") != "" || getenv("B_STORE") != "" {
		t.Error("a setting that holds the placeholder was read as set")
	}
	if getenv("FINE") != "s3://bucket/x" || getenv("MISSING") != "" {
		t.Error("a setting without the placeholder was not read as written")
	}
	if got := held(); !slices.Equal(got, []string{"A_KEY", "B_STORE"}) {
		t.Errorf("held %v, want each setting once, sorted", got)
	}
	if got := envconf.Names([]string{"C", "A_KEY"}, held()...); !slices.Equal(got, []string{"A_KEY", "B_STORE", "C"}) {
		t.Errorf("names %v, want them sorted and each once", got)
	}
}
