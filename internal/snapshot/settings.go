package snapshot

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// DefaultDir is where a node keeps its snapshots when none is set.
const DefaultDir = "/var/lib/whalewatch/snapshots"

// SyncSettings are the node sync's settings.
type SyncSettings struct {
	Store          string
	PublicKeysFile string
	Dir            string
	MaxAge         time.Duration
	Interval       time.Duration
	HoldLimit      time.Duration
	DiskMargin     int64
}

// SettingsError names the settings at fault, never their values.
type SettingsError struct{ Names []string }

func (e *SettingsError) Error() string {
	return "these settings are missing or invalid: " + strings.Join(e.Names, ", ")
}

// Env reads settings from the environment and remembers which were at fault.
type Env struct {
	Get func(string) string
	bad []string
}

// Fail marks a setting as at fault.
func (e *Env) Fail(name string) {
	if !slices.Contains(e.bad, name) {
		e.bad = append(e.bad, name)
	}
}

// Required is a setting that must be set.
func (e *Env) Required(name string) string {
	v := e.Get(name)
	if v == "" {
		e.Fail(name)
	}
	return v
}

// Duration is a positive duration written with a unit, or def when unset.
func (e *Env) Duration(name string, def time.Duration) time.Duration {
	v := e.Get(name)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		e.Fail(name)
		return def
	}
	return d
}

// Size is a positive number of bytes, written plainly or with a unit such as GiB,
// or def when unset.
func (e *Env) Size(name string, def int64) int64 {
	v := e.Get(name)
	if v == "" {
		return def
	}
	units := []struct {
		suffix string
		bytes  int64
	}{{"TiB", 1 << 40}, {"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"B", 1}}
	multiplier := int64(1)
	for _, u := range units {
		if strings.HasSuffix(v, u.suffix) {
			v, multiplier = strings.TrimSuffix(v, u.suffix), u.bytes
			break
		}
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n <= 0 {
		e.Fail(name)
		return def
	}
	return n * multiplier
}

// Err is the error naming the settings at fault, or nil.
func (e *Env) Err() error {
	if len(e.bad) == 0 {
		return nil
	}
	names := slices.Clone(e.bad)
	slices.Sort(names)
	return &SettingsError{Names: names}
}

// ParseSyncSettings reads the node sync's settings from the environment.
//
// @spec DIST-CFG-001, DIST-CFG-002
func ParseSyncSettings(getenv func(string) string) (SyncSettings, error) {
	env := &Env{Get: getenv}
	s := SyncSettings{
		Store:          env.Required("WHALEWATCH_SNAPSHOT_STORE"),
		PublicKeysFile: env.Required("WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE"),
		Dir:            DefaultDir,
		MaxAge:         env.Duration("WHALEWATCH_DATABASE_MAX_AGE", 48*time.Hour),
		Interval:       env.Duration("WHALEWATCH_SYNC_INTERVAL", time.Minute),
		HoldLimit:      env.Duration("WHALEWATCH_SNAPSHOT_HOLD_LIMIT", 15*time.Minute),
		DiskMargin:     env.Size("WHALEWATCH_SYNC_DISK_MARGIN", 5<<30),
	}
	if dir := getenv("WHALEWATCH_SNAPSHOT_DIR"); dir != "" {
		s.Dir = dir
	}
	return s, env.Err()
}
