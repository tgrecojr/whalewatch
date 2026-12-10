// Package envconf reads settings from environment variables, collecting every
// problem so that a process can say all that is wrong at once, by name and
// never by value.
package envconf

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// Error is what is wrong with a process's settings.
type Error struct {
	Names    []string // of the settings at fault
	Problems []string // one for each, without the value
}

func (e *Error) Error() string { return strings.Join(e.Problems, "; ") }

// Placeholder is the text a deployment's definitions hold where the operator
// must put a value of their own. A setting that still contains it was never set.
const Placeholder = "REPLACE_ME"

// Reader reads settings through getenv and remembers what is wrong.
type Reader struct {
	getenv func(string) string
	err    Error
}

// New returns a Reader over getenv. A setting whose value contains Placeholder
// is a problem, said once, and reads as not set.
//
// @spec API-CFG-005
func New(getenv func(string) string) *Reader {
	r := &Reader{}
	unreplaced := map[string]bool{}
	r.getenv = func(name string) string {
		v := getenv(name)
		if !strings.Contains(v, Placeholder) {
			return v
		}
		if !unreplaced[name] {
			unreplaced[name] = true
			r.Fail(name, "still holds the placeholder "+Placeholder)
		}
		return ""
	}
	return r
}

// Guard returns getenv with the placeholder refused, for a setting that is read
// by other code than a Reader: a value that contains Placeholder reads as not
// set, and held returns the names of every such setting read so far, sorted.
//
// @spec API-CFG-005
func Guard(getenv func(string) string) (guarded func(string) string, held func() []string) {
	r := New(getenv)
	return r.getenv, func() []string {
		names := slices.Clone(r.err.Names)
		slices.Sort(names)
		return names
	}
}

// Names returns names with others added, sorted and each once: the settings a
// process names when it refuses to start.
func Names(names []string, others ...string) []string {
	all := slices.Concat(names, others)
	slices.Sort(all)
	return slices.Compact(all)
}

func (r *Reader) failed(name string) bool { return slices.Contains(r.err.Names, name) }

// Fail records a problem with a setting.
func (r *Reader) Fail(name, problem string) {
	r.err.Names = append(r.err.Names, name)
	r.err.Problems = append(r.err.Problems, name+" "+problem)
}

// String is a setting's text, or def when it is not set.
func (r *Reader) String(name, def string) string {
	if v := r.getenv(name); v != "" {
		return v
	}
	return def
}

// Required is a setting that must be set.
func (r *Reader) Required(name string) string {
	v := r.getenv(name)
	if v == "" && !r.failed(name) {
		r.Fail(name, "is required")
	}
	return v
}

// Duration is a setting written as a number with a unit, which must be positive.
func (r *Reader) Duration(name string, def time.Duration) time.Duration {
	v := r.getenv(name)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		r.Fail(name, "must be a positive duration written with a unit, such as 30s")
		return def
	}
	return d
}

// Positive is a whole number setting that must be positive.
func (r *Reader) Positive(name string, def int) int {
	v := r.getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		r.Fail(name, "must be a positive whole number")
		return def
	}
	return n
}

// Size is a setting written as a number of bytes, plainly or with a unit such as
// KiB, MiB, GiB, or TiB, which must be positive.
func (r *Reader) Size(name string, def int64) int64 {
	v := r.getenv(name)
	if v == "" {
		return def
	}
	multiplier := int64(1)
	for _, u := range []struct {
		suffix string
		bytes  int64
	}{{"TiB", 1 << 40}, {"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(v, u.suffix) {
			v, multiplier = strings.TrimSuffix(v, u.suffix), u.bytes
			break
		}
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n <= 0 || n > (1<<62)/multiplier {
		r.Fail(name, "must be a positive size in bytes, plainly or with a unit such as 256MiB")
		return def
	}
	return n * multiplier
}

// Durations is a comma-separated list of positive durations.
func (r *Reader) Durations(name string, def []time.Duration) []time.Duration {
	v := r.getenv(name)
	if v == "" {
		return def
	}
	var out []time.Duration
	for _, item := range strings.Split(v, ",") {
		d, err := time.ParseDuration(strings.TrimSpace(item))
		if err != nil || d <= 0 {
			r.Fail(name, "must be a comma-separated list of positive durations written with units")
			return def
		}
		out = append(out, d)
	}
	return out
}

// List is a comma-separated list, trimmed, without empty entries.
func (r *Reader) List(name string) []string {
	var out []string
	for _, item := range strings.Split(r.getenv(name), ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// Err is every problem found, or nil.
func (r *Reader) Err() error {
	if len(r.err.Names) == 0 {
		return nil
	}
	e := r.err
	return &e
}
