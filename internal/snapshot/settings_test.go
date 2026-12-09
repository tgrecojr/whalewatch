package snapshot_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// @spec DIST-CFG-001
func TestSyncSettingsAndDefaults(t *testing.T) {
	vars := map[string]string{
		"WHALEWATCH_SNAPSHOT_STORE": "bucket/prefix", "WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE": "/etc/whalewatch/keys",
	}
	s, err := snapshot.ParseSyncSettings(env(vars))
	if err != nil {
		t.Fatal(err)
	}
	want := snapshot.SyncSettings{
		Store: "bucket/prefix", PublicKeysFile: "/etc/whalewatch/keys", Dir: "/var/lib/whalewatch/snapshots",
		MaxAge: 48 * time.Hour, Interval: time.Minute, HoldLimit: 15 * time.Minute, DiskMargin: 5 << 30,
	}
	if s != want {
		t.Fatalf("settings %+v, want %+v", s, want)
	}
	vars["WHALEWATCH_SNAPSHOT_DIR"] = "/data/snapshots"
	vars["WHALEWATCH_DATABASE_MAX_AGE"] = "24h"
	vars["WHALEWATCH_SYNC_INTERVAL"] = "30s"
	vars["WHALEWATCH_SNAPSHOT_HOLD_LIMIT"] = "20m"
	vars["WHALEWATCH_SYNC_DISK_MARGIN"] = "10GiB"
	s, err = snapshot.ParseSyncSettings(env(vars))
	if err != nil || s.Dir != "/data/snapshots" || s.MaxAge != 24*time.Hour || s.Interval != 30*time.Second ||
		s.HoldLimit != 20*time.Minute || s.DiskMargin != 10<<30 {
		t.Fatalf("settings %+v, %v", s, err)
	}
}

// @spec DIST-CFG-002
func TestSyncRefusesBadSettings(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{"WHALEWATCH_SNAPSHOT_STORE": "bucket/prefix", "WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE": "/etc/keys"}
	}
	for name, c := range map[string]struct {
		change func(map[string]string)
		names  []string
	}{
		"no store":                    {func(m map[string]string) { delete(m, "WHALEWATCH_SNAPSHOT_STORE") }, []string{"WHALEWATCH_SNAPSHOT_STORE"}},
		"no keys file":                {func(m map[string]string) { delete(m, "WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE") }, []string{"WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE"}},
		"a bad interval":              {func(m map[string]string) { m["WHALEWATCH_SYNC_INTERVAL"] = "SECRET-1" }, []string{"WHALEWATCH_SYNC_INTERVAL"}},
		"a zero hold limit":           {func(m map[string]string) { m["WHALEWATCH_SNAPSHOT_HOLD_LIMIT"] = "0s" }, []string{"WHALEWATCH_SNAPSHOT_HOLD_LIMIT"}},
		"a negative max age":          {func(m map[string]string) { m["WHALEWATCH_DATABASE_MAX_AGE"] = "-2h" }, []string{"WHALEWATCH_DATABASE_MAX_AGE"}},
		"a margin that is not a size": {func(m map[string]string) { m["WHALEWATCH_SYNC_DISK_MARGIN"] = "lots" }, []string{"WHALEWATCH_SYNC_DISK_MARGIN"}},
		"a margin of zero":            {func(m map[string]string) { m["WHALEWATCH_SYNC_DISK_MARGIN"] = "0" }, []string{"WHALEWATCH_SYNC_DISK_MARGIN"}},
	} {
		t.Run(name, func(t *testing.T) {
			vars := base()
			c.change(vars)
			_, err := snapshot.ParseSyncSettings(env(vars))
			var bad *snapshot.SettingsError
			if !errors.As(err, &bad) {
				t.Fatalf("error %v", err)
			}
			got := slices.Clone(bad.Names)
			slices.Sort(got)
			if !slices.Equal(got, c.names) {
				t.Fatalf("settings at fault %v, want %v", got, c.names)
			}
			if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "bucket/prefix") {
				t.Errorf("the error holds a value: %v", err)
			}
		})
	}
}
