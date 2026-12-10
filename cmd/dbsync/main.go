// Command dbsync is the node sync: it runs on every node that scans, keeps the
// node's snapshots directory in step with the signed snapshots in the snapshot
// store, and runs until it is told to stop.
package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"syscall"
	"time"

	"github.com/tgrecojr/whalewatch/internal/envconf"
	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/s3store"
	"github.com/tgrecojr/whalewatch/internal/snapshot"
)

// version is set when the binary is built.
var version = "dev"

const nodeNameVariable = "WHALEWATCH_NODE_NAME"

var nodeName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--check" {
		os.Exit(check(os.Getenv))
	}
	os.Exit(run(context.Background(), os.Getenv, nil))
}

// check says whether a node sync is running on the snapshots directory and still
// moving: whether another process holds its lock and has written the time to its
// liveness file within the last ten minutes or five intervals. It reads the
// directory's setting and the interval's, and writes nothing.
//
// @spec DIST-SYNC-031
func check(getenv func(string) string) int {
	dir := getenv("WHALEWATCH_SNAPSHOT_DIR")
	if dir == "" {
		dir = snapshot.DefaultDir
	}
	// An interval that is not one is the running sync's to refuse; the check
	// then measures against the default.
	interval, err := time.ParseDuration(getenv("WHALEWATCH_SYNC_INTERVAL"))
	if err != nil || interval <= 0 {
		interval = time.Minute
	}
	if snapshot.SyncRunning(dir) && snapshot.SyncAlive(dir, interval, time.Now()) {
		return 0
	}
	return 1
}

// run is the node sync process and returns its exit code: 0 when it was told to
// stop, and 1 when it cannot start. It logs to out, or to standard output when out
// is nil.
//
// @spec DIST-SYNC-026, DIST-SYNC-027, DIST-SYNC-028, DIST-SYNC-029, DIST-SYNC-030, DIST-CFG-001, DIST-CFG-002, OBS-DATA-008
func run(ctx context.Context, getenv func(string) string, out io.Writer) int {
	host, _ := os.Hostname() //nolint:errcheck // the host name is a label
	log := logging.Start(logging.Config{Out: out, Service: logging.ServiceDBSync, Version: version, Instance: host})

	// Every setting at fault is named together, whichever check finds it, and one
	// that still holds the deployment's placeholder is at fault wherever it is read.
	getenv, held := envconf.Guard(getenv)
	var at []string
	settings, err := snapshot.ParseSyncSettings(getenv)
	var bad *snapshot.SettingsError
	switch {
	case errors.As(err, &bad):
		at = append(at, bad.Names...)
	case err != nil:
		log.ServiceRefusedAfter(err)
		return 1
	}
	location, err := s3store.ParseLocation(s3store.SnapshotStoreVariable, getenv(s3store.SnapshotStoreVariable))
	if err != nil && !slices.Contains(at, s3store.SnapshotStoreVariable) {
		at = append(at, s3store.SnapshotStoreVariable)
	}
	endpoint, err := s3store.ParseEndpoint(getenv(s3store.EndpointVariable))
	if err != nil {
		at = append(at, s3store.EndpointVariable)
	}
	node := getenv(nodeNameVariable)
	if node == "" {
		node = host
	}
	if !nodeName.MatchString(node) {
		at = append(at, nodeNameVariable)
	}
	if at = envconf.Names(at, held()...); len(at) > 0 {
		log.ServiceRefused(at)
		return 1
	}

	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	conn, err := s3store.Connect(ctx, s3store.Options{Endpoint: endpoint})
	if err != nil {
		log.ServiceRefusedAfter(err)
		return 1
	}
	syncer := snapshot.NewSyncer(snapshot.SyncConfig{
		Store: conn.Snapshots(location).ReadOnly(), Dir: settings.Dir, Node: node,
		Interval: settings.Interval, HoldLimit: settings.HoldLimit, MaxAge: settings.MaxAge,
		DiskMargin: settings.DiskMargin, Log: log,
		Keys: func() (snapshot.PublicKeys, error) {
			data, err := os.ReadFile(settings.PublicKeysFile)
			if err != nil {
				return nil, err
			}
			return snapshot.ParsePublicKeys(data)
		},
	})
	err = syncer.Run(ctx)
	switch {
	case ctx.Err() != nil:
		log.ServiceStopping(logging.ReasonShutdown)
		return 0
	case errors.Is(err, snapshot.ErrRefused):
		return 1 // the refusal is logged, naming the setting
	default:
		log.ServiceRefusedAfter(err)
		return 1
	}
}
