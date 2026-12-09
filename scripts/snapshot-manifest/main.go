// Command snapshot-manifest writes the manifest.json that scanning reads the
// databases' build times from, for a directory of databases the real tools
// downloaded, as the integration tests use one. It reads each build time from the
// database itself, as the updater does.
//
// Usage: go run ./scripts/snapshot-manifest SNAPSHOT_DIR
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: snapshot-manifest SNAPSHOT_DIR") //nolint:forbidigo // a tool for the test scripts, not a service
		os.Exit(2)
	}
	if err := write(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "snapshot-manifest:", err) //nolint:forbidigo // a tool for the test scripts, not a service
		os.Exit(1)
	}
}

func write(dir string) error {
	type database struct {
		Name  string    `json:"name"`
		Built time.Time `json:"built"`
	}
	var manifest struct {
		Databases []database `json:"databases"`
	}
	for _, name := range snapshot.Names() {
		info, err := snapshot.VerifyDatabase(context.Background(), name, dir)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		manifest.Databases = append(manifest.Databases, database{Name: name, Built: info.Built})
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0o600)
}
