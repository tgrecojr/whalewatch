// Command fetch-databases downloads the vulnerability databases that a directory
// lacks, with the updater's own fetcher, for the integration tests.
//
// Usage: go run ./scripts/fetch-databases DIR [DATABASE...]
//
// With no database named, each of grype, trivy, and trivy-java that DIR lacks is
// fetched. The directory is a cache directory as scanning reads one.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
	"github.com/tgrecojr/whalewatch/internal/snapshot/updater/toolfetch"
)

// files are what a database leaves, one of which says it is there.
var files = map[string]string{
	snapshot.Grype:     filepath.Join("grype", "6", "vulnerability.db"),
	snapshot.Trivy:     filepath.Join("trivy", "db", "trivy.db"),
	snapshot.TrivyJava: filepath.Join("trivy", "java-db", "trivy-java.db"),
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: fetch-databases DIR [DATABASE...]") //nolint:forbidigo // a tool for the test scripts, not a service
		os.Exit(2)
	}
	if err := fetch(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "fetch-databases:", err) //nolint:forbidigo // a tool for the test scripts, not a service
		os.Exit(1)
	}
}

func fetch(dir string, names []string) error {
	if len(names) == 0 {
		names = snapshot.Names()
	}
	fetcher := toolfetch.New(toolfetch.Config{Scratch: os.TempDir()})
	for _, name := range names {
		file, ok := files[name]
		if !ok {
			return fmt.Errorf("no database is named %q", name)
		}
		if _, err := os.Stat(filepath.Join(dir, file)); err == nil {
			continue
		}
		if err := fetcher.Fetch(context.Background(), name, dir); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}
