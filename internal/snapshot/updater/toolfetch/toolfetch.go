// Package toolfetch fetches the vulnerability databases by running the tools that
// publish them, Grype and Trivy; see
// docs/intent/database-distribution/database-distribution-design.md § The process
// and the tools.
package toolfetch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
)

const (
	defaultLimit  = 30 * time.Minute
	versionLimit  = time.Minute
	versionOutput = 1 << 20
)

// Config is how the tools are run.
type Config struct {
	Scratch               string // where each run's home and temporary directories are made
	GrypeDBURL            string // "" for Grype's own listing
	TrivyDBRepository     string // "" for Trivy's own
	TrivyJavaDBRepository string // "" for Trivy's own
	// The login to a Trivy mirror, or "" for none. It is given to the Trivy runs
	// that fetch a database, and to no other run.
	TrivyUsername, TrivyPassword string
	Limit                        time.Duration // how long a tool may run; 30 minutes when zero
}

// Fetcher runs the tools. It implements updater.Fetcher.
type Fetcher struct {
	cfg Config
	// checked are the full paths of the tools whose digests Verify compared.
	checked map[string]string
}

// New makes a fetcher.
func New(cfg Config) *Fetcher {
	if cfg.Limit == 0 {
		cfg.Limit = defaultLimit
	}
	return &Fetcher{cfg: cfg, checked: map[string]string{}}
}

// DigestError is a tool whose binary is not the one its setting names.
type DigestError struct {
	Tool    string
	Setting string
}

func (e *DigestError) Error() string {
	return fmt.Sprintf("%s on the search path is not the binary %s names", e.Tool, e.Setting)
}

// Verify finds Grype and Trivy on the search path and compares the SHA-256 of
// each binary with the digest given, in hexadecimal. It runs neither. Every later
// run of a tool uses the file that was compared, by its full path, so that a
// change of the search path cannot put another in its place.
//
// @spec DIST-UPD-034
func (f *Fetcher) Verify(grypeSHA256, trivySHA256 string) error {
	for _, c := range []struct{ tool, digest, setting string }{
		{"grype", grypeSHA256, "WHALEWATCH_GRYPE_SHA256"},
		{"trivy", trivySHA256, "WHALEWATCH_TRIVY_SHA256"},
	} {
		found, err := exec.LookPath(c.tool)
		if err != nil {
			return fmt.Errorf("%s cannot be found", c.tool)
		}
		path, err := filepath.Abs(found)
		if err != nil {
			return fmt.Errorf("%s cannot be found", c.tool)
		}
		in, err := os.Open(path) //nolint:gosec // the tool the search path names
		if err != nil {
			return fmt.Errorf("%s cannot be read", c.tool)
		}
		h := sha256.New()
		_, err = io.Copy(h, in)
		_ = in.Close()
		if err != nil {
			return fmt.Errorf("%s cannot be read", c.tool)
		}
		if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), c.digest) {
			return &DigestError{Tool: c.tool, Setting: c.setting}
		}
		f.checked[c.tool] = path
	}
	return nil
}

// passed are the variables of the updater's environment a tool is given, when the
// updater has them: the operator's egress, and nothing else.
var passed = []string{"HTTPS_PROXY", "NO_PROXY", "https_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR"}

// invocation is one run of a tool.
type invocation struct {
	tool  string
	args  []string
	extra []string // KEY=value, besides what every tool is given
}

// Fetch fetches the database called name into dir, as the tool leaves it.
//
// @spec DIST-UPD-002, DIST-UPD-021, DIST-UPD-022, DIST-UPD-023, DIST-UPD-030, DIST-UPD-024, DIST-UPD-025, DIST-UPD-029
func (f *Fetcher) Fetch(ctx context.Context, name, dir string) error {
	var inv invocation
	switch name {
	case snapshot.Grype:
		inv = invocation{tool: "grype", args: []string{"db", "update"}, extra: []string{
			"GRYPE_DB_CACHE_DIR=" + filepath.Join(dir, "grype"),
			"GRYPE_CHECK_FOR_APP_UPDATE=false",
		}}
		if f.cfg.GrypeDBURL != "" {
			inv.extra = append(inv.extra, "GRYPE_DB_UPDATE_URL="+f.cfg.GrypeDBURL)
		}
	case snapshot.Trivy, snapshot.TrivyJava:
		only, repoFlag, repo := "--download-db-only", "--db-repository", f.cfg.TrivyDBRepository
		if name == snapshot.TrivyJava {
			only, repoFlag, repo = "--download-java-db-only", "--java-db-repository", f.cfg.TrivyJavaDBRepository
		}
		inv = invocation{tool: "trivy", args: []string{
			"image", only, "--skip-version-check", "--no-progress", "--cache-dir=" + filepath.Join(dir, "trivy"),
		}}
		if repo != "" {
			inv.args = append(inv.args, repoFlag+"="+repo)
		}
		if f.cfg.TrivyUsername != "" && f.cfg.TrivyPassword != "" {
			// In the environment, where Trivy reads them; an argument shows in the process list.
			inv.extra = append(inv.extra, "TRIVY_USERNAME="+f.cfg.TrivyUsername, "TRIVY_PASSWORD="+f.cfg.TrivyPassword)
		}
	default:
		return fmt.Errorf("no database is named %q", name)
	}
	_, err := f.run(ctx, inv, f.cfg.Limit, 0)
	return err
}

var version = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?$`)

// Versions reads the versions of the tools on the search path.
//
// @spec DIST-UPD-026
func (f *Fetcher) Versions(ctx context.Context) (snapshot.Tools, error) {
	var tools snapshot.Tools
	for _, c := range []struct {
		tool string
		args []string
		into *string
	}{
		{"grype", []string{"version"}, &tools.Grype},
		{"trivy", []string{"--version"}, &tools.Trivy},
	} {
		out, err := f.run(ctx, invocation{tool: c.tool, args: c.args}, versionLimit, versionOutput)
		if err != nil {
			return snapshot.Tools{}, err
		}
		v, ok := parseVersion(out)
		if !ok {
			return snapshot.Tools{}, fmt.Errorf("the version of %s cannot be read", c.tool)
		}
		*c.into = v
	}
	return tools, nil
}

// parseVersion finds the tool's own version: the first line that begins, without
// indentation, with "Version:".
func parseVersion(out []byte) (string, bool) {
	for _, line := range strings.Split(string(out), "\n") {
		if rest, ok := strings.CutPrefix(line, "Version:"); ok {
			v := strings.TrimSpace(rest)
			return v, version.MatchString(v)
		}
	}
	return "", false
}

// run runs a tool in a home and a temporary directory of its own in the scratch
// directory, which are removed when it ends. Its output is discarded, except that
// up to keep bytes of what it writes to its standard output are returned.
func (f *Fetcher) run(ctx context.Context, inv invocation, limit time.Duration, keep int64) ([]byte, error) {
	work, err := os.MkdirTemp(f.cfg.Scratch, "tool-")
	if err != nil {
		return nil, fmt.Errorf("working files for %s cannot be made", inv.tool)
	}
	defer func() { _ = os.RemoveAll(work) }()
	home, tmp := filepath.Join(work, "home"), filepath.Join(work, "tmp")
	for _, d := range []string{home, tmp} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return nil, fmt.Errorf("working files for %s cannot be made", inv.tool)
		}
	}
	path, ok := f.checked[inv.tool]
	if !ok {
		// Not verified: the updater process always is, before it runs a tool.
		if path, err = exec.LookPath(inv.tool); err != nil {
			return nil, fmt.Errorf("%s cannot be found", inv.tool)
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cmd := exec.CommandContext(runCtx, path, inv.args...) //nolint:gosec // a fixed tool, with arguments the settings checks have vetted
	cmd.Dir = home
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + tmp}, inv.extra...)
	for _, k := range passed {
		if v, ok := os.LookupEnv(k); ok {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	var stdout bytes.Buffer
	if keep > 0 {
		cmd.Stdout = &limited{w: &stdout, left: keep}
	}
	startInOwnGroup(cmd)
	cmd.Cancel = func() error { return stopGroup(cmd) }
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Run()
	switch {
	case ctx.Err() != nil:
		return nil, fmt.Errorf("%s was stopped: %w", inv.tool, ctx.Err())
	case runCtx.Err() != nil:
		return nil, fmt.Errorf("%s ran past its limit of %v", inv.tool, limit)
	case err != nil:
		// The exit status says enough; what the tool wrote is untrusted text.
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return nil, fmt.Errorf("%s ended with status %d", inv.tool, exit.ExitCode())
		}
		return nil, fmt.Errorf("%s could not be run", inv.tool)
	}
	return stdout.Bytes(), nil
}

// limited keeps the first bytes written and discards the rest.
type limited struct {
	w    io.Writer
	left int64
}

func (l *limited) Write(p []byte) (int, error) {
	if l.left > 0 {
		n := min(int64(len(p)), l.left)
		_, _ = l.w.Write(p[:n]) //nolint:errcheck // a buffer
		l.left -= n
	}
	return len(p), nil
}
