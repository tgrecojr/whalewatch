package scanning

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// versionTimeout bounds asking a tool for its version.
const versionTimeout = time.Minute

// version asks a tool for its version, in the controlled setting every run has.
//
// @spec SCAN-RUN-011
func (t Tool) version(args ...string) (string, error) {
	scratch, err := os.MkdirTemp("", "whalewatch-version-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(scratch) }()
	ws, err := newWorkspace(scratch)
	if err != nil {
		return "", err
	}
	c, err := ws.command(t, nil, settings{"check-for-app-update": false}, append(args, ws.config)...)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), versionTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.path, c.args...)
	cmd.Env, cmd.Dir, cmd.WaitDelay = c.env, c.dir, pipeWait
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("asking for its version: %w", err)
	}
	// Field names match without regard to case, which suits all three tools.
	var stated struct{ Version string }
	if err := json.Unmarshal(out.Bytes(), &stated); err != nil || stated.Version == "" {
		return "", errors.New("it did not state its version")
	}
	return stated.Version, nil
}
