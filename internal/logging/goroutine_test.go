package logging_test

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
)

// @spec OBS-SAFE-010
func TestAPanickingGoroutineIsLoggedWithoutItsValue(t *testing.T) {
	log, out := newLogger()
	called := make(chan struct{})
	log.GoOr("worker.renew_lease", func() { panic("secret-value " + jwtShaped) }, func() { close(called) })
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("the panic was not reported to the caller")
	}
	line := only(t, out)
	if line["event"] != "error.internal" || line["error_code"] != string(logging.ErrorPanic) || line["site"] != "worker.renew_lease" {
		t.Fatalf("logged %v", line)
	}
	if strings.Contains(out.String(), "secret-value") || strings.Contains(out.String(), jwtShaped) {
		t.Fatal("the panic value was logged")
	}
}

// @spec OBS-SAFE-010
func TestAPanicInAGoroutineWithNoLoggerIsRecovered(t *testing.T) {
	var log *logging.Logger
	called := make(chan struct{})
	log.GoOr("a.site", func() { panic("x") }, func() { close(called) })
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("not recovered")
	}
}

// A step that recovers its own panic logs it the same way, and a site that is
// not the shape of one is not written.
//
// @spec OBS-SAFE-010, OBS-SAFE-011
func TestARecoveredStepIsLoggedWithItsSite(t *testing.T) {
	log, out := newLogger()
	log.Panicked(logging.InternalErrorEvent{
		Site: "scanning.catalog", CorrelationID: "c", ScanID: scanID, Attempt: 2,
		ErrorCode: logging.ErrorUnknown, Err: errors.New("CANARY"),
	})
	line := only(t, out)
	fields(t, line, []string{"error_code", "site", "correlation_id", "scan_id", "attempt"})
	want(t, line, map[string]any{"event": "error.internal", "level": "error", "error_code": "PANIC", "site": "scanning.catalog"})

	for _, bad := range []logging.Site{
		"Worker.Loop", "a site", "eyJhbGciOiJIUzI1NiJ9.x", "a..b", ".a", "a.", logging.Site(strings.Repeat("a", 65)),
	} {
		log, out := newLogger()
		log.Panicked(logging.InternalErrorEvent{Site: bad})
		if got := only(t, out)["site"]; got != "unknown" {
			t.Errorf("site %q was logged as %v", bad, got)
		}
	}

	var none *logging.Logger
	none.Panicked(logging.InternalErrorEvent{Site: "a.site"}) // no logger is not a crash
}

// Every recover outside the logging package records the panic, or hands it to a
// caller that does: a silent recover hides a fault.
//
// @spec OBS-SAFE-010
func TestEveryRecoverIsRecorded(t *testing.T) {
	// The upload of one part has no logger; its panic is the upload's error,
	// which the caller logs as the failed dependency.
	handsOn := map[string]bool{filepath.Join("internal", "s3store", "snapshots.go"): true}
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	seen := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() && (strings.HasPrefix(d.Name(), ".") && rel != "." || rel == filepath.Join("internal", "logging")) {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || handsOn[rel] {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		file, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.FuncLit)
			if !ok || !recoversItself(lit) {
				return true
			}
			seen++
			if !calls(lit, "Panicked") && !calls(lit, "failedUnexpectedly") {
				t.Errorf("%s: a recover that does not log the panic", fset.Position(lit.Pos()))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen == 0 {
		t.Fatal("no recover was found, so the check looked at nothing")
	}
}

// recoversItself reports whether the function calls recover in its own body,
// not in a function nested in it.
func recoversItself(lit *ast.FuncLit) bool {
	found := false
	ast.Inspect(lit.Body, func(n ast.Node) bool {
		if _, nested := n.(*ast.FuncLit); nested {
			return false
		}
		if c, ok := n.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "recover" {
				found = true
			}
		}
		return !found
	})
	return found
}

func calls(lit *ast.FuncLit, method string) bool {
	found := false
	ast.Inspect(lit.Body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == method {
				found = true
			}
		}
		return !found
	})
	return found
}

// Every goroutine that whalewatch starts is started through the logger's guard,
// or recovers its own panic.
//
// @spec OBS-SAFE-010
func TestEveryGoroutineIsGuarded(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() && (strings.HasPrefix(d.Name(), ".") && rel != "." || rel == filepath.Join("internal", "logging") || d.Name() == "deploy" || d.Name() == "scripts") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
			strings.Contains(rel, "storetest") || strings.Contains(rel, "snapshottest") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		file, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			g, ok := n.(*ast.GoStmt)
			if !ok {
				return true
			}
			lit, ok := g.Call.Fun.(*ast.FuncLit)
			if ok && recovers(lit) {
				return true
			}
			t.Errorf("%s: a goroutine that neither starts through the logger's Go nor recovers its own panic", fset.Position(g.Pos()))
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func recovers(lit *ast.FuncLit) bool {
	found := false
	ast.Inspect(lit.Body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "recover" {
				found = true
			}
		}
		return !found
	})
	return found
}
