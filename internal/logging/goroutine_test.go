package logging_test

import (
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
	log.GoOr(func() { panic("secret-value " + jwtShaped) }, func() { close(called) })
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("the panic was not reported to the caller")
	}
	line := only(t, out)
	if line["event"] != "error.internal" || line["error_code"] != string(logging.ErrorPanic) {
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
	log.GoOr(func() { panic("x") }, func() { close(called) })
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("not recovered")
	}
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
