package logging_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	stdlog "log"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/logging"
)

// The logger a program starts with already holds the default loggers, so a
// library that writes to one cannot write past the catalog.
//
// @spec OBS-SAFE-013
func TestAStartedLoggerHoldsTheDefaultLoggers(t *testing.T) {
	previousFlags, previousOut, previousSlog := stdlog.Flags(), stdlog.Writer(), slog.Default()
	t.Cleanup(func() {
		slog.SetDefault(previousSlog)
		stdlog.SetOutput(previousOut)
		stdlog.SetFlags(previousFlags)
	})
	out := &buffer{}
	logging.Start(logging.Config{Out: out, Service: logging.ServiceMigrate, Version: "1", Instance: "i"})
	stdlog.Print("CANARY one")
	slog.Warn("CANARY two")
	all := lines(t, out.String())
	if len(all) != 2 {
		t.Fatalf("want 2 lines, got %d: %s", len(all), out.String())
	}
	for _, line := range all {
		want(t, line, map[string]any{"event": "error.internal", "error_code": "LIBRARY_LOG", "service": "migrate"})
	}
	if strings.Contains(out.String(), "CANARY") {
		t.Errorf("library text was logged: %s", out.String())
	}
}

// Every program makes its logger with Start, never New, and every HTTP server
// in the project is given the package's error logger.
//
// @spec OBS-SAFE-013
func TestEveryProgramStartsItsLoggerAndEveryServerLogsThroughIt(t *testing.T) {
	root := filepath.Join("..", "..")
	mains, err := filepath.Glob(filepath.Join(root, "cmd", "*", "main.go"))
	if err != nil || len(mains) != 5 {
		t.Fatalf("want the five programs, found %v (%v)", mains, err)
	}
	for _, path := range mains {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(src), "logging.Start(") {
			t.Errorf("%s does not make its logger with logging.Start", path)
		}
		if strings.Contains(string(src), "logging.New(") {
			t.Errorf("%s makes a logger with logging.New, which leaves the default loggers alone", path)
		}
	}

	fset := token.NewFileSet()
	servers := 0
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				lit, ok := n.(*ast.CompositeLit)
				if !ok {
					return true
				}
				sel, ok := lit.Type.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Server" {
					return true
				}
				if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "http" {
					return true
				}
				servers++
				for _, el := range lit.Elts {
					kv, ok := el.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					key, _ := kv.Key.(*ast.Ident)
					call, _ := kv.Value.(*ast.CallExpr)
					if key == nil || key.Name != "ErrorLog" || call == nil {
						continue
					}
					if fn, ok := call.Fun.(*ast.SelectorExpr); ok && fn.Sel.Name == "ServerErrorLog" {
						return true
					}
				}
				t.Errorf("%s: an HTTP server whose ErrorLog is not the logging package's", fset.Position(lit.Pos()))
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if servers < 2 {
		t.Fatalf("found %d HTTP servers; the API's and the worker's probe listener are two", servers)
	}
}

// Every code the package will write is named in a design, so that an operator
// who meets one in a log line can find what it means.
//
// @spec OBS-SAFE-014
func TestEveryCodeIsNamedInADesign(t *testing.T) {
	var designs strings.Builder
	root := filepath.Join("..", "..", "docs", "intent")
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, "-design.md") {
			return err
		}
		b, err := os.ReadFile(path)
		designs.Write(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]bool{}
	for _, m := range regexp.MustCompile("`([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*)`").FindAllStringSubmatch(designs.String(), -1) {
		named[m[1]] = true
	}
	codes := logging.Codes()
	if len(codes) < 40 {
		t.Fatalf("the package lists %d codes, which is too few to be all of them", len(codes))
	}
	for _, code := range codes {
		if !named[code] {
			t.Errorf("the code %s is written to the log and named in no design under docs/intent", code)
		}
	}
}

// The lint rules that keep other logging and printing out are in force.
//
// @spec OBS-LINE-008, REG-OBS-004
func TestLintRejectsOtherLoggingAndPrinting(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", ".golangci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	config := string(b)
	for _, rule := range []string{
		"- depguard", "- forbidigo", "analyze-types: true",
		"pkg: log$", "pkg: log/slog$", "pkg: log/syslog$",
		`^(fmt\.Print(f|ln)?|print|println)$`,
		`^os\.(Stdout|Stderr|NewFile)$`,
		`^debug\.PrintStack$`,
		`^(syscall|unix)\.(Write|Stdout|Stderr)$`,
	} {
		if !strings.Contains(config, rule) {
			t.Errorf("the lint configuration lacks %q", rule)
		}
	}
	// Only the logging package and tests are let off.
	excluded := regexp.MustCompile(`(?m)^\s*- path: (.+)$`).FindAllStringSubmatch(config, -1)
	if len(excluded) != 2 || excluded[0][1] != `^internal/logging/` || excluded[1][1] != `_test\.go` {
		t.Errorf("the lint exclusions are %v, want only the logging package and tests", excluded)
	}
	for _, line := range strings.Split(config, "\n") {
		if strings.Contains(line, `"!`) && !strings.Contains(line, "internal/logging") && !strings.Contains(line, "$test") {
			t.Errorf("a file is let off the logging rule: %s", line)
		}
	}
}
