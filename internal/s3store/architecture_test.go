package s3store

import (
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

func exported(v any) []string {
	var names []string
	typ := reflect.TypeOf(v)
	for i := 0; i < typ.NumMethod(); i++ {
		names = append(names, typ.Method(i).Name)
	}
	sort.Strings(names)
	return names
}

// The SBOM store of the API and the worker can write and link SBOMs and nothing
// else, and a node sync is given a store that can only read.
// @spec STORE-SEC-001
func TestEachRoleHoldsOnlyItsOperations(t *testing.T) {
	if got := exported((*SBOMs)(nil)); !slices.Equal(got, []string{"Link", "Put"}) {
		t.Errorf("SBOM store methods: %v", got)
	}
	c := fakeConn(t, newFakeS3(t), Options{})
	ro := c.Snapshots(Location{Bucket: "bkt"}).ReadOnly()
	if got := exported(ro); !slices.Equal(got, []string{"Get"}) {
		t.Errorf("read-only snapshot store methods: %v", got)
	}
}

// Object storage logs nothing, and prints nothing.
// @spec STORE-SEC-002
func TestObjectStorageLogsNothing(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), "_test.go") || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), e.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			switch path := strings.Trim(imp.Path.Value, `"`); path {
			case "log", "log/slog", "github.com/tgrecojr/whalewatch/internal/logging":
				t.Errorf("%s imports %s", e.Name(), path)
			}
		}
	}
}
