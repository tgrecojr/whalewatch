package s3store

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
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

// Credentials and the region come from the AWS default configuration: no setting
// of whalewatch's holds either, and no program gives the connection its own.
//
// @spec STORE-CFG-003
func TestNoSettingHoldsACredentialOrARegion(t *testing.T) {
	for _, name := range []string{SnapshotStoreVariable, SBOMStoreVariable, EndpointVariable} {
		for _, word := range []string{"KEY", "SECRET", "CREDENTIAL", "TOKEN", "REGION", "PASSWORD"} {
			if strings.Contains(name, word) {
				t.Errorf("the setting %s is named for a credential or a region", name)
			}
		}
	}
	mains, err := filepath.Glob(filepath.Join("..", "..", "cmd", "*", "main.go"))
	if err != nil || len(mains) != 5 {
		t.Fatalf("want the five programs, found %v (%v)", mains, err)
	}
	connects := 0
	for _, path := range mains {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, options := range regexp.MustCompile(`s3store\.Options\{[^}]*\}`).FindAllString(string(src), -1) {
			connects++
			if strings.Contains(options, "Credentials") || strings.Contains(options, "Region") {
				t.Errorf("%s gives object storage credentials or a region of its own: %s", path, options)
			}
		}
		for _, name := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_REGION"} {
			if strings.Contains(string(src), name) {
				t.Errorf("%s reads %s itself", path, name)
			}
		}
	}
	if connects < 4 {
		t.Fatalf("found %d connections to object storage in the programs, want the four that use it", connects)
	}
}
