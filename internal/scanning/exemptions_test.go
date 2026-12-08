package scanning

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/result"
)

// at gives an artifact one location. accessPath differs from path for something
// read out of an archive.
func at(a artifact, path, accessPath string) artifact {
	a.locations = "[" + location(path, accessPath, diff1, "primary") + "]"
	return a
}

func jar(name, path string) artifact {
	a := at(artifact{typ: "java-archive", name: name, version: "1"}, path, path)
	a.metadata = `{"virtualPath": "` + path + `"}`
	return a
}

func osOwner(typ, name string, files ...string) artifact {
	list := ""
	for i, f := range files {
		if i > 0 {
			list += ","
		}
		list += `{"path": "` + f + `"}`
	}
	return artifact{typ: typ, name: name, version: "1", metadata: `{"files": [` + list + `]}`}
}

func javaRuntime(dir string) artifact {
	return at(artifact{typ: "binary", name: "openjdk", version: "21", foundBy: "java-jvm-cataloger"},
		dir+"/release", dir+"/release")
}

// marks reports each marked package as "MARK" or "MARK by owner". Every artifact
// named here is treated as being of unconfirmed identity unless listed otherwise.
func marks(t *testing.T, imageOS string, confirmed []string, artifacts ...artifact) map[string]string {
	t.Helper()
	cat := mustSyft(t, syftDocument("", "", artifacts...))
	var unconfirmed []string
	for _, a := range artifacts {
		if a.typ != "java-archive" && a.typ != "jenkins-plugin" {
			continue
		}
		id := a.typ + ":" + a.name
		if !slices.Contains(confirmed, a.name) {
			unconfirmed = append(unconfirmed, id)
		}
	}
	got := markExemptions(cat, unconfirmed, imageOS)
	if len(got) != len(cat.packages) {
		t.Fatalf("%d packages became %d", len(cat.packages), len(got))
	}
	out := map[string]string{}
	for _, p := range got {
		if p.Mark == "" {
			if p.AccountedBy != nil {
				t.Errorf("%s is accounted for but not marked", p.Name)
			}
			continue
		}
		out[p.Name] = string(p.Mark)
		if p.AccountedBy != nil {
			out[p.Name] += " by " + p.AccountedBy.Name
		}
	}
	return out
}

func expectMarks(t *testing.T, got, want map[string]string) {
	t.Helper()
	for name, mark := range want {
		if got[name] != mark {
			t.Errorf("%s: marked %q, want %q", name, got[name], mark)
		}
	}
	for name, mark := range got {
		if _, ok := want[name]; !ok {
			t.Errorf("%s: unexpectedly marked %q", name, mark)
		}
	}
}

// .NET libraries come from another cataloger, and keep no mark.
//
// @spec SCAN-EXM-001, RESULT-INPUT-014
func TestWindowsBinaries(t *testing.T) {
	artifacts := []artifact{
		{typ: "binary", name: "launcher", version: "1", foundBy: "pe-binary-package-cataloger"},
		{typ: "binary", name: "node", version: "1", foundBy: "binary-classifier-cataloger"},
		{typ: "dotnet", name: "library", version: "1", foundBy: "dotnet-deps-binary-cataloger"},
	}
	expectMarks(t, marks(t, "linux", nil, artifacts...), map[string]string{"launcher": "WINDOWS_BINARY"})
	for _, other := range []string{"windows", ""} {
		expectMarks(t, marks(t, other, nil, artifacts...), nil)
	}
}

// @spec SCAN-EXM-002, RESULT-INPUT-014
func TestJavaArchivesAnOSPackageInstalled(t *testing.T) {
	got := marks(t, "linux", []string{"known"},
		osOwner("deb", "gettext", "/usr/share/java/libintl.jar", "/usr/share/java/known.jar"),
		osOwner("python", "vendor", "/app/vendored.jar"),
		jar("libintl", "/usr/share/java/libintl.jar"),
		jar("known", "/usr/share/java/known.jar"),
		jar("vendored", "/app/vendored.jar"), // listed, but not by an OS package
		jar("loose", "/app/loose.jar"),
	)
	expectMarks(t, got, map[string]string{"libintl": "OS_PACKAGE_FILE by gettext"})
}

// @spec SCAN-EXM-003, RESULT-INPUT-014
func TestJavaRuntimeArchives(t *testing.T) {
	plugin := jar("plugin", "/opt/jdk/lib/plugin.jpi")
	plugin.typ = "jenkins-plugin"
	got := marks(t, "linux", []string{"known"},
		javaRuntime("/opt/jdk"),
		jar("jrt-fs", "/opt/jdk/lib/jrt-fs.jar"),
		jar("rt", "/opt/jdk/jre/lib/rt.jar"),
		jar("policy", "/opt/jdk/jre/lib/security/policy/unlimited/policy.jar"),
		plugin,
		jar("known", "/opt/jdk/lib/known.jar"),
		jar("beside", "/opt/jdk/beside.jar"),
		jar("elsewhere", "/opt/jdk/webapps/elsewhere.jar"),
		jar("neighbour", "/opt/jdk-extra/lib/neighbour.jar"),
		jar("application", "/app/lib/application.jar"),
	)
	runtime := "JAVA_RUNTIME_FILE by openjdk"
	expectMarks(t, got, map[string]string{"jrt-fs": runtime, "rt": runtime, "policy": runtime, "plugin": runtime})
}

// A release file alone does not make a Java runtime, and an OS package's claim
// comes first.
//
// @spec SCAN-EXM-002, SCAN-EXM-003
func TestWhichJavaMarkApplies(t *testing.T) {
	pretender := javaRuntime("/opt/app")
	pretender.foundBy = "binary-classifier-cataloger"
	expectMarks(t, marks(t, "linux", nil, pretender, jar("a", "/opt/app/lib/a.jar")), nil)

	got := marks(t, "linux", nil,
		javaRuntime("/usr/lib/jvm/x"),
		osOwner("rpm", "jdk-headless", "/usr/lib/jvm/x/lib/jrt-fs.jar"),
		jar("jrt-fs", "/usr/lib/jvm/x/lib/jrt-fs.jar"),
	)
	expectMarks(t, got, map[string]string{"jrt-fs": "OS_PACKAGE_FILE by jdk-headless"})
}

// @spec SCAN-EXM-004
func TestBundledLibrariesGetNoJavaMark(t *testing.T) {
	outer := "/opt/jdk/lib/outer.jar"
	extracted := at(artifact{typ: "java-archive", name: "extracted", version: "1"}, outer, outer+"!/inner.jar")
	extracted.metadata = `{"virtualPath": "` + outer + `:inner.jar"}`
	// A library merged into the archive is told apart only by its virtual path.
	merged := at(artifact{typ: "java-archive", name: "merged", version: "1"}, outer, outer)
	merged.metadata = `{"virtualPath": "` + outer + `:org.example:merged"}`
	owner := osOwner("deb", "jdk", outer)

	expectMarks(t, marks(t, "linux", nil, javaRuntime("/opt/jdk"), extracted, merged), nil)
	expectMarks(t, marks(t, "linux", nil, owner, extracted, merged), nil)
}

// @spec SCAN-EXM-002, SCAN-EXM-003
func TestEveryLocationMustQualify(t *testing.T) {
	two := jar("two", "/opt/jdk/lib/two.jar")
	two.locations = "[" + location("/opt/jdk/lib/two.jar", "/opt/jdk/lib/two.jar", diff1, "primary") + "," +
		location("/app/two.jar", "/app/two.jar", diff1, "primary") + "]"
	expectMarks(t, marks(t, "linux", nil, javaRuntime("/opt/jdk"), two), nil)
	expectMarks(t, marks(t, "linux", nil, osOwner("deb", "o", "/opt/jdk/lib/two.jar"), two), nil)
}

// The mark carries the accounting package's identity, which the merger compares.
//
// @spec RESULT-INPUT-014
func TestTheAccountingPackageIsTheCatalogedOne(t *testing.T) {
	cat := mustSyft(t, syftDocument("", "", javaRuntime("/opt/jdk"), jar("jrt-fs", "/opt/jdk/lib/jrt-fs.jar")))
	got := markExemptions(cat, []string{"java-archive:jrt-fs"}, "linux")
	var owner *result.Package
	for _, p := range got {
		if p.Name == "jrt-fs" {
			owner = p.AccountedBy
		}
	}
	if owner == nil || owner.Type != "generic" || owner.Version != "21" || len(owner.Locations) != 1 {
		t.Errorf("accounted by %+v", owner)
	}
}

// @spec SCAN-EXM-001
func TestImageOperatingSystem(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("index.json", `{"manifests": [{"digest": "sha256:aa"}]}`)
	write("blobs/sha256/aa", `{"config": {"digest": "sha256:bb"}, "layers": []}`)
	write("blobs/sha256/bb", `{"os": "linux", "rootfs": {"diff_ids": []}}`)
	if got, err := readImageOS(dir); err != nil || got != "linux" {
		t.Errorf("got %q, %v", got, err)
	}
}
