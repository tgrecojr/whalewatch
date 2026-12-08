package result_test

import (
	"testing"

	"github.com/tgrecojr/whalewatch/internal/result"
)

func endOfLife() result.Input {
	in := clean()
	grype(&in).OS = result.AdapterOS{Family: "debian", Release: "13", Support: result.SupportEndOfLife, EOLDate: "2024-06-30"}
	trivy(&in).OS.Support = result.SupportEndOfLife
	return in
}

// @spec RESULT-EOL-001, RESULT-EOL-002, RESULT-EOL-003, RESULT-EOL-004, RESULT-GAP-010, RESULT-OUT-001
func TestEndOfLifeIsOneHighFinding(t *testing.T) {
	r := result.Merge(endOfLife())
	f := findings(t, r, 1)[0]
	if f.Type != result.TypeOSEndOfLife {
		t.Fatalf("type = %q", f.Type)
	}
	m := object(t, f)
	delete(m, "id")
	want := `{"end_of_life":{"date":"2024-06-30","status":"KNOWN"},` +
		`"operating_system":{"family":"debian","version":"13"},` +
		`"sources":[{"scanner":"grype","severity":"HIGH","severity_assigned_by":"whalewatch"},` +
		`{"scanner":"trivy","severity":"HIGH","severity_assigned_by":"whalewatch"}],` +
		`"type":"OS_END_OF_LIFE"}`
	if got := dump(t, m); got != want {
		t.Errorf("finding =\n%s\nwant\n%s", got, want)
	}
	if r.Outcome != result.OutcomeVulnerable {
		t.Errorf("outcome = %q", r.Outcome)
	}
	wantGaps(t, r, result.GapOSEndOfLife)
}

// @spec RESULT-EOL-002, RESULT-EOL-003
func TestEndOfLifeWithoutDate(t *testing.T) {
	in := clean()
	trivy(&in).OS.Support = result.SupportEndOfLife
	f := findings(t, result.Merge(in), 1)[0]
	if got := dump(t, f.EndOfLife); got != `{"status":"UNKNOWN"}` {
		t.Errorf("end_of_life = %s", got)
	}
	if len(f.Sources) != 1 || f.Sources[0].Scanner != "trivy" {
		t.Errorf("sources = %s", dump(t, f.Sources))
	}
}

// @spec RESULT-EOL-005
func TestEndOfLifeID(t *testing.T) {
	a := findings(t, result.Merge(endOfLife()), 1)[0].ID
	if a == "" || a != findings(t, result.Merge(endOfLife()), 1)[0].ID {
		t.Errorf("id not stable: %q", a)
	}
	in := endOfLife()
	in.Cataloger.OS.Release = "10"
	grype(&in).OS.Release, trivy(&in).OS.Release = "10", "10"
	if b := findings(t, result.Merge(in), 1)[0].ID; a == b {
		t.Error("a different release must give a different id")
	}
}

// @spec RESULT-SUPP-008
func TestSupportPrecedence(t *testing.T) {
	tests := []struct {
		g, t, want result.Support
	}{
		{result.SupportSupported, result.SupportEndOfLife, result.SupportEndOfLife},
		{result.SupportSupported, result.SupportUnknown, result.SupportSupported},
		{result.SupportUnsupported, result.SupportUnknown, result.SupportUnsupported},
		{result.SupportUnknown, result.SupportUnknown, result.SupportUnconfirmed},
	}
	for _, tt := range tests {
		t.Run(string(tt.g)+"/"+string(tt.t), func(t *testing.T) {
			in := clean()
			grype(&in).OS.Support, trivy(&in).OS.Support = tt.g, tt.t
			if got := result.Merge(in).OperatingSystem.Support; got != tt.want {
				t.Errorf("support = %q, want %q", got, tt.want)
			}
		})
	}
}

// @spec RESULT-DOC-003, RESULT-DOC-004
func TestOperatingSystemSection(t *testing.T) {
	section := func(in result.Input) string { return dump(t, result.Merge(in).OperatingSystem) }

	t.Run("identified from the cataloger", func(t *testing.T) {
		want := `{"status":"IDENTIFIED","family":"debian","version":"13","support":"SUPPORTED"}`
		if got := section(clean()); got != want {
			t.Errorf("got %s", got)
		}
	})
	t.Run("not present", func(t *testing.T) {
		in := clean()
		withPackages(&in, lib("golang", "golang.org/x/net", "0.17.0", "/app"))
		in.Cataloger.OS = result.CatalogerOS{}
		grype(&in).OS = result.AdapterOS{Support: result.SupportNotApplicable}
		trivy(&in).OS = result.AdapterOS{Support: result.SupportNotApplicable}
		if got := section(in); got != `{"status":"NOT_PRESENT","support":"NOT_APPLICABLE"}` {
			t.Errorf("got %s", got)
		}
	})
	t.Run("unidentified", func(t *testing.T) {
		in := clean()
		in.Cataloger.OS = result.CatalogerOS{HasPackageDB: true, PackageDBReadable: true}
		grype(&in).OS = result.AdapterOS{Support: result.SupportUnknown}
		trivy(&in).OS = result.AdapterOS{Support: result.SupportUnknown}
		if got := section(in); got != `{"status":"UNIDENTIFIED","support":"UNCONFIRMED"}` {
			t.Errorf("got %s", got)
		}
	})
	t.Run("taken from an adapter when the cataloger failed", func(t *testing.T) {
		in := endOfLife()
		in.Cataloger = result.CatalogerReport{Status: result.StatusFailed}
		fail(grype(&in), result.StatusNotRun)
		trivy(&in).OS = result.AdapterOS{Family: "debian", Release: "10.13", Support: result.SupportEndOfLife}
		r := result.Merge(in)
		want := `{"status":"IDENTIFIED","family":"debian","version":"10.13","support":"END_OF_LIFE"}`
		if got := dump(t, r.OperatingSystem); got != want {
			t.Errorf("got %s", got)
		}
		f := findings(t, r, 1)[0]
		if got := dump(t, f.OperatingSystem); got != `{"family":"debian","version":"10.13"}` {
			t.Errorf("finding os = %s", got)
		}
	})
	t.Run("not determined", func(t *testing.T) {
		in := clean()
		in.Cataloger = result.CatalogerReport{Status: result.StatusNotRun}
		fail(grype(&in), result.StatusNotRun)
		fail(trivy(&in), result.StatusNotRun)
		if got := section(in); got != `{"status":"NOT_DETERMINED","support":"NOT_DETERMINED"}` {
			t.Errorf("got %s", got)
		}
	})
}
