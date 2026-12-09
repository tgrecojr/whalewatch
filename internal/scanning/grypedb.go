package scanning

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tgrecojr/whalewatch/internal/result"
)

// grypeSchema is the database schema major version this build reads.
const grypeSchema = 6

// grypeDB reads the Grype database of a snapshot.
type grypeDB struct{ db *sql.DB }

func grypeDatabasePath(snapshot string) string {
	return filepath.Join(snapshot, "grype", fmt.Sprint(grypeSchema), "vulnerability.db")
}

// openGrypeDB opens the snapshot's database, which must have a known schema.
//
// @spec SCAN-GRYPE-004, SCAN-GRYPE-005
func openGrypeDB(ctx context.Context, snapshot string) (grypeDB, error) {
	db, err := openDatabase(grypeDatabasePath(snapshot))
	if err != nil {
		return grypeDB{}, err
	}
	var model int
	err = db.QueryRowContext(ctx, "SELECT model FROM db_metadata").Scan(&model)
	if err == nil && model != grypeSchema {
		err = fmt.Errorf("the Grype database has schema %d, and this build reads %d", model, grypeSchema)
	}
	if err != nil {
		_ = db.Close()
		return grypeDB{}, err
	}
	return grypeDB{db}, nil
}

func (g grypeDB) close() {
	if g.db != nil {
		_ = g.db.Close()
	}
}

// grypeDatabase is the database as an adapter report declares it. Its build time
// is zero when the snapshot cannot give it.
//
// @spec SCAN-FIELD-002
func grypeDatabase(ctx context.Context, snapshot string) result.Database {
	out := result.Database{Name: "grype"}
	db, err := openDatabase(grypeDatabasePath(snapshot))
	if err != nil {
		return out
	}
	defer func() { _ = db.Close() }()
	var built string
	if db.QueryRowContext(ctx, "SELECT CAST(build_timestamp AS TEXT) FROM db_metadata").Scan(&built) != nil {
		return out
	}
	if at, err := time.Parse("2006-01-02 15:04:05.999999999-07:00", built); err == nil {
		out.BuiltAt = at.UTC()
	}
	return out
}

// releaseData is what the database holds about one release.
type releaseData struct {
	advisories bool
	eol        string // YYYY-MM-DD, the earliest the entries give; "" when none
}

// leadingNumber is the digits a version part begins with, without leading zeros.
func leadingNumber(part string) string {
	end := 0
	for end < len(part) && part[end] >= '0' && part[end] <= '9' {
		end++
	}
	if end == 0 {
		return ""
	}
	if trimmed := strings.TrimLeft(part[:end], "0"); trimmed != "" {
		return trimmed
	}
	return "0"
}

// release looks up a release in the base support channel. stated is false when
// the distribution is compared on a number and the release gives none.
//
// @spec SCAN-OSS-003, SCAN-OSS-004, SCAN-OSS-010, SCAN-OSS-011
func (g grypeDB) release(ctx context.Context, d distribution, release string) (data releaseData, stated bool, err error) {
	where, args := "", []any{d.database}
	parts := strings.Split(release, ".")
	switch {
	case d.compare == rolling:
		where = "o.label_version = 'rolling'"
	case d.database == "alpine" && strings.Contains(release, "_"):
		where = "o.label_version = 'edge'"
	case leadingNumber(parts[0]) == "":
		return releaseData{}, false, nil
	default:
		where, args = "o.major_version = ?", append(args, leadingNumber(parts[0]))
		if d.compare == byMajorMinor {
			minor := ""
			if len(parts) > 1 {
				minor = leadingNumber(parts[1])
			}
			where, args = where+" AND coalesce(o.minor_version, '') = ?", append(args, minor)
		}
	}
	var advisories int
	var eol sql.NullString
	err = g.db.QueryRowContext(ctx, `
		SELECT coalesce(max(EXISTS(SELECT 1 FROM affected_package_handles a WHERE a.operating_system_id = o.id)), 0),
		       min(nullif(substr(o.eol_date, 1, 10), ''))
		FROM operating_systems o
		WHERE o.name = ? COLLATE NOCASE AND coalesce(o.channel, '') = '' AND `+where, args...,
	).Scan(&advisories, &eol)
	return releaseData{advisories: advisories == 1, eol: eol.String}, true, err
}

// support says what the database knows about the image's operating system.
//
// @spec SCAN-OSS-005, SCAN-OSS-006, SCAN-OSS-007, SCAN-OSS-008, SCAN-OSS-009, SCAN-FIELD-006
// @spec RESULT-SUPP-001, RESULT-SUPP-002, RESULT-SUPP-003, RESULT-SUPP-004
// @spec RESULT-SUPP-007
func (g grypeDB) support(ctx context.Context, os result.CatalogerOS, startedAt time.Time) (result.AdapterOS, error) {
	out := result.AdapterOS{Family: os.Family, Release: os.Release, Support: result.SupportUnknown}
	if os.Family == "" {
		if !os.HasReleaseFile && !os.HasPackageDB {
			out.Support = result.SupportNotApplicable
		}
		return out, nil
	}
	d, listed := distributions[os.Family]
	if !listed {
		out.Support = result.SupportUnsupported
		return out, nil
	}
	data, stated, err := g.release(ctx, d, os.Release)
	if err != nil || !stated {
		return out, err
	}
	// A date is past once its day has begun. Dates in this form sort as text.
	switch {
	case data.eol != "" && data.eol <= startedAt.UTC().Format(time.DateOnly):
		out.Support, out.EOLDate = result.SupportEndOfLife, data.eol
	case !data.advisories:
		out.Support = result.SupportUnsupported
	case d.compare == rolling || data.eol != "":
		out.Support, out.EOLDate = result.SupportSupported, data.eol
	}
	return out, nil
}

// ecosystems translates purl types to the database's language ecosystems.
var ecosystems = map[string]string{
	"npm": "npm", "pypi": "python", "maven": "java-archive", "golang": "go-module", "composer": "php-composer",
	"nuget": "dotnet", "gem": "gem", "cargo": "rust-crate", "hex": "hex", "swift": "swift", "pub": "dart-pub",
}

// cpeProduct gives the vendor and product of a CPE, without its escapes.
func cpeProduct(cpe string) (vendor, product string, ok bool) {
	var parts []string
	var part strings.Builder
	for i := 0; i < len(cpe); i++ {
		switch {
		case cpe[i] == '\\' && i+1 < len(cpe):
			i++
			part.WriteByte(cpe[i])
		case cpe[i] == ':':
			parts = append(parts, part.String())
			part.Reset()
		default:
			part.WriteByte(cpe[i])
		}
	}
	parts = append(parts, part.String())
	if len(parts) < 5 || parts[0] != "cpe" || parts[1] != "2.3" {
		return "", "", false
	}
	return parts[3], parts[4], true
}

// exists runs an existence query, remembering each answer.
func (g grypeDB) exists(ctx context.Context, known map[string]bool, query string, args ...any) (bool, error) {
	key := fmt.Sprintf("%q %q", query, args)
	if found, ok := known[key]; ok {
		return found, nil
	}
	var found bool
	if err := g.db.QueryRowContext(ctx, "SELECT EXISTS("+query+")", args...).Scan(&found); err != nil {
		return false, err
	}
	known[key] = found
	return found, nil
}

// The joins are ordered, and the operating system index ruled out, so that a
// lookup starts from the few rows named and not from every entry.
const (
	ecosystemEntries = `SELECT 1 FROM packages p CROSS JOIN affected_package_handles a ON a.package_id = p.id
		WHERE p.ecosystem = ? COLLATE NOCASE AND +a.operating_system_id IS NULL`
	productEntries = `SELECT 1 FROM cpes c CROSS JOIN affected_cpe_handles a ON a.cpe_id = c.id
		WHERE c.vendor = ? COLLATE NOCASE AND c.product = ? COLLATE NOCASE`
)

// coverage lists every cataloged package and whether the database has data that
// could match it. unconfirmed names the Java artifacts of unconfirmed identity.
//
// @spec SCAN-COV-001, SCAN-COV-002, SCAN-COV-003, SCAN-COV-004, SCAN-COV-005, SCAN-COV-007
// @spec RESULT-ADAPT-004
func (g grypeDB) coverage(ctx context.Context, cat catalog, unconfirmed []string) ([]result.ExaminedPackage, error) {
	d, listed := distributions[cat.family]
	hasRelease := false
	if listed {
		data, stated, err := g.release(ctx, d, cat.release)
		if err != nil {
			return nil, err
		}
		hasRelease = stated && data.advisories
	}
	known := map[string]bool{}
	out := make([]result.ExaminedPackage, 0, len(cat.packages))
	for i, p := range cat.packages {
		id := cat.ids[i]
		covered, err := false, error(nil)
		switch {
		case p.Version == "" || p.Version == "UNKNOWN" || p.Version == "(devel)":
		case slices.Contains(osPackageTypes, p.Type):
			covered = hasRelease && p.Type == d.packageType
		case p.Type == "generic":
			for _, cpe := range cat.cpes[id] {
				vendor, product, ok := cpeProduct(cpe)
				if !ok {
					continue
				}
				if covered, err = g.exists(ctx, known, productEntries, vendor, product); err != nil || covered {
					break
				}
			}
		case cat.jenkins[id], p.Type == "maven" && slices.Contains(unconfirmed, id):
		case ecosystems[p.Type] != "":
			covered, err = g.exists(ctx, known, ecosystemEntries, ecosystems[p.Type])
		}
		if err != nil {
			return nil, err
		}
		out = append(out, result.ExaminedPackage{Package: p, Covered: covered})
	}
	return out, nil
}
