package auth_test

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"github.com/tgrecojr/whalewatch/internal/auth"
)

// callerWith verifies a token whose claim of allowed images is patterns.
func callerWith(t *testing.T, claim string, patterns any, change ...func(*auth.Config)) auth.Caller {
	t.Helper()
	k := edKey(t, "k1")
	r := newRig(t, []*key{k}, change...)
	r.ready()
	caller, err := r.verify(sign(t, k, r.claims(func(c jwt.MapClaims) {
		delete(c, "repositories")
		if patterns != nil {
			c[claim] = patterns
		}
	})))
	if err != nil {
		t.Fatal(err)
	}
	return caller
}

type use struct {
	registry, repository string
	want                 bool
}

func check(t *testing.T, c auth.Caller, uses []use) {
	t.Helper()
	for _, u := range uses {
		if got := c.MayUse(u.registry, u.repository); got != u.want {
			t.Errorf("MayUse(%q, %q) = %v, want %v", u.registry, u.repository, got, u.want)
		}
	}
}

// @spec API-AUTHZ-002
func TestAPatternWithoutAStarMatchesOneRegistryAndRepository(t *testing.T) {
	c := callerWith(t, "repositories", []any{"registry.test/team/app", "reg.test:5000/a/b"})
	check(t, c, []use{
		{"registry.test", "team/app", true},
		{"registry.test", "team/app/sub", false},
		{"registry.test", "team/application", false},
		{"registry.test", "team", false},
		{"registry.test", "other/app", false},
		{"other.test", "team/app", false},
		{"reg.test:5000", "a/b", true},
		{"reg.test", "a/b", false}, // the port is part of the host
		{"reg.test:5001", "a/b", false},
		{"REGISTRY.Test", "team/app", true},  // the host compares in lower case
		{"registry.test", "Team/app", false}, // the repository does not
	})
}

// @spec API-AUTHZ-003
func TestAPatternEndingInSlashStarMatchesEverythingUnderThePath(t *testing.T) {
	c := callerWith(t, "repositories", []any{"registry.test/team/*", "reg.test:5000/a/b/*"})
	check(t, c, []use{
		{"registry.test", "team/app", true},
		{"registry.test", "team/app/sub/deeper", true},
		{"registry.test", "team", false}, // not the path itself
		{"registry.test", "teams/app", false},
		{"registry.test", "teamwork", false},
		{"registry.test", "other/team/app", false},
		{"other.test", "team/app", false},
		{"reg.test:5000", "a/b/c/d", true},
		{"reg.test:5000", "a/b", false},
		{"reg.test", "a/b/c", false},
	})
}

// @spec API-AUTHZ-004
func TestPatternsOfAnyOtherFormMatchNothing(t *testing.T) {
	c := callerWith(t, "repositories", []any{
		"*", "registry.test", "registry.test/", "registry.test/*", "*/team/app", "*.test/team/app",
		"registry.test/te*m/app", "registry.test/team/*/app", "registry.test/team/app*", "registry.test/team/**",
		"registry.test/team/*/", "", " ", "/team/app", "/*", "https://registry.test/team/app",
	})
	for _, u := range [][2]string{
		{"registry.test", "team/app"}, {"registry.test", "team"}, {"registry.test", ""},
		{"registry.test", "anything/at/all"}, {"", "team/app"}, {"*", "team/app"}, {"", ""},
		{"registry.test", "team/x/app"}, {"registry.test", "team/app/"},
	} {
		if c.MayUse(u[0], u[1]) {
			t.Errorf("MayUse(%q, %q) = true, want false for patterns of no valid form", u[0], u[1])
		}
	}
}

// @spec API-AUTHZ-005
func TestAClaimThatIsMissingOrNotAListAllowsNothing(t *testing.T) {
	for name, claim := range map[string]any{
		"missing": nil, "a string": "registry.test/team/app", "an object": map[string]any{"registry.test/team/app": true},
		"a number": 7, "null": nil, "an empty list": []any{},
	} {
		c := callerWith(t, "repositories", claim)
		if c.MayUse("registry.test", "team/app") {
			t.Errorf("%s: the caller is allowed an image", name)
		}
		if c.ID != "ci-pipeline" {
			t.Errorf("%s: the caller is %q, want the token's subject", name, c.ID)
		}
	}
}

// @spec API-AUTHZ-005
func TestEntriesThatAreNotStringsAreIgnoredAndTheRestStillAllow(t *testing.T) {
	c := callerWith(t, "repositories", []any{42, nil, []any{"registry.test/team/app"}, map[string]any{}, true, "registry.test/team/app", 1.5})
	check(t, c, []use{{"registry.test", "team/app", true}, {"registry.test", "team/other", false}})
}

// @spec API-AUTHZ-001
func TestTheClaimThatListsAllowedImagesIsTheOneConfigured(t *testing.T) {
	t.Run("the default", func(t *testing.T) {
		c := callerWith(t, "repositories", []any{"registry.test/a/*"})
		check(t, c, []use{{"registry.test", "a/x", true}})
	})
	t.Run("another name", func(t *testing.T) {
		c := callerWith(t, "images", []any{"registry.test/a/*"}, func(cfg *auth.Config) { cfg.Claim = "images" })
		check(t, c, []use{{"registry.test", "a/x", true}})
	})
	t.Run("the default is not read when another is configured", func(t *testing.T) {
		c := callerWith(t, "repositories", []any{"registry.test/a/*"}, func(cfg *auth.Config) { cfg.Claim = "images" })
		check(t, c, []use{{"registry.test", "a/x", false}})
	})
}

// @spec API-AUTHZ-007
func TestWhatACallerMayUseDependsOnTheTokenAndNotOnWhoAskedForAScan(t *testing.T) {
	a := callerWith(t, "repositories", []any{"registry.test/team/*"})
	b := callerWith(t, "repositories", []any{"registry.test/team/*"})
	b.ID = "someone-else"
	for _, c := range []auth.Caller{a, b} {
		check(t, c, []use{{"registry.test", "team/app", true}})
	}
}
