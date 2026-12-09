package api_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/api"
)

// @spec API-REF-001, API-REF-002
func TestAReferenceThatIsNotAFullValidImageReferenceIsRefused(t *testing.T) {
	r := newRig(t)
	long := "registry.test/team/" + strings.Repeat("a", 1100) + ":1"
	for name, ref := range map[string]string{
		"empty":                       "",
		"spaces":                      "registry.test/team/app:1 ",
		"a space inside":              "registry.test/team/a pp:1",
		"a control character":         "registry.test/team/app:1\n",
		"no registry":                 "ubuntu:latest",
		"no registry, a path":         "team/app:1",
		"no tag or digest":            "registry.test/team/app",
		"no repository":               "registry.test:1",
		"only a registry":             "registry.test/",
		"too long":                    long,
		"user information":            "user@registry.test/team/app:1",
		"user and password":           "user:pw@registry.test/team/app:1",
		"a scheme":                    "https://registry.test/team/app:1",
		"a trailing dot":              "registry.test./team/app:1",
		"an address in brackets":      "[::1]:5000/team/app:1",
		"upper case in the repo":      "registry.test/Team/app:1",
		"an empty segment":            "registry.test/team//app:1",
		"a dot-dot segment":           "registry.test/team/../app:1",
		"a dot segment":               "registry.test/team/./app:1",
		"a leading slash":             "/registry.test/team/app:1",
		"a trailing slash":            "registry.test/team/app/:1",
		"a segment starting with -":   "registry.test/-team/app:1",
		"a bad tag":                   "registry.test/team/app:-1",
		"an empty tag":                "registry.test/team/app:",
		"a tag too long":              "registry.test/team/app:" + strings.Repeat("a", 129),
		"a short digest":              "registry.test/team/app@sha256:abc",
		"a digest in capitals":        "registry.test/team/app@sha256:" + strings.Repeat("A", 64),
		"an unknown digest algorithm": "registry.test/team/app@md5:" + strings.Repeat("a", 32),
		"a bad port":                  "registry.test:port/team/app:1",
		"a port too large":            "registry.test:123456/team/app:1",
		"an empty port":               "registry.test:/team/app:1",
		"a query":                     "registry.test/team/app:1?x=1",
		"a fragment":                  "registry.test/team/app:1#x",
	} {
		got := r.submit(ref)
		if got.Status != 400 || got.err().Code != "INVALID_REFERENCE" {
			t.Errorf("%s: answered %d %s, want 400 INVALID_REFERENCE", name, got.Status, got.Body)
		}
	}
	if n := len(r.jobs.submissions()); n != 0 || len(r.reg.called()) != 0 {
		t.Errorf("%d submissions and %d registry calls for invalid references, want none", n, len(r.reg.called()))
	}
}

// @spec API-REF-001, API-REF-003
func TestAReferenceIsTakenApartAndItsHostMadeLowerCase(t *testing.T) {
	d := "sha256:" + strings.Repeat("c", 64)
	for _, c := range []struct {
		name, ref string
		want      api.Reference
	}{
		{"tag", "registry.test/team/app:1.0", api.Reference{Registry: "registry.test", Repository: "team/app", Tag: "1.0"}},
		{"digest", "registry.test/team/app@" + d, api.Reference{Registry: "registry.test", Repository: "team/app", Digest: d}},
		{"tag and digest", "registry.test/team/app:1.0@" + d, api.Reference{Registry: "registry.test", Repository: "team/app", Tag: "1.0", Digest: d}},
		{"upper-case host", "Registry.TEST/team/app:1", api.Reference{Registry: "registry.test", Repository: "team/app", Tag: "1"}},
		{"a port, kept", "reg.test:5000/a/b:1", api.Reference{Registry: "reg.test:5000", Repository: "a/b", Tag: "1"}},
		{"deep repository", "registry.test/team/a/b/c.d_e-f:1", api.Reference{Registry: "registry.test", Repository: "team/a/b/c.d_e-f", Tag: "1"}},
		{"upper-case tag", "registry.test/team/app:V1.0-RC", api.Reference{Registry: "registry.test", Repository: "team/app", Tag: "V1.0-RC"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			if got := r.submit(c.ref); got.Status != 202 {
				t.Fatalf("answered %d %s, want 202", got.Status, got.Body)
			}
			calls := r.reg.called()
			if len(calls) != 1 || calls[0].Ref != c.want {
				t.Fatalf("registry asked for %+v, want %+v", calls, c.want)
			}
			sub := r.jobs.submissions()
			if len(sub) != 1 || sub[0].Target.Registry != c.want.Registry || sub[0].Target.Repository != c.want.Repository {
				t.Fatalf("job made for %+v, want registry %s and repository %s", sub, c.want.Registry, c.want.Repository)
			}
			wantRef := c.want.Registry + "/" + c.want.Repository
			if c.want.Tag != "" {
				wantRef += ":" + c.want.Tag
			}
			if c.want.Digest != "" {
				wantRef += "@" + c.want.Digest
			}
			if sub[0].Target.Reference != wantRef {
				t.Errorf("requested reference is %q, want %q", sub[0].Target.Reference, wantRef)
			}
		})
	}
}

// @spec API-REF-003
func TestTheSameImageAskedForWithAndWithoutADigestIsTwoJobs(t *testing.T) {
	r := newRig(t)
	a := r.submit("registry.test/team/app:1")
	b := r.submit("registry.test/team/app:1@" + digest)
	c := r.submit("REGISTRY.test/team/app:1")
	if a.scanID(t) == b.scanID(t) {
		t.Error("a reference with a digest and one without joined one job")
	}
	if a.scanID(t) != c.scanID(t) {
		t.Error("the same reference with its host in capitals made another job")
	}
}

// @spec API-REF-004, API-REF-005, API-REF-006
func TestThePlatformIsChosenOrRefusedFromWhatTheImageHas(t *testing.T) {
	r := newRig(t)
	available := []string{"linux/amd64", "linux/arm64/v8"}
	r.reg.resolve = func(_ context.Context, _ api.Reference, platform string) (api.Resolved, error) {
		switch platform {
		case "":
			return api.Resolved{}, &api.PlatformError{Required: true, Available: available}
		case "linux/amd64", "linux/arm64/v8":
			return api.Resolved{Digest: digest, Platform: platform}, nil
		}
		return api.Resolved{}, &api.PlatformError{Available: available}
	}
	got := r.submit("registry.test/team/app:1")
	got.wantError(t, 422, "PLATFORM_REQUIRED")
	if e := got.err(); len(e.Available) != 2 || e.Available[0] != "linux/amd64" || e.Available[1] != "linux/arm64/v8" {
		t.Errorf("available is %v, want the image's platforms", e.Available)
	}
	got = r.submit("registry.test/team/app:1", "linux/s390x")
	got.wantError(t, 422, "PLATFORM_UNAVAILABLE")
	if e := got.err(); len(e.Available) != 2 {
		t.Errorf("available is %v, want the image's platforms", e.Available)
	}
	if got := r.submit("registry.test/team/app:1", "linux/arm64/v8"); got.Status != 202 {
		t.Errorf("a platform the image has: answered %d %s", got.Status, got.Body)
	}
	if n := len(r.jobs.submissions()); n != 1 || r.jobs.submissions()[0].Target.Platform != "linux/arm64/v8" {
		t.Errorf("%d jobs made, want one, for the platform asked for", n)
	}

	// An image with one platform needs none named, and the job is for that one.
	r2 := newRig(t)
	if got := r2.submit("registry.test/team/app:1"); got.Status != 202 {
		t.Fatalf("answered %d %s", got.Status, got.Body)
	}
	if sub := r2.jobs.submissions(); len(sub) != 1 || sub[0].Target.Platform != "linux/amd64" {
		t.Errorf("job made for %+v, want the image's one platform", sub)
	}
}

// @spec API-REF-007, API-REF-008, API-SUB-002
func TestAnImageTheRegistryDoesNotHaveOrCannotAnswerForMakesNoJob(t *testing.T) {
	cases := map[string]struct {
		resolve func(context.Context, api.Reference, string) (api.Resolved, error)
		status  int
		code    string
	}{
		"the registry has no such image": {func(context.Context, api.Reference, string) (api.Resolved, error) {
			return api.Resolved{}, api.ErrImageNotFound
		}, 404, "NOT_FOUND"},
		"the registry cannot be reached": {func(context.Context, api.Reference, string) (api.Resolved, error) {
			return api.Resolved{}, errors.New("dial tcp: connection refused")
		}, 502, "REGISTRY_UNAVAILABLE"},
		"the registry refuses the service's credentials": {func(context.Context, api.Reference, string) (api.Resolved, error) {
			return api.Resolved{}, errors.New("401 unauthorized: token SECRET-VALUE rejected")
		}, 502, "REGISTRY_UNAVAILABLE"},
		"the registry does not answer in time": {func(ctx context.Context, _ api.Reference, _ string) (api.Resolved, error) {
			<-ctx.Done()
			return api.Resolved{}, ctx.Err()
		}, 502, "REGISTRY_UNAVAILABLE"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(cfg *api.Config) { cfg.ResolveLimit = 200 * time.Millisecond })
			r.reg.resolve = c.resolve
			start := time.Now()
			got := r.submit("registry.test/team/app:1")
			got.wantError(t, c.status, c.code)
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("answered after %v, want the resolve limit to end it", d)
			}
			if strings.Contains(string(got.Body), "SECRET-VALUE") || strings.Contains(string(got.Body), "connection refused") {
				t.Errorf("the answer %s repeats what the registry said", got.Body)
			}
			if n := len(r.jobs.submissions()); n != 0 {
				t.Errorf("%d jobs made, want none", n)
			}
		})
	}
}

// @spec API-REF-009
func TestAReferenceThatNamesADigestIsResolvedAsATagIs(t *testing.T) {
	r := newRig(t)
	r.reg.resolve = func(_ context.Context, ref api.Reference, _ string) (api.Resolved, error) {
		return api.Resolved{Digest: ref.Digest, Platform: "linux/arm64"}, nil
	}
	if got := r.submit("registry.test/team/app@" + digestB); got.Status != 202 {
		t.Fatalf("answered %d %s", got.Status, got.Body)
	}
	if calls := r.reg.called(); len(calls) != 1 || calls[0].Ref.Digest != digestB {
		t.Errorf("registry calls %+v, want one for the digest", calls)
	}
	if sub := r.jobs.submissions(); len(sub) != 1 || sub[0].Target.Digest != digestB || sub[0].Target.Platform != "linux/arm64" {
		t.Errorf("job made for %+v, want the digest and the platform the registry gave", sub)
	}
}

// A panic in the resolver goroutine is answered as a failure, and the request
// does not hang until its limit.
//
// @spec OBS-SAFE-010
func TestAResolverThatPanicsIsAnsweredAsAFailure(t *testing.T) {
	r := newRig(t)
	r.reg.resolve = func(context.Context, api.Reference, string) (api.Resolved, error) { panic("boom") }
	start := time.Now()
	got := r.submit("registry.test/team/app:1")
	if got.Status < 500 {
		t.Fatalf("answered %d %s", got.Status, got.Body)
	}
	if time.Since(start) > 5*time.Second {
		t.Error("the request waited for its limit")
	}
}
