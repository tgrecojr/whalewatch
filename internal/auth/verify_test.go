package auth_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/tgrecojr/whalewatch/internal/auth"
)

// @spec API-AUTH-001
func TestARequestWithoutExactlyOneBearerTokenIsRefused(t *testing.T) {
	k := edKey(t, "k1")
	r := newRig(t, []*key{k})
	r.ready()
	token := sign(t, k, r.claims())
	for name, header := range map[string][]string{
		"no header":          nil,
		"empty header":       {""},
		"another scheme":     {"Basic " + token},
		"no token":           {"Bearer"},
		"no token, a space":  {"Bearer "},
		"no scheme":          {token},
		"two headers":        {"Bearer " + token, "Bearer " + token},
		"two, one empty":     {"Bearer " + token, ""},
		"extra word":         {"Bearer " + token + " more"},
		"scheme run into it": {"Bearer" + token},
	} {
		if _, err := r.v.Verify(t.Context(), header); !errors.Is(err, auth.ErrNoToken) {
			t.Errorf("%s: got %v, want ErrNoToken", name, err)
		}
	}
	for _, scheme := range []string{"Bearer", "bearer", "BEARER", "bEaReR"} {
		if _, err := r.v.Verify(t.Context(), []string{scheme + " " + token}); err != nil {
			t.Errorf("scheme %q: got %v, want the token accepted", scheme, err)
		}
	}
}

// @spec API-AUTH-006
func TestATokenWithTheRightClaimsNamesItsSubjectAsTheCaller(t *testing.T) {
	k := edKey(t, "ed")
	r := newRig(t, []*key{k})
	r.ready()
	caller, err := r.verify(sign(t, k, r.claims()))
	if err != nil || caller.ID != "ci-pipeline" {
		t.Errorf("got caller %q and error %v, want ci-pipeline", caller.ID, err)
	}
}

// @spec API-AUTH-006
func TestATokenWhoseSubjectIsNotANonEmptyStringIsRefused(t *testing.T) {
	k := edKey(t, "k1")
	r := newRig(t, []*key{k})
	r.ready()
	for name, change := range map[string]func(jwt.MapClaims){
		"absent": func(c jwt.MapClaims) { delete(c, "sub") },
		"empty":  func(c jwt.MapClaims) { c["sub"] = "" },
		"number": func(c jwt.MapClaims) { c["sub"] = 42 },
		"list":   func(c jwt.MapClaims) { c["sub"] = []any{"ci"} },
		"null":   func(c jwt.MapClaims) { c["sub"] = nil },
	} {
		if _, err := r.verify(sign(t, k, r.claims(change))); !errors.Is(err, auth.ErrInvalid) {
			t.Errorf("sub %s: got %v, want ErrInvalid", name, err)
		}
	}
}

// @spec API-AUTH-003
func TestATokenThatDoesNotVerifyAgainstTheKeyItNamesIsRefused(t *testing.T) {
	good, other := edKey(t, "k1"), edKey(t, "k1")
	r := newRig(t, []*key{good})
	r.ready()
	valid := sign(t, good, r.claims())
	parts := strings.Split(valid, ".")
	altered := jwt.MapClaims{}
	_ = json.Unmarshal(mustDecode(t, parts[1]), &altered)
	altered["sub"] = "someone-else"
	payload, _ := json.Marshal(altered)

	for name, token := range map[string]string{
		"signed by another key under the same name": sign(t, other, r.claims()),
		"payload changed after signing":             parts[0] + "." + b64(payload) + "." + parts[2],
		"signature removed":                         parts[0] + "." + parts[1] + ".",
		"not a token":                               "not-a-token",
		"two parts":                                 parts[0] + "." + parts[1],
		"garbage parts":                             "a.b.c",
	} {
		if _, err := r.verify(token); !errors.Is(err, auth.ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
	}
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := jwt.NewParser().DecodeSegment(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// @spec API-AUTH-003
func TestOnlyEd25519SignaturesAreAcceptedWhateverTheKeySetHolds(t *testing.T) {
	ed, rsa, ec := edKey(t, "ed"), rsaKey(t, "rsa", 0), ecKey(t, "ec")
	// The gateway's key set holds keys of every type; only the Ed25519 one is usable.
	r := newRig(t, []*key{ed, rsa, ec})
	r.ready()
	if _, err := r.verify(sign(t, ed, r.claims())); err != nil {
		t.Fatalf("an Ed25519 token: %v", err)
	}

	// The classic confusion: the key set's public key used as a shared secret.
	hs := jwt.NewWithClaims(jwt.SigningMethodHS256, r.claims())
	hs.Header["kid"] = "ed"
	hmacToken, err := hs.SignedString([]byte(ed.jwk["x"].(string)))
	if err != nil {
		t.Fatal(err)
	}
	// A token whose header says none and which has no signature at all.
	none := jwt.NewWithClaims(jwt.SigningMethodNone, r.claims())
	none.Header["kid"] = "ed"
	noneToken, err := none.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	// An RSA or EC token under the Ed25519 key's name.
	rsaUnderEdName := *rsa
	rsaUnderEdName.kid = "ed"
	ecUnderEdName := *ec
	ecUnderEdName.kid = "ed"

	for name, token := range map[string]string{
		"a shared secret":                  hmacToken,
		"none":                             noneToken,
		"RSA under the Ed25519 key's name": sign(t, &rsaUnderEdName, r.claims()),
		"EC under the Ed25519 key's name":  sign(t, &ecUnderEdName, r.claims()),
		"a properly signed RSA token":      sign(t, rsa, r.claims()),
		"a properly signed EC token":       sign(t, ec, r.claims()),
	} {
		if _, err := r.verify(token); !errors.Is(err, auth.ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
	}
}

// @spec API-AUTH-003
func TestAKeyPublishedWithoutAnAlgorithmIsStillOnlyEd25519(t *testing.T) {
	ed := edKey(t, "ed").withoutAlg()
	r := newRig(t, []*key{ed})
	r.ready()
	if _, err := r.verify(sign(t, ed, r.claims())); err != nil {
		t.Errorf("an Ed25519 token under a key with no algorithm named: %v, want accepted", err)
	}
	// A key that names another algorithm is not used, even if it is an Ed25519 key.
	odd := edKey(t, "odd")
	odd.jwk["alg"] = "RS256"
	r.gw.set(func(g *gateway) { g.keys = []*key{ed, odd} })
	r.clk.advance(2 * time.Minute)
	if _, err := r.verify(sign(t, odd, r.claims())); !errors.Is(err, auth.ErrInvalid) {
		t.Errorf("an Ed25519 token under a key that names RS256: got %v, want ErrInvalid", err)
	}
}

// @spec API-AUTH-004
func TestATokenOfAnotherIssuerOrAudienceIsRefused(t *testing.T) {
	k := edKey(t, "k1")
	r := newRig(t, []*key{k})
	r.ready()
	for name, change := range map[string]func(jwt.MapClaims){
		"another issuer":       func(c jwt.MapClaims) { c["iss"] = "https://elsewhere.test" },
		"issuer with a tail":   func(c jwt.MapClaims) { c["iss"] = issuer + "/" },
		"issuer in capitals":   func(c jwt.MapClaims) { c["iss"] = strings.ToUpper(issuer) },
		"no issuer":            func(c jwt.MapClaims) { delete(c, "iss") },
		"another audience":     func(c jwt.MapClaims) { c["aud"] = "other" },
		"audience with a tail": func(c jwt.MapClaims) { c["aud"] = audience + "-2" },
		"no audience":          func(c jwt.MapClaims) { delete(c, "aud") },
		"empty audience list":  func(c jwt.MapClaims) { c["aud"] = []any{} },
		"list without it":      func(c jwt.MapClaims) { c["aud"] = []any{"a", "b"} },
	} {
		if _, err := r.verify(sign(t, k, r.claims(change))); !errors.Is(err, auth.ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
	}
	for name, aud := range map[string]any{
		"the audience":                audience,
		"a list holding the audience": []any{"other", audience},
	} {
		if _, err := r.verify(sign(t, k, r.claims(func(c jwt.MapClaims) { c["aud"] = aud }))); err != nil {
			t.Errorf("%s: got %v, want accepted", name, err)
		}
	}
}

// @spec API-AUTH-005
func TestATokenOutsideItsTimesIsRefusedAllowingSixtySecondsOfClockDifference(t *testing.T) {
	k := edKey(t, "k1")
	r := newRig(t, []*key{k})
	r.ready()
	now := r.clk.now()
	at := func(d time.Duration) int64 { return now.Add(d).Unix() }

	refused := map[string]struct {
		change func(jwt.MapClaims)
		want   error
	}{
		"no expiry":                 {func(c jwt.MapClaims) { delete(c, "exp") }, auth.ErrInvalid},
		"expired well before":       {func(c jwt.MapClaims) { c["exp"] = at(-time.Hour) }, auth.ErrExpired},
		"expired 90 seconds before": {func(c jwt.MapClaims) { c["exp"] = at(-90 * time.Second) }, auth.ErrExpired},
		"expiry is not a number":    {func(c jwt.MapClaims) { c["exp"] = "tomorrow" }, auth.ErrInvalid},
		"valid from 90 seconds on":  {func(c jwt.MapClaims) { c["nbf"] = at(90 * time.Second) }, auth.ErrInvalid},
		"valid from an hour on":     {func(c jwt.MapClaims) { c["nbf"] = at(time.Hour) }, auth.ErrInvalid},
	}
	for name, c := range refused {
		if _, err := r.verify(sign(t, k, r.claims(c.change))); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	accepted := map[string]func(jwt.MapClaims){
		"expired 30 seconds before": func(c jwt.MapClaims) { c["exp"] = at(-30 * time.Second) },
		"valid from 30 seconds on":  func(c jwt.MapClaims) { c["nbf"] = at(30 * time.Second) },
		"valid from an hour ago":    func(c jwt.MapClaims) { c["nbf"] = at(-time.Hour) },
		"no not-before time":        func(c jwt.MapClaims) { delete(c, "nbf") },
	}
	for name, change := range accepted {
		if _, err := r.verify(sign(t, k, r.claims(change))); err != nil {
			t.Errorf("%s: got %v, want accepted", name, err)
		}
	}
	// An expired token that also fails to verify is invalid, not merely expired.
	other := edKey(t, "k1")
	if _, err := r.verify(sign(t, other, r.claims(func(c jwt.MapClaims) { c["exp"] = at(-time.Hour) }))); !errors.Is(err, auth.ErrInvalid) {
		t.Errorf("an expired token with a bad signature: got %v, want ErrInvalid", err)
	}
}

// The reason a token is refused must not carry the token, which is a credential.
// @spec API-LOG-001
func TestARefusalDoesNotRepeatTheToken(t *testing.T) {
	k := edKey(t, "k1")
	r := newRig(t, []*key{k})
	r.ready()
	token := sign(t, k, r.claims(func(c jwt.MapClaims) { delete(c, "sub") }))
	_, err := r.verify(token)
	if err == nil || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), strings.Split(token, ".")[2]) {
		t.Errorf("error %v is nil or repeats the token", err)
	}
	if strings.Contains(r.out.String(), token) {
		t.Error("the log holds the token")
	}
}
