package updater

import (
	"crypto/ed25519"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
)

// Settings are the updater's settings.
type Settings struct {
	Store                 string
	SigningKeyFile        string
	SigningKeyID          string
	GrypeDBURL            string
	TrivyDBRepository     string
	TrivyJavaDBRepository string
	// The login to a Trivy mirror, from the files that hold it; both empty when
	// none is set. They are secret and are never logged.
	TrivyUsername, TrivyPassword string
	MaxAge                       time.Duration
	// Trusted are the public keys of the public keys file, when one is set: the
	// keys, besides its own, whose snapshots the updater builds on.
	Trusted snapshot.PublicKeys
	// The SHA-256 of each tool's binary, in lower-case hexadecimal.
	GrypeSHA256, TrivySHA256 string
}

// Names of settings that more than one place refuses.
const (
	PublicKeysFileVariable = "WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE"
	GrypeSHA256Variable    = "WHALEWATCH_GRYPE_SHA256"
	TrivySHA256Variable    = "WHALEWATCH_TRIVY_SHA256"
)

var toolDigest = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// ParseSettings reads the updater's settings from the environment, and the key
// files it names.
//
// @spec DIST-CFG-001, DIST-CFG-002, DIST-CFG-003, DIST-UPD-021, DIST-UPD-022, DIST-UPD-030, DIST-UPD-034
func ParseSettings(getenv func(string) string) (Settings, ed25519.PrivateKey, error) {
	env := &snapshot.Env{Get: getenv}
	s := Settings{
		Store:                 env.Required("WHALEWATCH_SNAPSHOT_STORE"),
		SigningKeyFile:        env.Required("WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE"),
		SigningKeyID:          env.Required("WHALEWATCH_SNAPSHOT_SIGNING_KEY_ID"),
		GrypeDBURL:            getenv("WHALEWATCH_GRYPE_DB_URL"),
		TrivyDBRepository:     getenv("WHALEWATCH_TRIVY_DB_REPOSITORY"),
		TrivyJavaDBRepository: getenv("WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY"),
		MaxAge:                env.Duration("WHALEWATCH_DATABASE_MAX_AGE", 48*time.Hour),
		GrypeSHA256:           strings.ToLower(env.Required(GrypeSHA256Variable)),
		TrivySHA256:           strings.ToLower(env.Required(TrivySHA256Variable)),
	}
	if s.GrypeSHA256 != "" && !toolDigest.MatchString(s.GrypeSHA256) {
		env.Fail(GrypeSHA256Variable)
	}
	if s.TrivySHA256 != "" && !toolDigest.MatchString(s.TrivySHA256) {
		env.Fail(TrivySHA256Variable)
	}
	if s.GrypeDBURL != "" && !isHTTPSURL(s.GrypeDBURL) {
		env.Fail("WHALEWATCH_GRYPE_DB_URL")
	}
	if s.TrivyDBRepository != "" && !isRepository(s.TrivyDBRepository) {
		env.Fail("WHALEWATCH_TRIVY_DB_REPOSITORY")
	}
	if s.TrivyJavaDBRepository != "" && !isRepository(s.TrivyJavaDBRepository) {
		env.Fail("WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY")
	}
	s.TrivyUsername, s.TrivyPassword = readMirrorLogin(env, s)
	var key ed25519.PrivateKey
	if s.SigningKeyFile != "" {
		data, err := os.ReadFile(s.SigningKeyFile)
		if err == nil {
			key, err = snapshot.ParsePrivateKey(data)
		}
		if err != nil {
			env.Fail("WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE")
		}
	}
	s.Trusted = readTrusted(env, s.SigningKeyID, key)
	if err := env.Err(); err != nil {
		return Settings{}, nil, err
	}
	return s, key, nil
}

// readTrusted reads the public keys file, when one is set. A list that gives the
// updater's own key ID another key than the one it signs with is refused: the
// nodes, which read the same list, would reject everything the updater signs.
func readTrusted(env *snapshot.Env, keyID string, key ed25519.PrivateKey) snapshot.PublicKeys {
	file := env.Get(PublicKeysFileVariable)
	if file == "" {
		return nil
	}
	data, err := os.ReadFile(file)
	if err != nil {
		env.Fail(PublicKeysFileVariable)
		return nil
	}
	keys, err := snapshot.ParsePublicKeys(data)
	if err != nil {
		env.Fail(PublicKeysFileVariable)
		return nil
	}
	if listed, ok := keys[keyID]; ok && key != nil && !listed.Equal(key.Public()) {
		env.Fail(PublicKeysFileVariable)
		return nil
	}
	return keys
}

// isHTTPSURL says whether a setting is an https URL of a host, with no credentials.
func isHTTPSURL(value string) bool {
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

// repositoryName is an OCI repository as a tool takes it: a registry, a path, and
// a tag or a digest, with no scheme, space, or query, and not beginning with a dash.
var repositoryName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/@-]*$`)

func isRepository(value string) bool {
	return repositoryName.MatchString(value) && !strings.Contains(value, "://")
}

const (
	usernameFile = "WHALEWATCH_TRIVY_REGISTRY_USERNAME_FILE"
	passwordFile = "WHALEWATCH_TRIVY_REGISTRY_PASSWORD_FILE"
)

// readMirrorLogin reads the login to a Trivy mirror from its two files, and names
// every setting that stops it being used. A login is used only as a pair, and only
// with both repositories named, so that Trivy never offers it to a host the
// operator did not name.
func readMirrorLogin(env *snapshot.Env, s Settings) (username, password string) {
	userSet, passSet := env.Get(usernameFile) != "", env.Get(passwordFile) != ""
	if !userSet && !passSet {
		return "", ""
	}
	switch {
	case !userSet:
		env.Fail(usernameFile)
	case !passSet:
		env.Fail(passwordFile)
	}
	if s.TrivyDBRepository == "" {
		env.Fail("WHALEWATCH_TRIVY_DB_REPOSITORY")
	}
	if s.TrivyJavaDBRepository == "" {
		env.Fail("WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY")
	}
	read := func(name string) string {
		data, err := os.ReadFile(env.Get(name))
		if err != nil {
			env.Fail(name)
			return ""
		}
		v := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
		if v == "" || strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f || r == ',' || unicode.IsSpace(r) }) {
			env.Fail(name)
			return ""
		}
		return v
	}
	if userSet {
		username = read(usernameFile)
	}
	if passSet {
		password = read(passwordFile)
	}
	return username, password
}
