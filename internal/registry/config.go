package registry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Kinds of registry.
const (
	kindBasic     = "basic"
	kindECR       = "ecr"
	kindAnonymous = "anonymous"
)

var (
	hostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)
	ecrHost  = regexp.MustCompile(`^[0-9]{12}\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com(\.cn)?$`)
)

// entry is one configured registry.
type entry struct {
	host       string
	kind       string
	region     string
	tokenHosts map[string]bool
	user, pass *secretFile

	// mu guards what follows. It is never held across a request: a caller that
	// finds a token being fetched waits on the channel that marks the fetch.
	mu       sync.Mutex
	ecr      string
	ecrExp   time.Time
	ecrGot   time.Time                // when the ECR token was obtained
	ecrWait  chan struct{}            // closed when the refresh under way ends
	bearer   map[string]bearerToken   // by scope
	fetching map[string]chan struct{} // by scope; closed when that fetch ends
}

type bearerToken struct {
	value   string
	expires time.Time
}

// Config is the registry configuration file: the registries that may be reached.
type Config struct {
	entries map[string]*entry
}

type fileConfig struct {
	Registries []struct {
		Host         string   `json:"host"`
		Kind         string   `json:"kind"`
		UsernameFile string   `json:"username_file"`
		PasswordFile string   `json:"password_file"`
		Region       string   `json:"region"`
		TokenHosts   []string `json:"token_hosts"`
	} `json:"registries"`
}

// LoadConfig reads and checks the configuration file at path. What it reports
// names the entry that is wrong and never repeats a credential.
//
// @spec REG-CFG-001, REG-CFG-002, REG-CFG-007
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("the registry configuration cannot be read: %w", errors.Unwrap(err))
	}
	var f fileConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		// The decoder's own message can repeat what the file holds.
		if strings.Contains(err.Error(), "unknown field") {
			return nil, errors.New("the registry configuration has a field that it does not define")
		}
		return nil, errors.New("the registry configuration is not valid JSON")
	}
	if dec.More() {
		return nil, errors.New("the registry configuration is not valid JSON")
	}
	if len(f.Registries) == 0 {
		return nil, errors.New("the registry configuration lists no registry")
	}
	c := &Config{entries: map[string]*entry{}}
	for i, r := range f.Registries {
		name := r.Host
		if name == "" {
			return nil, fmt.Errorf("registry entry %d has no host", i+1)
		}
		if r.Host != strings.ToLower(r.Host) || !hostName.MatchString(r.Host) {
			return nil, fmt.Errorf("registry %q is not a host name in lower case", name)
		}
		if _, dup := c.entries[r.Host]; dup {
			return nil, fmt.Errorf("registry %q is listed twice", name)
		}
		e := &entry{host: r.Host, kind: r.Kind, region: r.Region, tokenHosts: map[string]bool{}, bearer: map[string]bearerToken{}, fetching: map[string]chan struct{}{}}
		for _, h := range r.TokenHosts {
			if h != strings.ToLower(h) || !hostName.MatchString(h) {
				return nil, fmt.Errorf("registry %q has a token host that is not a host name", name)
			}
			e.tokenHosts[h] = true
		}
		switch r.Kind {
		case kindBasic:
			if r.UsernameFile == "" || r.PasswordFile == "" {
				return nil, fmt.Errorf("registry %q needs a username_file and a password_file", name)
			}
			e.user, e.pass = &secretFile{path: r.UsernameFile}, &secretFile{path: r.PasswordFile}
		case kindECR:
			if m := ecrHost.FindStringSubmatch(r.Host); m != nil {
				e.region = m[1]
			}
			if e.region == "" {
				return nil, fmt.Errorf("registry %q is not an ECR host name and names no region", name)
			}
		case kindAnonymous:
		default:
			return nil, fmt.Errorf("registry %q has an unknown kind", name)
		}
		c.entries[r.Host] = e
	}
	return c, nil
}

// Hosts are the configured registries, sorted, as references name them.
func (c *Config) Hosts() []string {
	hosts := make([]string, 0, len(c.entries))
	for h := range c.entries {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	return hosts
}

// secretFile is a credential read from a file, read again when the file changes.
type secretFile struct {
	path string
	mu   sync.Mutex
	mod  time.Time
	size int64
	val  string
	ok   bool
}

func (s *secretFile) read() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	info, err := os.Stat(s.path)
	if err != nil {
		s.ok = false
		return "", errors.New("a credential file cannot be read")
	}
	if s.ok && info.ModTime().Equal(s.mod) && info.Size() == s.size {
		return s.val, nil
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		s.ok = false
		return "", errors.New("a credential file cannot be read")
	}
	s.val, s.mod, s.size, s.ok = strings.TrimSpace(string(b)), info.ModTime(), info.Size(), true
	return s.val, nil
}
