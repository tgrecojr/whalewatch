package registry

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"
)

var (
	// refusedIPv4 are the IPv4 ranges inside an operator's network that the
	// standard library's tests of an address do not cover: the range a provider
	// shares with its customers, and the one reserved for protocol use.
	refusedIPv4 = []*net.IPNet{cidr("100.64.0.0/10"), cidr("192.0.0.0/24")}
	// nat64 addresses carry an IPv4 address in their last four bytes.
	nat64 = cidr("64:ff9b::/96")
)

func cidr(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// AddressAllowed says whether a host that only a registry named may be
// connected to at ip: not at a loopback, private, shared, link-local,
// protocol-reserved, multicast, or unspecified address, which includes the cloud
// metadata addresses, nor at an IPv6 address that carries one of those.
//
// @spec REG-SEC-003
func AddressAllowed(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	} else if nat64.Contains(ip) {
		ip = ip.To16()[12:16]
	}
	if len(ip) == net.IPv4len {
		for _, n := range refusedIPv4 {
			if n.Contains(ip) {
				return false
			}
		}
	}
	return !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() &&
		!ip.IsInterfaceLocalMulticast() && !ip.IsMulticast() && !ip.IsUnspecified()
}

var errAddressRefused = errors.New("connection to an address inside the network refused")

// NewTransport is the transport for real registries. A host the configuration
// names, a registry or one of its token hosts, is connected to at whatever
// address it has. Any other host is one a registry named, and is connected to
// only at an address that AddressAllowed accepts, judged on the address
// connected to. No proxy is used. A nil configuration names no host.
//
// @spec REG-SEC-003, REG-SEC-008, REG-CFG-010
func NewTransport(c *Config) *http.Transport {
	configured := map[string]bool{}
	if c != nil {
		for _, e := range c.entries {
			configured[withPort(e.host)] = true
			for h := range e.tokenHosts {
				configured[withPort(h)] = true
			}
		}
	}
	direct := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	guarded := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil || !AddressAllowed(net.ParseIP(host)) {
				return errAddressRefused
			}
			return nil
		},
	}
	return &http.Transport{
		Proxy: nil, // REG-CFG-010: the address rule is judged on the address connected to
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if configured[strings.ToLower(addr)] {
				return direct.DialContext(ctx, network, addr)
			}
			return guarded.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:     true,
		DisableCompression:    true, // a blob is hashed as the registry stores it
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}
}

// withPort is a host as a connection names it: with the HTTPS port when it
// states none.
func withPort(host string) string {
	if _, _, err := net.SplitHostPort(host); err != nil {
		return host + ":443"
	}
	return host
}

// stallBody is a response body that is cut off when no byte of it arrives for
// a time: stop cancels the request, which ends a read that is waiting.
//
// @spec REG-PULL-022
type stallBody struct {
	io.ReadCloser
	timer *time.Timer
	limit time.Duration
	stop  context.CancelFunc
}

func newStallBody(body io.ReadCloser, limit time.Duration, stop context.CancelFunc) *stallBody {
	b := &stallBody{ReadCloser: body, limit: limit, stop: stop}
	b.timer = time.AfterFunc(limit, stop)
	b.timer.Stop()
	return b
}

func (b *stallBody) Read(p []byte) (int, error) {
	b.timer.Reset(b.limit)
	n, err := b.ReadCloser.Read(p)
	b.timer.Stop()
	return n, err
}

func (b *stallBody) Close() error {
	b.timer.Stop()
	err := b.ReadCloser.Close()
	b.stop()
	return err
}
