package registry

import (
	"context"
	"errors"
	"net"
	"net/http"
	"syscall"
	"time"
)

// AddressAllowed says whether a connection to ip is allowed: not to a loopback,
// private, link-local, multicast, or unspecified address, which includes the
// cloud metadata addresses.
//
// @spec REG-SEC-003
func AddressAllowed(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() &&
		!ip.IsInterfaceLocalMulticast() && !ip.IsMulticast() && !ip.IsUnspecified()
}

var errAddressRefused = errors.New("connection to a non-public address refused")

// NewTransport is the transport for real registries. It connects only to
// addresses that AddressAllowed accepts, judged on the address connected to, and
// uses no proxy.
//
// @spec REG-SEC-003, REG-CFG-010
func NewTransport() *http.Transport {
	dialer := &net.Dialer{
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
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}
}
