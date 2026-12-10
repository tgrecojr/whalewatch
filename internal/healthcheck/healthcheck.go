// Package healthcheck is the --check of the programs that listen: it asks the
// program's own listener whether the process is alive.
package healthcheck

import (
	"context"
	"net"
	"net/http"
	"time"
)

// limit is how long a check waits for an answer.
const limit = 3 * time.Second

// Address is where to ask, for a listen address: the loopback address at the same
// port, unless the address names a host, which is asked as it is. An empty address
// is def.
func Address(listen, def string) string {
	if listen == "" {
		listen = def
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// Check asks the address for /healthz and returns 0 when it answers 200 within the
// limit, and 1 otherwise. It writes nothing.
func Check(address string) int {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/healthz", http.NoBody)
	if err != nil {
		return 1
	}
	// The process itself is asked: not a proxy the environment names, and not
	// wherever an answer might redirect to.
	client := &http.Client{
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Do(req)
	if err != nil {
		return 1
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
