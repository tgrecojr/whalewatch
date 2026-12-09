package registry

// HeldTokens is how many bearer tokens are held for a registry.
func (c *Client) HeldTokens(host string) int {
	e := c.cfg.entries[host]
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.bearer)
}
