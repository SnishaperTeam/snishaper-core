package proxy

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// hostsTable caches the entries of an operating-system hosts file. Every
// Lookup checks the file metadata and reparses the file when it changed, so
// edits take effect without restarting the proxy.
type hostsTable struct {
	path string

	mu      sync.RWMutex
	loaded  bool
	exists  bool
	modTime time.Time
	size    int64
	entries map[string][]netip.Addr
}

func newHostsTable(path string) *hostsTable {
	return &hostsTable{path: path, entries: map[string][]netip.Addr{}}
}

// Lookup returns the addresses the hosts file maps to domain. The second
// return value is false when the file has no entry for the domain.
func (t *hostsTable) Lookup(domain string) ([]netip.Addr, bool) {
	if t == nil {
		return nil, false
	}
	name := normalizeHostsName(domain)
	if name == "" {
		return nil, false
	}
	t.refresh()

	t.mu.RLock()
	defer t.mu.RUnlock()
	ips, ok := t.entries[name]
	if !ok || len(ips) == 0 {
		return nil, false
	}
	return append([]netip.Addr(nil), ips...), true
}

// refresh reloads the hosts file when its metadata differs from the cached
// snapshot. Transient stat or read errors keep the previous snapshot.
func (t *hostsTable) refresh() {
	info, err := os.Stat(t.path)
	exists := err == nil
	if !exists && !os.IsNotExist(err) {
		return
	}

	var modTime time.Time
	var size int64
	if exists {
		modTime = info.ModTime()
		size = info.Size()
	}

	t.mu.RLock()
	unchanged := t.loaded && t.exists == exists &&
		(!exists || (t.modTime.Equal(modTime) && t.size == size))
	t.mu.RUnlock()
	if unchanged {
		return
	}

	var entries map[string][]netip.Addr
	if exists {
		data, readErr := os.ReadFile(t.path)
		if readErr != nil {
			return
		}
		entries = parseHostsFile(data)
	} else {
		entries = map[string][]netip.Addr{}
	}

	t.mu.Lock()
	t.entries = entries
	t.loaded = true
	t.exists = exists
	t.modTime = modTime
	t.size = size
	t.mu.Unlock()
}

// parseHostsFile parses hosts-file syntax: one mapping per line, the address
// first followed by whitespace-separated names, with '#' starting a comment.
func parseHostsFile(data []byte) map[string][]netip.Addr {
	entries := make(map[string][]netip.Addr)
	text := strings.TrimPrefix(string(data), "\ufeff")
	for _, line := range strings.Split(text, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		addr, err := netip.ParseAddr(fields[0])
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		for _, name := range fields[1:] {
			key := normalizeHostsName(name)
			if key == "" {
				continue
			}
			if !containsHostAddr(entries[key], addr) {
				entries[key] = append(entries[key], addr)
			}
		}
	}
	return entries
}

func normalizeHostsName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func containsHostAddr(addrs []netip.Addr, addr netip.Addr) bool {
	for _, existing := range addrs {
		if existing == addr {
			return true
		}
	}
	return false
}

// LookupSystemHosts returns the addresses the operating-system hosts file
// maps to domain when the respect_system_hosts setting is enabled. ok is false
// when the setting is off, no RuleManager is attached, or the domain has no
// hosts entry.
func (p *ProxyServer) LookupSystemHosts(domain string) ([]netip.Addr, bool) {
	p.mu.RLock()
	rm := p.rules
	table := p.hosts
	p.mu.RUnlock()
	if table == nil || rm == nil || !rm.GetRespectSystemHosts() {
		return nil, false
	}
	return table.Lookup(domain)
}

// hostsAdjustedRule disables NAT64 mapping for hosts-mapped domains so the
// addresses from the hosts file are dialled as written instead of being
// rewritten into the NAT64 prefix.
func (p *ProxyServer) hostsAdjustedRule(host string, rule Rule) Rule {
	if _, ok := p.LookupSystemHosts(host); !ok {
		return rule
	}
	rule.NAT64Enabled = false
	rule.NAT64ProfileID = ""
	return rule
}

// hostsDialCandidates returns hosts-file dial candidates for host, ordered
// and filtered by dnsMode. ok reports whether the hosts file has an entry for
// host; when it does, an empty slice means the entry has no address matching
// dnsMode and callers must not fall back to DNS.
func (p *ProxyServer) hostsDialCandidates(host, port, dnsMode string) ([]string, bool) {
	ips, ok := p.LookupSystemHosts(host)
	if !ok {
		return nil, false
	}
	raw := make([]string, 0, len(ips))
	for _, ip := range ips {
		raw = append(raw, ip.String())
	}
	ordered := orderIPsByDNSMode(raw, dnsMode)
	out := make([]string, 0, len(ordered))
	for _, ip := range ordered {
		out = append(out, net.JoinHostPort(ip, port))
	}
	return out, true
}
