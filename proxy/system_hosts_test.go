package proxy

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func writeHostsFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write hosts file: %v", err)
	}
}

func TestHostsTableParsesAndReloads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	writeHostsFile(t, path, "\ufeff# comment\n"+
		"127.0.0.1 localhost LOCALHOST.\n"+
		"0.0.0.0 blocked.example # ad\n"+
		"10.0.0.5 example.test alias.test\n"+
		"::1 v6.test\n"+
		"10.0.0.6 example.test\n"+
		"not-an-ip ignored.test\n"+
		"192.0.2.1\n")

	table := newHostsTable(path)

	assertAddrs := func(domain string, want ...string) {
		t.Helper()
		ips, ok := table.Lookup(domain)
		if !ok {
			t.Fatalf("Lookup(%q) = not found, want %v", domain, want)
		}
		got := make([]string, 0, len(ips))
		for _, ip := range ips {
			got = append(got, ip.String())
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("Lookup(%q) = %v, want %v", domain, got, want)
		}
	}

	assertAddrs("localhost", "127.0.0.1")
	assertAddrs("BLOCKED.EXAMPLE.", "0.0.0.0")
	assertAddrs("example.test", "10.0.0.5", "10.0.0.6")
	assertAddrs("alias.test", "10.0.0.5")
	assertAddrs("v6.test", "::1")
	if _, ok := table.Lookup("ignored.test"); ok {
		t.Fatal("line with an invalid address must be ignored")
	}
	if _, ok := table.Lookup("unknown.example"); ok {
		t.Fatal("unknown domain must not resolve from hosts")
	}

	writeHostsFile(t, path, "127.0.0.1 blocked.example\n")
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	assertAddrs("blocked.example", "127.0.0.1")
	if _, ok := table.Lookup("example.test"); ok {
		t.Fatal("removed hosts entry must disappear after reload")
	}

	if err := os.Remove(path); err != nil {
		t.Fatalf("remove hosts file: %v", err)
	}
	if _, ok := table.Lookup("blocked.example"); ok {
		t.Fatal("entries must be cleared when the hosts file is removed")
	}
}

func TestLookupSystemHostsRequiresSetting(t *testing.T) {
	dir := t.TempDir()
	hostsPath := filepath.Join(dir, "hosts")
	writeHostsFile(t, hostsPath, "0.0.0.0 blocked.example\n10.0.0.5 mapped.example\n")

	rm := newTestRuleManager(t)
	p := NewProxyServer("127.0.0.1:0", WithRuleManager(rm))
	p.hosts = newHostsTable(hostsPath)

	if _, ok := p.LookupSystemHosts("blocked.example"); ok {
		t.Fatal("hosts lookup must be disabled by default")
	}

	if err := rm.SetRespectSystemHosts(true); err != nil {
		t.Fatalf("SetRespectSystemHosts(true): %v", err)
	}
	ips, ok := p.LookupSystemHosts("blocked.example")
	if !ok || len(ips) != 1 || ips[0] != netip.MustParseAddr("0.0.0.0") {
		t.Fatalf("LookupSystemHosts(blocked.example) = %v, %v; want [0.0.0.0], true", ips, ok)
	}
	ips, ok = p.LookupSystemHosts("MAPPED.EXAMPLE.")
	if !ok || len(ips) != 1 || ips[0] != netip.MustParseAddr("10.0.0.5") {
		t.Fatalf("LookupSystemHosts(MAPPED.EXAMPLE.) = %v, %v; want [10.0.0.5], true", ips, ok)
	}
	if _, ok := p.LookupSystemHosts("unknown.example"); ok {
		t.Fatal("unknown domain must not be reported as a hosts match")
	}

	if err := rm.SetRespectSystemHosts(false); err != nil {
		t.Fatalf("SetRespectSystemHosts(false): %v", err)
	}
	if _, ok := p.LookupSystemHosts("blocked.example"); ok {
		t.Fatal("hosts lookup must be disabled after clearing the setting")
	}
}

func TestHostsOverrideResolutionAndBypassRoutes(t *testing.T) {
	dir := t.TempDir()
	hostsPath := filepath.Join(dir, "hosts")
	writeHostsFile(t, hostsPath, "0.0.0.0 blocked.example\n10.0.0.5 mapped.example\n::1 v6.example\n")

	rm := newTestRuleManager(t)
	if err := rm.SetRespectSystemHosts(true); err != nil {
		t.Fatalf("SetRespectSystemHosts(true): %v", err)
	}
	p := NewProxyServer("127.0.0.1:0", WithRuleManager(rm))
	p.hosts = newHostsTable(hostsPath)
	ctx := context.Background()

	cases := []struct {
		name    string
		host    string
		dnsMode string
		want    []string
	}{
		{name: "blocked default", host: "blocked.example", want: []string{"0.0.0.0:443"}},
		{name: "blocked system mode", host: "blocked.example", dnsMode: "system", want: []string{"0.0.0.0:443"}},
		{name: "mapped prefers v6", host: "mapped.example", dnsMode: "prefer_ipv6", want: []string{"10.0.0.5:443"}},
		{name: "v6 entry prefers v6", host: "v6.example", dnsMode: "prefer_ipv6", want: []string{"[::1]:443"}},
		{name: "v4 rule filters v6 entry", host: "v6.example", dnsMode: "ipv4_only", want: []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := p.resolveDomainCandidates(ctx, tc.host, "443", tc.dnsMode)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("resolveDomainCandidates(%q, %q) = %v, want %v", tc.host, tc.dnsMode, got, tc.want)
			}
		})
	}

	// Hosts-mapped domains bypass rule upstreams, IP pools and subscription nodes.
	rule := Rule{Mode: "mitm", Upstream: "203.0.113.200:8080"}
	if got := p.buildDialCandidates(ctx, "blocked.example", "blocked.example:443", rule, "mitm"); !reflect.DeepEqual(got, []string{"0.0.0.0:443"}) {
		t.Fatalf("buildDialCandidates = %v, want [0.0.0.0:443]", got)
	}

	cr := &connectResult{
		targetHost: "blocked.example",
		targetAddr: "blocked.example:443",
		rule:       Rule{Mode: "mitm", Upstream: "203.0.113.200:8080", IPPool: "cloudfront"},
	}
	if err := p.resolveDialCandidates(ctx, cr); err != nil {
		t.Fatalf("resolveDialCandidates: %v", err)
	}
	if !reflect.DeepEqual(cr.dialCandidates, []string{"0.0.0.0:443"}) {
		t.Fatalf("resolveDialCandidates = %v, want [0.0.0.0:443]", cr.dialCandidates)
	}

	cr = &connectResult{
		targetHost: "v6.example",
		targetAddr: "v6.example:443",
		rule:       Rule{Mode: "mitm", DNSMode: "ipv4_only"},
	}
	if err := p.resolveDialCandidates(ctx, cr); err == nil {
		t.Fatal("resolveDialCandidates must fail closed when dns_mode filters out every hosts address")
	}
}

func TestDialUpstreamUsesHostsMapping(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)

	hostsPath := filepath.Join(t.TempDir(), "hosts")
	writeHostsFile(t, hostsPath, "127.0.0.1 local.test\n")

	rm := newTestRuleManager(t)
	if err := rm.SetRespectSystemHosts(true); err != nil {
		t.Fatalf("SetRespectSystemHosts(true): %v", err)
	}
	p := NewProxyServer("127.0.0.1:0", WithRuleManager(rm))
	p.hosts = newHostsTable(hostsPath)

	cr := &connectResult{
		effectiveMode: "direct",
		targetHost:    "local.test",
		targetAddr:    net.JoinHostPort("local.test", port),
		rule:          Rule{Mode: "direct"},
	}
	if err := p.dialUpstream(context.Background(), cr); err != nil {
		t.Fatalf("dialUpstream: %v", err)
	}
	if cr.conn == nil {
		t.Fatal("dialUpstream returned without a connection")
	}
	cr.conn.Close()
	if cr.dialAddr != net.JoinHostPort("127.0.0.1", port) {
		t.Fatalf("dialAddr = %q, want %q", cr.dialAddr, net.JoinHostPort("127.0.0.1", port))
	}
}

func TestRespectSystemHostsSettingRoundTrips(t *testing.T) {
	if !IsKnownTopLevelKey("respect_system_hosts") {
		t.Fatal("respect_system_hosts must be a known top-level settings key")
	}
	dir := t.TempDir()
	rulesPath, settingsPath := seedConfigPair(t, dir,
		`{"site_groups":[],"upstreams":[]}`,
		`{"listen_port":"8080"}`)

	rm := NewRuleManager(settingsPath, rulesPath)
	if _, err := rm.LoadConfigWithMigration(); err != nil {
		t.Fatalf("load: %v", err)
	}
	if rm.GetRespectSystemHosts() {
		t.Fatal("respect_system_hosts must default to false")
	}
	if err := rm.SetRespectSystemHosts(true); err != nil {
		t.Fatalf("SetRespectSystemHosts(true): %v", err)
	}
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	if !strings.Contains(string(data), `"respect_system_hosts": true`) {
		t.Fatalf("settings file missing respect_system_hosts=true:\n%s", data)
	}

	rm2 := NewRuleManager(settingsPath, rulesPath)
	if _, err := rm2.LoadConfigWithMigration(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if !rm2.GetRespectSystemHosts() {
		t.Fatal("respect_system_hosts did not survive reload")
	}
	if err := rm2.SetRespectSystemHosts(false); err != nil {
		t.Fatalf("SetRespectSystemHosts(false): %v", err)
	}
	rm3 := NewRuleManager(settingsPath, rulesPath)
	if _, err := rm3.LoadConfigWithMigration(); err != nil {
		t.Fatalf("reload after clear: %v", err)
	}
	if rm3.GetRespectSystemHosts() {
		t.Fatal("respect_system_hosts must be false after clearing")
	}
}
