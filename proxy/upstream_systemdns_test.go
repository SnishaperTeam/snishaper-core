package proxy

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"

	"github.com/SnishaperTeam/snishaper-core/dohresolver"
	"github.com/SnishaperTeam/snishaper-core/netiface"
	utls "github.com/refraction-networking/utls"
)

// recordingDoHProxy counts DoH node dials so the test can tell whether a domain
// was resolved through DoH or through the system resolver.
type recordingDoHProxy struct {
	dials atomic.Int32
}

func (r *recordingDoHProxy) DialWithRule(ctx context.Context, network, addr string, rule dohresolver.Rule) (net.Conn, error) {
	r.dials.Add(1)
	return nil, errors.New("DoH dial blocked in test")
}

func (r *recordingDoHProxy) GetUConn(conn net.Conn, sni, verifyName string, rule dohresolver.Rule, allowUnknownAuthority bool, alpn string, ech []byte) *utls.UConn {
	return nil
}

func (r *recordingDoHProxy) ResolveRuleECHConfig(host string, rule dohresolver.Rule) []byte {
	return nil
}

func (r *recordingDoHProxy) UpdateECHProfileConfig(profileID string, configBytes []byte) {}

func (r *recordingDoHProxy) GetPhysicalBinding(targetAddr string) (netiface.Binding, bool) {
	return netiface.Binding{}, false
}

// TestBuildDialCandidatesUpstreamUsesSystemDNS verifies that an Upstreams domain
// is resolved by the system-DNS helper instead of DoH. localhost must resolve to
// an IP, and the DoH node must never be dialed for the upstream (issue #256
// follow-up). Target-domain DoH resolution is intentionally left untouched.
func TestBuildDialCandidatesUpstreamUsesSystemDNS(t *testing.T) {
	p := newTestProxyServer(t)
	rec := &recordingDoHProxy{}
	p.dohResolver = dohresolver.NewFailoverResolver(rec, func() []dohresolver.DNSNode {
		return []dohresolver.DNSNode{{Name: "test", URL: "https://127.0.0.1:1/dns-query", Enabled: true}}
	})

	rule := Rule{Upstreams: []string{"localhost:443"}, Mode: "mitm", Enabled: true}
	got := p.buildDialCandidates(context.Background(), "example.com", "example.com:443", rule, "mitm")

	if got := rec.dials.Load(); got != 0 {
		t.Fatalf("upstream domain resolved via DoH (%d node dials); want system DNS", got)
	}
	resolved := false
	for _, addr := range got {
		host, _, err := net.SplitHostPort(addr)
		if err == nil && net.ParseIP(host) != nil {
			resolved = true
			break
		}
	}
	if !resolved {
		t.Fatalf("upstream domain was not resolved to an IP via system DNS: %v", got)
	}
}
