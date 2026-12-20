package proxy

import (
	"errors"
	"net"
	"strings"

	"github.com/Nemu-x/desync"
)

func isSniSpoofRule(rule Rule) bool {
	return strings.EqualFold(strings.TrimSpace(rule.SniPolicy), "spoof")
}

func (p *ProxyServer) wrapSpoofConn(conn net.Conn, rule Rule) (net.Conn, error) {
	if !isSniSpoofRule(rule) {
		return conn, nil
	}
	decoy := strings.TrimSpace(rule.SniFake)
	if decoy == "" {
		return nil, errors.New("sni_policy=spoof requires a non-empty sni_fake")
	}
	if !desync.SupportsFake() {
		return nil, desync.ErrFakeUnsupported
	}
	fake := &desync.FakeOptions{SNI: []string{decoy}}
	if ttl := p.spoofTTL(conn); ttl > 0 {
		fake.TTL = ttl
	} else {
		fake.AutoTTL = &desync.AutoTTL{}
		fake.TTL = 3
	}
	opts := desync.Options{Fake: fake}
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	p.tracef("[SNI] spoofing decoy SNI %q with TTL %d for upstream", decoy, fake.TTL)
	return desync.WrapConn(conn, opts), nil
}
