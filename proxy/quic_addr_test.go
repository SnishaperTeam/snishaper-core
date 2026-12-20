package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func localQUICServer(t *testing.T) (string, func()) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "h3.example.com"},
		DNSNames:     []string{"h3.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h3"},
	}, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func dialLocalQUIC(t *testing.T, addr string) *quic.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, addr, &tls.Config{
		ServerName:         "h3.example.com",
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
	}, &quic.Config{})
	if err != nil {
		t.Fatalf("dial local QUIC listener %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "") })
	return conn
}

func quicSnapshotDstAddr(t *testing.T, p *ProxyServer) string {
	t.Helper()
	snap := p.ActiveConnections()
	if len(snap) != 1 {
		t.Fatalf("expected exactly one tracked connection, got %d", len(snap))
	}
	return snap[0].DstAddr
}

// TestQUICBackfillUsesSuccessfulCandidateOnly uses an injected dialer: the
// first candidate fails, the second returns a real loopback QUIC connection.
func TestQUICBackfillUsesSuccessfulCandidateOnly(t *testing.T) {
	addr, closeServer := localQUICServer(t)
	defer closeServer()
	goodConn := dialLocalQUIC(t, addr)

	p := NewProxyServer("127.0.0.1:0")
	tracked := p.trackConn(fakeConn{}, "https", "h3.example.com", "", Rule{}, "quic")
	tc := tracked.(*trackingConn)
	var calls []string
	fail := errors.New("candidate unreachable")
	dial := func(_ context.Context, candidate string, _ *tls.Config, _ *quic.Config) (*quic.Conn, error) {
		switch candidate {
		case "198.51.100.1:443":
			return nil, fail
		case "198.51.100.2:443":
			return goodConn, nil
		default:
			t.Fatalf("unexpected dial candidate %q", candidate)
			return nil, nil
		}
	}

	tr, err := p.newQUICRoundTripper("h3.example.com", Rule{}, func(addr string) {
		calls = append(calls, addr)
		tc.SetDstAddr(addr)
	}, dial, []string{"198.51.100.1:443", "198.51.100.2:443"})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tr.Dial(context.Background(), "h3.example.com:443", tr.TLSClientConfig, tr.QUICConfig)
	if err != nil {
		t.Fatalf("QUIC dial: %v", err)
	}
	if conn != goodConn {
		t.Fatal("transport returned a different connection than the successful candidate")
	}
	if len(calls) != 2 || calls[0] != "198.51.100.1:443" || calls[1] != "198.51.100.2:443" {
		t.Fatalf("onDial calls = %v, want resolved then successful candidate", calls)
	}
	if got := quicSnapshotDstAddr(t, p); got != "198.51.100.2:443" {
		t.Fatalf("snapshot DstAddr = %q, want successful candidate to overwrite resolved one", got)
	}
}

// TestQUICResolvedCandidateIsVisibleBeforeDial verifies that a failed dial
// still leaves the resolved destination visible, and that a later successful
// dial can still update the same entry.
func TestQUICResolvedCandidateIsVisibleBeforeDial(t *testing.T) {
	addr, closeServer := localQUICServer(t)
	defer closeServer()
	goodConn := dialLocalQUIC(t, addr)

	p := NewProxyServer("127.0.0.1:0")
	tracked := p.trackConn(fakeConn{}, "https", "h3.example.com", "", Rule{}, "quic")
	tc := tracked.(*trackingConn)
	var calls []string
	attempts := 0
	dial := func(_ context.Context, candidate string, _ *tls.Config, _ *quic.Config) (*quic.Conn, error) {
		attempts++
		if attempts == 1 {
			return nil, errors.New("first attempt failed")
		}
		return goodConn, nil
	}
	onDial := func(addr string) {
		calls = append(calls, addr)
		tc.SetDstAddr(addr)
	}
	tr, err := p.newQUICRoundTripper("h3.example.com", Rule{}, onDial, dial, []string{"198.51.100.1:443"})
	if err != nil {
		t.Fatal(err)
	}

	// The resolved candidate is published at construction, before any dial.
	if len(calls) != 1 || calls[0] != "198.51.100.1:443" {
		t.Fatalf("onDial calls at construction = %v, want resolved candidate", calls)
	}
	if got := quicSnapshotDstAddr(t, p); got != "198.51.100.1:443" {
		t.Fatalf("resolved DstAddr = %q, want visible before dial", got)
	}

	if _, err := tr.Dial(context.Background(), "h3.example.com:443", tr.TLSClientConfig, tr.QUICConfig); err == nil {
		t.Fatal("dial must report failure when every candidate fails")
	}
	if got := quicSnapshotDstAddr(t, p); got != "198.51.100.1:443" {
		t.Fatalf("failed dial changed DstAddr to %q, want resolved candidate kept", got)
	}

	if _, err := tr.Dial(context.Background(), "h3.example.com:443", tr.TLSClientConfig, tr.QUICConfig); err != nil {
		t.Fatalf("later dial should succeed: %v", err)
	}
	if got := quicSnapshotDstAddr(t, p); got != "198.51.100.1:443" {
		t.Fatalf("snapshot DstAddr = %q after successful retry", got)
	}
}

// TestQUICLateBackfillCannotResurrectEntry covers close-then-backfill and
// updates addressed to ids that were never registered.
func TestQUICLateBackfillCannotResurrectEntry(t *testing.T) {
	p := NewProxyServer("127.0.0.1:0")
	tracked := p.trackConn(fakeConn{}, "https", "h3.example.com", "", Rule{}, "quic")
	tc := tracked.(*trackingConn)
	id := p.ActiveConnections()[0].ID
	if err := tracked.Close(); err != nil {
		t.Fatal(err)
	}

	tc.SetDstAddr("198.51.100.2:443")
	p.conns.setDstAddr(id, "198.51.100.2:443")
	p.conns.setDstAddr(id+1000, "198.51.100.3:443")
	if got := len(p.ActiveConnections()); got != 0 {
		t.Fatalf("late backfill recreated %d tracked entries", got)
	}
}

// TestConnRegistrySetDstAddrIsolation pins update semantics: unknown ids are
// ignored, other entries are untouched, and repeated updates converge.
func TestConnRegistrySetDstAddrIsolation(t *testing.T) {
	r := newConnRegistry()
	id1, _ := r.register(fakeConn{}, ConnInfo{Host: "a.example", StartedAt: time.Now()})
	id2, _ := r.register(fakeConn{}, ConnInfo{Host: "b.example", StartedAt: time.Now()})
	r.setDstAddr(id1, "198.51.100.1:443")
	r.setDstAddr(id1+1000, "198.51.100.9:443")
	r.setDstAddr(id1, "198.51.100.2:443")

	snap := r.snapshot()
	if len(snap) != 2 {
		t.Fatalf("unknown-id update changed registry size: %d", len(snap))
	}
	byID := make(map[uint64]ConnInfo, len(snap))
	for _, info := range snap {
		byID[info.ID] = info
	}
	if got := byID[id1].DstAddr; got != "198.51.100.2:443" {
		t.Fatalf("entry 1 DstAddr = %q, want last successful address", got)
	}
	if got := byID[id2].DstAddr; got != "" {
		t.Fatalf("entry 2 DstAddr = %q, must stay untouched", got)
	}
}

// TestQUICBackfillConcurrentWithSnapshotAndClose is deterministic: all
// goroutines start together and are joined by the WaitGroup, with no sleeps.
func TestQUICBackfillConcurrentWithSnapshotAndClose(t *testing.T) {
	p := NewProxyServer("127.0.0.1:0")
	tracked := p.trackConn(fakeConn{}, "https", "h3.example.com", "", Rule{}, "quic")
	tc := tracked.(*trackingConn)

	const workers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 100; j++ {
				tc.SetDstAddr(fmt.Sprintf("198.51.100.%d:443", 1+j%3))
				_ = p.ActiveConnections()
			}
		}()
	}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = tracked.Close()
		}()
	}
	close(start)
	wg.Wait()

	if got := len(p.ActiveConnections()); got != 0 {
		t.Fatalf("entries present after concurrent close and backfill: %d", got)
	}
}

// TestNewQUICRoundTripperDialsLocalHTTP3 drives the unchanged exported API
// against a loopback QUIC listener. No public network is used.
func TestNewQUICRoundTripperDialsLocalHTTP3(t *testing.T) {
	addr, closeServer := localQUICServer(t)
	defer closeServer()

	p := NewProxyServer("127.0.0.1:0")
	rule := Rule{
		Upstream:   addr,
		CertVerify: CertVerifyConfig{Mode: "strict_real", AllowUnknownAuthority: true},
	}
	tr, err := p.NewQUICRoundTripper("h3.example.com", rule)
	if err != nil {
		t.Fatalf("NewQUICRoundTripper: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tr.Dial(ctx, "h3.example.com:443", tr.TLSClientConfig, tr.QUICConfig)
	if err != nil {
		t.Fatalf("loopback QUIC dial through exported transport: %v", err)
	}
	if conn == nil {
		t.Fatal("successful dial returned a nil connection")
	}
	_ = conn.CloseWithError(0, "")
	if got := len(p.ActiveConnections()); got != 0 {
		t.Fatalf("untracked transport created %d registry entries", got)
	}
}

// TestQUICMultipleConnectionsAllShowResolvedTarget reproduces issue #270:
// several QUIC tunnels where only some complete their H3 dial. Every tracked
// row must show a resolved target address, not just the ones that dialed.
func TestQUICMultipleConnectionsAllShowResolvedTarget(t *testing.T) {
	addr, closeServer := localQUICServer(t)
	defer closeServer()
	goodConn := dialLocalQUIC(t, addr)

	p := NewProxyServer("127.0.0.1:0")
	const rows = 6
	tracked := make([]*trackingConn, 0, rows)
	for i := 0; i < rows; i++ {
		wrapped := p.trackConn(fakeConn{}, "https", "h3.example.com", "", Rule{Mode: "quic"}, "quic")
		tracked = append(tracked, wrapped.(*trackingConn))
	}

	// Odd rows never dial successfully; even rows do.
	for i, tc := range tracked {
		target := fmt.Sprintf("198.51.100.%d:443", i+1)
		dial := func(_ context.Context, _ string, _ *tls.Config, _ *quic.Config) (*quic.Conn, error) {
			if i%2 == 0 {
				return goodConn, nil
			}
			return nil, errors.New("candidate unreachable")
		}
		tr, err := p.newQUICRoundTripper("h3.example.com", Rule{}, tc.SetDstAddr, dial, []string{target})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = tr.Dial(context.Background(), "h3.example.com:443", tr.TLSClientConfig, tr.QUICConfig)
		_ = tr.Close()
	}

	snap := p.ActiveConnections()
	if len(snap) != rows {
		t.Fatalf("tracked rows = %d, want %d", len(snap), rows)
	}
	byID := make(map[uint64]ConnInfo, len(snap))
	for _, info := range snap {
		byID[info.ID] = info
	}
	for i, tc := range tracked {
		info := byID[tc.id]
		if info.DstAddr == "" {
			t.Fatalf("row %d has empty target address (issue #270)", i+1)
		}
	}
}
