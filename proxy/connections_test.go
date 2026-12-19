package proxy

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestConnRegistryRegisterSnapshotRemove(t *testing.T) {
	r := newConnRegistry()
	id, entry := r.register(fakeConn{}, ConnInfo{Protocol: "https", Host: "a.com", Mode: "direct", State: "active", StartedAt: time.Now()})
	entry.up.Add(100)
	entry.down.Add(50)

	snap := r.snapshot()
	if len(snap) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(snap))
	}
	if snap[0].Host != "a.com" || snap[0].BytesUp != 100 || snap[0].BytesDown != 50 {
		t.Fatalf("unexpected snapshot entry: %+v", snap[0])
	}

	r.remove(id)
	if got := len(r.snapshot()); got != 0 {
		t.Fatalf("expected empty snapshot after remove, got %d", got)
	}
}

func TestConnRegistryNewestFirst(t *testing.T) {
	r := newConnRegistry()
	base := time.Now()
	for i, host := range []string{"old.com", "new.com"} {
		id, _ := r.register(fakeConn{}, ConnInfo{Host: host, StartedAt: base.Add(time.Duration(i) * time.Second)})
		_ = id
	}
	snap := r.snapshot()
	if len(snap) != 2 || snap[0].Host != "new.com" {
		t.Fatalf("expected newest first, got %+v", snap)
	}
}

func TestConnRegistryBounded(t *testing.T) {
	r := newConnRegistry()
	for i := 0; i < maxTrackedConns+10; i++ {
		r.register(fakeConn{}, ConnInfo{Host: "h", StartedAt: time.Now()})
	}
	if got := len(r.snapshot()); got != maxTrackedConns {
		t.Fatalf("registry must stay bounded at %d entries, got %d", maxTrackedConns, got)
	}
}

type fakeConn struct{ net.Conn }

func (fakeConn) Read(b []byte) (int, error)  { return len(b), nil }
func (fakeConn) Write(b []byte) (int, error) { return len(b), nil }
func (fakeConn) Close() error                { return nil }

func TestTrackConnCounters(t *testing.T) {
	p := NewProxyServer("127.0.0.1:0")
	wrapped := p.trackConn(fakeConn{}, "https", "a.com", "1.2.3.4:443", Rule{SiteID: "g1", Domain: "a.com", Mode: "mitm"}, "mitm")
	if _, err := wrapped.Write([]byte("hello-down")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	if _, err := wrapped.Read(buf); err != nil {
		t.Fatal(err)
	}

	snap := p.ActiveConnections()
	if len(snap) != 1 {
		t.Fatalf("expected 1 tracked conn, got %d", len(snap))
	}
	c := snap[0]
	if c.Protocol != "https" || c.Host != "a.com" || c.DstAddr != "1.2.3.4:443" || c.Rule != "g1" || c.Mode != "mitm" || c.Source != "manual" {
		t.Fatalf("unexpected ConnInfo: %+v", c)
	}
	if c.BytesUp != 3 || c.BytesDown != 10 {
		t.Fatalf("expected up=3 down=10, got up=%d down=%d", c.BytesUp, c.BytesDown)
	}

	if err := wrapped.Close(); err != nil {
		t.Fatal(err)
	}
	if got := len(p.ActiveConnections()); got != 0 {
		t.Fatalf("entry must be removed on close, got %d", got)
	}
}

func TestTrackingConnSetDstAddrBackfillsSnapshot(t *testing.T) {
	p := NewProxyServer("127.0.0.1:0")
	wrapped := p.trackConn(fakeConn{}, "https", "www.bbc.com", "", Rule{Domain: "www.bbc.com", Mode: "quic"}, "quic")
	tracked, ok := wrapped.(*trackingConn)
	if !ok {
		t.Fatalf("trackConn must return *trackingConn, got %T", wrapped)
	}

	if got := p.ActiveConnections()[0].DstAddr; got != "" {
		t.Fatalf("initial DstAddr should be empty, got %q", got)
	}

	tracked.SetDstAddr("")
	if got := p.ActiveConnections()[0].DstAddr; got != "" {
		t.Fatalf("empty backfill must be ignored, got %q", got)
	}

	tracked.SetDstAddr("203.0.113.9:443")
	if got := p.ActiveConnections()[0].DstAddr; got != "203.0.113.9:443" {
		t.Fatalf("DstAddr not backfilled, got %q", got)
	}

	if err := wrapped.Close(); err != nil {
		t.Fatal(err)
	}
	tracked.SetDstAddr("198.51.100.1:443")
	if got := len(p.ActiveConnections()); got != 0 {
		t.Fatalf("backfill after close must not resurrect entry, got %d", got)
	}
}

func TestCloseConnectionClosesPeerAndRemovesEntry(t *testing.T) {
	p := NewProxyServer("127.0.0.1:0")
	client, peer := net.Pipe()
	defer peer.Close()
	p.trackConn(client, "https", "a.com", "1.2.3.4:443", Rule{}, "direct")

	snap := p.ActiveConnections()
	if len(snap) != 1 {
		t.Fatalf("expected 1 tracked conn, got %d", len(snap))
	}
	id := snap[0].ID
	if id == 0 {
		t.Fatal("ActiveConnections must expose the tracked connection id")
	}

	if !p.CloseConnection(id) {
		t.Fatal("CloseConnection must report the tracked connection")
	}

	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("peer read error = %v, want io.EOF", err)
	}
	if got := len(p.ActiveConnections()); got != 0 {
		t.Fatalf("entry must be removed after CloseConnection, got %d", got)
	}
	if p.CloseConnection(id) {
		t.Fatal("second CloseConnection must return false")
	}
	if p.CloseConnection(id + 1000) {
		t.Fatal("CloseConnection on an unknown id must return false")
	}
}

func TestCloseConnectionAndTrackingConnCloseShareIdempotentPath(t *testing.T) {
	t.Run("forced then normal", func(t *testing.T) {
		p := NewProxyServer("127.0.0.1:0")
		client, peer := net.Pipe()
		defer peer.Close()
		wrapped := p.trackConn(client, "https", "a.com", "", Rule{}, "direct")
		id := p.ActiveConnections()[0].ID

		if !p.CloseConnection(id) {
			t.Fatal("CloseConnection must report the tracked connection")
		}
		if err := wrapped.Close(); err != nil {
			t.Fatalf("trackingConn.Close after CloseConnection: %v", err)
		}
		if err := wrapped.Close(); err != nil {
			t.Fatalf("second trackingConn.Close: %v", err)
		}
		_ = peer.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("peer read error = %v, want io.EOF", err)
		}
	})

	t.Run("normal then forced", func(t *testing.T) {
		p := NewProxyServer("127.0.0.1:0")
		client, peer := net.Pipe()
		defer peer.Close()
		wrapped := p.trackConn(client, "https", "a.com", "", Rule{}, "direct")
		id := p.ActiveConnections()[0].ID

		if err := wrapped.Close(); err != nil {
			t.Fatalf("trackingConn.Close: %v", err)
		}
		if err := wrapped.Close(); err != nil {
			t.Fatalf("second trackingConn.Close: %v", err)
		}
		if p.CloseConnection(id) {
			t.Fatal("CloseConnection after normal close must return false")
		}
		_ = peer.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("peer read error = %v, want io.EOF", err)
		}
	})
}

func TestRuleSource(t *testing.T) {
	cases := []struct {
		rule   Rule
		source string
	}{
		{Rule{AutoRouted: true}, "auto"},
		{Rule{}, "default"},
		{Rule{Domain: "a.com"}, "manual"},
	}
	for _, c := range cases {
		if got := ruleSource(c.rule); got != c.source {
			t.Fatalf("ruleSource(%+v) = %q, want %q", c.rule, got, c.source)
		}
	}
}
