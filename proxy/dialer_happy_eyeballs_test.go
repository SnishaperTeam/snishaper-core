package proxy

import (
	"context"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestDialHappyEyeballsBeatsSlowFirstCandidate verifies that a hanging first
// candidate does not block the second candidate for the full 10s dial timeout.
func TestDialHappyEyeballsBeatsSlowFirstCandidate(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
		}
	}()

	p := NewProxyServer("127.0.0.1:8080")
	rule := Rule{Mode: "direct", Enabled: true}
	candidates := []string{"192.0.2.1:443", ln.Addr().String()}

	start := time.Now()
	conn, addr, err := p.dialHappyEyeballs(context.Background(), rule, candidates)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("dialHappyEyeballs: %v", err)
	}
	defer conn.Close()
	if addr != ln.Addr().String() {
		t.Fatalf("winner = %q, want %q", addr, ln.Addr().String())
	}
	if elapsed >= 3*time.Second {
		t.Fatalf("dial took %v; slow first candidate blocked the fast second one", elapsed)
	}
}

// TestDialHappyEyeballsAllFailAggregatesErrors verifies every failed candidate
// is reported and that no goroutines are left blocked after all attempts fail.
func TestDialHappyEyeballsAllFailAggregatesErrors(t *testing.T) {
	dead := net.JoinHostPort("127.0.0.1", "1")
	p := NewProxyServer("127.0.0.1:8080")
	rule := Rule{Mode: "direct", Enabled: true}

	before := runtime.NumGoroutine()
	_, _, err := p.dialHappyEyeballs(context.Background(), rule, []string{dead})
	if err == nil {
		t.Fatal("expected dial error for closed listener")
	}
	if !strings.Contains(err.Error(), dead) {
		t.Fatalf("error should name failed candidate %s: %v", dead, err)
	}
	got := waitForGoroutines(before+2, 3*time.Second)
	if got > before+2 {
		t.Fatalf("goroutine count = %d, want <= %d", got, before+2)
	}
}

// TestDialHappyEyeballsContextCancel verifies cancellation returns promptly.
func TestDialHappyEyeballsContextCancel(t *testing.T) {
	p := NewProxyServer("127.0.0.1:8080")
	rule := Rule{Mode: "direct", Enabled: true}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, _, err := p.dialHappyEyeballs(ctx, rule, []string{"192.0.2.1:443"})
	if err == nil {
		t.Fatal("expected context error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("context cancellation took too long: %v", time.Since(start))
	}
}
