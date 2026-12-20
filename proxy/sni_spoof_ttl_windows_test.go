//go:build windows

package proxy

import (
	"net"
	"testing"
)

func TestProbeMinimumReachableTTLLoopback(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	addr := listener.Addr().(*net.TCPAddr)
	if got := probeMinimumReachableTTL(addr, 16); got != 1 {
		t.Fatalf("minimum reachable TTL on loopback = %d, want 1", got)
	}
}
