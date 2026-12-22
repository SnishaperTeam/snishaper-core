package proxy

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Nemu-x/desync"
)

func TestChooseUpstreamSPNISpoofKeepsOriginal(t *testing.T) {
	rule := Rule{SniPolicy: "spoof", SniFake: "decoy.example.com"}
	if got := chooseUpstreamSNI("real.example.com", rule); got != "real.example.com" {
		t.Fatalf("spoof rule upstream SNI = %q, want original host", got)
	}
}

func TestWrapSpoofConnNonSpoofReturnsSameConn(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	p := NewProxyServer("127.0.0.1:0")

	got, err := p.wrapSpoofConn(client, Rule{SniPolicy: "original", SniFake: "decoy.example.com"})
	if err != nil {
		t.Fatalf("non-spoof rule returned error: %v", err)
	}
	if got != client {
		t.Fatalf("non-spoof rule returned a different conn: %T", got)
	}
}

func TestWrapSpoofConnRequiresSniFake(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	p := NewProxyServer("127.0.0.1:0")

	got, err := p.wrapSpoofConn(client, Rule{SniPolicy: " SPOOF ", SniFake: "   "})
	if err == nil {
		t.Fatal("spoof rule with empty sni_fake succeeded")
	}
	if got != nil {
		t.Fatalf("spoof rule with empty sni_fake returned conn %T", got)
	}
}

func TestWrapTunnelSpoofConnModes(t *testing.T) {
	rule := Rule{SniPolicy: "spoof", SniFake: "decoy.example.com"}
	for _, mode := range []string{"mitm", "tls-rf", "quic", "migration", ""} {
		client, server := net.Pipe()
		p := NewProxyServer("127.0.0.1:0")
		got, err := p.wrapTunnelSpoofConn(client, rule, mode)
		_ = client.Close()
		_ = server.Close()
		if err != nil {
			t.Fatalf("mode %q: unexpected error: %v", mode, err)
		}
		if got != client {
			t.Fatalf("mode %q should not wrap in tunnel helper", mode)
		}
	}

	for _, mode := range []string{"direct", "transparent"} {
		client, server := net.Pipe()
		t.Cleanup(func() {
			_ = client.Close()
			_ = server.Close()
		})
		p := NewProxyServer("127.0.0.1:0")
		got, err := p.wrapTunnelSpoofConn(client, rule, mode)
		if !desync.SupportsFake() {
			if !errors.Is(err, desync.ErrFakeUnsupported) {
				t.Fatalf("mode %q on unsupported platform: got %v, want ErrFakeUnsupported", mode, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("mode %q: unexpected error: %v", mode, err)
		}
		if got == client || got == nil {
			t.Fatalf("mode %q: spoof rule did not wrap the conn", mode)
		}
	}
}

func TestWrapSpoofConnDecoy(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	p := NewProxyServer("127.0.0.1:0")

	got, err := p.wrapSpoofConn(client, Rule{SniPolicy: "spoof", SniFake: " decoy.example.com "})
	if !desync.SupportsFake() {
		if !errors.Is(err, desync.ErrFakeUnsupported) {
			t.Fatalf("unsupported platform: got %v, want ErrFakeUnsupported", err)
		}
		if got != nil {
			t.Fatalf("unsupported platform returned conn %T", got)
		}
		return
	}
	if err != nil {
		t.Fatalf("valid spoof rule returned error: %v", err)
	}
	if got == nil {
		t.Fatal("valid spoof rule returned nil conn")
	}
	if got == client {
		t.Fatal("valid spoof rule did not wrap the conn")
	}

	if err := server.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := got.Write([]byte("ping"))
		done <- err
	}()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(server, buf); err != nil {
		t.Fatalf("wrapped conn did not pass through payload: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("wrapped conn write failed: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("wrapped conn delivered %q, want %q", buf, "ping")
	}
}
