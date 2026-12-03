package proxy

import (
	"net"
	"testing"
)

func TestIsSelfTarget(t *testing.T) {
	p := &ProxyServer{listenAddr: "127.0.0.1:8080"}
	cases := []struct {
		host string
		want bool
	}{
		{"127.0.0.1:8080", true},
		{"localhost:8080", true},
		{"http://127.0.0.1:8080/", true},
		{"127.0.0.1:8081", false},
		{"example.com:8080", false},
		{"example.com", false},
		{"127.0.0.1", false},
		{"[::1]:8080", false},
		{"127.0.0.1.:8080", true},
		{"localhost.:8080", true},
		{"LOCALHOST:8080", true},
		{"LocalHost:8080", true},
		{"127.0.0.1:8080/", true},
		{"http://localhost:8080/path?q=1", true},
		{"0.0.0.0:8080", true},
		{"127.0.0.1:80", false},
		{"localhost:443", false},
		{"[::1]", false},
	}
	for _, c := range cases {
		if got := p.isSelfTarget(c.host); got != c.want {
			t.Errorf("isSelfTarget(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

// TestIsSelfTargetWildcardLocalInterface ensures a wildcard listener also
// refuses the machine's own interface addresses, not just loopback.
func TestIsSelfTargetWildcardLocalInterface(t *testing.T) {
	var local net.IP
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skipf("InterfaceAddrs: %v", err)
	}
	for _, addr := range addrs {
		if n, ok := addr.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			local = n.IP
			break
		}
	}
	if local == nil {
		t.Skip("no non-loopback IPv4 interface")
	}

	p := &ProxyServer{listenAddr: "0.0.0.0:8080"}
	if !p.isSelfTarget(net.JoinHostPort(local.String(), "8080")) {
		t.Fatalf("local interface address %s on the proxy port was not detected", local)
	}
	if p.isSelfTarget(net.JoinHostPort(local.String(), "8081")) {
		t.Fatalf("local interface address %s on another port was rejected", local)
	}
}

func TestIsSelfTargetWildcardListen(t *testing.T) {
	p := &ProxyServer{listenAddr: "0.0.0.0:8080"}
	cases := []struct {
		host string
		want bool
	}{
		{"127.0.0.1:8080", true},
		{"localhost:8080", true},
		{"0.0.0.0:8080", true},
		{"[::1]:8080", true},
		{"127.0.0.2:8080", true},
		{"127.1.2.3:8080", true},
		{"example.com:8080", false},
		{"192.0.2.1:8080", false},
	}
	for _, c := range cases {
		if got := p.isSelfTarget(c.host); got != c.want {
			t.Errorf("isSelfTarget(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}
