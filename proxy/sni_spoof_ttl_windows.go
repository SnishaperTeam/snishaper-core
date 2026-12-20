//go:build windows

package proxy

import (
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

type spoofTTLEntry struct {
	ttl     int
	expires time.Time
}

var (
	spoofTTLs     sync.Map
	spoofTTLProbe sync.Mutex
)

func (p *ProxyServer) spoofTTL(conn net.Conn) int {
	addr, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || addr == nil {
		return 0
	}
	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok {
		return 0
	}
	ip = ip.Unmap()
	key := ip.String()
	if cached := cachedSpoofTTL(key); cached > 0 {
		return cached
	}

	p.mu.RLock()
	tunMode := p.tunMode
	p.mu.RUnlock()
	if tunMode || p.isSelfTarget(addr.String()) {
		return 0
	}

	spoofTTLProbe.Lock()
	defer spoofTTLProbe.Unlock()
	if cached := cachedSpoofTTL(key); cached > 0 {
		return cached
	}

	found := probeMinimumReachableTTL(addr, 16)
	if found <= 1 {
		return 0
	}
	ttl := found - 1
	spoofTTLs.Store(key, spoofTTLEntry{ttl: ttl, expires: time.Now().Add(5 * time.Minute)})
	return ttl
}

func cachedSpoofTTL(key string) int {
	v, ok := spoofTTLs.Load(key)
	if !ok {
		return 0
	}
	entry := v.(spoofTTLEntry)
	if !time.Now().Before(entry.expires) {
		spoofTTLs.Delete(key)
		return 0
	}
	return entry.ttl
}

func probeMinimumReachableTTL(addr *net.TCPAddr, maxTTL int) int {
	low, high, found := 1, maxTTL, 0
	for low <= high {
		mid := (low + high) / 2
		if canDialWithTTL(addr, mid) {
			found = mid
			high = mid - 1
		} else {
			low = mid + 1
		}
	}
	return found
}

func canDialWithTTL(addr *net.TCPAddr, ttl int) bool {
	level, opt := syscall.IPPROTO_IP, syscall.IP_TTL
	if addr.IP.To4() == nil {
		level, opt = syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS
	}
	dialer := net.Dialer{Timeout: 800 * time.Millisecond}
	dialer.Control = func(_, _ string, c syscall.RawConn) error {
		var innerErr error
		if err := c.Control(func(fd uintptr) {
			innerErr = syscall.SetsockoptInt(syscall.Handle(fd), level, opt, ttl)
		}); err != nil {
			return err
		}
		return innerErr
	}
	conn, err := dialer.Dial("tcp", addr.String())
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
