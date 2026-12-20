//go:build !windows

package proxy

import "net"

func (p *ProxyServer) spoofTTL(conn net.Conn) int {
	return 0
}
