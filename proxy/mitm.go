package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	utls "github.com/refraction-networking/utls"

	"github.com/SnishaperTeam/snishaper-core/config"
)

func (p *ProxyServer) handleMITM(clientConn net.Conn, host string, rule Rule, dialCandidates []string, initialDialAddr string) {
	p.handleMITMWithConn(clientConn, host, rule, dialCandidates, initialDialAddr, nil)
}

// mitmHandshakeTimeout bounds the client-side TLS handshake after hijack.
const mitmHandshakeTimeout = 15 * time.Second

// negotiatedProtoOf reports the ALPN protocol of an already handshaked TLS
// connection, defaulting to http/1.1 when the peer did not negotiate one.
func negotiatedProtoOf(conn net.Conn) string {
	type stateProvider interface {
		ConnectionState() tls.ConnectionState
	}
	if sp, ok := conn.(stateProvider); ok {
		if proto := sp.ConnectionState().NegotiatedProtocol; proto != "" {
			return proto
		}
	}
	return "http/1.1"
}

// handleMITMWithConn is handleMITM with an optional pre-established upstream
// connection. When the traffic already arrived through a subscription node the
// TLS session is complete, so it must be reused rather than re-dialled.
func (p *ProxyServer) handleMITMWithConn(clientConn net.Conn, host string, rule Rule, dialCandidates []string, initialDialAddr string, existing net.Conn) {
	defer func() {
		if r := recover(); r != nil {
			p.tracef("[MITM] Panic: %v", r)
			_ = clientConn.Close()
		}
	}()

	p.tracef("[MITM] Handling %s with SNI: %s", host, rule.SniFake)

	if p.certGenerator == nil {
		p.tracef("[MITM] No cert generator, closing connection")
		_ = clientConn.Close()
		return
	}

	caCert := p.certGenerator.GetCACert()
	caKey := p.certGenerator.GetCAKey()
	if caCert == nil || caKey == nil {
		p.tracef("[MITM] CA cert/key not available")
		clientConn.Close()
		return
	}

	orderedCandidates := make([]string, 0, len(dialCandidates)+1)
	if strings.TrimSpace(initialDialAddr) != "" {
		orderedCandidates = append(orderedCandidates, initialDialAddr)
	}
	for _, c := range dialCandidates {
		if strings.TrimSpace(c) == "" || c == initialDialAddr {
			continue
		}
		orderedCandidates = append(orderedCandidates, c)
	}

	var (
		upstreamRW       net.Conn
		upstreamProtocol string
		upstreamErr      error
		dialOnce         sync.Once
	)

	tlsConfig := &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			dialOnce.Do(func() {
				if existing != nil {
					p.tracef("[MITM] Reusing subscription-tunnelled upstream for %s", host)
					upstreamRW = existing
					upstreamProtocol = negotiatedProtoOf(existing)
					return
				}

				initialALPN := "h2_h1"
				if len(hello.SupportedProtos) > 0 {
					hasH2 := false
					for _, proto := range hello.SupportedProtos {
						if proto == "h2" {
							hasH2 = true
							break
						}
					}
					if !hasH2 {
						initialALPN = "http/1.1"
					}
				} else {
					initialALPN = "http/1.1"
				}

				p.tracef("[MITM] Client supported ALPNs: %v, selected initialALPN: %s", hello.SupportedProtos, initialALPN)
				p.tracef("[MITM] Establishing upstream via candidates=%v", orderedCandidates)
				upstreamRW, upstreamProtocol, upstreamErr = p.establishUpstreamConn(host, rule, orderedCandidates, initialALPN)
			})

			if upstreamErr != nil {
				p.tracef("[MITM] Failed to establish upstream in callback: %v", upstreamErr)
				return nil, upstreamErr
			}

			if upstreamRW == nil {
				return nil, fmt.Errorf("no usable upstream connection established")
			}

			p.tracef("[MITM] Upstream negotiated protocol: %s", upstreamProtocol)

			clientSNI := normalizeHost(hello.ServerName)
			if clientSNI != "" && host != "" && clientSNI != host {
				p.tracef("[MITM] ClientHello SNI mismatch: connect_host=%s client_sni=%s remote=%s", host, clientSNI, hello.Conn.RemoteAddr())
			} else {
				p.tracef("[MITM] ClientHello: connect_host=%s client_sni=%s remote=%s", host, clientSNI, hello.Conn.RemoteAddr())
			}

			var clientNextProtos []string
			if upstreamProtocol != "" {
				if upstreamProtocol == "h2" {
					clientNextProtos = []string{"h2", "http/1.1"}
				} else {
					clientNextProtos = []string{upstreamProtocol}
				}
			} else {
				clientNextProtos = []string{"http/1.1"}
			}

			certHost := host
			if hello.ServerName != "" {
				certHost = hello.ServerName
			}
			cert, err := p.generateCert(certHost, caCert, caKey)
			if err != nil {
				p.tracef("[MITM] Generate cert failed: cert_host=%s err=%v", certHost, err)
				return nil, err
			}
			p.tracef("[MITM] Serving MITM cert: cert_host=%s alpn=%v next_protos=%v", certHost, hello.SupportedProtos, clientNextProtos)
			return &tls.Config{
				Certificates: []tls.Certificate{*cert},
				NextProtos:   clientNextProtos,
			}, nil
		},
	}

	clientTls := tls.Server(clientConn, tlsConfig)
	_ = clientConn.SetDeadline(time.Now().Add(mitmHandshakeTimeout))
	if err := clientTls.Handshake(); err != nil {
		p.tracef("[MITM] Client TLS handshake failed: %v", err)
		clientConn.Close()
		if upstreamRW != nil {
			upstreamRW.Close()
		}
		return
	}
	_ = clientConn.SetDeadline(time.Time{})
	defer func() {
		if upstreamRW != nil {
			upstreamRW.Close()
		}
	}()

	clientALPN := clientTls.ConnectionState().NegotiatedProtocol
	p.tracef("[MITM] Client ALPN: %s, Upstream Protocol: %s", clientALPN, upstreamProtocol)

	p.directTunnel(clientTls, upstreamRW)
}

func (p *ProxyServer) generateCert(host string, caCert *x509.Certificate, caKey interface{}) (*tls.Certificate, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return nil, errors.New("empty host for cert generation")
	}

	p.certCacheMu.RLock()
	if cached, ok := p.certCache[host]; ok {
		p.certCacheMu.RUnlock()
		return cached, nil
	}
	p.certCacheMu.RUnlock()

	p.certCacheMu.Lock()
	defer p.certCacheMu.Unlock()

	if cached, ok := p.certCache[host]; ok {
		return cached, nil
	}

	if len(p.certCache) > 1000 {
		// 超限时只淘汰最老的 256 条，避免全量清空导致证书重新生成风暴
		drop := 256
		if drop > len(p.certCacheOrder) {
			drop = len(p.certCacheOrder)
		}
		for _, h := range p.certCacheOrder[:drop] {
			delete(p.certCache, h)
		}
		p.certCacheOrder = p.certCacheOrder[drop:]
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key failed: %w", err)
	}

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, fmt.Errorf("generate serial number failed: %w", err)
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{p.brand.Display()},
			CommonName:   host,
		},
		NotBefore: time.Now().Add(-24 * time.Hour),
		NotAfter:  time.Now().Add(365 * 24 * time.Hour),

		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("create cert failed: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})

	privBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal key failed: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privBytes})

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load keypair failed: %w", err)
	}

	p.certCache[host] = &cert
	p.certCacheOrder = append(p.certCacheOrder, host)
	return &cert, nil
}

func (p *ProxyServer) makeMITMTLSConfig(connectHost string, caCert *x509.Certificate, caKey interface{}, nextProtos []string, logPrefix string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: nextProtos,
		GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := info.ServerName
			if name == "" {
				name = connectHost
			}
			return p.generateCert(name, caCert, caKey)
		},
	}
}

func (p *ProxyServer) handleTransparent(clientConn, upstreamConn net.Conn, host string, rule Rule) {
	rule = p.hostsAdjustedRule(host, rule)
	if upstreamConn == nil {
		p.tracef("[Tunnel] Dialing upstream directly for %s...", host)
		var err error

		defaultPort := "443"
		targetAddr := ensureAddrWithPort(host, defaultPort)
		dialCandidates := p.buildDialCandidates(context.Background(), normalizeHost(host), targetAddr, rule, rule.Mode)
		if len(dialCandidates) == 0 {
			dialCandidates = []string{targetAddr}
		}

		var errs []error
		pool := p.poolForRule(rule)
		for _, cand := range dialCandidates {
			upstreamConn, err = p.dialWithRule(context.Background(), "tcp", cand, rule)
			if err == nil {
				if pool != nil {
					pool.ReportSuccess(cand)
				}
				break
			}
			if pool != nil {
				pool.ReportFailure(cand)
			}
			errs = append(errs, fmt.Errorf("%s: %w", cand, err))
		}
		if upstreamConn == nil {
			p.tracef("[Tunnel] Direct dial upstream failed for %s: %v", host, errors.Join(errs...))
			clientConn.Close()
			return
		}
		mode := rule.Mode
		if mode == "" {
			mode = p.GetMode()
		}
		wrapped, wrapErr := p.wrapTunnelSpoofConn(upstreamConn, rule, mode)
		if wrapErr != nil {
			p.tracef("[Tunnel] SNI spoof wrap failed for %s: %v", host, wrapErr)
			upstreamConn.Close()
			clientConn.Close()
			return
		}
		upstreamConn = wrapped
	}

	p.directTunnel(clientConn, upstreamConn)
}

// GetUConn wraps conn in a uTLS UConn configured per rule, ALPN and ECH config.
func (p *ProxyServer) GetUConn(conn net.Conn, sni string, verifyName string, rule Rule, allowInsecure bool, alpn string, echConfig []byte) *utls.UConn {
	nextProtos := []string{"h2", "http/1.1"}
	if strings.EqualFold(strings.TrimSpace(alpn), "http/1.1") {
		nextProtos = []string{"http/1.1"}
	}

	verifyConn := buildVerifyConnection(verifyName, rule.CertVerify)

	var serverName string
	if len(echConfig) > 0 {
		serverName = verifyName
	} else {
		serverName = sni
		if serverName == "" {
			serverName = verifyName
		}
	}

	skipVerify := allowInsecure
	if rule.CertVerify.Mode != "" {
		skipVerify = true
	}

	bypassed := false
	if _, ok := p.certBypassMap.Load(normalizeHost(verifyName)); ok {
		bypassed = true
		skipVerify = true
		verifyConn = nil
	}

	if len(echConfig) > 0 {
		skipVerify = false
		verifyConn = nil
	} else if !bypassed && skipVerify && verifyConn == nil {
		// 未显式配置证书校验时按规则选择默认模式：伪造 SNI 的规则无法匹配
		// 主机名，只能做链校验；其余规则必须校验真实主机名 —— 只做链校验
		// 会接受任意 CA 签发的证书，等于对主动中间人完全放行。
		skipVerify = false
		verifyConn = buildVerifyConnection(verifyName, defaultUpstreamCertVerify(rule, verifyName))
	}

	config := &utls.Config{
		ServerName:                     serverName,
		InsecureSkipVerify:             skipVerify,
		EncryptedClientHelloConfigList: echConfig,
		NextProtos:                     nextProtos,
		VerifyConnection:               verifyConn,
	}

	if len(echConfig) > 0 {
		// ECH 被拒时 uTLS 会回退验证外层 public_name 证书。
		// 不设置 EncryptedClientHelloRejectionVerify 回调：回调返回 nil 会
		// 完全替代证书校验，等于放行任意证书。留空回调让 uTLS 用系统根
		// 验证 public_name 证书链；InsecureServerNameToVerify="*" 表示只验
		// 链、不匹配主机名（回退证书属于 ECH public name，不是目标站点）。
		// 正常的 ECH 拒绝仍以 ECHRejectionError 返回并携带 RetryConfigList，
		// 纠错重试不受影响；证书非法的"拒绝"则直接握手失败。
		config.InsecureServerNameToVerify = "*"
	}

	clientHelloID := chooseUTLSClientHelloID()
	uconn := utls.UClient(conn, config, utls.HelloCustom)
	if spec, err := utls.UTLSIdToSpec(clientHelloID); err == nil {
		rewriteUTLSALPN(&spec, nextProtos)
		if err := uconn.ApplyPreset(&spec); err == nil {
			return uconn
		}
	}
	uconn = utls.UClient(conn, config, clientHelloID)
	return uconn
}

func (p *ProxyServer) resolveRuleECHConfig(host string, rule Rule) []byte {
	if !rule.ECHEnabled {
		return nil
	}

	// 1. Runtime hot-patch from a previous ECH rejection (highest priority).
	if rule.ECHProfileID != "" {
		if v, ok := p.echRuntimeConfigs.Load(rule.ECHProfileID); ok {
			if b, ok := v.([]byte); ok && len(b) > 0 {
				return b
			}
		}
	}
	if host != "" {
		if v, ok := p.echRuntimeConfigs.Load("host:" + host); ok {
			if b, ok := v.([]byte); ok && len(b) > 0 {
				return b
			}
		}
	}

	p.mu.RLock()
	rules := p.rules
	p.mu.RUnlock()
	if rules == nil {
		return nil
	}

	// 2. Persisted ECH profile.
	if rule.ECHProfileID != "" {
		if bytes := rules.GetBinaryECHConfig(rule.ECHProfileID); len(bytes) > 0 {
			return bytes
		}
	}

	// 3. Live DNS discovery.
	lookupDomain := rule.ECHDiscoveryDomain
	if lookupDomain == "" {
		lookupDomain = host
	}

	if p.dohResolver != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if bytes, err := p.dohResolver.ResolveECH(ctx, lookupDomain); err == nil && len(bytes) > 0 {
			p.applyECHConfig(host, rule, bytes, "dns-discovery")
			return bytes
		}
	}

	return nil
}

// applyECHConfig stores a fresh ECH config list for immediate retries and optionally
// persists it into the linked ECH profile.
func (p *ProxyServer) applyECHConfig(host string, rule Rule, config []byte, source string) {
	if len(config) == 0 {
		return
	}
	if rule.ECHProfileID != "" {
		p.echRuntimeConfigs.Store(rule.ECHProfileID, append([]byte(nil), config...))
		p.UpdateECHProfileConfig(rule.ECHProfileID, config)
	}
	if host != "" {
		p.echRuntimeConfigs.Store("host:"+host, append([]byte(nil), config...))
	}
	p.tracef("[Upstream] Applied ECH config host=%s profile=%s source=%s len=%d", host, rule.ECHProfileID, source, len(config))
}

// quicDialFunc mirrors the http3.Transport dialer shape so a local,
// deterministic dialer can be injected by tests. Production uses quic.DialAddr.
type quicDialFunc func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error)

// NewQUICRoundTripper creates an HTTP/3 transport dialing through the rule with NAT64 mapping.
func (p *ProxyServer) NewQUICRoundTripper(host string, rule Rule) (*http3.Transport, error) {
	return p.NewQUICRoundTripperWithDialCallback(host, rule, nil)
}

// NewQUICRoundTripperWithDialCallback is like NewQUICRoundTripper and also
// reports the candidate address for the connection viewer. onDial, when
// non-nil, is called with the first resolved candidate so the destination is
// visible even when the dial has not completed, and again with the candidate
// that actually succeeded so NAT64 and failover can correct the address.
func (p *ProxyServer) NewQUICRoundTripperWithDialCallback(host string, rule Rule, onDial func(string)) (*http3.Transport, error) {
	return p.newQUICRoundTripper(host, rule, onDial, nil, nil)
}

// newQUICRoundTripper builds the transport. onDial, when non-nil, receives the
// first resolved candidate immediately and the successful candidate on dial.
// dial and candidates are injection seams; production passes nil for both.
func (p *ProxyServer) newQUICRoundTripper(host string, rule Rule, onDial func(string), dial quicDialFunc, candidates []string) (*http3.Transport, error) {
	rule = p.hostsAdjustedRule(host, rule)
	if dial == nil {
		dial = quic.DialAddr
	}
	if candidates == nil {
		targetAddr := net.JoinHostPort(host, "443")
		candidates = p.buildDialCandidates(context.Background(), host, targetAddr, rule, "quic")
		if len(candidates) == 0 {
			candidates = []string{targetAddr}
		}
	}

	// NAT64：规则启用 NAT64 时把 QUIC 拨号候选映射为 NAT64 地址。
	// quic.DialAddr 不走 dialWithRule，需要在这里显式映射。
	if rule.NAT64Enabled && rule.NAT64ProfileID != "" && p.rules != nil {
		if prefix := p.rules.GetNAT64PrefixByID(rule.NAT64ProfileID); prefix != "" {
			var mapped []string
			for _, candidate := range candidates {
				cHost, cPort, err := net.SplitHostPort(candidate)
				if err != nil {
					cHost = candidate
					cPort = "443"
				}
				if m, ok := config.MapNAT64Addr(cHost, prefix); ok {
					mapped = append(mapped, net.JoinHostPort(m, cPort))
				}
			}
			if len(mapped) > 0 {
				candidates = mapped
			}
		}
	}

	// The destination IP is already resolved here, before any dial. Publish it
	// so the connection viewer never shows an empty target while the H3 dial
	// is in flight or if it fails; the success path below overwrites it with
	// the candidate that actually connected.
	if onDial != nil && len(candidates) > 0 {
		onDial(candidates[0])
	}

	sniHost := chooseUpstreamSNI(host, rule)
	if sniHost == "" {
		sniHost = host
	}
	var echConfig []byte
	if rule.ECHEnabled {
		echConfig = p.resolveRuleECHConfig(host, rule)
	}

	innerSNI := host
	if len(echConfig) == 0 {
		innerSNI = sniHost
	}

	verifyConn := buildVerifyConnection(host, rule.CertVerify)
	bypassed := false
	if _, ok := p.certBypassMap.Load(normalizeHost(host)); ok {
		bypassed = true
	}
	tlsConfig := &tls.Config{
		ServerName:         innerSNI,
		NextProtos:         []string{"h3", "h3-29", "h3-32"},
		InsecureSkipVerify: true,
	}

	if len(echConfig) > 0 {
		tlsConfig.EncryptedClientHelloConfigList = echConfig
		tlsConfig.InsecureSkipVerify = false
		p.tracef("[QUIC] ECH enabled host=%s innerSNI=%s echLen=%d", host, innerSNI, len(echConfig))
	} else if verifyConn == nil && !bypassed {
		// 默认校验真实主机名（伪造 SNI 时只能做链校验），不再无验证放行；
		// 自签/私有 CA 上游需显式配置 cert_verify 或加入豁免列表
		verifyConn = buildVerifyConnection(host, defaultUpstreamCertVerify(rule, host))
	}

	if verifyConn != nil && len(echConfig) == 0 {
		tlsConfig.VerifyConnection = func(cs tls.ConnectionState) error {
			peer := make([]*x509.Certificate, len(cs.PeerCertificates))
			copy(peer, cs.PeerCertificates)
			return verifyConn(utls.ConnectionState{
				Version:                     cs.Version,
				HandshakeComplete:           cs.HandshakeComplete,
				DidResume:                   cs.DidResume,
				CipherSuite:                 cs.CipherSuite,
				NegotiatedProtocol:          cs.NegotiatedProtocol,
				NegotiatedProtocolIsMutual:  cs.NegotiatedProtocolIsMutual,
				ServerName:                  cs.ServerName,
				PeerCertificates:            peer,
				VerifiedChains:              cs.VerifiedChains,
				SignedCertificateTimestamps: cs.SignedCertificateTimestamps,
				OCSPResponse:                cs.OCSPResponse,
				TLSUnique:                   cs.TLSUnique,
				ECHAccepted:                 cs.ECHAccepted,
			})
		}
	}

	return &http3.Transport{
		TLSClientConfig: tlsConfig,
		QUICConfig: &quic.Config{
			HandshakeIdleTimeout: 10 * time.Second,
		},
		Dial: func(_ context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			// 拨号使用独立的有界超时 context，不继承浏览器的请求 context：
			// 浏览器关闭连接会取消请求 context，导致候选间拨号被中断
			// （例如 IPv4 失败后没机会尝试 IPv6）。每个候选独立计时 8s。
			var errs []string
			for _, candidate := range candidates {
				dialCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				conn, err := dial(dialCtx, candidate, tlsCfg, cfg)
				cancel()
				if err == nil {
					if onDial != nil {
						onDial(candidate)
					}
					cs := conn.ConnectionState().TLS
					p.tracef("[QUIC] H3 dial success host=%s addr=%s sni=%s alpn=%s echAccepted=%v", host, candidate, tlsCfg.ServerName, cs.NegotiatedProtocol, cs.ECHAccepted)
					return conn, nil
				}
				errs = append(errs, fmt.Sprintf("%s: %v", candidate, err))
				p.tracef("[QUIC] H3 dial failed host=%s addr=%s err=%v", host, candidate, err)
			}
			if len(errs) == 0 {
				return nil, fmt.Errorf("no QUIC dial candidates for %s", host)
			}
			return nil, fmt.Errorf("all QUIC dial candidates failed for %s: %s", host, strings.Join(errs, "; "))
		},
	}, nil
}

func (p *ProxyServer) handleQUICMITM(clientConn net.Conn, host string, rule Rule, setDst func(string)) {
	defer clientConn.Close()
	p.tracef("[QUICMode] Handling %s via local H3 replay", host)

	if p.certGenerator == nil {
		p.tracef("[QUICMode] No cert generator available")
		return
	}
	caCert := p.certGenerator.GetCACert()
	caKey := p.certGenerator.GetCAKey()

	tlsConfig := p.makeMITMTLSConfig(host, caCert, caKey, []string{"http/1.1"}, "[QUICMode]")
	clientTLS := tls.Server(clientConn, tlsConfig)
	_ = clientConn.SetDeadline(time.Now().Add(mitmHandshakeTimeout))
	if err := clientTLS.Handshake(); err != nil {
		p.tracef("[QUICMode] Client TLS handshake failed: %v", err)
		return
	}
	_ = clientConn.SetDeadline(time.Time{})
	p.tracef("[QUICMode] TLS handshake OK for %s, negotiated proto: %s", host, clientTLS.ConnectionState().NegotiatedProtocol)

	quicTransport, err := p.NewQUICRoundTripperWithDialCallback(host, rule, func(addr string) {
		if setDst != nil {
			setDst(addr)
		}
	})
	if err != nil {
		p.tracef("[QUICMode] Failed to create HTTP/3 transport: %v", err)
		return
	}
	defer quicTransport.Close()

	client := &http.Client{
		Transport: quicTransport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	srv := &http.Server{
		// No ReadTimeout/WriteTimeout — H2 connections are long-lived.
		// http.Server handles H2 framing, flow-control, GOAWAY automatically.
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			path := req.URL.EscapedPath()
			if path == "" || !strings.HasPrefix(path, "/") {
				path = "/" + strings.TrimPrefix(path, "/")
			}

			targetURL := "https://" + host + path
			if req.URL.RawQuery != "" {
				targetURL += "?" + req.URL.RawQuery
			}

			newReq, err := http.NewRequestWithContext(req.Context(), req.Method, targetURL, req.Body)
			if err != nil {
				http.Error(w, "Bad request", http.StatusInternalServerError)
				return
			}
			for k, vv := range req.Header {
				for _, v := range vv {
					newReq.Header.Add(k, v)
				}
			}
			removeHopByHopHeaders(newReq.Header)
			newReq.Host = host

			resp, err := client.Do(newReq)
			if err != nil {
				p.tracef("[QUICMode] Forwarding error method=%s host=%s target=%s err=%v", req.Method, host, targetURL, err)
				http.Error(w, "Proxy error", http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()

			// Forward response headers, stripping hop-by-hop and H2-invalid headers.
			removeHopByHopHeaders(resp.Header)
			for k, vv := range resp.Header {
				if strings.EqualFold(k, "Alt-Svc") {
					continue // don't advertise H3 to the browser
				}
				for _, v := range vv {
					w.Header().Add(k, v)
				}
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
		}),
	}

	_ = srv.Serve(newOneConnListener(clientTLS))
}

// isHopByHopHeader reports headers that must not be forwarded across hops
// (RFC 7230 §6.1). HTTP/3 also rejects several of these.
func isHopByHopHeader(name string) bool {
	switch strings.ToLower(name) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"te", "trailers", "transfer-encoding", "upgrade", "proxy-connection":
		return true
	default:
		return false
	}
}

func removeHopByHopHeaders(h http.Header) {
	if h == nil {
		return
	}
	if c := h.Get("Connection"); c != "" {
		for _, f := range strings.Split(c, ",") {
			if name := strings.TrimSpace(f); name != "" {
				if !strings.EqualFold(name, "Upgrade") {
					h.Del(name)
				}
			}
		}
	}
	for _, name := range []string{"Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Proxy-Connection", "Te", "Trailers", "Transfer-Encoding", "Upgrade"} {
		h.Del(name)
	}
}

// oneConnListener exposes a single net.Conn to http.Server.Serve and keeps
// Accept blocked until that connection (or the listener) is closed. This
// prevents Serve from returning early and tearing down the request path.
type oneConnListener struct {
	addr      net.Addr
	ch        chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
}

func newOneConnListener(conn net.Conn) *oneConnListener {
	l := &oneConnListener{
		addr:   conn.LocalAddr(),
		ch:     make(chan net.Conn, 1),
		closed: make(chan struct{}),
	}
	l.ch <- &closeNotifyConn{
		Conn: conn,
		onClose: func() {
			l.signalClosed()
		},
	}
	return l
}

func (o *oneConnListener) signalClosed() {
	o.closeOnce.Do(func() {
		close(o.closed)
		// Drop the pending conn if Accept never took it.
		select {
		case c := <-o.ch:
			_ = c.Close()
		default:
		}
	})
}

// Accept returns the single connection, then blocks until the listener closes.
func (o *oneConnListener) Accept() (net.Conn, error) {
	select {
	case c, ok := <-o.ch:
		if !ok {
			return nil, net.ErrClosed
		}
		return c, nil
	case <-o.closed:
		return nil, net.ErrClosed
	}
}

// Close releases the pending connection and unblocks Accept.
func (o *oneConnListener) Close() error {
	o.signalClosed()
	return nil
}

// Addr returns the listener address.
func (o *oneConnListener) Addr() net.Addr {
	if o.addr != nil {
		return o.addr
	}
	return &net.TCPAddr{}
}

// closeNotifyConn notifies the listener when the connection ends, so the
// second Accept can unblock and http.Server.Serve can return cleanly.
type closeNotifyConn struct {
	net.Conn
	onClose func()
	once    sync.Once
}

// Close closes the connection and notifies the listener callback.
func (c *closeNotifyConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

// ClearCertCache removes all cached MITM leaf certificates.
func (p *ProxyServer) ClearCertCache() {
	p.certCacheMu.Lock()
	defer p.certCacheMu.Unlock()
	p.certCache = make(map[string]*tls.Certificate)
	p.certCacheOrder = nil
}

func (p *ProxyServer) certCacheCleanup(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			p.ClearCertCache()
		case <-ctx.Done():
			return
		}
	}
}

func chooseUTLSClientHelloID() utls.ClientHelloID {
	return utls.HelloChrome_120
}

func rewriteUTLSALPN(spec *utls.ClientHelloSpec, nextProtos []string) {
	if spec == nil {
		return
	}
	for _, ext := range spec.Extensions {
		if alpnExt, ok := ext.(*utls.ALPNExtension); ok {
			alpnExt.AlpnProtocols = append([]string(nil), nextProtos...)
			return
		}
	}
	spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{
		AlpnProtocols: append([]string(nil), nextProtos...),
	})
}

func chooseUpstreamSNI(targetHost string, rule Rule) string {
	targetHost = normalizeHost(targetHost)
	hostAsToken := strings.Trim(targetHost, "[]")
	hostAsToken = strings.ReplaceAll(hostAsToken, ".", "-")
	hostAsToken = strings.ReplaceAll(hostAsToken, ":", "-")
	hostAsToken = strings.TrimSpace(hostAsToken)
	if hostAsToken == "" {
		hostAsToken = "g-cn"
	}
	resolvedUpstream := resolveRuleUpstream(targetHost, rule)

	switch strings.ToLower(strings.TrimSpace(rule.SniPolicy)) {
	case "none":
		return ""
	case "original":
		return targetHost
	case "spoof":
		return targetHost
	case "fake":
		if strings.TrimSpace(rule.SniFake) != "" {
			return rule.SniFake
		}
		if rule.ECHEnabled {
			return targetHost
		}
		return hostAsToken
	case "upstream":
		if upstreamHost := firstUpstreamHost(targetHost, resolvedUpstream); upstreamHost != "" && !isLiteralIP(upstreamHost) {
			return upstreamHost
		}
		return targetHost
	}

	if strings.TrimSpace(rule.SniFake) != "" {
		return rule.SniFake
	}
	if resolvedUpstream != "" {
		if upstreamHost := firstUpstreamHost(targetHost, resolvedUpstream); upstreamHost != "" {
			if !isLiteralIP(upstreamHost) && upstreamHost != targetHost {
				return upstreamHost
			}
		}
	}
	return targetHost
}
