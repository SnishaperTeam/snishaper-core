package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/SnishaperTeam/snishaper-core/config"

	utls "github.com/refraction-networking/utls"
)

// ---------------------------------------------------------------------------
// BlindSessionCache – per-host session ticket injection for migration mode
// ---------------------------------------------------------------------------

type migrationSessionCache struct {
	mu         sync.Mutex
	sessions   map[string]*tls.ClientSessionState
	activeHost string
}

func newMigrationSessionCache() *migrationSessionCache {
	return &migrationSessionCache{sessions: make(map[string]*tls.ClientSessionState)}
}

func (c *migrationSessionCache) setActiveHost(host string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.activeHost = host
}

func (c *migrationSessionCache) setSession(host string, s *tls.ClientSessionState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessions[host] = s
}

func (c *migrationSessionCache) deleteSession(host string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.sessions, host)
}

// Get returns the cached TLS session for the key.
func (c *migrationSessionCache) Get(sessionKey string) (*tls.ClientSessionState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := sessionKey
	if c.activeHost != "" {
		key = c.activeHost
	}
	s, ok := c.sessions[key]
	return s, ok
}

// Put stores a TLS session under the key.
func (c *migrationSessionCache) Put(sessionKey string, cs *tls.ClientSessionState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessions[sessionKey] = cs
}

// ---------------------------------------------------------------------------
// API response & session state reconstruction
// ---------------------------------------------------------------------------

type migrationSessionResponse struct {
	Ticket      string `json:"ticket"`
	Secret      string `json:"secret"`
	CipherSuite uint16 `json:"cipher_suite"`
	Version     uint16 `json:"version"`
	TargetIP    string `json:"target_ip"`
}

// errMigrationStateIncompatible 表示 crypto/tls.SessionState 缺少迁移依赖的
// 非导出字段（Go 版本变化），会话票据无法安全重建。
var errMigrationStateIncompatible = errors.New("migration session state incompatible with this Go crypto/tls")

// setUnexportedField 写入 crypto/tls.SessionState 的非导出字段。字段缺失时
// 返回错误而不是静默跳过：半初始化的票据会在握手里变成静默的坏连接。
func setUnexportedField[T any](obj any, fieldName string, value T) error {
	f := reflect.ValueOf(obj).Elem().FieldByName(fieldName)
	if !f.IsValid() {
		return fmt.Errorf("%w: missing field %q", errMigrationStateIncompatible, fieldName)
	}
	*(*T)(unsafe.Pointer(f.UnsafeAddr())) = value
	return nil
}

func buildMigrationSessionState(brand config.Brand, resp migrationSessionResponse) (*tls.ClientSessionState, error) {
	ticketBytes, err := hex.DecodeString(resp.Ticket)
	if err != nil {
		return nil, fmt.Errorf("decode ticket: %w", err)
	}
	secretBytes, err := hex.DecodeString(resp.Secret)
	if err != nil {
		return nil, fmt.Errorf("decode secret: %w", err)
	}

	state := &tls.SessionState{}
	if err := setUnexportedField(state, "secret", secretBytes); err != nil {
		return nil, err
	}
	if err := setUnexportedField(state, "version", resp.Version); err != nil {
		return nil, err
	}
	if err := setUnexportedField(state, "cipherSuite", resp.CipherSuite); err != nil {
		return nil, err
	}
	if err := setUnexportedField(state, "isClient", true); err != nil {
		return nil, err
	}
	if err := setUnexportedField(state, "createdAt", uint64(time.Now().Unix())); err != nil {
		return nil, err
	}
	if err := setUnexportedField(state, "extMasterSecret", true); err != nil {
		return nil, err
	}

	// Populate PeerCertificates with a dummy self-signed cert to avoid panics.
	// 尽力而为：证书缺失只会影响个别 API，不作为致命错误。
	if dummy, err := generateMigrationDummyCert(brand); err == nil {
		if parsed, err := x509.ParseCertificate(dummy.Certificate[0]); err == nil {
			_ = setUnexportedField(state, "peerCertificates", []*x509.Certificate{parsed})
		}
	}

	return tls.NewResumptionState(ticketBytes, state)
}

func generateMigrationDummyCert(brand config.Brand) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{Organization: []string{brand.Display() + " Migration"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

// ---------------------------------------------------------------------------
// handleMigration – main entry point for migration mode
// ---------------------------------------------------------------------------

// migrationPeerVerifier verifies the upstream certificate on full (non-resumed)
// migration handshakes. TLS skips this callback when the session is resumed,
// where no certificate is sent; a full handshake must still prove the upstream
// identity or an on-path attacker can impersonate any migrated site.
func migrationPeerVerifier(realName string, cfg CertVerifyConfig) func([][]byte, [][]*x509.Certificate) error {
	if cfg.IsZero() {
		// The SNI is deliberately faked or absent, so only the chain can be
		// checked against the system roots.
		cfg = CertVerifyConfig{Mode: "chain_only"}
	}
	verify := buildVerifyConnection(realName, cfg)
	if verify == nil {
		return nil
	}
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		certs := make([]*x509.Certificate, 0, len(rawCerts))
		for _, raw := range rawCerts {
			cert, err := x509.ParseCertificate(raw)
			if err != nil {
				return err
			}
			certs = append(certs, cert)
		}
		return verify(utls.ConnectionState{PeerCertificates: certs})
	}
}

func (p *ProxyServer) handleMigration(clientConn net.Conn, host, port string, rule Rule) {
	defer func() {
		if r := recover(); r != nil {
			p.tracef("[Migration] Panic: %v", r)
			clientConn.Close()
		}
	}()

	if !p.rules.GetMigrationEnabled() {
		p.tracef("[Migration] Service disabled")
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\nMigration service is disabled"))
		clientConn.Close()
		return
	}
	migrationServer := strings.TrimSpace(p.rules.GetMigrationServer())
	if migrationServer == "" {
		p.tracef("[Migration] Server URL not configured")
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\nMigration server URL not configured"))
		clientConn.Close()
		return
	}

	p.tracef("[Migration] Handling %s:%s (sni_fake=%q)", host, port, rule.SniFake)

	// 1. Resolve target IP locally
	resolvedIP := p.resolveMigrationIP(host, rule)
	if resolvedIP == "" {
		p.tracef("[Migration] Cannot resolve %s", host)
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\nDNS resolution failed"))
		clientConn.Close()
		return
	}
	p.tracef("[Migration] %s -> %s", host, resolvedIP)

	// 2. Self-healing loop (max 2 attempts)
	// Use persistent cache across requests, create if nil
	p.migrationCacheInitOnce.Do(func() {
		if p.migrationCache == nil {
			p.migrationCache = newMigrationSessionCache()
		}
	})
	cache := p.migrationCache
	var upstreamConn net.Conn

	for attempt := 1; attempt <= 2; attempt++ {
		p.tracef("[Migration] Attempt %d/2", attempt)

		// 2a. Check cache first, only fetch from API if no valid ticket
		var targetIP string
		cache.setActiveHost(host)
		if cachedState, ok := cache.Get(host); ok && cachedState != nil {
			p.tracef("[Migration] Using cached ticket for %s", host)
		} else {
			// Fetch ticket from remote API
			fetchedIP, apiErr := p.fetchMigrationTicket(cache, host, port, migrationServer, resolvedIP)
			if apiErr != nil {
				p.tracef("[Migration] Ticket fetch failed: %v", apiErr)
				cache.setActiveHost("")
				if errors.Is(apiErr, errMigrationStateIncompatible) {
					// 会话状态无法安全重建：放弃迁移，退回普通（非迁移）
					// 拨号路径，而不是拿半残票据继续。
					p.tracef("[Migration] Session state incompatible, falling back to normal dial for %s", host)
					p.migrationFallbackDial(clientConn, host, port, rule)
					return
				}
				if attempt == 2 {
					_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\nFailed to acquire session ticket"))
					clientConn.Close()
					return
				}
				continue
			}
			targetIP = fetchedIP
		}
		cache.setActiveHost("")

		dialIP := targetIP
		if dialIP == "" {
			dialIP = resolvedIP
		}

		// 2b. Dial target directly
		connectAddr := net.JoinHostPort(dialIP, port)
		rawConn, err := p.dialWithRule(context.Background(), "tcp", connectAddr, rule)
		if err != nil {
			p.tracef("[Migration] Dial %s failed: %v", connectAddr, err)
			cache.deleteSession(host)
			if attempt == 2 {
				_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\nTCP connect failed"))
				clientConn.Close()
				return
			}
			continue
		}

		// 2c. TLS handshake with session resumption
		cache.setActiveHost(host)
		tlsConfig := &tls.Config{
			ServerName:         rule.SniFake,
			MinVersion:         tls.VersionTLS12,
			MaxVersion:         tls.VersionTLS12,
			ClientSessionCache: cache,
			// InsecureSkipVerify is required because the SNI is faked, so
			// normal hostname verification cannot succeed. The callback below
			// still verifies the chain on every full handshake.
			InsecureSkipVerify:    true,
			VerifyPeerCertificate: migrationPeerVerifier(host, rule.CertVerify),
		}

		rawConn.SetDeadline(time.Now().Add(10 * time.Second))
		tlsConn := tls.Client(rawConn, tlsConfig)
		handshakeErr := tlsConn.Handshake()
		cache.setActiveHost("")

		if handshakeErr != nil {
			p.tracef("[Migration] TLS handshake failed: %v", handshakeErr)
			tlsConn.Close()
			rawConn.Close()
			cache.deleteSession(host)
			if attempt == 2 {
				_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\nTLS handshake failed"))
				clientConn.Close()
				return
			}
			continue
		}

		rawConn.SetDeadline(time.Time{})
		cs := tlsConn.ConnectionState()
		p.tracef("[Migration] Handshake OK DidResume=%v", cs.DidResume)

		// DidResume=false just means session ticket was not accepted;
		// the TLS handshake still succeeded and the connection is usable.
		// Following blindtls convention: treat any successful handshake as OK.
		upstreamConn = tlsConn
		break
	}

	if upstreamConn == nil {
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\nMigration failed"))
		clientConn.Close()
		return
	}

	// 3. 200 to browser
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		clientConn.Close()
		upstreamConn.Close()
		return
	}

	// 4. MITM with browser
	if p.certGenerator != nil {
		caCert := p.certGenerator.GetCACert()
		caKey := p.certGenerator.GetCAKey()
		if caCert != nil && caKey != nil {
			mitmCert, err := p.generateCert(host, caCert, caKey)
			if err == nil {
				browserTLS := tls.Server(clientConn, &tls.Config{
					Certificates: []tls.Certificate{*mitmCert},
				})
				if err := browserTLS.Handshake(); err == nil {
					p.directTunnel(browserTLS, upstreamConn)
					return
				}
			}
		}
	}

	// Fallback: raw tunnel (browser sees upstream TLS as-is)
	p.directTunnel(clientConn, upstreamConn)
}

// migrationFallbackDial abandons session resumption and handles the flow the
// way the non-migration path would: plain dial + transparent tunnel.
func (p *ProxyServer) migrationFallbackDial(clientConn net.Conn, host, port string, rule Rule) {
	targetAddr := net.JoinHostPort(host, port)
	cr := p.prepareConnect(host, targetAddr, rule)
	if err := p.dialUpstream(context.Background(), cr); err != nil {
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\nUpstream connect failed"))
		clientConn.Close()
		return
	}
	p.handleTransparent(clientConn, cr.conn, host, rule)
}

// resolveMigrationIP resolves the target host to an IP.
// Priority: rule upstream IP > local DNS resolution.
func (p *ProxyServer) resolveMigrationIP(host string, rule Rule) string {
	// 1. If rule has upstream IPs, use the first literal IP directly
	for _, raw := range append(append([]string(nil), rule.Upstreams...), rule.Upstream) {
		upstream := strings.TrimSpace(raw)
		if upstream == "" || strings.EqualFold(upstream, "DIRECT") {
			continue
		}
		// upstream may be "ip:port" or just "ip"
		ip, _, err := net.SplitHostPort(upstream)
		if err != nil {
			ip = upstream // no port, treat as raw IP/hostname
		}
		if net.ParseIP(ip) != nil {
			return ip
		}
	}

	// 2. Fallback to DNS resolution
	candidates := p.resolveDomainCandidates(context.Background(), host, "443", rule.DNSMode)
	for _, c := range candidates {
		ip, _, err := net.SplitHostPort(c)
		if err == nil && ip != "" {
			return ip
		}
	}
	// Fallback to system resolver
	ips, err := net.LookupIP(host)
	if err == nil && len(ips) > 0 {
		return ips[0].String()
	}
	return ""
}

// fetchMigrationTicket retrieves session credentials from the remote API.
func (p *ProxyServer) fetchMigrationTicket(cache *migrationSessionCache, host, port, server, resolvedIP string) (string, error) {
	target := net.JoinHostPort(host, port)
	query := url.Values{}
	query.Set("target", target)
	query.Set("ip", resolvedIP)
	apiURL := server + "?" + query.Encode()
	p.tracef("[Migration] GET %s", apiURL)

	httpClient := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequest(http.MethodGet, apiURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36")

	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("API %d: %s", resp.StatusCode, string(body))
	}

	var sessionResp migrationSessionResponse
	if err := json.NewDecoder(resp.Body).Decode(&sessionResp); err != nil {
		return "", err
	}

	cs, err := buildMigrationSessionState(p.brand, sessionResp)
	if err != nil {
		return "", err
	}
	cache.setSession(host, cs)
	return sessionResp.TargetIP, nil
}
