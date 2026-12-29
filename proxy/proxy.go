package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/SnishaperTeam/snishaper-core/cfpool"
	"github.com/SnishaperTeam/snishaper-core/config"
	"github.com/SnishaperTeam/snishaper-core/dohresolver"
	"github.com/SnishaperTeam/snishaper-core/log"
	"github.com/SnishaperTeam/snishaper-core/netiface"
	"github.com/SnishaperTeam/snishaper-core/quicrewrite"
	"github.com/SnishaperTeam/snishaper-core/tlsfrag"

	"github.com/miekg/dns"
	utls "github.com/refraction-networking/utls"
	"github.com/things-go/go-socks5"
)

// tunnelBufPool provides reusable 128KB buffers for tunnel data copying
// to reduce memory allocation and GC pressure in high-concurrency scenarios.
// It is a pure buffer pool: written once at init, never mutated afterwards.
var tunnelBufPool = sync.Pool{
	New: func() interface{} {
		buf := make([]byte, 128*1024)
		return &buf
	},
}

// CertGenerator provides the CA material needed to issue MITM leaf certificates.
type CertGenerator interface {
	GetCACert() *x509.Certificate
	GetCAKey() interface{}
	IsCAInstalled() bool
}

type connectResult struct {
	effectiveMode  string
	targetHost     string
	targetAddr     string
	rule           Rule
	dialCandidates []string
	dialAddr       string
	conn           net.Conn
	// tunnelled marks conn as already established through a subscription
	// node, so MITM must reuse it instead of re-dialling the target.
	tunnelled bool
}

// DNSNode describes a DoH upstream node.
type DNSNode struct {
	ID            string           `json:"id"`
	Name          string           `json:"name"`
	URL           string           `json:"url"`
	SNI           string           `json:"sni,omitempty"`
	IPs           []string         `json:"ips,omitempty"`
	ECHEnabled    bool             `json:"ech_enabled"`
	ECHProfileID  string           `json:"ech_profile_id,omitempty"`
	ECHAutoUpdate bool             `json:"ech_auto_update"`
	QUIC          bool             `json:"quic"`
	Enabled       bool             `json:"enabled"`
	CertVerify    CertVerifyConfig `json:"cert_verify,omitempty"`
}

// CloudflareConfig holds the Cloudflare IP pool settings.
type CloudflareConfig struct {
	PreferredIPs []string  `json:"preferred_ips"`
	AutoUpdate   bool      `json:"auto_update"`
	APIKey       string    `json:"api_key"`
	DNSNodes     []DNSNode `json:"dns_nodes,omitempty"`
}

// IPPoolConfig holds the settings of a named IP pool (cloudfront or a
// user-defined CDN pool). Pools without a fetch endpoint are manual-only.
type IPPoolConfig struct {
	Name         string   `json:"name"`
	PreferredIPs []string `json:"preferred_ips"`
	AutoUpdate   bool     `json:"auto_update"`
	APIKey       string   `json:"api_key,omitempty"`
	// URL is an optional plain-text IP subscription link (one entry per
	// line, entries may carry ports). When set it takes precedence over the
	// wetest.vip CDN fetch endpoint.
	URL string `json:"url,omitempty"`
}

// TUNConfig holds the TUN mode settings.
type TUNConfig struct {
	Enabled               bool     `json:"enabled"`
	MTU                   int      `json:"mtu,omitempty"`
	DNSHijack             bool     `json:"dns_hijack,omitempty"`
	AutoRoute             bool     `json:"auto_route,omitempty"`
	StrictRoute           bool     `json:"strict_route,omitempty"`
	InterfaceName         string   `json:"interface_name,omitempty"`
	ExcludeInterfaces     []string `json:"exclude_interface,omitempty"`
	RouteExcludeAddresses []string `json:"route_exclude_address,omitempty"`
	Stack                 string   `json:"stack,omitempty"`
	AdapterName           string   `json:"adapter_name,omitempty"`
}

// FragmentConfig holds TLS record fragmentation settings.
type FragmentConfig struct {
	NumRecords   int   `json:"num_records"`
	NumSegments  int   `json:"num_segments"`
	IntervalMs   *int  `json:"interval_ms,omitempty"`
	ModMinorVer  *bool `json:"mod_minor_ver,omitempty"`
	OOB          *bool `json:"oob,omitempty"`
	OOBEx        *bool `json:"oob_ex,omitempty"`
	HeaderSplit  *bool `json:"header_split,omitempty"`
	AltRecordVer *bool `json:"alt_record_ver,omitempty"`
	PaddingLen   *int  `json:"padding_len,omitempty"`
	TrailingDot  *bool `json:"trailing_dot,omitempty"`
	HideSNI      *bool `json:"hide_sni,omitempty"`
	// Randomize re-rolls the numeric parameters (records / segments /
	// interval) once per pseudo-random time window, so the fragmentation
	// fingerprint keeps changing without manual edits.
	Randomize *bool `json:"randomize,omitempty"`
	// RandomMinSecs / RandomMaxSecs bound the re-roll window length in
	// seconds; unset values fall back to 30 / 300.
	RandomMinSecs int `json:"random_min_secs,omitempty"`
	RandomMaxSecs int `json:"random_max_secs,omitempty"`
}

// ModMinorVerEnabled reports whether TLS minor-version modification is on.
func (c FragmentConfig) ModMinorVerEnabled() bool {
	return c.ModMinorVer == nil || *c.ModMinorVer
}

// OOBEnabled reports whether the out-of-band first-byte trick is enabled.
func (c FragmentConfig) OOBEnabled() bool {
	return c.OOB != nil && *c.OOB
}

// OOBExEnabled reports whether the extended out-of-band mode is enabled.
func (c FragmentConfig) OOBExEnabled() bool {
	return c.OOBEx != nil && *c.OOBEx
}

// HeaderSplitEnabled reports whether the first record boundary falls inside
// the handshake header (CircumVolve header split).
func (c FragmentConfig) HeaderSplitEnabled() bool {
	return c.HeaderSplit != nil && *c.HeaderSplit
}

// AltRecordVerEnabled reports whether records carry per-record version bytes
// (0x0303 then 0x0301).
func (c FragmentConfig) AltRecordVerEnabled() bool {
	return c.AltRecordVer != nil && *c.AltRecordVer
}

// PaddingLenInt returns the RFC 7685 padding size appended to the ClientHello.
func (c FragmentConfig) PaddingLenInt() int {
	if c.PaddingLen == nil || *c.PaddingLen < 0 {
		return 0
	}
	return *c.PaddingLen
}

// TrailingDotEnabled reports whether a trailing dot is appended to the SNI.
func (c FragmentConfig) TrailingDotEnabled() bool {
	return c.TrailingDot != nil && *c.TrailingDot
}

// HideSNIEnabled reports whether the server_name extension is removed.
func (c FragmentConfig) HideSNIEnabled() bool {
	return c.HideSNI != nil && *c.HideSNI
}

// RandomizeEnabled reports whether the numeric fragmentation parameters are
// re-rolled once per pseudo-random time window.
func (c FragmentConfig) RandomizeEnabled() bool {
	return c.Randomize != nil && *c.Randomize
}

// Interval returns the delay between fragmented records.
func (c FragmentConfig) Interval() time.Duration {
	if c.IntervalMs == nil {
		return tlsfrag.DefaultTLSRFSendInterval
	}
	return time.Duration(*c.IntervalMs) * time.Millisecond
}

// IntervalMillis returns the inter-record delay in milliseconds.
func (c FragmentConfig) IntervalMillis() int {
	if c.IntervalMs == nil {
		return int(tlsfrag.DefaultTLSRFSendInterval / time.Millisecond)
	}
	return *c.IntervalMs
}

// QUICRewriteConfig holds per-site QUIC Initial rewrite switches (CircumVolve
// QUIC rewrite, applied on the TUN fake-ip UDP path). Each switch mirrors a
// quicrewrite.Strategies flag; nil means off. A config with no switch on
// passes Initials through untouched.
type QUICRewriteConfig struct {
	ReservedBits   *bool `json:"reserved_bits,omitempty"`
	PrependACK     *bool `json:"prepend_ack,omitempty"`
	DecoyCrypto    *bool `json:"decoy_crypto,omitempty"`
	FragmentCrypto *bool `json:"fragment_crypto,omitempty"`
	DoubleHello    *bool `json:"double_hello,omitempty"`
	PunycodeSNI    *bool `json:"punycode_sni,omitempty"`
}

// AnyEnabled reports whether at least one QUIC rewrite switch is on. A nil
// config enables nothing.
func (c *QUICRewriteConfig) AnyEnabled() bool {
	if c == nil {
		return false
	}
	return (c.ReservedBits != nil && *c.ReservedBits) ||
		(c.PrependACK != nil && *c.PrependACK) ||
		(c.DecoyCrypto != nil && *c.DecoyCrypto) ||
		(c.FragmentCrypto != nil && *c.FragmentCrypto) ||
		(c.DoubleHello != nil && *c.DoubleHello) ||
		(c.PunycodeSNI != nil && *c.PunycodeSNI)
}

// Strategies converts the switches into quicrewrite strategies. A nil config
// yields the all-off strategies.
func (c *QUICRewriteConfig) Strategies() quicrewrite.Strategies {
	if c == nil {
		return quicrewrite.Strategies{}
	}
	return quicrewrite.Strategies{
		ReservedBits:   c.ReservedBits != nil && *c.ReservedBits,
		PrependACK:     c.PrependACK != nil && *c.PrependACK,
		DecoyCrypto:    c.DecoyCrypto != nil && *c.DecoyCrypto,
		FragmentCrypto: c.FragmentCrypto != nil && *c.FragmentCrypto,
		DoubleHello:    c.DoubleHello != nil && *c.DoubleHello,
		PunycodeSNI:    c.PunycodeSNI != nil && *c.PunycodeSNI,
	}
}

// InterfaceConfig 把 TUN 设置转换为出站网卡选择配置。
//
// 注意：RouteExcludeAddresses **不能**参与网卡选择。它是"不要把这些网段路由进
// TUN"的路由排除（例如把内网 192.168.0.0/16 留在物理网卡上），而 netiface 的
// ExcludeAddresses 语义是"持有这些地址的网卡不得作为出站网卡"。两者混用时，
// 用户为放行内网而填的 192.168.0.0/16 会把唯一一张家用路由网卡直接排除掉，
// 表现为 TUN 启动后所有出站连接失败。
func (c TUNConfig) InterfaceConfig() netiface.Config {
	return c.InterfaceConfigFor(config.Brand{})
}

// InterfaceConfigFor is InterfaceConfig for a branded embedder: brand decides
// which interfaces are recognised as our own TUN device and thus never used as
// an outbound uplink.
func (c TUNConfig) InterfaceConfigFor(brand config.Brand) netiface.Config {
	return netiface.Config{
		Brand:             brand.Resolve(),
		ExcludeInterfaces: c.ExcludeInterfaces,
		ForceInterface:    c.InterfaceName,
	}
}

// RouteExcludePrefixes parses RouteExcludeAddresses into IPv4 and IPv6 prefixes.
func (c TUNConfig) RouteExcludePrefixes() ([]netip.Prefix, []netip.Prefix) {
	var ipv4, ipv6 []netip.Prefix
	for _, raw := range c.RouteExcludeAddresses {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		if !strings.Contains(value, "/") {
			if addr, err := netip.ParseAddr(value); err == nil {
				bits := 32
				if addr.Is6() {
					bits = 128
				}
				prefix := netip.PrefixFrom(addr.Unmap(), bits)
				if addr.Is6() {
					ipv6 = append(ipv6, prefix)
				} else {
					ipv4 = append(ipv4, prefix)
				}
				continue
			}
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			continue
		}
		prefix = prefix.Masked()
		if prefix.Addr().Is6() {
			ipv6 = append(ipv6, prefix)
		} else {
			ipv4 = append(ipv4, prefix)
		}
	}
	return ipv4, ipv6
}

// TUNStatus reports the current TUN device status.
type TUNStatus struct {
	Supported bool   `json:"supported"`
	Running   bool   `json:"running"`
	Enabled   bool   `json:"enabled"`
	Driver    string `json:"driver,omitempty"`
	Message   string `json:"message,omitempty"`
}

// ECHProfile stores a persisted ECH configuration profile.
type ECHProfile struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Config          string `json:"config"`
	DiscoveryDomain string `json:"discovery_domain,omitempty"`
	DoHUpstream     string `json:"doh_upstream,omitempty"`
	AutoUpdate      bool   `json:"auto_update"`
}

// SettingsConfig holds application-level settings.
type SettingsConfig struct {
	// ConfigVersion 显式配置模式版本（缺失 = 0，legacy），与 RulesConfig
	// 的同名字段语义一致。
	ConfigVersion                 int               `json:"config_version,omitempty"`
	ListenPort                    string            `json:"listen_port"`
	ListenAddress                 string            `json:"listen_address,omitempty"`
	CloseToTray                   *bool             `json:"close_to_tray,omitempty"`
	HibernateOnClose              *bool             `json:"hibernate_on_close,omitempty"`
	AutoStart                     *bool             `json:"auto_start,omitempty"`
	AutoStartMethod               string            `json:"auto_start_method,omitempty"`
	ShowMainWindowOnAutoStart     *bool             `json:"show_main_window_on_auto_start,omitempty"`
	AutoEnableProxyOnAutoStart    *bool             `json:"auto_enable_proxy_on_auto_start,omitempty"`
	AutoEnableSysProxyOnAutoStart *bool             `json:"auto_enable_sysproxy_on_auto_start,omitempty"`
	AutoUpdateRules               *bool             `json:"auto_update_rules,omitempty"`
	AutoRouting                   AutoRoutingConfig `json:"auto_routing,omitempty"`
	TUN                           TUNConfig         `json:"tun,omitempty"`
	Fragment                      FragmentConfig    `json:"fragment,omitempty"`
	Language                      string            `json:"language,omitempty"`
	Theme                         string            `json:"theme,omitempty"`
	AppearanceMode                string            `json:"appearance_mode,omitempty"`
	CloudflareConfig              CloudflareConfig  `json:"cloudflare_config,omitempty"`
	IPPools                       []IPPoolConfig    `json:"ip_pools,omitempty"`
	MigrationEnabled              *bool             `json:"migration_enabled,omitempty"`
	MigrationServer               string            `json:"migration_server,omitempty"`
	DefaultDNSMode                string            `json:"default_dns_mode,omitempty"` // "" = DoH（默认）；"system" = 未命中规则的直连流量用系统 DNS
	// RespectSystemHosts makes domain resolution consult the OS hosts file
	// before DoH/system DNS and keeps hosts-mapped domains off proxy routes.
	RespectSystemHosts   bool   `json:"respect_system_hosts,omitempty"`
	UpdateChannel        string `json:"update_channel,omitempty"`
	DownloadSource       string `json:"download_source,omitempty"`
	CustomDownloadSource string `json:"custom_download_source,omitempty"`
}

// NAT64Profile stores a NAT64 prefix configuration.
type NAT64Profile struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Prefix string `json:"prefix"`
}

// Rule defines the proxy strategy for a domain or site group.
type Rule struct {
	Domain             string           `json:"domain"`
	Upstream           string           `json:"upstream,omitempty"`
	Upstreams          []string         `json:"upstreams,omitempty"`
	DNSMode            string           `json:"dns_mode,omitempty"`
	Mode               string           `json:"mode"` // "mitm", "transparent", "tls-rf", "quic", "direct"
	SniFake            string           `json:"sni_fake,omitempty"`
	ConnectPolicy      string           `json:"connect_policy,omitempty"`
	SniPolicy          string           `json:"sni_policy,omitempty"`
	Enabled            bool             `json:"enabled"`
	SiteID             string           `json:"site_id,omitempty"`
	ECHEnabled         bool             `json:"ech_enabled"`
	ECHProfileID       string           `json:"ech_profile_id,omitempty"`
	UseCFPool          bool             `json:"use_cf_pool"`
	ECHDiscoveryDomain string           `json:"ech_discovery_domain,omitempty"`
	ECHDoHUpstream     string           `json:"ech_doh_upstream,omitempty"`
	CertVerify         CertVerifyConfig `json:"cert_verify,omitempty"`
	ECHAutoUpdate      bool             `json:"ech_auto_update"`
	AutoRouted         bool             `json:"auto_routed,omitempty"`
	NAT64Enabled       bool             `json:"nat64_enabled"`
	NAT64ProfileID     string           `json:"nat64_profile_id,omitempty"`
	IPPool             string           `json:"ip_pool,omitempty"` // named pool: cloudfront or user-defined; takes precedence over UseCFPool
	// Process restricts this rule to connections whose client process base
	// name appears in this comma-separated list (e.g. "chrome.exe,msedge.exe").
	// Process rules outrank domain-only rules; empty means "any process".
	Process string `json:"process,omitempty"`
	// Frag 是这条规则自己的分片参数（仅 tls-rf 模式使用），nil 表示跟随全局。
	Frag *FragmentConfig `json:"frag,omitempty"`
	// QUIC 是这条规则的 QUIC Initial 重写开关（TUN fake-ip UDP 路径），
	// nil 或全关表示不重写（丢弃 fake-ip UDP，浏览器回退 TCP）。
	QUIC *QUICRewriteConfig `json:"quic,omitempty"`
}

// SiteGroup groups sites that share the same rule.
type SiteGroup struct {
	ID                 string           `json:"id"`
	Name               string           `json:"name"`
	Mode               string           `json:"mode"`
	DNSMode            string           `json:"dns_mode,omitempty"`
	SniFake            string           `json:"sni_fake,omitempty"`
	ConnectPolicy      string           `json:"connect_policy,omitempty"`
	SniPolicy          string           `json:"sni_policy,omitempty"`
	Domains            []string         `json:"domains"`
	ECHEnabled         bool             `json:"ech_enabled"`
	ECHProfileID       string           `json:"ech_profile_id,omitempty"`
	UseCFPool          bool             `json:"use_cf_pool"`
	ECHDiscoveryDomain string           `json:"ech_discovery_domain,omitempty"`
	ECHDoHUpstream     string           `json:"ech_doh_upstream,omitempty"`
	CertVerify         CertVerifyConfig `json:"cert_verify,omitempty"`
	Website            string           `json:"website,omitempty"`
	Enabled            bool             `json:"enabled"`
	Upstream           string           `json:"upstream,omitempty"`
	Upstreams          []string         `json:"upstreams,omitempty"`
	ECHDomain          string           `json:"ech_domain,omitempty"`
	NAT64Enabled       bool             `json:"nat64_enabled"`
	NAT64ProfileID     string           `json:"nat64_profile_id,omitempty"`
	IPPool             string           `json:"ip_pool,omitempty"`
	// Process restricts this site group to connections from the listed client
	// process base names (comma separated). See Rule.Process.
	Process string `json:"process,omitempty"`
	// Frag 是这个站点组自己的分片参数（仅 tls-rf 模式使用），nil 表示跟随全局。
	Frag *FragmentConfig `json:"frag,omitempty"`
	// QUIC 是这个站点组的 QUIC Initial 重写开关（TUN fake-ip UDP 路径）。
	QUIC *QUICRewriteConfig `json:"quic,omitempty"`
}

// Upstream defines an upstream proxy server.
type Upstream struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Type      string   `json:"type"` // "cf_preferred"
	Addresses []string `json:"addresses"`
	Enabled   bool     `json:"enabled"`
	Address   string   `json:"address,omitempty"`
}

// ProxyServer is the local proxy server core.
type ProxyServer struct {
	startStopMu       sync.Mutex
	Server            *http.Server
	listenAddr        string
	rules             *RuleManager
	running           bool
	mode              string
	mu                sync.RWMutex
	certCacheMu       sync.RWMutex
	certCache         map[string]*tls.Certificate
	certCacheOrder    []string // 证书缓存插入顺序，超限时按最老优先淘汰
	certCleanupCancel context.CancelFunc
	Fingerprint       string
	certGenerator     CertGenerator
	dohResolver       *dohresolver.FailoverResolver
	cfPool            *cfpool.CloudflarePool
	// ipPools holds named non-Cloudflare pools (cloudfront, user-defined CDNs),
	// keyed by pool name; rules reference them via Rule.IPPool.
	ipPools   map[string]*cfpool.CloudflarePool
	transport *http.Transport
	// candidateTransport 是 transport 的懒加载克隆，DialContext 按"请求上下文
	// 携带的候选+规则"拨号；所有明文 HTTP 请求共享它以复用连接池（受 p.mu 保护）。
	candidateTransport *http.Transport
	logCallback        func(string)
	logger             log.Logger
	bytesDown          int64
	bytesUp            int64
	certBypassMap      sync.Map
	// echRuntimeConfigs holds hot-patched ECH configs after server rejection
	// (keyed by profile ID or "host:<name>"). Preferred over persisted profiles
	// so a retry can take effect even when profile save fails or ID is empty.
	echRuntimeConfigs sync.Map
	socks5Server      *socks5.Server
	socks5Tracker     *socks5ConnTracker

	// 混合端口分发
	mainListener net.Listener
	httpChanLn   *chanListener
	socks5ChanLn *chanListener

	cfRefreshCallback func()
	cfRefreshing      atomic.Bool
	OnStop            func(error)

	// migrationCache holds persistent session tickets for migration mode,
	// keyed by host name. Tickets are reused across requests until they fail.
	migrationCache         *migrationSessionCache
	migrationCacheInitOnce sync.Once

	// conns 注册当前隧道连接，供连接查看器快照使用；容量有界。
	conns *connRegistry

	tunMode     bool
	ifaceConfig netiface.Config
	// iface 是网卡选择器实例；原单仓实现用包级缓存，库化后随 ProxyServer 实例化。
	iface *netiface.Selector
	// hosts caches the operating-system hosts file when RespectSystemHosts is on.
	hosts *hostsTable
	// brand 标识嵌入方产品名，出站网卡选择据此排除自家 TUN。
	brand config.Brand

	subscriptionDialer *subscriptionDialer
}

type dohProxyAdapter struct {
	p *ProxyServer
}

// DialWithRule adapts DoH resolver dials to the proxy dialer.
func (a *dohProxyAdapter) DialWithRule(ctx context.Context, network, addr string, rule dohresolver.Rule) (net.Conn, error) {
	r := Rule{
		SniFake:       rule.SniFake,
		ECHEnabled:    rule.ECHEnabled,
		ECHProfileID:  rule.ECHProfileID,
		ECHAutoUpdate: rule.ECHAutoUpdate,
		CertVerify:    rule.CertVerify,
	}
	return a.p.dialWithRule(ctx, network, addr, r)
}

// GetUConn adapts uTLS connection creation for the DoH resolver.
func (a *dohProxyAdapter) GetUConn(conn net.Conn, sni, verifyName string, rule dohresolver.Rule, allowUnknownAuthority bool, alpn string, ech []byte) *utls.UConn {
	r := Rule{
		SniFake:       rule.SniFake,
		ECHEnabled:    rule.ECHEnabled,
		ECHProfileID:  rule.ECHProfileID,
		ECHAutoUpdate: rule.ECHAutoUpdate,
		CertVerify:    rule.CertVerify,
	}
	return a.p.GetUConn(conn, sni, verifyName, r, allowUnknownAuthority, alpn, ech)
}

// ResolveRuleECHConfig returns the ECH config bytes configured for a host rule.
func (a *dohProxyAdapter) ResolveRuleECHConfig(host string, rule dohresolver.Rule) []byte {
	r := Rule{
		SniFake:       rule.SniFake,
		ECHEnabled:    rule.ECHEnabled,
		ECHProfileID:  rule.ECHProfileID,
		ECHAutoUpdate: rule.ECHAutoUpdate,
		CertVerify:    rule.CertVerify,
	}
	return a.p.resolveRuleECHConfig(host, r)
}

// UpdateECHProfileConfig pushes new ECH config bytes to rules using the profile.
func (a *dohProxyAdapter) UpdateECHProfileConfig(profileID string, configBytes []byte) {
	a.p.UpdateECHProfileConfig(profileID, configBytes)
}

// GetPhysicalBinding 返回与目标 IP 族匹配的出站网卡绑定信息（网卡 + 索引 + 源地址）。
// DoH QUIC 用它把 UDP socket 绑到物理网卡，绕过 TUN 避免流量回环。
func (a *dohProxyAdapter) GetPhysicalBinding(targetAddr string) (netiface.Binding, bool) {
	binding, err := a.p.iface.SelectForTarget(targetAddr, a.p.outboundInterfaceConfig(), a.p.netifaceLogf)
	if err != nil {
		return netiface.Binding{}, false
	}
	return binding, true
}

// SetTUNMode 设置 TUN 模式标记，启用后出站连接绑定物理网卡
func (p *ProxyServer) SetTUNMode(enabled bool) {
	cfg := netiface.Config{}
	if enabled && p.rules != nil {
		cfg = p.rules.GetTUNConfig().InterfaceConfigFor(p.brand)
	}

	p.iface.Invalidate()

	p.mu.Lock()
	p.tunMode = enabled
	p.ifaceConfig = cfg
	resolver := p.dohResolver
	p.mu.Unlock()

	// 出站网卡绑定发生变化：丢弃已缓存的 DoH 客户端，让后续查询按新绑定重建
	// （QUIC socket 的绑定在拨号时固化，复用会继续走旧网卡）。
	if resolver != nil {
		resolver.Close()
	}
}

func (p *ProxyServer) outboundInterfaceConfig() netiface.Config {
	p.mu.RLock()
	cfg := p.ifaceConfig
	p.mu.RUnlock()
	return cfg
}

// NewProxyServer creates a ProxyServer listening on addr. Optional settings
// are applied via functional options (WithLogger, WithRuleManager, ...).
func NewProxyServer(addr string, opts ...Option) *ProxyServer {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	p := &ProxyServer{
		listenAddr: addr,
		certCache:  make(map[string]*tls.Certificate),
		mode:       "direct",
		transport:  transport,
		logger:     log.Nop,
		iface:      netiface.NewSelector(),
		hosts:      newHostsTable(systemHostsPath()),
		conns:      newConnRegistry(),
	}
	applyProxyOptions(p, opts)

	// The direct HTTP path resolves names inside net/http, so the request-level
	// self-target check can be bypassed by a name that resolves to a local
	// address. Check the resolved socket address before connecting.
	dialer.Control = func(_, address string, _ syscall.RawConn) error {
		if p.isSelfTarget(address) {
			return fmt.Errorf("refusing to dial proxy's own listen address %s", address)
		}
		return nil
	}

	p.dohResolver = dohresolver.NewFailoverResolver(&dohProxyAdapter{p: p}, func() []dohresolver.DNSNode {
		if p.rules == nil {
			return nil
		}
		var nodes []dohresolver.DNSNode
		for _, node := range p.rules.GetDNSNodes() {
			nodes = append(nodes, dohresolver.DNSNode{
				Name:          node.Name,
				URL:           node.URL,
				SNI:           node.SNI,
				IPs:           node.IPs,
				ECHEnabled:    node.ECHEnabled,
				ECHProfileID:  node.ECHProfileID,
				ECHAutoUpdate: node.ECHAutoUpdate,
				QUIC:          node.QUIC,
				Enabled:       node.Enabled,
				CertVerify:    node.CertVerify,
			})
		}
		return nodes
	})

	return p
}

// SetRuleManager attaches the rule manager used for per-domain decisions.
func (p *ProxyServer) SetRuleManager(rm *RuleManager) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rules = rm
}

// SetCertGenerator attaches the MITM certificate generator.
func (p *ProxyServer) SetCertGenerator(cg CertGenerator) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.certGenerator = cg
}

// SetLogCallback sets the function that receives log lines.
func (p *ProxyServer) SetLogCallback(cb func(string)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.logCallback = cb
}

// netifaceLogf adapts tracef to the plain func(string) logger netiface expects.
func (p *ProxyServer) netifaceLogf(line string) {
	p.tracef("%s", line)
}

func (p *ProxyServer) tracef(format string, args ...interface{}) {
	p.mu.RLock()
	cb := p.logCallback
	logger := p.logger
	p.mu.RUnlock()
	if cb != nil {
		cb(fmt.Sprintf(format, args...))
		return
	}
	if logger != nil {
		logger.Printf(format, args...)
	}
}

// SetLogger injects the fallback logger used when no log callback is set.
func (p *ProxyServer) SetLogger(l log.Logger) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.logger = l
}

// UpdateCloudflareIPPool applies a set of Cloudflare IPs to the pool, creating
// it on first use. It is the single entry point for every pool update: the GUI
// startup path, the core runtime, the rules file watcher and the API refresh all
// go through here. An empty list leaves an existing pool untouched.
//
// There used to be a second entry point gated on CloudflareConfig.AutoUpdate,
// and the core runtime used that one. With auto-update off — the normal setup
// for a user who pinned their own preferred IPs — that path never created the
// pool, so every use_cf_pool rule silently fell back to DNS while the GUI copy
// of the pool looked healthy. One entry point removes the chance of the two
// copies disagreeing again. AutoUpdate now only governs whether fresh IPs are
// pulled from the API.
func (p *ProxyServer) UpdateCloudflareIPPool(ips []string) {
	if len(ips) == 0 {
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cfPool == nil {
		p.cfPool = cfpool.NewCloudflarePool(ips)
		return
	}
	p.cfPool.UpdateIPs(ips)
	p.cfPool.SetLastFetchTime(time.Now())
}

// SetCFPoolFetchTime records when the IP list was last fetched.
func (p *ProxyServer) SetCFPoolFetchTime(t time.Time) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.cfPool != nil {
		p.cfPool.SetLastFetchTime(t)
	}
}

// GetCFPool returns the Cloudflare IP pool, creating it if needed.
func (p *ProxyServer) GetCFPool() *cfpool.CloudflarePool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.cfPool
}

// CFPoolUsable returns true when the CF pool exists and has IPs. A stale pool
// stays usable as a dial source; staleness only asks for a background refresh.
func (p *ProxyServer) CFPoolUsable() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.cfPool != nil && p.cfPool.HasIPs()
}

// maybeRefreshCFPoolAsync triggers an async IP refresh when the pool is stale.
func (p *ProxyServer) maybeRefreshCFPoolAsync() {
	p.mu.RLock()
	stale := p.cfPool == nil || !p.cfPool.HasIPs() || p.cfPool.IsStale(24*time.Hour)
	cb := p.cfRefreshCallback
	p.mu.RUnlock()
	if !stale || cb == nil || !p.cfRefreshing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer p.cfRefreshing.Store(false)
		cb()
	}()
}

// SetCFRefreshCallback sets the function invoked after the pool refreshes.
func (p *ProxyServer) SetCFRefreshCallback(cb func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cfRefreshCallback = cb
}

// SetListenAddr sets the listen address, refusing to change it while running.
func (p *ProxyServer) SetListenAddr(addr string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.running {
		return fmt.Errorf("cannot change address while proxy is running")
	}
	p.listenAddr = addr
	return nil
}

// TriggerCFHealthCheck starts an immediate pool health-check pass.
func (p *ProxyServer) TriggerCFHealthCheck() {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.cfPool != nil {
		p.cfPool.TriggerHealthCheck()
	}
}

// RemoveInvalidCFIPs drops failed IPs from the pool and returns the removal count.
func (p *ProxyServer) RemoveInvalidCFIPs() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cfPool != nil {
		return p.cfPool.RemoveInvalidIPs()
	}
	return 0
}

// GetAllCFIPsWithStats returns every pool IP with its statistics.
func (p *ProxyServer) GetAllCFIPsWithStats() []*cfpool.IPStats {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.cfPool != nil {
		return p.cfPool.GetAllIPsWithStats()
	}
	return nil
}

// UpdateIPPool applies a set of IPs to the named pool (cloudfront or a
// user-defined CDN pool), creating it on first use. An empty list leaves an
// existing pool untouched.
func (p *ProxyServer) UpdateIPPool(name string, ips []string) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || name == "cloudflare" || len(ips) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ipPools == nil {
		p.ipPools = make(map[string]*cfpool.CloudflarePool)
	}
	pool, ok := p.ipPools[name]
	if !ok || pool == nil {
		pool = cfpool.NewCloudflarePool(ips)
		p.ipPools[name] = pool
		if p.running {
			pool.Start()
		}
		return
	}
	if samePoolEntries(pool.GetAllIPs(), ips) {
		return
	}
	pool.UpdateIPs(ips)
	pool.SetLastFetchTime(time.Now())
}

// samePoolEntries reports whether the pool already holds exactly the incoming
// entry set (trimmed, blanks ignored), so a config reload with unchanged pool
// contents neither churns stats nor refreshes the fetch timestamp.
func samePoolEntries(existing, incoming []string) bool {
	want := make(map[string]struct{}, len(incoming))
	for _, entry := range incoming {
		if entry = strings.TrimSpace(entry); entry != "" {
			want[entry] = struct{}{}
		}
	}
	have := make(map[string]struct{}, len(existing))
	for _, entry := range existing {
		if entry = strings.TrimSpace(entry); entry != "" {
			have[entry] = struct{}{}
		}
	}
	if len(want) == 0 || len(want) != len(have) {
		return false
	}
	for entry := range want {
		if _, ok := have[entry]; !ok {
			return false
		}
	}
	return true
}

// GetIPPool returns the named pool, or nil when it does not exist.
func (p *ProxyServer) GetIPPool(name string) *cfpool.CloudflarePool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.ipPools[strings.ToLower(strings.TrimSpace(name))]
}

// IPPoolNames returns the names of all named pools.
func (p *ProxyServer) IPPoolNames() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	names := make([]string, 0, len(p.ipPools))
	for name := range p.ipPools {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// RemoveIPPool stops and drops the named pool. Rules still referencing it
// fall back to normal DNS dialing.
func (p *ProxyServer) RemoveIPPool(name string) {
	name = strings.ToLower(strings.TrimSpace(name))
	p.mu.Lock()
	defer p.mu.Unlock()
	pool, ok := p.ipPools[name]
	if !ok {
		return
	}
	delete(p.ipPools, name)
	if pool != nil {
		pool.Stop()
	}
}

// IPPoolUsable returns true when the named pool exists, has IPs, and is not
// stale (>1 day).
func (p *ProxyServer) IPPoolUsable(name string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return ipPoolUsable(p.ipPools[strings.ToLower(strings.TrimSpace(name))])
}

// GetIPPoolStats returns every IP of the named pool with its statistics.
func (p *ProxyServer) GetIPPoolStats(name string) []*cfpool.IPStats {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if pool := p.ipPools[strings.ToLower(strings.TrimSpace(name))]; pool != nil {
		return pool.GetAllIPsWithStats()
	}
	return nil
}

// SetIPPoolFetchTime records when the named pool's IP list was last fetched.
func (p *ProxyServer) SetIPPoolFetchTime(name string, t time.Time) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if pool := p.ipPools[strings.ToLower(strings.TrimSpace(name))]; pool != nil {
		pool.SetLastFetchTime(t)
	}
}

// TriggerIPPoolHealthCheck starts an immediate health-check pass on the named pool.
func (p *ProxyServer) TriggerIPPoolHealthCheck(name string) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if pool := p.ipPools[strings.ToLower(strings.TrimSpace(name))]; pool != nil {
		pool.TriggerHealthCheck()
	}
}

// RemoveInvalidIPPoolIPs drops failed IPs from the named pool and returns the
// removal count.
func (p *ProxyServer) RemoveInvalidIPPoolIPs(name string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if pool := p.ipPools[strings.ToLower(strings.TrimSpace(name))]; pool != nil {
		return pool.RemoveInvalidIPs()
	}
	return 0
}

// ipPoolUsable reports whether a pool can serve dials right now. Staleness
// only triggers a refresh; a pool with IPs remains a valid dial source.
func ipPoolUsable(pool *cfpool.CloudflarePool) bool {
	return pool != nil && pool.HasIPs()
}

// poolForRule resolves the pool a rule dials through: an explicit IPPool name
// wins, then the legacy UseCFPool flag, then none (DNS path).
func (p *ProxyServer) poolForRule(rule Rule) *cfpool.CloudflarePool {
	name := strings.ToLower(strings.TrimSpace(rule.IPPool))
	p.mu.RLock()
	defer p.mu.RUnlock()
	if name != "" {
		return p.ipPools[name]
	}
	if rule.UseCFPool {
		return p.cfPool
	}
	return nil
}

// GetListenAddr returns the current local listen address.
func (p *ProxyServer) GetListenAddr() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.listenAddr
}

// GetDoHResolver returns the DoH failover resolver.
func (p *ProxyServer) GetDoHResolver() *dohresolver.FailoverResolver {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.dohResolver
}

// UpdateECHProfileConfig stores fresh ECH config bytes on rules matching the profile.
func (p *ProxyServer) UpdateECHProfileConfig(profileID string, configBytes []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rules != nil {
		p.rules.UpdateECHProfileConfig(profileID, configBytes)
	}
}

// GetMode returns the current server mode.
func (p *ProxyServer) GetMode() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.mode
}

// SetMode sets the server mode, rejecting unknown values.
func (p *ProxyServer) SetMode(mode string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mode = mode
	return nil
}

// IsRunning reports whether the server is running.
func (p *ProxyServer) IsRunning() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.running
}

// Start brings up the proxy listeners and background workers.
func (p *ProxyServer) Start() error {
	p.startStopMu.Lock()
	defer p.startStopMu.Unlock()

	p.mu.Lock()
	if p.running {
		p.mu.Unlock()
		return nil
	}
	if p.rules == nil {
		p.mu.Unlock()
		return errors.New("proxy: rule manager not set; use WithRuleManager or SetRuleManager")
	}

	if p.cfPool != nil {
		p.cfPool.Start()
	}
	for _, pool := range p.ipPools {
		if pool != nil {
			pool.Start()
		}
	}

	listenAddr := p.listenAddr
	logger := p.logger
	p.mu.Unlock()

	// The mixed HTTP/SOCKS5 port has no authentication; binding it to a
	// non-loopback address exposes an open proxy to the local network.
	// Warn so embedders notice, without forbidding the (legal) choice.
	if host, _, splitErr := net.SplitHostPort(listenAddr); splitErr == nil {
		if ip := net.ParseIP(host); host == "" || (ip != nil && !ip.IsLoopback()) {
			logger.Printf("proxy: WARNING: unauthenticated mixed HTTP/SOCKS5 port listening on non-loopback %s is reachable from the network", listenAddr)
		}
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		if p.cfPool != nil {
			p.cfPool.Stop()
		}
		for _, pool := range p.ipPools {
			if pool != nil {
				pool.Stop()
			}
		}
		return fmt.Errorf("failed to listen on %s: %w", listenAddr, err)
	}

	httpChanLn := newChanListener(ln.Addr())
	socks5ChanLn := newChanListener(ln.Addr())

	httpSrv := &http.Server{
		Addr:    listenAddr,
		Handler: http.HandlerFunc(p.handleRequest),
		// 只保留读头超时（慢连接保护）。ReadTimeout/WriteTimeout 会给整个请求
		// 生命周期上 30s 死线：大文件经 handleHTTP 流式转发时（IDM 下载 http
		// 直链）必然在 30s 处被截断。CONNECT 请求 hijack 后会自行清空 deadline，
		// 不受影响。
		ReadHeaderTimeout: 30 * time.Second,
	}
	socks5Srv := p.newSocks5Server()
	socks5Tracker := &socks5ConnTracker{Listener: socks5ChanLn}

	p.mu.Lock()
	p.Server = httpSrv
	p.mainListener = ln
	p.httpChanLn = httpChanLn
	p.socks5ChanLn = socks5ChanLn
	p.socks5Server = socks5Srv
	p.socks5Tracker = socks5Tracker
	p.running = true
	p.mu.Unlock()

	// Periodic cert cache cleanup (异步化运行，解决永久阻塞)
	cleanupCtx, cleanupCancel := context.WithCancel(context.Background())
	p.certCleanupCancel = cleanupCancel
	go p.certCacheCleanup(cleanupCtx)

	go func() {
		defer func() {
			if r := recover(); r != nil {
				p.tracef("[Proxy] panic in HTTP server: %v", r)
			}
		}()
		p.tracef("[Proxy] HTTP server started on %s", listenAddr)
		serveErr := httpSrv.Serve(httpChanLn)
		p.mu.Lock()
		isUnexpected := serveErr != nil && serveErr != http.ErrServerClosed && p.running
		if p.Server == httpSrv {
			p.running = false
		}
		p.mu.Unlock()
		if isUnexpected {
			p.tracef("[Proxy] HTTP server stopped unexpectedly: %v", serveErr)
			if p.OnStop != nil {
				p.OnStop(serveErr)
			}
		} else if serveErr == http.ErrServerClosed {
			p.tracef("[Proxy] HTTP server closed normally")
		}
	}()

	go func() {
		defer func() {
			if r := recover(); r != nil {
				p.tracef("[Proxy] panic in SOCKS5 server: %v", r)
			}
		}()
		p.tracef("[Proxy] SOCKS5 server started on %s", listenAddr)
		if serveErr := socks5Srv.Serve(socks5Tracker); serveErr != nil {
			p.tracef("[Proxy] SOCKS5 server error: %v", serveErr)
		}
	}()

	go p.serveMixed(ln)

	return nil
}

func (p *ProxyServer) serveMixed(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go p.dispatchConn(conn)
	}
}

func (p *ProxyServer) dispatchConn(conn net.Conn) {
	defer func() {
		if r := recover(); r != nil {
			p.tracef("[Proxy] panic in dispatchConn: %v", r)
			_ = conn.Close()
		}
	}()

	br := bufio.NewReader(conn)
	firstByte, err := br.Peek(1)
	if err != nil {
		_ = conn.Close()
		return
	}

	wrapped := &peekedConn{Conn: conn, r: br}

	p.mu.RLock()
	httpChanLn := p.httpChanLn
	socks5ChanLn := p.socks5ChanLn
	p.mu.RUnlock()

	if firstByte[0] == 0x05 && socks5ChanLn != nil {
		select {
		case socks5ChanLn.ch <- wrapped:
		case <-socks5ChanLn.closed:
			_ = conn.Close()
		}
		return
	}

	if httpChanLn != nil {
		stat := &statConn{
			Conn:      wrapped,
			bytesDown: &p.bytesDown,
			bytesUp:   &p.bytesUp,
		}
		select {
		case httpChanLn.ch <- stat:
		case <-httpChanLn.closed:
			_ = conn.Close()
		}
		return
	}

	_ = conn.Close()
}

// Stop shuts down the proxy listeners and background workers.
func (p *ProxyServer) Stop() error {
	p.startStopMu.Lock()
	defer p.startStopMu.Unlock()

	p.mu.Lock()
	if !p.running {
		p.mu.Unlock()
		return nil
	}
	p.running = false

	// 停掉证书缓存清理协程，避免反复 Start/Stop 泄漏 goroutine
	if p.certCleanupCancel != nil {
		p.certCleanupCancel()
		p.certCleanupCancel = nil
	}

	if p.socks5Tracker != nil {
		_ = p.socks5Tracker.Close()
		p.socks5Tracker = nil
	}

	if p.cfPool != nil {
		p.cfPool.Stop()
	}
	for _, pool := range p.ipPools {
		if pool != nil {
			pool.Stop()
		}
	}

	// Release only the tunnels this server dialed: the WireGuard pool is
	// process-wide, and another embedded server may still be running.
	if p.rules != nil {
		if store := p.rules.GetSubscriptionStore(); store != nil {
			store.ReleaseWireguardDialers()
		}
	}

	mainLn := p.mainListener
	httpChanLn := p.httpChanLn
	socks5ChanLn := p.socks5ChanLn
	httpSrv := p.Server

	p.mainListener = nil
	p.httpChanLn = nil
	p.socks5ChanLn = nil
	p.Server = nil
	resolver := p.dohResolver
	p.mu.Unlock()

	// 释放复用的 DoH 客户端：QUIC transport、底层 UDP socket 与空闲 TCP 连接。
	// 不释放会在反复 Start/Stop 时持续泄漏连接与 goroutine。
	if resolver != nil {
		resolver.Close()
	}

	if mainLn != nil {
		_ = mainLn.Close()
	}
	if httpChanLn != nil {
		_ = httpChanLn.Close()
	}
	if socks5ChanLn != nil {
		_ = socks5ChanLn.Close()
	}

	var err error
	if httpSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err = httpSrv.Shutdown(ctx)
	}

	p.tracef("[Proxy] Server stopped")
	return err
}

type chanListener struct {
	ch     chan net.Conn
	addr   net.Addr
	closed chan struct{}
	once   sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		ch:     make(chan net.Conn, 128),
		addr:   addr,
		closed: make(chan struct{}),
	}
}

// Accept waits for the next connection or the listener close.
func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.ch:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// Close closes the listener channel, unblocking Accept, and closes every
// connection still queued in it — those were never accepted, so nothing else
// owns them.
func (l *chanListener) Close() error {
	l.once.Do(func() {
		close(l.closed)
		for {
			select {
			case conn := <-l.ch:
				if conn != nil {
					_ = conn.Close()
				}
			default:
				return
			}
		}
	})
	return nil
}

// Addr returns the listener address.
func (l *chanListener) Addr() net.Addr { return l.addr }

type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

// Read reads from the buffered reader.
func (c *peekedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

type statConn struct {
	net.Conn
	bytesDown *int64
	bytesUp   *int64
}

// Read reads from the client and counts the bytes as upstream traffic.
func (c *statConn) Read(p []byte) (n int, err error) {
	n, err = c.Conn.Read(p)
	if n > 0 {
		atomic.AddInt64(c.bytesUp, int64(n))
	}
	return n, err
}

// Write writes to the client and counts the bytes as downstream traffic.
func (c *statConn) Write(p []byte) (n int, err error) {
	n, err = c.Conn.Write(p)
	if n > 0 {
		atomic.AddInt64(c.bytesDown, int64(n))
	}
	return n, err
}

type bufferedReadConn struct {
	net.Conn
	reader io.Reader
}

// Read reads through the wrapped buffered reader.
func (c *bufferedReadConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

// WriteTo streams the buffered reader contents to w.
func (c *bufferedReadConn) WriteTo(w io.Writer) (int64, error) {
	return io.Copy(w, c.reader)
}

func enableKeepAlive(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
}

func wrapHijackedConn(conn net.Conn, rw *bufio.ReadWriter) net.Conn {
	enableKeepAlive(conn)
	if rw == nil || rw.Reader == nil || rw.Reader.Buffered() == 0 {
		return conn
	}
	n := rw.Reader.Buffered()
	buffered := make([]byte, n)
	_, _ = rw.Reader.Read(buffered)

	return &bufferedReadConn{
		Conn:   conn,
		reader: io.MultiReader(bytes.NewReader(buffered), conn),
	}
}

type socks5ConnTracker struct {
	net.Listener
	conns sync.Map
}

func (l *socks5ConnTracker) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.conns.Store(conn.RemoteAddr().String(), conn)
	return &socks5TrackedConn{Conn: conn, tracker: l}, nil
}

func (l *socks5ConnTracker) unregister(addr string) {
	l.conns.Delete(addr)
}

func (l *socks5ConnTracker) getConn(addr string) net.Conn {
	if v, ok := l.conns.Load(addr); ok {
		return v.(net.Conn)
	}
	return nil
}

func (l *socks5ConnTracker) Close() error {
	err := l.Listener.Close()
	l.conns.Range(func(key, value any) bool {
		if conn, ok := value.(net.Conn); ok {
			_ = conn.Close()
		}
		return true
	})
	return err
}

type socks5TrackedConn struct {
	net.Conn
	tracker *socks5ConnTracker
}

func (c *socks5TrackedConn) Close() error {
	c.tracker.unregister(c.RemoteAddr().String())
	return c.Conn.Close()
}

func generateID() string {
	return fmt.Sprintf("%d", time.Now().UnixNano())
}

func normalizeECHProfile(p *ECHProfile) {
	if p == nil {
		return
	}
	p.ID = strings.TrimSpace(p.ID)
	p.Name = strings.TrimSpace(p.Name)
	p.Config = strings.TrimSpace(p.Config)
	p.DiscoveryDomain = strings.TrimSpace(p.DiscoveryDomain)
	p.DoHUpstream = strings.TrimSpace(p.DoHUpstream)
}

func cleanWebsiteToken(token string) string {
	token = normalizeHost(token)
	token = strings.TrimPrefix(token, "*.")
	token = strings.TrimSuffix(token, "$")
	token = strings.Trim(token, "[]")
	if i := strings.Index(token, ":"); i >= 0 {
		token = token[:i]
	}
	return token
}

func tokenMatchesDomain(token, domain string) bool {
	token = cleanWebsiteToken(token)
	domain = cleanWebsiteToken(domain)
	if token == "" || domain == "" {
		return false
	}
	return token == domain || strings.HasSuffix(token, "."+domain)
}

func inferWebsiteFromSiteGroup(sg SiteGroup) string {
	tokens := []string{sg.Name, sg.Upstream, strings.Join(sg.Upstreams, ","), sg.SniFake}
	tokens = append(tokens, sg.Domains...)

	hasDomain := func(domains ...string) bool {
		for _, t := range tokens {
			for _, d := range domains {
				if tokenMatchesDomain(t, d) {
					return true
				}
			}
		}
		return false
	}

	switch {
	case hasDomain("google.com", "youtube.com", "gstatic.com", "googlevideo.com", "gvt1.com", "ytimg.com", "youtu.be", "ggpht.com"):
		return "google"
	case hasDomain("github.com", "githubusercontent.com", "githubassets.com", "github.io"):
		return "github"
	case hasDomain("telegram.org", "web.telegram.org", "cdn-telegram.org", "t.me", "telesco.pe", "tg.dev", "telegram.me"):
		return "telegram"
	case hasDomain("proton.me"):
		return "proton"
	case hasDomain("pixiv.net", "fanbox.cc", "pximg.net", "pixiv.org"):
		return "pixiv"
	case hasDomain("nyaa.si"):
		return "nyaa"
	case hasDomain("wikipedia.org", "wikimedia.org", "mediawiki.org", "wikibooks.org", "wikidata.org", "wikifunctions.org", "wikinews.org", "wikiquote.org", "wikisource.org", "wikiversity.org", "wikivoyage.org", "wiktionary.org"):
		return "wikipedia"
	case hasDomain("e-hentai.org", "exhentai.org", "ehgt.org", "hentaiverse.org", "ehwiki.org", "ehtracker.org"):
		return "ehentai"
	case hasDomain("facebook.com", "fbcdn.net", "instagram.com", "cdninstagram.com", "instagr.am", "ig.me", "whatsapp.com", "whatsapp.net"):
		return "meta"
	case hasDomain("twitter.com", "x.com", "t.co", "twimg.com"):
		return "x"
	case hasDomain("steamcommunity.com", "steampowered.com"):
		return "steam"
	case hasDomain("mega.nz", "mega.io", "mega.co.nz"):
		return "mega"
	case hasDomain("dailymotion.com"):
		return "dailymotion"
	case hasDomain("duckduckgo.com"):
		return "duckduckgo"
	case hasDomain("reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"):
		return "reddit"
	case hasDomain("twitch.tv"):
		return "twitch"
	case hasDomain("bbc.com", "bbc.co.uk", "bbci.co.uk"):
		return "bbc"
	}

	for _, d := range sg.Domains {
		d = cleanWebsiteToken(d)
		if d == "" || d == "off" {
			continue
		}
		parts := strings.Split(d, ".")
		if len(parts) >= 2 {
			return parts[len(parts)-2]
		}
		return d
	}

	for _, t := range tokens {
		t = cleanWebsiteToken(t)
		if t == "" || t == "off" {
			continue
		}
		parts := strings.Split(t, ".")
		if len(parts) >= 2 {
			return parts[len(parts)-2]
		}
		return t
	}
	return "misc"
}

func resolveUpstreamHost(targetHost, upstream string) string {
	upstream = strings.TrimSpace(upstream)
	if upstream == "" {
		return ""
	}
	if strings.Contains(upstream, "$1") {
		firstLabel := targetHost
		if i := strings.Index(firstLabel, "."); i > 0 {
			firstLabel = firstLabel[:i]
		}
		upstream = strings.ReplaceAll(upstream, "$1", firstLabel)
	}
	return upstream
}

func resolveRuleUpstream(targetHost string, rule Rule) string {
	// Upstreams is authoritative; the singular field is only a compatibility
	// alias for callers that construct Rule values directly.
	if len(rule.Upstreams) > 0 {
		return resolveUpstreamHost(targetHost, strings.Join(rule.Upstreams, ","))
	}
	resolved := resolveUpstreamHost(targetHost, rule.Upstream)
	trimmed := strings.TrimSpace(resolved)
	if trimmed == "" {
		return ""
	}

	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, "$backend_ip") || strings.HasPrefix(low, "$upstream_host") || strings.HasPrefix(trimmed, "$") {
		return net.JoinHostPort(targetHost, "443")
	}

	return resolved
}

func splitUpstreamCandidates(targetHost, upstream, defaultPort string) []string {
	resolved := resolveUpstreamHost(targetHost, upstream)
	if resolved == "" {
		return nil
	}
	// Support Chinese commas, semicolons, and spaces as delimiters
	resolved = strings.ReplaceAll(resolved, "，", ",")
	resolved = strings.ReplaceAll(resolved, ";", ",")
	resolved = strings.ReplaceAll(resolved, " ", ",")
	parts := strings.Split(resolved, ",")
	out := make([]string, 0, len(parts))
	seen := map[string]struct{}{}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		addr := ensureAddrWithPort(p, defaultPort)
		if addr == "" {
			continue
		}
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out
}

func firstUpstreamHost(targetHost, upstream string) string {
	candidates := splitUpstreamCandidates(targetHost, upstream, "443")
	if len(candidates) == 0 {
		return ""
	}
	host, _, err := net.SplitHostPort(candidates[0])
	if err != nil {
		return normalizeHost(candidates[0])
	}
	return normalizeHost(host)
}

func hostMatchesDomain(host, domain string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	domain = strings.ToLower(strings.TrimSpace(domain))
	if host == "" || domain == "" {
		return false
	}
	domain = strings.TrimPrefix(domain, "*.")
	domain = strings.TrimSuffix(domain, "$")

	if strings.HasSuffix(domain, ".*") {
		base := strings.TrimSuffix(domain, ".*")
		if base == "" {
			return false
		}
		hostParts := strings.Split(host, ".")
		baseParts := strings.Split(base, ".")
		if len(hostParts) < len(baseParts)+1 {
			return false
		}
		for i := 0; i+len(baseParts) < len(hostParts); i++ {
			ok := true
			for j := 0; j < len(baseParts); j++ {
				if hostParts[i+j] != baseParts[j] {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
		return false
	}

	if host == domain {
		return true
	}
	return strings.HasSuffix(host, "."+domain)
}

// getDomainRegex returns the compiled form of a rule's ~ pattern, memoizing
// the result in cache (owned by the calling RuleManager). Compilation failures
// are memoized as nil.
func getDomainRegex(cache *sync.Map, pattern string) *regexp.Regexp {
	if v, ok := cache.Load(pattern); ok {
		re, _ := v.(*regexp.Regexp)
		return re
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		re = nil
	}
	cache.Store(pattern, re)
	return re
}

// MatchDomainScore reports how well a rule domain pattern matches host.
// Higher scores win; -1 means no match. Patterns support "~regex",
// "*keyword*" substrings, "*.wildcard", plain suffix domains and
// "exact.$" terminators. Regex patterns are compiled per call, so prefer
// RuleManager for hot paths.
// It exists so embedders can audit rule data with the exact semantics
// the data plane uses.
func MatchDomainScore(host, domain string) int {
	return domainMatchScore(host, domain, &sync.Map{})
}

func domainMatchScore(host, domain string, regexCache *sync.Map) int {
	host = strings.ToLower(strings.TrimSpace(host))
	domain = strings.ToLower(strings.TrimSpace(domain))
	if host == "" || domain == "" {
		return -1
	}

	if strings.HasPrefix(domain, "~") {
		pattern := strings.TrimSpace(strings.TrimPrefix(domain, "~"))
		if pattern == "" {
			return -1
		}
		re := getDomainRegex(regexCache, pattern)
		if re == nil {
			return -1
		}
		if re.MatchString(host) {
			return 900 + len(pattern) // exact(1000+) > regex(900+) > suffix/exact-domain
		}
		return -1
	}

	// DOMAIN-KEYWORD rules arrive as "*keyword*" (see the subscription
	// converter). Substring match, scored below regex but above plain suffix.
	if strings.HasPrefix(domain, "*") && strings.HasSuffix(domain, "*") && len(domain) > 2 {
		keyword := strings.ToLower(domain[1 : len(domain)-1])
		if keyword != "" && strings.Contains(host, keyword) {
			return 800 + len(keyword)
		}
		return -1
	}

	domain = strings.TrimPrefix(domain, "*.")
	domain = strings.TrimSuffix(domain, "$")

	if strings.HasSuffix(domain, ".*") {
		base := strings.TrimSuffix(domain, ".*")
		if base == "" {
			return -1
		}
		hostParts := strings.Split(host, ".")
		baseParts := strings.Split(base, ".")
		if len(hostParts) < len(baseParts)+1 {
			return -1
		}
		for i := 0; i+len(baseParts) < len(hostParts); i++ {
			ok := true
			for j := 0; j < len(baseParts); j++ {
				if hostParts[i+j] != baseParts[j] {
					ok = false
					break
				}
			}
			if ok {
				return len(base)
			}
		}
		return -1
	}

	if host == domain {
		return len(domain) + 1000 // Prefer exact match over suffix match.
	}
	if strings.HasSuffix(host, "."+domain) {
		return len(domain)
	}
	return -1
}

// normalizeTUNConfig fills in defaults and clamps TUN settings. brand supplies
// the product name used when AdapterName is blank, so each embedding
// application gets an adapter named after itself.
func normalizeTUNConfig(cfg TUNConfig, brand config.Brand) TUNConfig {
	// MTU 必须夹在合理区间：sing-tun 的 gvisor 栈会按 MTU 预分配包缓冲，
	// 过小（如 1）在 gvisor 内部直接产生不可用的分片，过大（如 65535）会让
	// 每个包都按最大尺寸走缓冲池，长时间运行后内存显著膨胀。
	if cfg.MTU <= 0 {
		cfg.MTU = 9000
	}
	if cfg.MTU < 576 {
		cfg.MTU = 576
	}
	if cfg.MTU > 9000 {
		cfg.MTU = 9000
	}
	// StrictRoute 在 Windows 上会让 sing-tun 丢弃所有未被显式放行的流量，
	// 而 Wintun 场景下系统总会追加若干无法枚举的路由，结果是 TUN 起来后
	// 全网不通。这里固定关闭，不再让配置值静默失真。
	cfg.StrictRoute = false
	cfg.InterfaceName = strings.TrimSpace(cfg.InterfaceName)
	cfg.ExcludeInterfaces = normalizeStringList(cfg.ExcludeInterfaces)
	cfg.RouteExcludeAddresses = normalizeStringList(cfg.RouteExcludeAddresses)
	cfg.Stack = strings.TrimSpace(cfg.Stack)
	switch cfg.Stack {
	case "gvisor", "mixed", "system":
		// ok
	default:
		cfg.Stack = "gvisor"
	}
	cfg.AdapterName = strings.TrimSpace(cfg.AdapterName)
	if cfg.AdapterName == "" {
		cfg.AdapterName = brand.Display()
	}
	return cfg
}

const (
	fragmentRecordsMin  = 1
	fragmentRecordsMax  = 8
	fragmentSegmentsMin = 1
	fragmentSegmentsMax = 16
	fragmentIntervalMin = 0
	fragmentIntervalMax = 500
	fragmentPaddingMax  = 8192
)

func normalizeFragmentConfig(cfg FragmentConfig) FragmentConfig {
	if cfg.NumRecords < fragmentRecordsMin {
		cfg.NumRecords = tlsfrag.DefaultTLSRFNumRecords
	}
	if cfg.NumRecords > fragmentRecordsMax {
		cfg.NumRecords = fragmentRecordsMax
	}
	if cfg.NumSegments < fragmentSegmentsMin {
		cfg.NumSegments = tlsfrag.DefaultTLSRFNumSegments
	}
	if cfg.NumSegments > fragmentSegmentsMax {
		cfg.NumSegments = fragmentSegmentsMax
	}
	if cfg.IntervalMs == nil {
		def := int(tlsfrag.DefaultTLSRFSendInterval / time.Millisecond)
		cfg.IntervalMs = &def
	} else {
		v := *cfg.IntervalMs
		if v < fragmentIntervalMin {
			v = fragmentIntervalMin
		}
		if v > fragmentIntervalMax {
			v = fragmentIntervalMax
		}
		cfg.IntervalMs = &v
	}
	if cfg.ModMinorVer == nil {
		def := tlsfrag.DefaultTLSRFModMinorVer
		cfg.ModMinorVer = &def
	}
	if cfg.OOB == nil {
		def := tlsfrag.DefaultTLSRFOOB
		cfg.OOB = &def
	}
	if cfg.OOBEx == nil {
		def := tlsfrag.DefaultTLSRFOOBEx
		cfg.OOBEx = &def
	}
	if cfg.HeaderSplit == nil {
		def := tlsfrag.DefaultTLSRFHeaderSplit
		cfg.HeaderSplit = &def
	}
	if cfg.AltRecordVer == nil {
		def := tlsfrag.DefaultTLSRFAltRecordVer
		cfg.AltRecordVer = &def
	}
	if cfg.PaddingLen == nil {
		def := 0
		cfg.PaddingLen = &def
	} else if *cfg.PaddingLen < 0 {
		v := 0
		cfg.PaddingLen = &v
	} else if *cfg.PaddingLen > fragmentPaddingMax {
		v := fragmentPaddingMax
		cfg.PaddingLen = &v
	}
	if cfg.TrailingDot == nil {
		def := false
		cfg.TrailingDot = &def
	}
	if cfg.HideSNI == nil {
		def := false
		cfg.HideSNI = &def
	}
	return cfg
}

// DefaultFragmentConfig returns the normalized default fragmentation settings.
func DefaultFragmentConfig() FragmentConfig {
	return normalizeFragmentConfig(FragmentConfig{})
}

func normalizeStringList(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// dohUserAgent builds the DoH User-Agent for the given brand. It mirrors the
// browser-shaped prefix used by the resolver package, with the product name
// appended so queries are attributable to this application.
func dohUserAgent(brand config.Brand) string {
	const prefix = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 "
	return prefix + brand.Display() + "/1.0"
}

// FetchECH retrieves the ECH config for a domain via DoH, using the given URL if set.
func (p *ProxyServer) FetchECH(ctx context.Context, domain string, dohURL string) ([]byte, error) {
	if dohURL != "" {
		return fetchECHDirect(ctx, domain, dohURL, p.brand)
	}
	if p.dohResolver == nil {
		return nil, fmt.Errorf("no DoH resolver available")
	}
	return p.dohResolver.ResolveECH(ctx, domain)
}

// fetchECHDirect sends a plain HTTPS DoH TypeHTTPS query to the given URL,
// bypassing configured DNS nodes. Used by ECH profile probing.
func fetchECHDirect(ctx context.Context, domain, dohURL string, brand config.Brand) ([]byte, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeHTTPS)
	buf, err := msg.Pack()
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", dohURL, bytes.NewReader(buf))
	if err != nil {
		return nil, err
	}
	req.ContentLength = int64(len(buf))
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", dohUserAgent(brand))

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH server returned status %d", resp.StatusCode)
	}

	respBuf, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}

	resMsg := new(dns.Msg)
	if err := resMsg.Unpack(respBuf); err != nil {
		return nil, err
	}

	for _, ans := range resMsg.Answer {
		if https, ok := ans.(*dns.HTTPS); ok {
			for _, opt := range https.Value {
				if ech, ok := opt.(*dns.SVCBECHConfig); ok {
					return ech.ECH, nil
				}
			}
		}
	}
	return nil, fmt.Errorf("no ECH config found for %s", domain)
}
