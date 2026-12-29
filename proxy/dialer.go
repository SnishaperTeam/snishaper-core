package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Nemu-x/desync"
	"github.com/SnishaperTeam/snishaper-core/config"
	"github.com/SnishaperTeam/snishaper-core/netiface"

	utls "github.com/refraction-networking/utls"
)

// ErrIPv6Required 表明规则要求 IPv6，但当前网络无法提供可用的 IPv6 候选。
// 这是一个配置与网络不匹配的错误（dns_mode = ipv6_only 或启用了 NAT64），
// 而不是一次传输故障：它不会被静默降级为 IPv4，否则规则的地址族约束会被
// 悄悄稀释，用户会以为 ipv6_only 生效了，实际走的是 IPv4。
var ErrIPv6Required = errors.New("rule requires IPv6 but no usable IPv6 address was resolved (current network may be IPv4-only)")

// hasUsableIPv6 判断本机是否存在可用于拨号的 IPv6 地址。它不依赖规则解析，
// 用于在拨号前判断 ipv6_only / NAT64 这类硬约束是否可能成立，避免把一个
// 配置错误拖成连接超时。与 app.checkIPv6Available 的区别：后者面向 UI 提示
// （把 ULA 也算作 IPv6 网络），这里面向拨号可行性（必须有可路由的全局地址）。
func hasUsableIPv6() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			default:
				continue
			}
			// 只认全局单播；ULA / link-local / loopback 都不能作为出站源地址。
			if ip.To4() != nil || ip.IsLinkLocalUnicast() || ip.IsLoopback() || ip.IsUnspecified() || !ip.IsGlobalUnicast() {
				continue
			}
			return true
		}
	}
	return false
}

// ruleRequiresIPv6 报告该规则是否对地址族有硬约束（ipv6_only 或 NAT64）。
func ruleRequiresIPv6(rule Rule) bool {
	if strings.EqualFold(strings.TrimSpace(rule.DNSMode), "ipv6_only") {
		return true
	}
	return rule.NAT64Enabled && strings.TrimSpace(rule.NAT64ProfileID) != ""
}

// orderIPsByDNSMode 按 dns_mode 对解析出的 IP 列表排序/过滤地址族：
//
//	ipv4_only: 仅保留 IPv4
//	ipv6_only: 仅保留 IPv6
//	prefer_ipv6: IPv6 优先，IPv4 兜底
//	prefer_ipv4 / 默认: IPv4 优先，IPv6 兜底
func orderIPsByDNSMode(ips []string, dnsMode string) []string {
	var v4, v6 []string
	for _, ip := range ips {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}
		if parsed.To4() != nil {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}

	switch dnsMode {
	case "ipv4_only":
		return v4
	case "ipv6_only":
		return v6
	case "prefer_ipv6":
		return append(v6, v4...)
	default:
		return append(v4, v6...)
	}
}

func orderedDialCandidates(raw []string, port, dnsMode string) []string {
	ordered := orderIPsByDNSMode(raw, dnsMode)
	candidates := make([]string, 0, len(ordered))
	for _, ip := range ordered {
		candidates = append(candidates, net.JoinHostPort(ip, port))
	}
	return candidates
}

func (p *ProxyServer) resolveDomainCandidates(ctx context.Context, host, port, dnsMode string) []string {
	if isLiteralIP(host) {
		return []string{net.JoinHostPort(host, port)}
	}
	if candidates, ok := p.hostsDialCandidates(host, port, dnsMode); ok {
		return candidates
	}

	if dnsMode == "system" {
		ips, err := net.LookupIP(host)
		if err == nil && len(ips) > 0 {
			raw := make([]string, 0, len(ips))
			for _, ip := range ips {
				raw = append(raw, ip.String())
			}
			if candidates := orderedDialCandidates(raw, port, dnsMode); len(candidates) > 0 {
				return candidates
			}
		}
		return []string{net.JoinHostPort(host, port)}
	}

	if p.dohResolver != nil {
		ips, err := p.dohResolver.ResolveIPs(ctx, host)
		if err == nil && len(ips) > 0 {
			// 按 dns_mode 排序/过滤 v4/v6（prefer_ipv6 / ipv6_only / ipv4_only 等），
			// 避免 prefer_ipv6 规则仍以 IPv4 优先导致拨号失败。
			if candidates := orderedDialCandidates(ips, port, dnsMode); len(candidates) > 0 {
				return candidates
			}
		}
	}

	return []string{net.JoinHostPort(host, port)}
}

// resolveUpstreamDomainCandidates resolves a configured Upstreams hostname with
// the system resolver and orders/filters the result by the rule's dns_mode.
// Upstreams are explicit user configuration, so their names must use system DNS;
// DoH stays reserved for target domains, where it avoids fake-ip loops in TUN
// mode (issue #256 follow-up). It deliberately takes no ProxyServer/context so
// it cannot fall back to DoH.
func resolveUpstreamDomainCandidates(host, port, dnsMode string) []string {
	if host == "" {
		return nil
	}
	if isLiteralIP(host) {
		return []string{net.JoinHostPort(host, port)}
	}
	ips, err := net.LookupIP(host)
	if err == nil && len(ips) > 0 {
		raw := make([]string, 0, len(ips))
		for _, ip := range ips {
			raw = append(raw, ip.String())
		}
		if ordered := orderIPsByDNSMode(raw, dnsMode); len(ordered) > 0 {
			candidates := make([]string, 0, len(ordered))
			for _, ip := range ordered {
				candidates = append(candidates, net.JoinHostPort(ip, port))
			}
			return candidates
		}
	}
	return []string{net.JoinHostPort(host, port)}
}

// filterUnreachableFamily drops candidates whose address family cannot work on
// this host. On an IPv4-only network every IPv6 candidate fails immediately with
// "an unreachable network", and because the serial dial loops report only the
// last error, those IPv6 failures used to mask the real reason an IPv4
// candidate was rejected. Candidates whose family is viable are kept in order.
func filterUnreachableFamily(candidates []string) []string {
	if hasUsableIPv6() {
		return candidates
	}
	out := make([]string, 0, len(candidates))
	for _, addr := range candidates {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			out = append(out, addr)
			continue
		}
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && ip.To4() == nil {
			continue
		}
		out = append(out, addr)
	}
	if len(out) == 0 {
		return candidates
	}
	return out
}

func (p *ProxyServer) buildDialCandidates(ctx context.Context, targetHost, targetAddr string, rule Rule, effectiveMode string) []string {
	// 字面 IP 目标（如 TUN 下浏览器 DoH 解析的真实 IP）：直接返回原地址保留端口
	if isLiteralIP(targetHost) {
		return []string{targetAddr}
	}

	// 硬性地址族约束（ipv6_only / NAT64）在纯 IPv4 网络上无法满足。这里提前
	// 判定并返回空列表，让调用方以明确的配置错误失败，而不是把 targetAddr
	// 兜底回去走系统解析 —— 那会在无 v6 网络上表现为无休止的连接超时。
	if ruleRequiresIPv6(rule) && !hasUsableIPv6() {
		p.tracef("[DNSMode] %s requires IPv6 but no usable IPv6 address exists, failing host=%s mode=%v", rule.DNSMode, targetHost, rule.NAT64Enabled)
		return nil
	}

	// 提取目标地址的原始端口（域名/IP 目标通用），避免解析时被默认 443 改写。
	origPort := portFromTargetAddr(targetAddr)
	defaultPort := "443"
	dialPort := origPort
	if dialPort == "" {
		dialPort = defaultPort
	}

	if hostsCandidates, ok := p.hostsDialCandidates(targetHost, dialPort, rule.DNSMode); ok {
		p.tracef("[Connect] Respect system hosts: %s -> %v", targetHost, hostsCandidates)
		return filterUnreachableFamily(hostsCandidates)
	}

	resolvedUpstream := resolveRuleUpstream(targetHost, rule)
	isWarpRoute := strings.EqualFold(strings.TrimSpace(resolvedUpstream), "warp")

	if isWarpRoute {
		if resolved := p.resolveDomainCandidates(ctx, targetHost, dialPort, rule.DNSMode); len(resolved) > 0 {
			return resolved
		}
		return []string{targetAddr}
	}

	if effectiveMode == "mitm" || effectiveMode == "transparent" || effectiveMode == "tls-rf" || effectiveMode == "quic" || effectiveMode == "direct" {
		if strings.TrimSpace(resolvedUpstream) != "" {
			upstreamCandidates := splitUpstreamCandidates(targetHost, resolvedUpstream, defaultPort)
			if len(upstreamCandidates) == 0 {
				return []string{targetAddr}
			}

			firstHost, firstPort, err := net.SplitHostPort(upstreamCandidates[0])
			if err != nil {
				firstHost = upstreamCandidates[0]
				firstPort = defaultPort
			}
			if firstHost != "" && !isLiteralIP(firstHost) {
				// Upstreams 域名必须走系统 DNS；目标域名仍走 resolveDomainCandidates
				// 的 DoH 路径（TUN 下防止 fake-ip 回环）。
				if resolved := resolveUpstreamDomainCandidates(firstHost, firstPort, rule.DNSMode); len(resolved) > 0 {
					return resolved
				}
			}
			return upstreamCandidates
		}

		if pool := p.poolForRule(rule); pool != nil {
			if strings.TrimSpace(rule.IPPool) == "" && (!pool.HasIPs() || pool.IsStale(24*time.Hour)) {
				p.maybeRefreshCFPoolAsync()
			}
		}
		if pool := p.poolForRule(rule); ipPoolUsable(pool) {
			// 规则显式指定了 upstream 时它优先；upstream 为空/DIRECT 时 IP 池就是唯一
			// 指定来源。取池中全部候选而非前若干个 —— 串行拨号需要足够的候选才能在个别
			// IP 不可达时继续往下试。条目自带端口（自建 SNI Proxy）必须保留，
			// 否则 JoinHostPort 会把 "ip:port" 拼成非法地址并回落到 DNS（issue #244）。
			entries := pool.GetAllIPs()
			prefs := make([]string, 0, len(entries))
			for _, entry := range entries {
				host, port := entry, dialPort
				if h, p2, err := net.SplitHostPort(entry); err == nil && p2 != "" {
					host, port = h, p2
				} else {
					host = strings.Trim(entry, "[]")
				}
				if host == "" {
					continue
				}
				prefs = append(prefs, net.JoinHostPort(host, port))
			}
			if len(prefs) > 0 {
				return dedupeDialCandidates(filterUnreachableFamily(prefs))
			}
		}

		if resolved := p.resolveDomainCandidates(ctx, targetHost, dialPort, rule.DNSMode); len(resolved) > 0 {
			return filterUnreachableFamily(resolved)
		}
	}

	return []string{targetAddr}
}

// portFromTargetAddr 从目标地址（host:port 或 IP:port）提取端口，无端口返回空字符串
func portFromTargetAddr(targetAddr string) string {
	if _, port, err := net.SplitHostPort(targetAddr); err == nil && port != "" {
		return port
	}
	return ""
}

func (p *ProxyServer) prepareConnect(targetHost, targetAddr string, rule Rule) *connectResult {
	effectiveMode := rule.Mode
	if effectiveMode == "" {
		effectiveMode = p.GetMode()
	}

	resolvedUpstream := resolveRuleUpstream(targetHost, rule)
	if resolvedUpstream == "" {
		resolvedUpstream = "DIRECT"
	}

	p.tracef("[Connect] target=%s host=%s mode=%s->%s upstream=%s sni_fake=%s", targetAddr, targetHost, rule.Mode, effectiveMode, resolvedUpstream, rule.SniFake)

	return &connectResult{
		effectiveMode: effectiveMode,
		targetHost:    targetHost,
		targetAddr:    targetAddr,
		rule:          rule,
	}
}

// dialSubscriptionTunnel 在规则绑定了订阅节点时，把到目标的隧道建好并装入 cr。
// 返回 ok=false 表示该目标没有绑定节点，调用方继续走候选地址路径。
func (p *ProxyServer) dialSubscriptionTunnel(cr *connectResult) (bool, error) {
	if _, ok := p.LookupSystemHosts(cr.targetHost); ok {
		return false, nil
	}
	if conn, ok, err := p.dialThroughSubscription(cr.targetAddr); ok {
		if err != nil {
			return true, err
		}
		// The node tunnel is opaque to the layers above, so the TLS (and any
		// ECH config) for the real target has to be negotiated on top of it
		// here. Otherwise MITM would re-dial and bypass the node entirely.
		secure, err := p.secureOverTunnel(conn, cr)
		if err != nil {
			return true, err
		}
		cr.conn = secure
		cr.tunnelled = true
		cr.dialAddr = cr.targetAddr
		cr.dialCandidates = []string{cr.targetAddr}
		return true, nil
	}
	return false, nil
}

// resolveDialCandidates 只解析上游候选地址，不建立到上游的连接。
// handleMITM 需要候选地址即可：上游 ALPN 必须按客户端宣告的协议来定，连接只能在
// TLS 握手回调里由 establishUpstreamConn 建立，因此它用不到也不该拿到 cr.conn。
func (p *ProxyServer) resolveDialCandidates(ctx context.Context, cr *connectResult) error {
	_, port, _ := net.SplitHostPort(cr.targetAddr)
	if port == "" {
		port = "443"
	}
	if hostsCandidates, ok := p.hostsDialCandidates(cr.targetHost, port, cr.rule.DNSMode); ok {
		if len(hostsCandidates) == 0 {
			return fmt.Errorf("hosts entry for %s has no usable address for dns_mode %q", cr.targetHost, cr.rule.DNSMode)
		}
		cr.dialCandidates = hostsCandidates
		cr.dialAddr = hostsCandidates[0]
		p.tracef("[Connect] Respect system hosts: %s -> %v", cr.targetHost, hostsCandidates)
		return nil
	}
	var prefix string
	if cr.rule.NAT64Enabled && cr.rule.NAT64ProfileID != "" {
		prefix = p.rules.GetNAT64PrefixByID(cr.rule.NAT64ProfileID)
	}

	if pool := p.poolForRule(cr.rule); pool != nil {
		if cr.rule.IPPool == "" && (!pool.HasIPs() || pool.IsStale(24*time.Hour)) {
			p.maybeRefreshCFPoolAsync()
		}
		if ipPoolUsable(pool) {
			if addrs := pool.CandidateAddrs(port, prefix); len(addrs) > 0 {
				cr.dialCandidates = addrs
				cr.dialAddr = addrs[0]
				p.tracef("[Connect] IP pool %q candidates %v for host %s", cr.rule.IPPool, addrs, cr.targetHost)
				return nil
			}
			p.tracef("[Connect] IP pool has no usable candidate, falling back to buildDialCandidates")
		} else if cr.rule.IPPool == "" {
			// Pool is nil, empty, or stale — fall back to DNS, trigger async refresh if stale
			p.maybeRefreshCFPoolAsync()
		}
	}

	dialCandidates := p.buildDialCandidates(ctx, cr.targetHost, cr.targetAddr, cr.rule, cr.effectiveMode)
	if len(dialCandidates) == 0 {
		// 规则带有硬性地址族约束（ipv6_only / NAT64）而本机无 IPv6：以明确错误
		// 失败，不要用 targetAddr 兜底 —— 那会静默走 IPv4 并掩盖配置不匹配。
		if ruleRequiresIPv6(cr.rule) && !hasUsableIPv6() {
			return ErrIPv6Required
		}
		dialCandidates = []string{cr.targetAddr}
	}

	if cr.rule.NAT64Enabled && cr.rule.NAT64ProfileID != "" {
		natPrefix := p.rules.GetNAT64PrefixByID(cr.rule.NAT64ProfileID)
		if natPrefix != "" {
			var mapped []string
			for _, candidate := range dialCandidates {
				host, candPort, err := net.SplitHostPort(candidate)
				if err != nil {
					host = candidate
					candPort = "443"
				}
				mappedIP, ok := config.MapNAT64Addr(host, natPrefix)
				if ok {
					mapped = append(mapped, net.JoinHostPort(mappedIP, candPort))
				} else {
					p.tracef("[NAT64] Drop native IPv6 candidate: %s", host)
				}
			}
			dialCandidates = mapped
		}
	}

	if len(dialCandidates) == 0 {
		if ruleRequiresIPv6(cr.rule) && !hasUsableIPv6() {
			return ErrIPv6Required
		}
		return errors.New("no valid NAT64 candidates available for dial")
	}

	cr.dialCandidates = dialCandidates
	cr.dialAddr = dialCandidates[0]
	p.tracef("[Connect] Using candidates %v for host %s", dialCandidates, cr.targetHost)
	return nil
}

// happyEyeballsDelay 是 RFC 8305 推荐的连接尝试间隔：首个候选立即拨号，
// 后续候选每隔 250ms 启动一个，前一个失败时立即启动下一个。
const happyEyeballsDelay = 250 * time.Millisecond

// interleaveByFamily 按 RFC 8305 交错地址族重排拨号候选：IPv6 与 IPv4
// 交替出现（v6, v4, v6, v4 ...），首候选的地址族保持不变。候选原先按地址族
// 分组（例如 prefer_ipv6 时全部 IPv6 在前），若 IPv6 全部不可用，IPv4 要等
// 所有 IPv6 候选都试过才会被拨号；交错后首个 IPv6 失败就立刻启动 IPv4 候选。
// 列表中含非字面 IP（域名）时不做重排，保持原顺序。
func interleaveByFamily(candidates []string) []string {
	var v4, v6 []string
	for _, addr := range candidates {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		ip := net.ParseIP(strings.Trim(strings.TrimSpace(host), "[]"))
		if ip == nil {
			return candidates
		}
		if ip.To4() != nil {
			v4 = append(v4, addr)
		} else {
			v6 = append(v6, addr)
		}
	}
	if len(v4) == 0 || len(v6) == 0 {
		return candidates
	}

	first, second := v6, v4
	if isV4Candidate(candidates[0]) {
		first, second = v4, v6
	}
	out := make([]string, 0, len(candidates))
	for i := 0; i < len(first) || i < len(second); i++ {
		if i < len(first) {
			out = append(out, first[i])
		}
		if i < len(second) {
			out = append(out, second[i])
		}
	}
	return out
}

// isV4Candidate 报告候选地址是否为 IPv4 字面量。
func isV4Candidate(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(host), "[]"))
	return ip != nil && ip.To4() != nil
}

// dialHappyEyeballs 使用 Happy Eyeballs（RFC 8305）风格交错拨号候选列表，
// 返回第一个成功的连接及其地址。不可达或超时的候选不会阻塞后续候选。
// 全部失败时按候选顺序汇总每个候选的错误返回；ctx 取消（客户端已断开）
// 时立即取消其余尝试，避免为已放弃的连接堆积 goroutine（issue #181）。
func (p *ProxyServer) dialHappyEyeballs(ctx context.Context, rule Rule, candidates []string) (net.Conn, string, error) {
	if len(candidates) == 0 {
		return nil, "", errors.New("no dial candidates")
	}
	candidates = interleaveByFamily(candidates)

	type dialResult struct {
		conn net.Conn
		addr string
		err  error
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	results := make(chan dialResult, len(candidates))
	var wg sync.WaitGroup

	launch := func(addr string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := p.dialWithRule(raceCtx, "tcp", addr, rule)
			results <- dialResult{conn: conn, addr: addr, err: err}
		}()
	}

	launch(candidates[0])
	next := 1
	launched := 1
	pending := 1

	timer := time.NewTimer(happyEyeballsDelay)
	defer timer.Stop()

	errs := make(map[string]error, len(candidates))
	for {
		timerC := timer.C
		if launched >= len(candidates) {
			timerC = nil
		}

		select {
		case <-ctx.Done():
			cancel()
			wg.Wait()
			return nil, "", ctx.Err()

		case res := <-results:
			pending--
			if res.err == nil && raceCtx.Err() == nil {
				cancel()
				wg.Wait()
				return res.conn, res.addr, nil
			}
			if ctx.Err() != nil || raceCtx.Err() != nil {
				cancel()
				wg.Wait()
				if ctx.Err() != nil {
					return nil, "", ctx.Err()
				}
				return nil, "", raceCtx.Err()
			}
			if pool := p.poolForRule(rule); pool != nil {
				pool.ReportFailure(res.addr)
			}
			errs[res.addr] = res.err

			// 候选快速失败时立即启动下一个，不等 250ms 定时器。
			if next < len(candidates) {
				launch(candidates[next])
				next++
				launched++
				pending++
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(happyEyeballsDelay)
			}

			if pending == 0 && launched >= len(candidates) {
				orderedErrs := make([]error, 0, len(errs))
				for _, addr := range candidates {
					if err, ok := errs[addr]; ok {
						orderedErrs = append(orderedErrs, fmt.Errorf("%s: %w", addr, err))
					}
				}
				return nil, "", fmt.Errorf("all %d dial candidates failed: %w", len(orderedErrs), errors.Join(orderedErrs...))
			}

		case <-timerC:
			if next < len(candidates) {
				launch(candidates[next])
				next++
				launched++
				pending++
				timer.Reset(happyEyeballsDelay)
			}
		}
	}
}

// buildDoHFallbackCandidates 在主拨号候选全部失败后，用 DoH 重新解析客户端
// 要访问的目标域名本身，生成一列未被尝试过的备用候选。
//
// 典型场景：规则 upstream 是硬编码 IP（例如 GitHub 资产域名写死了某个 Azure
// IP），该 IP 换 CDN / 被墙后整条规则不可达；而域名本身经 DoH 解析出的真实
// 地址（Fastly anycast 等）仍然可用。目标本身就是字面 IP 时没有可回退的解析，
// DoH 也没有给出可用 IP 时同样返回 nil —— 此时绝不能退回系统解析：TUN 模式下
// 系统 DNS 会被劫持成 fake-ip，拿它拨号必然失败，只会把错误拖成超时。
func (p *ProxyServer) buildDoHFallbackCandidates(ctx context.Context, cr *connectResult, tried []string) []string {
	host := normalizeHost(cr.targetHost)
	if host == "" || isLiteralIP(host) {
		return nil
	}
	port := portFromTargetAddr(cr.targetAddr)
	if port == "" {
		port = "443"
	}

	resolved := p.resolveDomainCandidates(ctx, host, port, cr.rule.DNSMode)
	triedSet := make(map[string]struct{}, len(tried))
	for _, addr := range tried {
		triedSet[strings.TrimSpace(addr)] = struct{}{}
	}

	out := make([]string, 0, len(resolved))
	for _, addr := range resolved {
		host, _, err := net.SplitHostPort(addr)
		if err != nil || !isLiteralIP(host) {
			continue
		}
		if _, ok := triedSet[addr]; ok {
			continue
		}
		if p.isSelfTarget(addr) {
			continue
		}
		out = append(out, addr)
	}
	return dedupeDialCandidates(filterUnreachableFamily(out))
}

// dialUpstream 解析候选并拨通一条上游连接存入 cr.conn。
// tls-rf / transparent 隧道直接复用它，必须在 hijack 之前建好，上游不可达才能回 502。
//
// 主候选失败后有一次 DoH 回退：规则 upstream 常是硬编码 IP，可能整体失效
// （换 CDN、IP 被封），而目标域名本身仍可经 DoH 解析出可达地址。回退仍失败
// 时把最终（通常是拨号超时）错误原样返回，由调用方决定对客户端的响应。
func (p *ProxyServer) dialUpstream(ctx context.Context, cr *connectResult) error {
	_, hostsPort, _ := net.SplitHostPort(cr.targetAddr)
	if hostsPort == "" {
		hostsPort = "443"
	}
	if hostsCandidates, ok := p.hostsDialCandidates(cr.targetHost, hostsPort, cr.rule.DNSMode); ok {
		if len(hostsCandidates) == 0 {
			return fmt.Errorf("hosts entry for %s has no usable address for dns_mode %q", cr.targetHost, cr.rule.DNSMode)
		}
		p.tracef("[Connect] Respect system hosts: %s -> %v", cr.targetHost, hostsCandidates)
		conn, dialedAddr, err := p.dialHappyEyeballs(ctx, p.hostsAdjustedRule(cr.targetHost, cr.rule), hostsCandidates)
		if err != nil {
			return err
		}
		wrapped, err := p.wrapTunnelSpoofConn(conn, cr.rule, cr.effectiveMode)
		if err != nil {
			_ = conn.Close()
			return err
		}
		conn = wrapped
		cr.dialCandidates = hostsCandidates
		cr.dialAddr = dialedAddr
		cr.conn = conn
		return nil
	}

	// IP 池路径保留 DialParallel 的整池竞速：这条路径的调用方不做二次竞速，
	// 换成串行拨号会明显拉长建连时间。
	if pool := p.poolForRule(cr.rule); pool != nil && strings.TrimSpace(cr.rule.IPPool) == "" && (!pool.HasIPs() || pool.IsStale(24*time.Hour)) {
		p.maybeRefreshCFPoolAsync()
	}
	if pool := p.poolForRule(cr.rule); ipPoolUsable(pool) {
		_, port, _ := net.SplitHostPort(cr.targetAddr)
		if port == "" {
			port = "443"
		}
		var prefix string
		if cr.rule.NAT64Enabled && cr.rule.NAT64ProfileID != "" {
			prefix = p.rules.GetNAT64PrefixByID(cr.rule.NAT64ProfileID)
		}
		conn, dialedAddr, err := pool.DialParallel(ctx, "tcp", port, prefix)
		if err == nil {
			wrapped, wrapErr := p.wrapTunnelSpoofConn(conn, cr.rule, cr.effectiveMode)
			if wrapErr != nil {
				_ = conn.Close()
				return wrapErr
			}
			conn = wrapped
			cr.dialCandidates = []string{dialedAddr}
			cr.dialAddr = dialedAddr
			cr.conn = conn
			p.tracef("[Connect] IP pool DialParallel success: %s", dialedAddr)
			return nil
		}
		p.tracef("[Connect] IP pool DialParallel failed: %v, falling back to buildDialCandidates", err)
	}

	// A subscription node, when bound, carries the traffic itself. It is
	// checked after the Cloudflare pool so an explicit CF pool still wins.
	if ok, err := p.dialSubscriptionTunnel(cr); ok {
		return err
	}

	if err := p.resolveDialCandidates(ctx, cr); err != nil {
		return err
	}

	conn, dialedAddr, err := p.dialHappyEyeballs(ctx, cr.rule, cr.dialCandidates)
	if err != nil {
		// 客户端已断开时不再做 DoH 回退解析 —— 那会为已放弃的连接
		// 再扇出一轮 DNS 查询，正是 goroutine 堆积（issue #181）的放大器。
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fallback := p.buildDoHFallbackCandidates(ctx, cr, cr.dialCandidates)
		if len(fallback) == 0 {
			return err
		}
		p.tracef("[Connect] All %d primary candidates failed for %s (%v), retrying via DoH fallback %v",
			len(cr.dialCandidates), cr.targetHost, err, fallback)
		conn, dialedAddr, err = p.dialHappyEyeballs(ctx, cr.rule, fallback)
		if err != nil {
			return fmt.Errorf("primary candidates failed; DoH fallback also failed: %w", err)
		}
		p.tracef("[Connect] DoH fallback dial success for %s via %s", cr.targetHost, dialedAddr)
	}

	wrapped, err := p.wrapTunnelSpoofConn(conn, cr.rule, cr.effectiveMode)
	if err != nil {
		_ = conn.Close()
		return err
	}
	conn = wrapped
	cr.dialAddr = dialedAddr
	cr.conn = conn
	if pool := p.poolForRule(cr.rule); pool != nil {
		pool.ReportSuccess(dialedAddr)
	}
	return nil
}

func (p *ProxyServer) dialWithRule(ctx context.Context, network, addr string, rule Rule) (net.Conn, error) {
	// "block" 规则：在任何拨号发生前直接拒绝，绝不为被封目标建连。
	if strings.EqualFold(strings.TrimSpace(rule.Mode), "block") {
		return nil, fmt.Errorf("connection blocked by rule: %s", addr)
	}
	if p.isSelfTarget(addr) {
		return nil, fmt.Errorf("refusing to dial proxy's own listen address %s", addr)
	}
	if rule.NAT64Enabled && rule.NAT64ProfileID != "" {
		prefix := p.rules.GetNAT64PrefixByID(rule.NAT64ProfileID)
		if prefix != "" {
			host, port, err := net.SplitHostPort(addr)
			if err == nil {
				mappedIP, ok := config.MapNAT64Addr(host, prefix)
				if ok {
					addr = net.JoinHostPort(mappedIP, port)
				}
			}
		}
	}

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	// TUN 模式下绑定物理网卡，避免出站流量被 TUN 捕获形成循环
	p.mu.RLock()
	tunMode := p.tunMode
	p.mu.RUnlock()
	if tunMode {
		// 如果目标是域名，优先使用系统 hosts 文件；未命中时通过 DoH 解析器解析
		// （不走系统 DNS，系统 DNS 被 TUN 劫持返回 fake-ip）。
		// 用 context 标记防止递归：DoH 解析器内部也会调 DialWithRule → dialWithRule
		host, port, splitErr := net.SplitHostPort(addr)
		if splitErr == nil && !isLiteralIP(host) {
			if hostsCandidates, ok := p.hostsDialCandidates(host, port, rule.DNSMode); ok {
				if len(hostsCandidates) == 0 {
					return nil, fmt.Errorf("hosts entry for %s has no usable address for dns_mode %q", host, rule.DNSMode)
				}
				addr = hostsCandidates[0]
			} else if ctx.Value(dohResolveCtxKey) == nil && p.dohResolver != nil {
				dohCtx := context.WithValue(ctx, dohResolveCtxKey, true)
				if ips, err := p.dohResolver.ResolveIPs(dohCtx, host); err == nil && len(ips) > 0 {
					// 按规则的 dns_mode 选择地址族（prefer_ipv6 / ipv6_only / ipv4_only 等），
					// 修复之前固定选 IPv4、无视 dns_mode 配置的问题。
					if ordered := orderIPsByDNSMode(ips, rule.DNSMode); len(ordered) > 0 {
						addr = net.JoinHostPort(ordered[0], port)
					}
				}
			}
		}
		// Loopback targets (for example hosts entries mapped to 127.0.0.1)
		// never enter the TUN route, so pinning them to a physical interface
		// would only break the direct local connection.
		if !isLoopbackAddr(addr) {
			if localAddr := p.getPhysicalLocalAddr(addr); localAddr != nil {
				dialer.LocalAddr = localAddr
			}
			// 只设 LocalAddr 不足以逃出 TUN：内核仍可能按路由表把包送回隧道。
			// 必须同时用 Control 绑接口索引，这才是真正绕开隧道的那一步。
			if control := p.getPhysicalDialControl(addr); control != nil {
				dialer.Control = control
			}
		}
	}

	if isSniSpoofRule(rule) && network == "tcp" {
		physicalControl := dialer.Control
		dialer.Control = func(network, address string, c syscall.RawConn) error {
			if physicalControl != nil {
				if err := physicalControl(network, address, c); err != nil {
					return err
				}
			}
			return desync.ControlAutoTTL(network, address, c)
		}
	}

	return dialer.DialContext(ctx, network, addr)
}

// dohResolveCtxKey 用于防止 DoH 解析器和 dialWithRule 之间无限递归
type dohResolveCtxKeyType int

const dohResolveCtxKey dohResolveCtxKeyType = 0

// isLoopbackAddr reports whether addr (host:port or bare host) targets a
// loopback address.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(host), "[]"))
	return ip != nil && ip.IsLoopback()
}

// outboundFamily 根据目标地址判定地址族。IPv6 字面量与 IPv4-mapped 形式都要
// 正确识别，否则会用 IPv4 的网卡去连 IPv6 目标，直接 dial 失败。
func outboundFamily(targetAddr string) int {
	host, _, err := net.SplitHostPort(targetAddr)
	if err != nil {
		host = targetAddr
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if parsed := net.ParseIP(host); parsed != nil && parsed.To4() == nil {
		return netiface.FamilyIPv6
	}
	return netiface.FamilyIPv4
}

// physicalBinding 选出承担出站流量的物理网卡。
func (p *ProxyServer) physicalBinding(targetAddr string) (netiface.Binding, bool) {
	binding, err := p.iface.Select(outboundFamily(targetAddr), p.outboundInterfaceConfig(), func(line string) {
		p.tracef("%s", line)
	})
	if err != nil {
		p.tracef("[netiface] no physical outbound binding for %s: %v", targetAddr, err)
		return netiface.Binding{}, false
	}
	return binding, true
}

// getPhysicalLocalAddr 根据目标地址的 IP 族选择对应的物理网卡本地地址
// IPv4 目标 → 返回 IPv4 地址，IPv6 目标 → 返回 IPv6 地址
// 避免绑定 IPv4 去连 IPv6（会导致 dial 失败 → 502）
func (p *ProxyServer) getPhysicalLocalAddr(targetAddr string) *net.TCPAddr {
	binding, ok := p.physicalBinding(targetAddr)
	if !ok {
		return nil
	}
	return binding.LocalTCPAddr()
}

// getPhysicalDialControl 返回把出站 socket 钉死在物理网卡上的 Control hook。
//
// 这与 getPhysicalLocalAddr 是两件不同的事，缺一不可：
//   - LocalAddr 只决定源地址从哪张网卡取；
//   - Control 才能决定包从哪个接口发出。
//
// TUN 开启后默认路由指向隧道，只设源地址时内核仍可能按路由表把包送回 TUN，
// 形成回环。Control 里设置的 IP_UNICAST_IF（Windows）/ SO_BINDTOIFINDEX
// （Linux）才是真正绕开隧道的那一步。netiface.Binding.Control 已实现并
// 有单测覆盖，此前代理出站从未调用它。
func (p *ProxyServer) getPhysicalDialControl(targetAddr string) func(network, address string, c syscall.RawConn) error {
	binding, ok := p.physicalBinding(targetAddr)
	if !ok {
		return nil
	}
	control := binding.Control(outboundFamily(targetAddr))
	if control == nil {
		p.tracef("[netiface] binding for %s carries no interface index, cannot pin the socket", targetAddr)
	}
	return control
}

// DialWithRule 是 dialWithRule 的导出包装。
func (p *ProxyServer) DialWithRule(ctx context.Context, network, addr string, rule Rule) (net.Conn, error) {
	return p.dialWithRule(ctx, network, addr, rule)
}

// EstablishUpstreamConn 是 establishUpstreamConn 的导出包装。
func (p *ProxyServer) EstablishUpstreamConn(host string, rule Rule, dialCandidates []string, initialALPN string) (net.Conn, string, error) {
	return p.establishUpstreamConn(host, rule, dialCandidates, initialALPN)
}

func (p *ProxyServer) establishUpstreamConn(host string, rule Rule, dialCandidates []string, initialALPN string) (net.Conn, string, error) {
	rule = p.hostsAdjustedRule(host, rule)
	// Ultimate Defense: Flatten and sanitize candidates to guarantee they are split and contain ports
	var sanitized []string
	seen := map[string]struct{}{}
	for _, c := range dialCandidates {
		c = strings.ReplaceAll(c, "，", ",")
		c = strings.ReplaceAll(c, ";", ",")
		c = strings.ReplaceAll(c, " ", ",")
		parts := strings.Split(c, ",")
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			addr := ensureAddrWithPort(part, "443")
			if _, ok := seen[addr]; !ok {
				seen[addr] = struct{}{}
				sanitized = append(sanitized, addr)
			}
		}
	}
	dialCandidates = sanitized

	if len(dialCandidates) == 0 {
		return nil, "", errors.New("no upstream dial candidates available")
	}

	p.tracef("[Upstream] Establishing connection to %s, candidates: %v, initial ALPN: %s", host, dialCandidates, initialALPN)

	dialUpstreamTCP := func(ctx context.Context, addr string) (net.Conn, error) {
		raw, err := p.dialWithRule(ctx, "tcp", addr, rule)
		if err != nil {
			return nil, err
		}
		conn, err := p.wrapSpoofConn(raw, rule)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		return conn, nil
	}

	if len(dialCandidates) == 1 {
		conn, err := dialUpstreamTCP(context.Background(), dialCandidates[0])
		if err != nil {
			return nil, "", err
		}

		// 单 IP 也有 2 次机会：ECH 被拒时优先用服务端 RetryConfigList，其次 DNS 刷新后原地重试
		var forcedECH []byte
		for attempt := 0; attempt < 2; attempt++ {
			var echBytes []byte
			if rule.ECHEnabled {
				if len(forcedECH) > 0 {
					echBytes = forcedECH
				} else {
					echBytes = p.resolveRuleECHConfig(host, rule)
				}
			}

			allowInsecure := len(echBytes) == 0
			uconn := p.GetUConn(conn, chooseUpstreamSNI(host, rule), host, rule, allowInsecure, initialALPN, echBytes)

			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			err := uconn.HandshakeContext(ctx)
			cancel()

			if err == nil {
				return uconn, uconn.ConnectionState().NegotiatedProtocol, nil
			}

			// ECH 被拒 → 恢复新 config → 原地重试
			var echErr *utls.ECHRejectionError
			if errors.As(err, &echErr) && attempt == 0 && rule.ECHEnabled {
				p.tracef("[Upstream] ECH rejected by %s for %s (retryConfigs=%d): %v", dialCandidates[0], host, len(echErr.RetryConfigList), err)
				conn.Close()
				if newECH := p.recoverECHConfig(host, rule, echBytes, echErr); len(newECH) > 0 {
					forcedECH = newECH
					conn, err = dialUpstreamTCP(context.Background(), dialCandidates[0])
					if err != nil {
						return nil, "", err
					}
					p.tracef("[Upstream] Retrying TLS handshake for %s with recovered ECH config (%d bytes)", host, len(newECH))
					continue
				}
				p.tracef("[Upstream] ECH recovery failed for %s; no usable retry config", host)
				return nil, "", err
			}

			conn.Close()
			return nil, "", err
		}
		return nil, "", errors.New("all single-candidate ECH handshake attempts failed")
	}

	// 多个 IP，开启全链路 Happy Eyeballs 并发建连与 TLS 握手竞速
	type raceResult struct {
		conn     net.Conn
		protocol string
		err      error
	}

	runRace := func() (net.Conn, string, error) {
		resChan := make(chan raceResult, len(dialCandidates))
		raceCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		// ECH 配置只解析一次，所有候选共用，避免每个候选都触发一次 DoH 查询
		var sharedECH []byte
		if rule.ECHEnabled {
			sharedECH = p.resolveRuleECHConfig(host, rule)
		}

		var wg sync.WaitGroup
		// reportPoolResult 把每个候选的拨号/握手结果反馈给 IP 池：失败候选计
		// 入 Failures 促使健康检查重查，成功候选计入 ReportSuccess 参与排序。
		// 此前 MITM 并发竞速路径完全没有反馈，坏 IP 永远排在候选前列被反复
		// 选中（issue #247）。ECH 被拒是配置问题而非 IP 问题，不惩罚候选。
		reportPoolResult := func(addr string, err error) {
			if raceCtx.Err() != nil {
				return // 输家被取消产生的错误不算候选的失败
			}
			pool := p.poolForRule(rule)
			if pool == nil {
				return
			}
			if err != nil {
				var echErr *utls.ECHRejectionError
				if errors.As(err, &echErr) {
					return
				}
				pool.ReportFailure(addr)
				return
			}
			pool.ReportSuccess(addr)
		}

		for _, cand := range dialCandidates {
			wg.Add(1)
			go func(addr string) {
				defer wg.Done()
				// 1. TCP 拨号
				tcpConn, err := dialUpstreamTCP(raceCtx, addr)
				if err != nil {
					reportPoolResult(addr, err)
					select {
					case resChan <- raceResult{err: err}:
					case <-raceCtx.Done():
					}
					return
				}

				// 2. TLS 握手
				echBytes := sharedECH
				allowInsecure := len(echBytes) == 0
				uconn := p.GetUConn(tcpConn, chooseUpstreamSNI(host, rule), host, rule, allowInsecure, initialALPN, echBytes)

				handshakeCtx, handshakeCancel := context.WithTimeout(raceCtx, 5*time.Second)
				defer handshakeCancel()

				err = uconn.HandshakeContext(handshakeCtx)
				if err != nil {
					tcpConn.Close()
					reportPoolResult(addr, err)
					select {
					case resChan <- raceResult{err: err}:
					case <-raceCtx.Done():
					}
					return
				}

				// 握手成功！成为竞胜者
				reportPoolResult(addr, nil)
				select {
				case resChan <- raceResult{conn: uconn, protocol: uconn.ConnectionState().NegotiatedProtocol}:
				case <-raceCtx.Done():
					uconn.Close()
				}
			}(cand)
		}

		// 收尾：等所有候选拨号协程退出后非阻塞排空 resChan，关闭竞速输家的连接。
		// 原来的计数式排空假设每个候选都会发送结果，但候选取消后在 send 与
		// Done 双就绪时可能随机选择 Done 分支退出，计数永远等不齐，清理协程
		// 随每次竞速累积泄漏（issue #247）。
		drainLosers := func() {
			go func() {
				wg.Wait()
				for {
					select {
					case r := <-resChan:
						if r.err == nil && r.conn != nil {
							r.conn.Close()
						}
					default:
						return
					}
				}
			}()
		}

		// 逐个收集结果：遇到第一个 ECH 被拒立即返回信号，不等其他协程
		for i := 0; i < len(dialCandidates); i++ {
			res := <-resChan
			if res.err == nil && res.conn != nil {
				// 成功！清理其余协程
				cancel()
				drainLosers()
				p.tracef("[Upstream] Happy Eyeballs won, negotiated ALPN: %s", res.protocol)
				return res.conn, res.protocol, nil
			}
			// 检查是否 ECH 被拒 → 立即返回信号，触发外层恢复 + 重跑
			if res.err != nil && rule.ECHEnabled {
				p.tracef("[Upstream] Candidate handshake error: %v (type: %T)", res.err, res.err)
				var echErr *utls.ECHRejectionError
				if errors.As(res.err, &echErr) {
					p.tracef("[Upstream] ECH REJECTED by candidate for %s (retryConfigs=%d), recovering config + re-race", host, len(echErr.RetryConfigList))
					cancel() // 立即终止其余协程
					drainLosers()
					return nil, "", res.err // 传回 ECHRejectionError 触发外层恢复
				}
			}
		}
		return nil, "", errors.New("all candidates failed")
	}

	conn, proto, raceErr := runRace()
	if conn != nil {
		return conn, proto, nil
	}

	// 第一个 ECH 被拒 → 恢复 config 后立即重跑，不等其他候选
	if rule.ECHEnabled && raceErr != nil {
		var echErr *utls.ECHRejectionError
		if errors.As(raceErr, &echErr) {
			oldECH := p.resolveRuleECHConfig(host, rule)
			if newECH := p.recoverECHConfig(host, rule, oldECH, echErr); len(newECH) > 0 {
				p.tracef("[Upstream] Re-racing %s with recovered ECH config (%d bytes)", host, len(newECH))
				conn, proto, retryErr := runRace()
				if conn != nil {
					return conn, proto, nil
				}
				if retryErr != nil {
					return nil, "", retryErr
				}
			} else {
				p.tracef("[Upstream] ECH recovery failed for %s after multi-candidate rejection", host)
			}
		}
	}

	if raceErr != nil {
		return nil, "", raceErr
	}
	return nil, "", errors.New("all upstream dial and handshake attempts failed in parallel race")
}

// recoverECHConfig recovers a usable ECH config after the server rejects ECH.
// Priority:
//  1. RetryConfigList from the server (RFC 9180 — authoritative for the next attempt)
//  2. Fresh HTTPS/SVCB ECH config via safe (non-ECH) DNS
//
// Returns nil when no different usable config is available.
func (p *ProxyServer) recoverECHConfig(host string, rule Rule, oldECH []byte, echErr *utls.ECHRejectionError) []byte {
	// 1. Server-provided retry configs — preferred, no DNS dependency.
	if echErr != nil && len(echErr.RetryConfigList) > 0 {
		if !bytes.Equal(echErr.RetryConfigList, oldECH) {
			p.tracef("[Upstream] Using server RetryConfigList for %s (%d bytes)", host, len(echErr.RetryConfigList))
			p.applyECHConfig(host, rule, echErr.RetryConfigList, "server-retry-configs")
			return echErr.RetryConfigList
		}
		p.tracef("[Upstream] Server RetryConfigList for %s matches current config; trying DNS", host)
	} else {
		p.tracef("[Upstream] No RetryConfigList in ECH rejection for %s; trying DNS", host)
	}

	// 2. DNS refresh via non-ECH DoH nodes.
	if newECH := p.refreshECHFromDNS(host, rule); len(newECH) > 0 {
		if !bytes.Equal(newECH, oldECH) {
			return newECH
		}
		p.tracef("[Upstream] DNS-refreshed ECH for %s is identical to rejected config", host)
	}
	return nil
}

// refreshECHFromDNS fetches a fresh ECH config list via safe DNS and applies it.
func (p *ProxyServer) refreshECHFromDNS(host string, rule Rule) []byte {
	if p.dohResolver == nil {
		p.tracef("[Upstream] ECH DNS refresh skipped for %s: no DoH resolver", host)
		return nil
	}

	lookupDomain := strings.TrimSpace(rule.ECHDiscoveryDomain)
	if lookupDomain == "" {
		lookupDomain = host
	}

	refreshCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	newECH, err := p.dohResolver.ResolveECHSafe(refreshCtx, lookupDomain)
	if err != nil || len(newECH) == 0 {
		p.tracef("[Upstream] ECH DNS refresh via safe nodes failed for %s (lookup=%s): %v; trying direct", host, lookupDomain, err)
		// Fallback: use first enabled node's URL directly (works even when all nodes have ECH)
		if nodes := p.rules.GetDNSNodes(); len(nodes) > 0 {
			for _, n := range nodes {
				if n.Enabled && n.URL != "" {
					directCtx, directCancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer directCancel()
					if ech, fetchErr := fetchECHDirect(directCtx, lookupDomain, n.URL, p.brand); fetchErr == nil && len(ech) > 0 {
						p.tracef("[Upstream] ECH DNS refresh success via direct %s for %s (%d bytes)", n.URL, host, len(ech))
						p.applyECHConfig(host, rule, ech, "dns-refresh-direct")
						return ech
					}
					break
				}
			}
		}
		return nil
	}

	p.tracef("[Upstream] ECH DNS refresh success for %s (lookup=%s, %d bytes)", host, lookupDomain, len(newECH))
	p.applyECHConfig(host, rule, newECH, "dns-refresh")
	return newECH
}
