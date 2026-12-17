package cfpool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	neturl "net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SnishaperTeam/snishaper-core/config"
)

// IPStats holds a pool IP with its latency and health-check statistics.
type IPStats struct {
	IP            string `json:"ip"`
	Latency       string `json:"latency"`
	Failures      int    `json:"failures"`
	LastCheck     string `json:"last_check"`
	LatencyVal    time.Duration
	LastCheckTime time.Time
}

// CloudflarePool maintains a health-checked pool of Cloudflare edge IPs.
type CloudflarePool struct {
	allIPs    map[string]*IPStats // Keep track of stats for all IPs
	activeIPs []*IPStats          // IPs that are considered healthy, sorted by latency
	mu        sync.RWMutex
	stopChan  chan struct{}
	running   bool
	stopping  bool
	wg        sync.WaitGroup // Track background loop + its checks
	// manualDone is non-nil while a manual (pool not running) health-check
	// pass is in flight. Stop waits on it so it never returns mid-write.
	manualDone chan struct{}

	// 最快 IP 缓存及 5分钟的过期时间
	bestIP       string
	bestIPExpire time.Time

	// IP 拉取新鲜度：记录上次成功拉取时间
	lastFetchTime time.Time
	nat64Prefix   string

	// rechecking 防止故障风暴触发并发全池重查：置位时跳过新的重查
	rechecking atomic.Bool
}

// SetNAT64Prefix sets the prefix used to synthesize NAT64 addresses for pool IPs.
func (p *CloudflarePool) SetNAT64Prefix(prefix string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.nat64Prefix = prefix
}

func (p *CloudflarePool) getNAT64Prefix() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.nat64Prefix
}

// NewCloudflarePool creates a pool seeded with the given IPs.
func NewCloudflarePool(ips []string) *CloudflarePool {
	p := &CloudflarePool{
		allIPs:    make(map[string]*IPStats),
		activeIPs: make([]*IPStats, 0),
		stopChan:  make(chan struct{}),
	}
	p.UpdateIPs(ips)
	p.lastFetchTime = time.Now()
	return p
}

// SetLastFetchTime updates the last fetch timestamp after a successful API call.
func (p *CloudflarePool) SetLastFetchTime(t time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastFetchTime = t
}

// IsStale returns true if the IP pool was last fetched more than maxAge ago.
func (p *CloudflarePool) IsStale(maxAge time.Duration) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.lastFetchTime.IsZero() {
		return true
	}
	return time.Since(p.lastFetchTime) > maxAge
}

// HasIPs returns true if the pool has any IPs at all.
func (p *CloudflarePool) HasIPs() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.allIPs) > 0
}

// Start launches the background health-check loop.
func (p *CloudflarePool) Start() {
	p.mu.Lock()
	if p.running {
		p.mu.Unlock()
		return
	}
	p.running = true
	p.stopChan = make(chan struct{})
	p.mu.Unlock()

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				fmt.Printf("[CFPool] panic in health check: %v\n", r)
			}
		}()
		p.healthCheckLoop()
	}()
}

// Stop halts the background health-check loop and waits for any in-flight
// manual check before returning, so no health check writes stats afterwards.
func (p *CloudflarePool) Stop() {
	p.mu.Lock()
	// Set stopping unconditionally: a never-started pool can still have a
	// manual check in flight, and a TriggerHealthCheck racing with Stop must
	// be refused before it can start a second pass (issue #256 follow-up).
	p.stopping = true
	if p.running {
		p.running = false
		close(p.stopChan)
	}
	// Capture the manual check under the same lock that sets stopping, so a
	// concurrent TriggerHealthCheck cannot start one after we begin waiting.
	done := p.manualDone
	p.mu.Unlock()

	p.wg.Wait() // Wait for the background loop to exit (no-op when never started).
	if done != nil {
		<-done
	}

	p.mu.Lock()
	p.stopping = false
	p.mu.Unlock()
}

// UpdateIPs replaces the pool membership, keeping known IPs and their stats.
func (p *CloudflarePool) UpdateIPs(ips []string) {
	p.mu.Lock()

	newMap := make(map[string]*IPStats)
	for _, entry := range ips {
		// 原始条目可能带 #备注（如 "1.2.3.4:8443#Mia | HK"）；键与 stats.IP
		// 一律用规范化地址，拨号/健康检查/失效移除都按该地址回查（issue #256）。
		addr, _ := splitEntryRemark(entry)
		if addr == "" {
			continue
		}

		if existing, ok := p.allIPs[addr]; ok {
			newMap[addr] = existing
		} else {
			newMap[addr] = &IPStats{IP: addr}
		}
	}
	p.allIPs = newMap

	// Re-filter activeIPs to remove deleted ones
	p.activeIPs = make([]*IPStats, 0)
	for _, stats := range p.allIPs {
		if stats.LatencyVal > 0 && stats.Failures < 3 {
			p.activeIPs = append(p.activeIPs, stats)
		}
	}
	sort.Slice(p.activeIPs, func(i, j int) bool {
		return p.activeIPs[i].LatencyVal < p.activeIPs[j].LatencyVal
	})
	p.mu.Unlock()

	// Trigger check when IP list is updated
	p.spawnCheck()
}

// GetAllIPs returns every IP in the pool, best-first: active IPs ordered by
// measured latency, then the remaining unchecked or failed ones. This is the
// list dial candidates are built from, so it returns the whole pool rather than
// a truncated top slice — a serial dialer must be able to move on to the next
// IP when one is unreachable.
func (p *CloudflarePool) GetAllIPs() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()

	out := make([]string, 0, len(p.allIPs))
	for _, stats := range p.activeIPs {
		out = append(out, stats.IP)
	}
	seen := make(map[string]struct{}, len(out))
	for _, ip := range out {
		seen[ip] = struct{}{}
	}

	rest := make([]*IPStats, 0, len(p.allIPs))
	for ip, stats := range p.allIPs {
		if _, ok := seen[ip]; !ok {
			rest = append(rest, stats)
		}
	}
	sort.Slice(rest, func(i, j int) bool {
		if rest[i].Failures != rest[j].Failures {
			return rest[i].Failures < rest[j].Failures
		}
		return rest[i].LatencyVal < rest[j].LatencyVal
	})
	for _, stats := range rest {
		out = append(out, stats.IP)
	}
	return out
}

// GetAllIPsWithStats returns every pool IP together with its statistics.
//
// 返回的是快照拷贝：调用方在锁外读取这些结构体（如 JSON 序列化），
// 而健康检查协程会并发更新原对象的字段，直接共享指针会构成数据竞争。
func (p *CloudflarePool) GetAllIPsWithStats() []*IPStats {
	p.mu.RLock()
	defer p.mu.RUnlock()

	stats := make([]*IPStats, 0, len(p.allIPs))
	for _, s := range p.allIPs {
		cp := *s
		stats = append(stats, &cp)
	}

	sort.Slice(stats, func(i, j int) bool {
		// Put 0 latency (unchecked/failed) at end
		if stats[i].LatencyVal == 0 {
			return false
		}
		if stats[j].LatencyVal == 0 {
			return true
		}
		return stats[i].LatencyVal < stats[j].LatencyVal
	})

	return stats
}

// spawnCheck 在 WaitGroup 下启动一次全池健康检查，Stop 会等它结束。
// Stop 之后（或未 Start 时）不再启动：Add 与 Wait 并发会让 WaitGroup
// panic（"WaitGroup is reused before previous Wait has returned"）。
func (p *CloudflarePool) spawnCheck() {
	p.mu.Lock()
	if !p.running || p.stopping {
		p.mu.Unlock()
		return
	}
	p.wg.Add(1)
	p.mu.Unlock()

	go func() {
		defer p.wg.Done()
		p.checkAllIPs()
	}()
}

func (p *CloudflarePool) healthCheckLoop() {
	// Initial check on startup
	p.spawnCheck()

	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			p.spawnCheck()
		case <-p.stopChan:
			return
		}
	}
}

// TriggerHealthCheck requests an immediate health-check pass. When the pool is
// running it wakes the background loop via spawnCheck, keeping the periodic
// loop semantics intact. When the pool was never Start()ed (e.g. the Settings
// "Test" button) it runs one bounded checkAllIPs pass on its own, tracked by
// manualDone rather than wg so Add can never race with Stop's wg.Wait.
func (p *CloudflarePool) TriggerHealthCheck() {
	p.mu.Lock()
	if p.stopping {
		p.mu.Unlock()
		return
	}
	if p.running {
		p.mu.Unlock()
		p.spawnCheck()
		return
	}
	if p.manualDone != nil {
		// A manual pass is already in flight; one pass per trigger is enough.
		p.mu.Unlock()
		return
	}
	done := make(chan struct{})
	p.manualDone = done
	p.mu.Unlock()

	go func() {
		defer func() {
			p.mu.Lock()
			if p.manualDone == done {
				p.manualDone = nil
			}
			p.mu.Unlock()
			close(done)
		}()
		p.checkAllIPs()
	}()
}

// RemoveInvalidIPs drops IPs that failed health checks and returns how many were removed.
func (p *CloudflarePool) RemoveInvalidIPs() int {
	p.mu.Lock()
	count := 0
	for ip, stats := range p.allIPs {
		if stats.Failures >= 3 {
			delete(p.allIPs, ip)
			count++
		}
	}
	p.mu.Unlock()

	if count > 0 {
		p.rebuildActiveIPs()
	}
	return count
}

// statsForLocked maps a dialed address (NAT64-mapped under NAT64) back to its
// pool entry. Callers must hold p.mu.
func (p *CloudflarePool) statsForLocked(addr string) *IPStats {
	// 条目自带端口时，键本身含端口（如 "1.2.3.4:8443"），先按完整地址回查
	if stats, ok := p.allIPs[addr]; ok {
		return stats
	}
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if stats, ok := p.allIPs[host]; ok {
		return stats
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() != nil {
		return nil
	}
	if stats, ok := p.allIPs[net.IPv4(ip[12], ip[13], ip[14], ip[15]).String()]; ok {
		return stats
	}
	return nil
}

// ReportFailure records a connection failure for the given IP.
func (p *CloudflarePool) ReportFailure(ip string) {
	p.mu.Lock()
	if stats := p.statsForLocked(ip); stats != nil {
		stats.Failures++
		stats.LatencyVal += 1000 * time.Millisecond // Penalize latency
		stats.Latency = stats.LatencyVal.String()

		// Trigger incremental check when failures reach threshold;
		// 已有重查在跑时跳过，避免网络抖动引发并发全池重查风暴
		if stats.Failures >= 2 && p.rechecking.CompareAndSwap(false, true) {
			go func() {
				defer p.rechecking.Store(false)
				p.checkIncremental()
			}()
		}
	}
	// 清空最快 IP 缓存，迫使下一次连接重新竞速
	p.bestIP = ""
	p.bestIPExpire = time.Time{}
	p.mu.Unlock()
	p.rebuildActiveIPs()
}

// ReportSuccess records a successful connection for the given IP.
func (p *CloudflarePool) ReportSuccess(ip string) {
	p.mu.Lock()
	if stats := p.statsForLocked(ip); stats != nil {
		if stats.Failures > 0 {
			stats.Failures--
		}
	}
	p.mu.Unlock()
}

func (p *CloudflarePool) checkIncremental() {
	p.mu.RLock()
	ipsToCheck := make([]string, 0)
	now := time.Now()

	for ip, stats := range p.allIPs {
		if stats.Failures >= 2 ||
			now.Sub(stats.LastCheckTime) > 30*time.Minute {
			ipsToCheck = append(ipsToCheck, ip)
		}
	}
	p.mu.RUnlock()

	if len(ipsToCheck) == 0 {
		return
	}

	p.checkIPs(ipsToCheck)
}

func (p *CloudflarePool) checkIPs(ipsToCheck []string) {
	if len(ipsToCheck) == 0 {
		return
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, 10) // Concurrency limit

	for _, ip := range ipsToCheck {
		wg.Add(1)
		sem <- struct{}{}
		go func(targetIP string) {
			defer wg.Done()
			defer func() { <-sem }()

			latency, err := p.testIP(targetIP)

			p.mu.Lock()
			stats, ok := p.allIPs[targetIP]
			if ok {
				now := time.Now()
				stats.LastCheck = now.Format(time.RFC3339)
				stats.LastCheckTime = now
				if err != nil {
					stats.Failures++
					stats.LatencyVal = 0 // Invalid
					stats.Latency = ""
				} else {
					stats.Failures = 0
					stats.LatencyVal = latency
					stats.Latency = latency.String()
				}
			}
			p.mu.Unlock()
		}(ip)
	}
	wg.Wait()

	p.rebuildActiveIPs()
}

func (p *CloudflarePool) checkAllIPs() {
	p.mu.RLock()
	ipsToCheck := make([]string, 0, len(p.allIPs))
	for ip := range p.allIPs {
		ipsToCheck = append(ipsToCheck, ip)
	}
	p.mu.RUnlock()

	p.checkIPs(ipsToCheck)
}

func (p *CloudflarePool) rebuildActiveIPs() {
	p.mu.Lock()
	defer p.mu.Unlock()

	newActive := make([]*IPStats, 0)
	for _, stats := range p.allIPs {
		if stats.LatencyVal > 0 && stats.Failures < 3 {
			newActive = append(newActive, stats)
		}
	}

	sort.Slice(newActive, func(i, j int) bool {
		return newActive[i].LatencyVal < newActive[j].LatencyVal
	})

	p.activeIPs = newActive
}

func (p *CloudflarePool) testIP(ip string) (time.Duration, error) {
	prefix := p.getNAT64Prefix()
	// 条目自带端口时按条目端口探测，其余固定 443
	host, port := ip, "443"
	if h, p2, err := net.SplitHostPort(ip); err == nil && p2 != "" {
		host, port = h, p2
	}
	mappedIP, ok := config.MapNAT64Addr(host, prefix)
	if !ok {
		return 0, fmt.Errorf("native IPv6 %s excluded under NAT64 mode", host)
	}

	dialer := &net.Dialer{Timeout: 3 * time.Second}
	start := time.Now()

	conn, err := dialer.Dial("tcp", net.JoinHostPort(mappedIP, port))
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	return time.Since(start), nil
}

// DialParallel 并发建连竞速并缓存最快 IP
// splitEntryAddr splits a pool entry into host and port. Entries may carry
// their own port (e.g. "1.2.3.4:8443" or "[2606:4700::1111]:2053"); entries
// without one fall back to defaultPort.
func splitEntryAddr(entry, defaultPort string) (string, string) {
	entry = strings.TrimSpace(entry)
	if h, p, err := net.SplitHostPort(entry); err == nil && p != "" {
		return h, p
	}
	return strings.Trim(entry, "[]"), defaultPort
}

func (p *CloudflarePool) DialParallel(ctx context.Context, network string, port string, nat64Prefix string) (net.Conn, string, error) {
	if port == "" {
		port = "443"
	}

	// 优先回退到全局前缀
	if nat64Prefix == "" {
		nat64Prefix = p.getNAT64Prefix()
	}

	p.mu.Lock()
	// 1. 如果缓存的 bestIP 未过期，优先进行单点连接
	if p.bestIP != "" && time.Now().Before(p.bestIPExpire) {
		best := p.bestIP
		p.mu.Unlock()

		bestHost, bestPort := splitEntryAddr(best, port)
		mappedBest, ok := config.MapNAT64Addr(bestHost, nat64Prefix)
		if ok {
			addr := net.JoinHostPort(mappedBest, bestPort)
			dialer := &net.Dialer{Timeout: 2 * time.Second}
			conn, err := dialer.DialContext(ctx, network, addr)
			if err == nil {
				return conn, addr, nil
			}
		}

		// 失败了，清空 bestIP，准备开始竞速
		p.mu.Lock()
		p.bestIP = ""
		p.bestIPExpire = time.Time{}
	}

	// 2. 收集候选 IP 列表
	var activeIPs []string
	for _, ip := range p.activeIPs {
		activeIPs = append(activeIPs, ip.IP)
	}
	if len(activeIPs) == 0 {
		for ip := range p.allIPs {
			activeIPs = append(activeIPs, ip)
		}
	}
	p.mu.Unlock()

	// 过滤与映射候选 IP
	type mappedCandidate struct {
		rawIP    string
		mappedIP string
		port     string
	}
	candidates := make([]mappedCandidate, 0, len(activeIPs))
	for _, ip := range activeIPs {
		host, entryPort := splitEntryAddr(ip, port)
		mapped, ok := config.MapNAT64Addr(host, nat64Prefix)
		if ok {
			candidates = append(candidates, mappedCandidate{rawIP: ip, mappedIP: mapped, port: entryPort})
		}
	}

	if len(candidates) == 0 {
		return nil, "", errors.New("no valid Cloudflare IPs available in pool under NAT64 mode")
	}

	// 3. 开始并发拨号竞速 (Happy Eyeballs)
	type dialResult struct {
		conn     net.Conn
		mappedIP string
		rawIP    string
		addr     string
		err      error
	}

	resChan := make(chan dialResult, len(candidates))
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// 竞速收尾：置位 raceOver 后拨号协程不再写入 resChan（未消费的连接自行关闭），
	// 再非阻塞排空通道中已入队的结果，彻底关闭竞速输家的连接，避免每次竞速泄漏 FD。
	var raceMu sync.Mutex
	raceOver := false
	defer func() {
		raceMu.Lock()
		raceOver = true
		raceMu.Unlock()
		for {
			select {
			case res := <-resChan:
				if res.err == nil && res.conn != nil {
					res.conn.Close()
				}
			default:
				return
			}
		}
	}()

	for _, c := range candidates {
		go func(item mappedCandidate) {
			dialer := &net.Dialer{Timeout: 3 * time.Second}
			addr := net.JoinHostPort(item.mappedIP, item.port)
			conn, err := dialer.DialContext(raceCtx, network, addr)
			raceMu.Lock()
			if raceOver {
				raceMu.Unlock()
				if conn != nil {
					conn.Close()
				}
				return
			}
			resChan <- dialResult{conn: conn, mappedIP: item.mappedIP, rawIP: item.rawIP, addr: addr, err: err}
			raceMu.Unlock()
		}(c)
	}

	var lastErr error
	success := false
	var winningConn net.Conn
	var winningAddr string
	var winningRawIP string

collect:
	for i := 0; i < len(candidates); i++ {
		select {
		case res := <-resChan:
			if res.err == nil && res.conn != nil {
				if !success {
					success = true
					winningConn = res.conn
					winningAddr = res.addr
					winningRawIP = res.rawIP
					cancel() // 取消其他竞速协程的拨号
					// 拿到赢家立刻停止收集，尽快返回；其余结果由收尾排空逻辑关闭。
					break collect
				}
				res.conn.Close()
			} else {
				if res.err != nil {
					lastErr = res.err
				}
			}
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
	}

	if success {
		// 4. 更新 bestIP 缓存
		p.mu.Lock()
		p.bestIP = winningRawIP
		p.bestIPExpire = time.Now().Add(5 * time.Minute)
		p.mu.Unlock()

		return winningConn, winningAddr, nil
	}

	if lastErr != nil {
		return nil, "", lastErr
	}
	return nil, "", errors.New("all Cloudflare pool IPs failed to connect under NAT64 mode")
}

// CandidateAddrs 返回池中可用 IP 候选（已完成 NAT64 映射），未过期的最快 IP 排首位。
// 与 DialParallel 的区别：只挑地址不拨号，供自带 Happy Eyeballs 竞速的调用方使用
// （MITM 在 ClientHello 回调里自己竞速并完成 TLS 握手），否则会「池里选一个再重拨一次」。
func (p *CloudflarePool) CandidateAddrs(port string, nat64Prefix string) []string {
	if port == "" {
		port = "443"
	}
	if nat64Prefix == "" {
		nat64Prefix = p.getNAT64Prefix()
	}

	p.mu.RLock()
	best := ""
	if p.bestIP != "" && time.Now().Before(p.bestIPExpire) {
		best = p.bestIP
	}
	ips := make([]string, 0, len(p.activeIPs))
	for _, s := range p.activeIPs {
		ips = append(ips, s.IP)
	}
	if len(ips) == 0 {
		// 无健康 IP 时退回全集（与 DialParallel 一致）；map 序随机，排序保证可复现
		ips = ips[:0]
		for ip := range p.allIPs {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
	}
	p.mu.RUnlock()

	out := make([]string, 0, len(ips)+1)
	seen := make(map[string]struct{}, len(ips)+1)
	appendMapped := func(ip string) {
		// 条目可自带端口（如自建 SNI Proxy 的随机端口）：显式端口覆盖规则端口
		entryHost, entryPort := ip, port
		if h, p2, err := net.SplitHostPort(ip); err == nil && p2 != "" {
			entryHost, entryPort = h, p2
		}
		mapped, ok := config.MapNAT64Addr(entryHost, nat64Prefix)
		if !ok {
			return
		}
		addr := net.JoinHostPort(mapped, entryPort)
		if _, dup := seen[addr]; dup {
			return
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}

	if best != "" {
		appendMapped(best)
	}
	for _, ip := range ips {
		appendMapped(ip)
	}
	return out
}

type apiIPInfo struct {
	IP string `json:"ip"`
}

type cfApiResponse struct {
	Status bool                   `json:"status"`
	Code   int                    `json:"code"`
	Msg    string                 `json:"msg"`
	Info   map[string][]apiIPInfo `json:"info"`
}

// CDNFetchEndpoints maps a supported CDN name to its wetest.vip fetch endpoint.
// A CDN absent from this map has no auto-fetch source and can only be filled
// with manually curated IPs.
var CDNFetchEndpoints = map[string]string{
	"cloudflare": "get_cloudflare_ip",
}

// FetchCloudflareIPs retrieves Cloudflare edge IPs from the configured IP source API.
func FetchCloudflareIPs(apiKey string) ([]string, error) {
	return FetchCDNIPs("cloudflare", apiKey)
}

// maxAPIResponseBytes caps the IP source API response. The payload is a small
// JSON list of IPs; anything larger is a hostile or hijacked endpoint trying to
// exhaust memory through an unbounded read.
const maxAPIResponseBytes = 1 << 20

// FetchCDNIPs retrieves preferred edge IPs for the named CDN. It returns an
// error for CDNs without a fetch endpoint — callers should treat that as
// "manual-only pool" rather than a fatal condition.
func FetchCDNIPs(cdn string, apiKey string) ([]string, error) {
	endpoint, ok := CDNFetchEndpoints[strings.ToLower(strings.TrimSpace(cdn))]
	if !ok {
		return nil, fmt.Errorf("no IP fetch source for CDN %q", cdn)
	}
	if apiKey == "" {
		apiKey = "o1zrmHAF"
	}
	url := fmt.Sprintf("https://www.wetest.vip/api/cf2dns/%s?key=%s&type=v4", endpoint, apiKey)
	return fetchCDNIPsFromURL(url)
}

// fetchProxy 是可选的 HTTP(S) 代理地址（如 http://127.0.0.1:8080），
// 订阅 / CDN 源拉取经由它发出。bestcf.pages.dev 这类源直连会被墙，
// 由宿主应用在自身代理运行时注入（issues #244 #245）。空值恢复直连。
var fetchProxy atomic.Value // string

// SetFetchProxy sets the optional proxy used for subscription / CDN fetches.
// An empty or invalid URL restores direct connections.
func SetFetchProxy(proxyURL string) {
	fetchProxy.Store(proxyURL)
}

// fetchBounded GETs the URL and returns the body. The read is bounded by
// maxAPIResponseBytes so a hijacked or redirected endpoint cannot balloon
// memory. A proxy configured via SetFetchProxy routes the request so sources
// unreachable by direct connection can still be fetched.
func fetchBounded(url string) ([]byte, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	if p, _ := fetchProxy.Load().(string); p != "" {
		if u, err := neturl.Parse(p); err == nil && u.Host != "" {
			client.Transport = &http.Transport{Proxy: http.ProxyURL(u)}
		}
	}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("IP source API returned status %d", resp.StatusCode)
	}

	// Read one byte past the cap so an oversized body is detected instead of
	// being silently truncated at maxAPIResponseBytes.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxAPIResponseBytes {
		return nil, fmt.Errorf("IP source API response exceeds the %d byte limit", maxAPIResponseBytes)
	}
	return body, nil
}

// fetchCDNIPsFromURL downloads and parses the IP source API response from an
// explicit URL.
func fetchCDNIPsFromURL(url string) ([]string, error) {
	body, err := fetchBounded(url)
	if err != nil {
		return nil, err
	}

	var apiRes cfApiResponse
	if err := json.Unmarshal(body, &apiRes); err != nil {
		return nil, fmt.Errorf("failed to parse API response: %w", err)
	}

	if !apiRes.Status || apiRes.Code != 200 {
		return nil, fmt.Errorf("API error: %s (code %d)", apiRes.Msg, apiRes.Code)
	}

	var ips []string
	for _, list := range apiRes.Info {
		for _, item := range list {
			if item.IP != "" {
				ips = append(ips, item.IP)
			}
		}
	}

	return ips, nil
}

// FetchIPsFromURL 从纯文本订阅链接拉取优选条目列表（如
// https://bestcf.pages.dev/cfyes/ipv6.txt）：每行一个条目，整行 # 注释与空行跳过；
// 条目可为纯 IP、[IPv6]、ip:port、[IPv6]:port、优选域名或域名:port，自带端口的
// 条目拨号时覆盖规则端口。行内 # 备注（如 "43.248.10.61:8443#Mia优选"）原样保留，
// 供池配置展示；校验与标准化只作用于 # 之前的地址部分。读取大小同样受
// maxAPIResponseBytes 限制。
func FetchIPsFromURL(url string) ([]string, error) {
	body, err := fetchBounded(url)
	if err != nil {
		return nil, err
	}

	var ips []string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		addr, remark := splitEntryRemark(line)
		if normalized, ok := parseIPEntry(addr); ok {
			ips = append(ips, normalized+remark)
		}
	}
	return ips, nil
}

// splitEntryRemark 在第一个 '#' 处把原始池条目拆成地址部分与备注后缀（含 '#'）。
// 没有 '#' 时后缀为空。地址部分做 TrimSpace，备注部分原样保留。
func splitEntryRemark(raw string) (addr, remark string) {
	if idx := strings.IndexByte(raw, '#'); idx >= 0 {
		return strings.TrimSpace(raw[:idx]), raw[idx:]
	}
	return strings.TrimSpace(raw), ""
}

// parseIPEntry 校验并标准化单个订阅条目。条目支持行内 `#` 片段/注释
// （如 "43.248.10.61:8443#Mia优选"），解析前先截断；非法条目（坏端口、坏域名）
// 整行丢弃。
func parseIPEntry(line string) (string, bool) {
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}
	if line == "" {
		return "", false
	}
	if host, port, err := net.SplitHostPort(line); err == nil && port != "" {
		portNum, err := strconv.Atoi(port)
		if err != nil || portNum < 1 || portNum > 65535 {
			return "", false
		}
		if !validHost(host) {
			return "", false
		}
		return line, true
	}
	// 无端口的条目：剥掉可选的 IPv6 方括号后按 IP / 域名校验
	trimmed := strings.Trim(line, "[]")
	if !validHost(trimmed) {
		return "", false
	}
	return trimmed, true
}

// validHost 校验 IP 或优选域名。域名须含点、每段 1-63 字符、仅字母数字连字符、
// 不以连字符开头结尾；优选域名列表里不会有单标签主机名，无点的行视为垃圾丢弃。
func validHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if len(label) < 1 || len(label) > 63 {
			return false
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return false
		}
	}
	return true
}
