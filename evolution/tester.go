package evolution

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/SnishaperTeam/snishaper-core/config"
	"github.com/SnishaperTeam/snishaper-core/dohresolver"
	"github.com/SnishaperTeam/snishaper-core/proxy"
)

// Tester 协调域名探测任务：对每个域名依次尝试多种代理模式，记录每一步的结果
// 并生成临时规则。内部状态由互斥锁保护，可被并发读取。
type Tester struct {
	mu          sync.RWMutex
	currentTask *TestTask
	tempRules   map[string]*TempRule
	allResults  []DomainTestResult
	ruleManager *proxy.RuleManager
	proxyServer *proxy.ProxyServer
	dohResolver *dohresolver.FailoverResolver
	autoRouter  *proxy.AutoRouter
	logCallback func(string)
	stopChan    chan struct{}
}

// NewTester 创建 Tester。ruleManager 提供 NAT64 映射配置，proxyServer 负责建立
// 上游连接与 QUIC 传输，dohResolver 提供域名解析，autoRouter 用于判定 Cloudflare
// 域名；logCallback 用于把测试日志转发给调用方，可为 nil。
func NewTester(ruleManager *proxy.RuleManager, proxyServer *proxy.ProxyServer, dohResolver *dohresolver.FailoverResolver, autoRouter *proxy.AutoRouter, logCallback func(string)) *Tester {
	return &Tester{
		ruleManager: ruleManager,
		proxyServer: proxyServer,
		dohResolver: dohResolver,
		autoRouter:  autoRouter,
		logCallback: logCallback,
		tempRules:   make(map[string]*TempRule),
		allResults:  make([]DomainTestResult, 0),
		stopChan:    make(chan struct{}),
	}
}

// GetTempRule 返回指定 ID 的临时规则；不存在时返回 nil。
func (t *Tester) GetTempRule(ruleID string) *TempRule {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.tempRules[ruleID]
}

// GetTempRules 返回当前所有临时规则的切片。
func (t *Tester) GetTempRules() []*TempRule {
	t.mu.RLock()
	defer t.mu.RUnlock()
	rules := make([]*TempRule, 0, len(t.tempRules))
	for _, rule := range t.tempRules {
		rules = append(rules, rule)
	}
	return rules
}

// GetAllResults 返回最近一次任务的全部域名结果副本。
func (t *Tester) GetAllResults() []DomainTestResult {
	t.mu.RLock()
	defer t.mu.RUnlock()
	results := make([]DomainTestResult, len(t.allResults))
	copy(results, t.allResults)
	return results
}

// MarkRuleApplied 在规则被应用到正式配置后移除对应临时规则，返回是否移除成功。
func (t *Tester) MarkRuleApplied(ruleID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.tempRules[ruleID]; ok {
		delete(t.tempRules, ruleID)
		return true
	}
	return false
}

// StartTest 异步启动一次测试任务并立即返回任务快照。已有任务处于运行状态时
// 返回错误。历史结果与临时规则在实例内保留（同 ID 的临时规则被新结果覆盖），
// 便于多次测试之间对比不同 IP 的结果。
func (t *Tester) StartTest(domains []string, config TestConfig) (*TestTask, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.currentTask != nil && t.currentTask.Status == StatusRunning {
		return nil, fmt.Errorf("测试任务正在运行中")
	}

	task := &TestTask{
		ID:        fmt.Sprintf("task-%d", time.Now().Unix()),
		Domains:   domains,
		Status:    StatusRunning,
		Config:    config,
		Results:   make([]DomainTestResult, 0),
		Progress:  0,
		Total:     len(domains),
		StartTime: time.Now(),
	}

	t.currentTask = task
	t.stopChan = make(chan struct{})

	go t.runTest(task)

	return task, nil
}

// StopTest 停止当前运行中的测试任务，并把任务状态置为失败。
func (t *Tester) StopTest() {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.currentTask != nil && t.currentTask.Status == StatusRunning {
		close(t.stopChan)
		t.currentTask.Status = StatusFailed
		t.currentTask.EndTime = time.Now()
	}
}

// GetTask 返回当前任务指针。返回值会随后台测试协程推进而变化，展示用途建议
// 使用 Snapshot。
func (t *Tester) GetTask() *TestTask {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.currentTask
}

// Snapshot 返回当前任务字段的安全副本（浅拷贝），供外部在持锁之外读取
// 进度/状态/结果等展示数据，避免与 runTest 的写入发生数据竞争。
func (t *Tester) Snapshot() *TestTask {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.currentTask == nil {
		return nil
	}
	snap := *t.currentTask
	return &snap
}

func (t *Tester) runTest(task *TestTask) {
	t.log("[TASK] 开始进化模式测试任务, 域名数量: %d, 并发数: %d", task.Total, task.Config.Concurrency)

	concurrency := task.Config.Concurrency
	if concurrency <= 0 {
		concurrency = 10
	}

	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for _, domain := range task.Domains {
		select {
		case <-t.stopChan:
			t.log("[TASK] 测试任务已停止")
			return
		default:
		}

		wg.Add(1)
		go func(d string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			result := t.testDomain(d, task.Config)

			// 任务已停止：丢弃结果，不再向 StatusFailed 的任务追加进度。
			if t.stopped() {
				return
			}

			t.mu.Lock()
			task.Results = append(task.Results, result)
			t.allResults = append(t.allResults, result)
			task.Progress++
			if result.GeneratedRule != nil {
				t.tempRules[result.GeneratedRule.ID] = result.GeneratedRule
			}
			t.mu.Unlock()
		}(domain)
	}

	wg.Wait()

	t.mu.Lock()
	// 仅当任务未被手动停止（StopTest 已置为 StatusFailed）时才标记完成，
	// 避免 runTest 在 wg.Wait 后覆盖停止状态，导致 complete 事件误报为 completed。
	if task.Status == StatusRunning {
		task.Status = StatusCompleted
		task.EndTime = time.Now()
	}
	t.mu.Unlock()

	t.log("[TASK] 测试任务完成, 成功: %d, 失败: %d",
		countByStatus(task.Results, true),
		countByStatus(task.Results, false))
}

// stopped 报告当前任务是否已被 StopTest 停止。
func (t *Tester) stopped() bool {
	select {
	case <-t.stopChan:
		return true
	default:
		return false
	}
}

func (t *Tester) testDomain(domain string, config TestConfig) DomainTestResult {
	t.log("[DOMAIN] ========== 开始测试域名: %s ==========", domain)

	result := DomainTestResult{
		Domain:      domain,
		Timestamp:   time.Now(),
		StepResults: make([]StepResult, 0),
	}

	// 停止检查放在探测步骤之间：StopTest 后每个域名最多再花一个探测步骤
	// 的时间，而不是把全部 tcping/NAT64/ECH 探测跑完。
	if t.stopped() {
		result.Error = "测试已停止"
		return result
	}

	step1Result, resolvedIPs, successIPs, bestIP := t.testTCPing(domain, config)
	result.StepResults = append(result.StepResults, step1Result)
	result.ResolvedIPs = resolvedIPs
	result.SuccessIPs = successIPs
	result.BestIP = bestIP

	// NAT64 回退：tcping 直连全部失败时不直接判定不可达，而是把解析出的 IPv4
	// 候选依次映射为 NAT64 地址（逐个尝试所有已配置的 NAT64 profile）再探测。
	// 仅在“启用 IPv6”时执行：NAT64 地址本身走 IPv6 通道。
	nat64Attempted := false
	nat64ProfileID := ""
	if !step1Result.Success && config.EnableIPv6 {
		if nat64Step, nat64Source, nat64Mapped, profileID := t.tryNAT64Fallback(domain, resolvedIPs, config); nat64Step != nil {
			nat64Attempted = true
			result.StepResults = append(result.StepResults, *nat64Step)
			if nat64Step.Success {
				bestIP = nat64Mapped
				nat64ProfileID = profileID
				result.BestIP = nat64Mapped
				// 规则与结果展示使用映射前的原始 IPv4：拨号时由 nat64 配置
				// 重新映射，直接固化映射地址会因前缀变化而失效。
				result.NAT64SourceIP = nat64Source
				result.SuccessIPs = []string{nat64Source}
				t.log("[DOMAIN] 域名 %s NAT64回退成功: 原始IP=%s, 映射IP=%s, profile=%s", domain, nat64Source, nat64Mapped, profileID)
			}
		}
	}

	// 生成规则固定的 upstream：直连探测成功的全部 IP；NAT64 回退成功时为
	// 映射前的原始 IPv4。
	ruleUpstreams := result.SuccessIPs

	if bestIP == "" {
		// TCPing 全部失败（DoH 解析失败或 IP 均不可达）时仍保留最后一步
		// 直连兜底：直连走系统解析，不依赖 DoH。
		if t.tryDirectFallback(domain, config, &result) {
			return result
		}
		result.Reachable = false
		result.Error = "TCPing失败，所有IP不可达"
		if nat64Attempted {
			result.Error = "TCPing失败（含NAT64回退），所有IP不可达"
		}
		t.log("[DOMAIN] 域名 %s 测试完成: 可达=false, 原因=%s", domain, result.Error)
		return result
	}

	isCF := t.autoRouter.IsCloudflare(domain)
	result.IsCloudflare = isCF

	if t.stopped() {
		result.Error = "测试已停止"
		return result
	}

	if isCF {
		// 测试顺序：TLS 分片 -> ECH -> QUIC。多模式均可用时优先固化
		// tls-rf + cfpool：分片在移动端成功率与兼容性最好，而 ECH 生成的
		// mitm+ech 规则对运行环境要求苛刻（#237）。分片必须最先测，避免
		// 后续步骤命中后提前返回、跳过分片。
		t.log("[DOMAIN] 检测到域名 %s 为 Cloudflare 域名，开启 Cloudflare 专用测试流程 (TLS分片 -> ECH -> QUIC)", domain)

		// 1. TLS 分片测试
		step3Result := t.testTLSFragment(domain, bestIP, nat64ProfileID, config)
		result.StepResults = append(result.StepResults, step3Result)
		if step3Result.Success {
			result.Reachable = true
			result.Method = MethodTLSFragment
			result.Delay = step3Result.Delay
			result.GeneratedRule = GenerateRule(domain, MethodTLSFragment, "", false)
			result.GeneratedRule.Upstreams = ruleUpstreams
			result.GeneratedRule.UseCFPool = true
			applyNAT64ToTempRule(result.GeneratedRule, nat64ProfileID)
			t.log("[DOMAIN] 域名 %s 测试完成: 可达=true, 方法=tls_fragment (已开启cfpool)", domain)
			return result
		}

		// 2. ECH 测试
		step5Result := t.testECH(domain, bestIP, nat64ProfileID, config)
		result.StepResults = append(result.StepResults, step5Result)
		if step5Result.Success {
			result.Reachable = true
			result.Method = MethodECH
			result.Delay = step5Result.Delay
			result.GeneratedRule = GenerateRule(domain, MethodECH, "", true)
			result.GeneratedRule.Upstreams = ruleUpstreams
			result.GeneratedRule.UseCFPool = true
			applyNAT64ToTempRule(result.GeneratedRule, nat64ProfileID)
			t.log("[DOMAIN] 域名 %s 测试完成: 可达=true, 方法=ech (已开启cfpool)", domain)
			return result
		}

		// 3. QUIC 测试
		step6Result := t.testQUIC(domain, bestIP, nat64ProfileID, config)
		result.StepResults = append(result.StepResults, step6Result)
		if step6Result.Success {
			result.Reachable = true
			result.Method = MethodQUIC
			result.Delay = step6Result.Delay
			result.GeneratedRule = GenerateRule(domain, MethodQUIC, "", false)
			result.GeneratedRule.Upstreams = ruleUpstreams
			result.GeneratedRule.UseCFPool = true
			applyNAT64ToTempRule(result.GeneratedRule, nat64ProfileID)
			t.log("[DOMAIN] 域名 %s 测试完成: 可达=true, 方法=quic (已开启cfpool)", domain)
			return result
		}

	} else {
		t.log("[DOMAIN] 域名 %s 为常规域名，进行常规测试流程 (域前置 -> TLS分片 -> QUIC)", domain)

		// 1. 域前置测试
		step2Result, sni := t.testDomainFronting(domain, bestIP, nat64ProfileID, config)
		result.StepResults = append(result.StepResults, step2Result)
		if step2Result.Success {
			result.Reachable = true
			result.Method = MethodDomainFronting
			result.Delay = step2Result.Delay
			result.GeneratedRule = GenerateRule(domain, MethodDomainFronting, sni, false)
			result.GeneratedRule.Upstreams = ruleUpstreams
			applyNAT64ToTempRule(result.GeneratedRule, nat64ProfileID)
			t.log("[DOMAIN] 域名 %s 测试完成: 可达=true, 方法=domain_fronting", domain)
			return result
		}

		// 2. TLS 分片测试
		step3Result := t.testTLSFragment(domain, bestIP, nat64ProfileID, config)
		result.StepResults = append(result.StepResults, step3Result)
		if step3Result.Success {
			result.Reachable = true
			result.Method = MethodTLSFragment
			result.Delay = step3Result.Delay
			result.GeneratedRule = GenerateRule(domain, MethodTLSFragment, "", false)
			result.GeneratedRule.Upstreams = ruleUpstreams
			applyNAT64ToTempRule(result.GeneratedRule, nat64ProfileID)
			t.log("[DOMAIN] 域名 %s 测试完成: 可达=true, 方法=tls_fragment", domain)
			return result
		}

		// 3. QUIC 测试
		step6Result := t.testQUIC(domain, bestIP, nat64ProfileID, config)
		result.StepResults = append(result.StepResults, step6Result)
		if step6Result.Success {
			result.Reachable = true
			result.Method = MethodQUIC
			result.Delay = step6Result.Delay
			result.GeneratedRule = GenerateRule(domain, MethodQUIC, "", false)
			result.GeneratedRule.Upstreams = ruleUpstreams
			applyNAT64ToTempRule(result.GeneratedRule, nat64ProfileID)
			t.log("[DOMAIN] 域名 %s 测试完成: 可达=true, 方法=quic", domain)
			return result
		}
	}

	// 所有代理模式均失败：最后兜底直连（真实 SNI 握手）。
	if t.tryDirectFallback(domain, config, &result) {
		return result
	}

	result.Reachable = false
	result.Error = "所有测试方法均失败"
	t.log("[DOMAIN] 域名 %s 测试完成: 可达=false, 原因=所有方法失败", domain)
	return result
}

// tryDirectFallback 在所有不暴露 SNI 的探测方法失败后，以直连作为最后一步
// 兜底。直连一旦发出真实 SNI 并触发 RST，线路可能中毒一段时间，因此只应
// 在其他方法全部失败后再尝试。直连可达意味着无需代理规则，成功时不生成
// GeneratedRule。
func (t *Tester) tryDirectFallback(domain string, config TestConfig, result *DomainTestResult) bool {
	stepResult := t.testDirect(domain, config)
	result.StepResults = append(result.StepResults, stepResult)
	if !stepResult.Success {
		return false
	}
	result.Reachable = true
	result.Method = MethodDirect
	result.Delay = stepResult.Delay
	t.log("[DOMAIN] 域名 %s 测试完成: 可达=true, 方法=direct", domain)
	return true
}

func (t *Tester) testDirect(domain string, config TestConfig) StepResult {
	t.log("[DIRECT] 开始直连测试: %s", domain)
	start := time.Now()

	dialer := &net.Dialer{Timeout: config.Timeout}
	// 直连测试使用普通的 tls 握手并强制限制 http/1.1
	// NOTE: InsecureSkipVerify is used here because this is a diagnostic test tool
	// that needs to check raw connectivity regardless of certificate validity.
	tlsConn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(domain, "443"), &tls.Config{
		ServerName:         domain,
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	})
	if err != nil {
		t.log("[DIRECT] 直连测试失败 (握手失败): %s, 错误: %v", domain, err)
		return StepResult{
			StepName:  "direct",
			Success:   false,
			Error:     err.Error(),
			Timestamp: start,
		}
	}

	delay, err := t.testHTTPOverConn(tlsConn, domain, config.Timeout)
	if err != nil {
		t.log("[DIRECT] 直连测试失败 (HTTP请求失败): %s, 错误: %v", domain, err)
		return StepResult{
			StepName:  "direct",
			Success:   false,
			Error:     err.Error(),
			Timestamp: start,
		}
	}

	t.log("[DIRECT] 直连测试成功: %s, 延迟: %v", domain, delay)
	return StepResult{
		StepName:  "direct",
		Success:   true,
		Delay:     delay,
		Timestamp: start,
	}
}

func (t *Tester) testTCPing(domain string, config TestConfig) (StepResult, []string, []string, string) {
	t.log("[TCP-PING] 开始TCPing测试: %s", domain)
	start := time.Now()

	var ips []net.IP
	if len(config.CandidateIPs) > 0 {
		// 手动指定的候选 IP：跳过 DNS 解析，直接探测（无效条目忽略）。
		for _, raw := range config.CandidateIPs {
			if ip := net.ParseIP(strings.TrimSpace(raw)); ip != nil {
				ips = append(ips, ip)
			}
		}
		if len(ips) == 0 {
			t.log("[TCP-PING] 候选IP列表为空或格式无效: %s, 原始列表: %v", domain, config.CandidateIPs)
			return StepResult{
				StepName:  "tcp_ping",
				Success:   false,
				Error:     "候选IP列表为空或格式无效",
				Timestamp: start,
			}, nil, nil, ""
		}
		t.log("[TCP-PING] 使用手动指定IP: %s, IP列表: %v", domain, ips)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ips, err := t.dohResolver.ResolveIPAddrs(ctx, domain)
		cancel()
		if err != nil {
			t.log("[TCP-PING] DNS解析失败: %s, 错误: %v", domain, err)
			return StepResult{
				StepName:  "tcp_ping",
				Success:   false,
				Error:     fmt.Sprintf("DNS解析失败: %v", err),
				Timestamp: start,
			}, nil, nil, ""
		}
		t.log("[TCP-PING] 使用内置DNS解析: %s, IP列表: %v", domain, ips)
	}

	// Respect the "启用 IPv6" option: when disabled, only IPv4 candidates
	// are probed (ResolveIPAddrs returns both A and AAAA records).
	candidates := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if !config.EnableIPv6 && ip.To4() == nil {
			continue
		}
		candidates = append(candidates, ip)
	}

	// 并发探测：IP 较多时串行 tcping 过慢（每个 IP 最多 8 次拨号）。
	// 固定 8 并发（候选不足时取候选数），结果按输入顺序收集，最优 IP 按延迟选出。
	pings := make([]TCPingResult, len(candidates))
	if len(candidates) > 0 {
		workers := 8
		if workers > len(candidates) {
			workers = len(candidates)
		}
		sem := make(chan struct{}, workers)
		var wg sync.WaitGroup
		for i, ip := range candidates {
			wg.Add(1)
			go func(idx int, ipStr string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				pings[idx] = t.tcpingIP(ipStr, config)
			}(i, ip.String())
		}
		wg.Wait()
	}

	var successIPs []string
	var bestIP string
	var bestDelay time.Duration
	for _, ping := range pings {
		if !ping.Success {
			continue
		}
		successIPs = append(successIPs, ping.IP)
		if bestIP == "" || ping.Delay < bestDelay {
			bestIP = ping.IP
			bestDelay = ping.Delay
		}
	}

	if len(successIPs) == 0 {
		t.log("[TCP-PING] TCPing测试失败: %s, 所有IP不可达", domain)
		return StepResult{
			StepName:  "tcp_ping",
			Success:   false,
			Error:     "所有IP不可达",
			Timestamp: start,
		}, ipsToStrings(ips), nil, ""
	}

	t.log("[TCP-PING] TCPing测试完成: %s, 成功IP: %d个, 最优IP: %s, 延迟: %v", domain, len(successIPs), bestIP, bestDelay)
	return StepResult{
		StepName:  "tcp_ping",
		Success:   true,
		Delay:     bestDelay,
		Timestamp: start,
	}, ipsToStrings(ips), successIPs, bestIP
}

func (t *Tester) tcpingIP(ip string, config TestConfig) TCPingResult {
	successCount := 0
	var totalDelay time.Duration

	for i := 0; i < 4; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), config.Timeout)
		start := time.Now()
		dialer := &net.Dialer{}
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
		cancel()

		if err == nil {
			conn.Close()
			successCount++
			totalDelay += time.Since(start)
		}
	}

	if successCount == 4 {
		return TCPingResult{
			IP:      ip,
			Success: true,
			Delay:   totalDelay / 4,
		}
	}

	if successCount >= 2 {
		for i := 0; i < 4; i++ {
			ctx, cancel := context.WithTimeout(context.Background(), config.Timeout)
			start := time.Now()
			dialer := &net.Dialer{}
			conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
			cancel()

			if err == nil {
				conn.Close()
				successCount++
				totalDelay += time.Since(start)
			}
		}

		if successCount >= 6 {
			return TCPingResult{
				IP:      ip,
				Success: true,
				Delay:   totalDelay / time.Duration(successCount),
			}
		}
	}

	return TCPingResult{
		IP:      ip,
		Success: false,
		Error:   fmt.Sprintf("连接不稳定，成功次数: %d/4", successCount),
	}
}

func (t *Tester) testDomainFronting(domain string, ip string, nat64ProfileID string, config TestConfig) (StepResult, string) {
	t.log("[DOMAIN-FRONTING] 开始域前置测试: %s (IP: %s)", domain, ip)
	start := time.Now()

	for _, sni := range config.DomainFrontingSNIs {
		t.log("[DOMAIN-FRONTING] 尝试SNI: %s", sni)

		rule := proxy.Rule{
			Mode:    "mitm",
			SniFake: sni,
			Enabled: true,
		}
		applyNAT64ToRule(&rule, nat64ProfileID)

		success, delay, err := t.testWithRule(domain, ip, rule, config)
		if success {
			t.log("[DOMAIN-FRONTING] SNI %s 测试成功: %s, 延迟: %v", sni, domain, delay)
			return StepResult{
				StepName:  "domain_fronting",
				Success:   true,
				Delay:     delay,
				Timestamp: start,
			}, sni
		}

		if err != nil {
			t.log("[DOMAIN-FRONTING] SNI %s 测试失败: %v", sni, err)
		}
	}

	return StepResult{
		StepName:  "domain_fronting",
		Success:   false,
		Error:     "所有SNI测试均失败",
		Timestamp: start,
	}, ""
}

func (t *Tester) testTLSFragment(domain string, ip string, nat64ProfileID string, config TestConfig) StepResult {
	t.log("[TLS-FRAGMENT] 开始TLS分片测试: %s (IP: %s)", domain, ip)
	start := time.Now()

	rule := proxy.Rule{
		Mode:    "tls-rf",
		Enabled: true,
	}
	applyNAT64ToRule(&rule, nat64ProfileID)

	success, delay, err := t.testWithRule(domain, ip, rule, config)
	if success {
		t.log("[TLS-FRAGMENT] TLS分片测试成功: %s, 延迟: %v", domain, delay)
		return StepResult{
			StepName:  "tls_fragment",
			Success:   true,
			Delay:     delay,
			Timestamp: start,
		}
	}

	t.log("[TLS-FRAGMENT] TLS分片测试失败: %s, 错误: %v", domain, err)
	return StepResult{
		StepName:  "tls_fragment",
		Success:   false,
		Error:     err.Error(),
		Timestamp: start,
	}
}

func (t *Tester) testECH(domain string, ip string, nat64ProfileID string, config TestConfig) StepResult {
	t.log("[ECH-TEST] 开始ECH测试: %s (IP: %s)", domain, ip)
	start := time.Now()

	rule := proxy.Rule{
		Mode:               "mitm",
		ECHEnabled:         true,
		ECHProfileID:       "legacy-cloudflare",
		ECHDiscoveryDomain: "crypto.cloudflare.com",
		Enabled:            true,
	}
	applyNAT64ToRule(&rule, nat64ProfileID)

	success, delay, err := t.testWithRule(domain, ip, rule, config)
	if success {
		t.log("[ECH-TEST] ECH测试成功: %s, 延迟: %v", domain, delay)
		return StepResult{
			StepName:  "ech",
			Success:   true,
			Delay:     delay,
			Timestamp: start,
		}
	}

	t.log("[ECH-TEST] ECH测试失败: %s, 错误: %v", domain, err)
	return StepResult{
		StepName:  "ech",
		Success:   false,
		Error:     err.Error(),
		Timestamp: start,
	}
}

func (t *Tester) testQUIC(domain string, ip string, nat64ProfileID string, config TestConfig) StepResult {
	t.log("[QUIC-TEST] 开始QUIC测试: %s (IP: %s)", domain, ip)
	start := time.Now()

	rule := proxy.Rule{
		Mode:    "quic",
		Enabled: true,
	}
	applyNAT64ToRule(&rule, nat64ProfileID)

	transport, err := t.proxyServer.NewQUICRoundTripper(domain, rule)
	if err != nil {
		t.log("[QUIC-TEST] 创建 HTTP/3 Transport 失败: %s, 错误: %v", domain, err)
		return StepResult{
			StepName:  "quic",
			Success:   false,
			Error:     err.Error(),
			Timestamp: start,
		}
	}
	defer transport.Close()

	client := &http.Client{
		Transport: transport,
		Timeout:   config.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequest("GET", "https://"+domain+"/", nil)
	if err != nil {
		return StepResult{
			StepName:  "quic",
			Success:   false,
			Error:     err.Error(),
			Timestamp: start,
		}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Close = true

	resp, err := client.Do(req)
	if err != nil {
		t.log("[QUIC-TEST] QUIC HTTP/3 请求失败: %s, 错误: %v", domain, err)
		return StepResult{
			StepName:  "quic",
			Success:   false,
			Error:     err.Error(),
			Timestamp: start,
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		t.log("[QUIC-TEST] QUIC HTTP/3 状态码不正确: %s, 状态码=%d", domain, resp.StatusCode)
		return StepResult{
			StepName:  "quic",
			Success:   false,
			Error:     fmt.Sprintf("HTTP status code: %d", resp.StatusCode),
			Timestamp: start,
		}
	}

	delay := time.Since(start)
	t.log("[QUIC-TEST] QUIC测试成功: %s, 状态码=%d, 延迟: %v", domain, resp.StatusCode, delay)
	return StepResult{
		StepName:  "quic",
		Success:   true,
		Delay:     delay,
		Timestamp: start,
	}
}

func (t *Tester) testWithRule(domain string, ip string, rule proxy.Rule, config TestConfig) (bool, time.Duration, error) {
	start := time.Now()

	dialCandidates := []string{net.JoinHostPort(ip, "443")}

	// 协商 http/1.1 便于在此基础上发起真 HTTP/1.1 请求
	conn, _, err := t.proxyServer.EstablishUpstreamConn(domain, rule, dialCandidates, "http/1.1")
	if err != nil {
		return false, 0, fmt.Errorf("建立连接失败: %v", err)
	}

	_, err = t.testHTTPOverConn(conn, domain, config.Timeout)
	if err != nil {
		return false, 0, err
	}

	delay := time.Since(start)
	t.log("[TEST] 真HTTP请求成功: %s, 延迟=%v", domain, delay)
	return true, delay, nil
}

// tryNAT64Fallback 在 tcping 直连全部失败后，把解析出的 IPv4 候选逐个映射为
// NAT64 地址并重新探测。逐个尝试所有已配置的 NAT64 profile，返回最先成功的
// 映射前原始 IPv4、映射后地址及 profile。没有任何可用 profile / 全部失败时
// 返回 nil / 失败步骤。
func (t *Tester) tryNAT64Fallback(domain string, resolvedIPs []string, cfg TestConfig) (*StepResult, string, string, string) {
	var v4IPs []string
	for _, ipStr := range resolvedIPs {
		ip := net.ParseIP(ipStr)
		if ip != nil && ip.To4() != nil {
			v4IPs = append(v4IPs, ip.String())
		}
	}
	if len(v4IPs) == 0 {
		return nil, "", "", ""
	}

	profiles := t.ruleManager.GetNAT64Profiles()
	start := time.Now()

	for _, profile := range profiles {
		prefix := strings.TrimSpace(profile.Prefix)
		if prefix == "" || profile.ID == "" {
			continue
		}
		for _, ipStr := range v4IPs {
			mapped, ok := config.MapNAT64Addr(ipStr, prefix)
			if !ok {
				continue
			}
			ping := t.tcpingIP(mapped, cfg)
			if ping.Success {
				t.log("[TCP-PING-NAT64] NAT64回退成功: %s -> %s (profile=%s), 延迟: %v", ipStr, mapped, profile.ID, ping.Delay)
				return &StepResult{
					StepName:  "tcp_ping_nat64",
					Success:   true,
					Delay:     ping.Delay,
					Timestamp: start,
				}, ipStr, mapped, profile.ID
			}
		}
	}

	t.log("[TCP-PING-NAT64] NAT64回退失败: %s, 所有映射IP均不可达", domain)
	return &StepResult{
		StepName:  "tcp_ping_nat64",
		Success:   false,
		Error:     "NAT64映射后所有IP仍不可达",
		Timestamp: start,
	}, "", "", ""
}

// applyNAT64ToRule 给测试/生成的规则绑定 NAT64 配置，后续拨号时
// dialWithRule 会自动把 IPv4 候选映射为 NAT64 地址。
func applyNAT64ToRule(rule *proxy.Rule, profileID string) {
	if profileID == "" {
		return
	}
	rule.NAT64Enabled = true
	rule.NAT64ProfileID = profileID
}

func applyNAT64ToTempRule(rule *TempRule, profileID string) {
	if profileID == "" {
		return
	}
	rule.NAT64Enabled = true
	rule.NAT64ProfileID = profileID
}

func (t *Tester) log(format string, args ...interface{}) {
	msg := fmt.Sprintf("[%s] %s", time.Now().Format("2006-01-02T15:04:05-07:00"), fmt.Sprintf(format, args...))
	log.Print(msg)
	if t.logCallback != nil {
		t.logCallback(msg)
	}
}

func countByStatus(results []DomainTestResult, reachable bool) int {
	count := 0
	for _, r := range results {
		if r.Reachable == reachable {
			count++
		}
	}
	return count
}

func ipsToStrings(ips []net.IP) []string {
	result := make([]string, len(ips))
	for i, ip := range ips {
		result[i] = ip.String()
	}
	return result
}

// GetDefaultConcurrency 返回推荐的测试并发数：CPU 核数的两倍；CPU 数异常时
// 回退为 10。
func GetDefaultConcurrency() int {
	cpuCount := runtime.NumCPU()
	if cpuCount <= 0 {
		return 10
	}
	return cpuCount * 2
}

func (t *Tester) testHTTPOverConn(conn net.Conn, domain string, timeout time.Duration) (time.Duration, error) {
	start := time.Now()
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return conn, nil
		},
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return conn, nil
		},
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest("GET", "https://"+domain+"/", nil)
	if err != nil {
		conn.Close()
		return 0, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Close = true

	resp, err := client.Do(req)
	if err != nil {
		conn.Close()
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		conn.Close()
		return 0, fmt.Errorf("HTTP status code: %d", resp.StatusCode)
	}
	return time.Since(start), nil
}
