package proxy

import (
	"net"
	"runtime"
	"testing"
	"time"
)

// waitForGoroutines polls until the goroutine count drops to want or the
// deadline passes, returning the last observed count.
func waitForGoroutines(want int, deadline time.Duration) int {
	last := runtime.NumGoroutine()
	for end := time.Now().Add(deadline); time.Now().Before(end); {
		last = runtime.NumGoroutine()
		if last <= want {
			return last
		}
		time.Sleep(50 * time.Millisecond)
	}
	return last
}

// TestEstablishUpstreamConnNoGoroutineLeakOnWin 竞速成功返回后，所有候选拨号
// 协程与清理协程都必须退出。原计数式排空会因候选取 Done 分支不发送结果而永久
// 阻塞，每次竞速泄漏一个清理协程（issue #247）。
func TestEstablishUpstreamConnNoGoroutineLeakOnWin(t *testing.T) {
	echo := startEchoListener(t) // 立即拒绝/关闭连接的候选，制造快速失败
	p := NewProxyServer("127.0.0.1:8080")
	rule := Rule{Mode: "direct", Enabled: true}

	before := runtime.NumGoroutine()
	// 两个快速失败 + 一个拨到无响应地址的慢候选：慢候选在赢家出现后被取消，
	// 是泄漏路径的触发器。
	candidates := []string{echo, net.JoinHostPort("127.0.0.1", "1"), "10.255.255.1:443"}
	_, _, err := p.EstablishUpstreamConn("localhost", rule, candidates, "")
	if err == nil {
		t.Fatal("expected all-failure race, got success")
	}
	// 拨号 goroutine 全部退出后数量应回落；泄漏时每次竞速残留 1 个。
	got := waitForGoroutines(before+2, 3*time.Second)
	if got > before+2 {
		t.Fatalf("goroutine count after race = %d, want <= %d (leaked cleaners)", got, before+2)
	}
}

// TestEstablishUpstreamConnReportsPoolFailure MITM 并发竞速路径此前完全没有
// IP 池健康反馈：失败候选不惩罚、坏 IP 永远排在候选前列被反复选中（issue #247）。
// 修复后每个失败候选都必须计入池的 Failures。
func TestEstablishUpstreamConnReportsPoolFailure(t *testing.T) {
	p := NewProxyServer("127.0.0.1:8080")
	dead1 := net.JoinHostPort("127.0.0.1", "1")
	dead2 := net.JoinHostPort("127.0.0.1", "2")
	p.UpdateIPPool("vps", []string{dead1, dead2})
	t.Cleanup(func() { p.RemoveIPPool("vps") })

	rule := Rule{Mode: "direct", Enabled: true, IPPool: "vps"}
	_, _, err := p.EstablishUpstreamConn("localhost", rule, []string{dead1, dead2}, "")
	if err == nil {
		t.Fatal("expected all-failure race, got success")
	}

	for _, addr := range []string{dead1, dead2} {
		stats := p.GetIPPoolStats("vps")
		found := false
		for _, s := range stats {
			if s.IP == addr {
				found = true
				if s.Failures < 1 {
					t.Errorf("candidate %s: failures = %d, want >= 1 (missing pool feedback)", addr, s.Failures)
				}
			}
		}
		if !found {
			t.Errorf("candidate %s missing from pool stats", addr)
		}
	}
}
