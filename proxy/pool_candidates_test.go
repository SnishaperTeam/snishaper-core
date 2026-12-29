package proxy

import (
	"context"
	"testing"
	"time"
)

// TestBuildDialCandidatesUsesPoolEntryPort 命名池条目带端口时，dialer 的候选
// 地址必须保留条目端口，不能被 JoinHostPort 拼成非法地址后回落到 DNS（#244）。
func TestBuildDialCandidatesUsesPoolEntryPort(t *testing.T) {
	p := newTestProxyServer(t)
	p.UpdateIPPool("vps", []string{"1.2.3.4:8443", "5.6.7.8"})
	rule := Rule{IPPool: "vps", Mode: "tls-rf", Enabled: true}

	got := p.buildDialCandidates(context.Background(), "example.com", "example.com:443", rule, "tls-rf")
	want := map[string]bool{"1.2.3.4:8443": true, "5.6.7.8:443": true}
	if len(got) != len(want) {
		t.Fatalf("candidates = %v, want %v", got, want)
	}
	for _, addr := range got {
		if !want[addr] {
			t.Errorf("unexpected candidate %q, want one of %v", addr, want)
		}
	}
}

// TestUpdateIPPoolRefreshesOnMembershipChange 池成员变化应按新列表刷新时间戳，
// 未变化的重复同步不得刷新陈旧判定（issue #244 配置热重载路径）。
func TestUpdateIPPoolRefreshesOnMembershipChange(t *testing.T) {
	p := newTestProxyServer(t)
	p.UpdateIPPool("vps", []string{"1.1.1.1"})
	pool := p.GetIPPool("vps")
	pool.SetLastFetchTime(time.Now().AddDate(0, 0, -2))

	p.UpdateIPPool("vps", []string{"1.1.1.1"})
	if !pool.IsStale(24 * time.Hour) {
		t.Fatal("unchanged sync must not refresh stale timestamp")
	}
	p.UpdateIPPool("vps", []string{"2.2.2.2:8443"})
	if pool.IsStale(24 * time.Hour) {
		t.Fatal("changed pool entries should refresh the pool")
	}
}
