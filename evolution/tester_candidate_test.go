package evolution

import (
	"testing"
	"time"
)

// TestTCPingInvalidCandidateIPs: 候选 IP 全部无效时不触碰 DoH 解析器，
// 直接返回失败的 tcp_ping 步骤（Tester 零值的 dohResolver 为 nil，
// 若误入 DNS 分支将 panic）。
func TestTCPingInvalidCandidateIPs(t *testing.T) {
	tester := &Tester{}
	step, resolved, success, best := tester.testTCPing("example.com", TestConfig{
		Timeout:      time.Second,
		CandidateIPs: []string{"not-an-ip", "   ", "1.2.3.4.5"},
	})
	if step.Success {
		t.Fatalf("expected failure, got %+v", step)
	}
	if step.Error != "候选IP列表为空或格式无效" {
		t.Fatalf("unexpected error: %q", step.Error)
	}
	if resolved != nil || success != nil || best != "" {
		t.Fatalf("expected empty results, got %v %v %q", resolved, success, best)
	}
}

// TestTCPingValidCandidateSkipsDNS: 候选 IP 有效时同样跳过 DNS 解析
// （nil 解析器不 panic），解析结果即为候选列表。
func TestTCPingValidCandidateSkipsDNS(t *testing.T) {
	tester := &Tester{}
	step, resolved, success, _ := tester.testTCPing("example.com", TestConfig{
		Timeout:      500 * time.Millisecond,
		CandidateIPs: []string{"192.0.2.1"},
	})
	if step.Success {
		t.Fatalf("TEST-NET address should not be reachable: %+v", step)
	}
	if len(resolved) != 1 || resolved[0] != "192.0.2.1" {
		t.Fatalf("expected candidates echoed as resolved IPs, got %v", resolved)
	}
	if len(success) != 0 {
		t.Fatalf("expected no successful IPs, got %v", success)
	}
}
