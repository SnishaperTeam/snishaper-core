package cfpool

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestFetchIPsFromURLParsesPlainText 订阅链接按纯文本解析：注释与空行跳过、
// 支持 ip:port / [v6] / [v6]:port / 优选域名 / 域名:port，坏行整行丢弃（#239 #16）。
func TestFetchIPsFromURLParsesPlainText(t *testing.T) {
	body := "# comment\n" +
		"\n" +
		"1.2.3.4\n" +
		"1.2.3.5:8443\n" +
		"[2606:4700::1111]\n" +
		"[2606:4700::2222]:2053\n" +
		"cf.example.com\n" +
		"cf.example.net:8443\n" +
		"not an ip\n" +
		"-bad.label.com\n" +
		"example.com:notaport\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	ips, err := FetchIPsFromURL(srv.URL)
	if err != nil {
		t.Fatalf("FetchIPsFromURL: %v", err)
	}
	want := []string{
		"1.2.3.4", "1.2.3.5:8443",
		"2606:4700::1111", "[2606:4700::2222]:2053",
		"cf.example.com", "cf.example.net:8443",
	}
	if len(ips) != len(want) {
		t.Fatalf("ips = %v, want %v", ips, want)
	}
	for i := range want {
		if ips[i] != want[i] {
			t.Errorf("ips[%d] = %q, want %q", i, ips[i], want[i])
		}
	}
}

// TestCandidateAddrsEntryPortOverride 池条目自带端口时必须覆盖规则端口，
// 否则自建 SNI Proxy（随机端口防扫描）无法通过命名池拨号（#239）。
func TestCandidateAddrsEntryPortOverride(t *testing.T) {
	p := NewCloudflarePool([]string{"1.2.3.4:8443", "5.6.7.8", "[2606:4700::1111]:2053", "2606:4700::2222"})
	addrs := p.CandidateAddrs("443", "")

	want := map[string]bool{
		"1.2.3.4:8443":           true, // 条目端口覆盖规则端口
		"5.6.7.8:443":            true, // 无端口条目沿用规则端口
		"[2606:4700::1111]:2053": true, // v6 + 条目端口
		"[2606:4700::2222]:443":  true, // 裸 v6 沿用规则端口
	}
	if len(addrs) != len(want) {
		t.Fatalf("addrs = %v, want %d entries", addrs, len(want))
	}
	for _, addr := range addrs {
		if !want[addr] {
			t.Errorf("unexpected addr %q, want one of %v", addr, want)
		}
	}
}

// TestStatsForLockedWithPortEntry 带端口条目按完整地址回查统计，
// ReportFailure 才能命中正确的池条目（#239）。
func TestStatsForLockedWithPortEntry(t *testing.T) {
	p := NewCloudflarePool([]string{"1.2.3.4:8443"})
	p.ReportFailure("1.2.3.4:8443")

	p.mu.RLock()
	stats, ok := p.allIPs["1.2.3.4:8443"]
	p.mu.RUnlock()
	if !ok {
		t.Fatal("port entry missing from pool")
	}
	if stats.Failures != 1 {
		t.Errorf("failures = %d, want 1 (full-addr lookup failed)", stats.Failures)
	}
}

// TestCandidateAddrsWithDomainEntries 优选域名条目（含可选端口）必须原样出现在
// 候选地址里，拨号由系统解析器解析域名（#16）。
func TestCandidateAddrsWithDomainEntries(t *testing.T) {
	p := NewCloudflarePool([]string{"cf.example.com", "cf.example.net:8443"})
	addrs := p.CandidateAddrs("443", "")

	want := map[string]bool{
		"cf.example.com:443":  true, // 域名沿用规则端口
		"cf.example.net:8443": true, // 域名条目端口覆盖规则端口
	}
	if len(addrs) != len(want) {
		t.Fatalf("addrs = %v, want %d entries", addrs, len(want))
	}
	for _, addr := range addrs {
		if !want[addr] {
			t.Errorf("unexpected addr %q, want one of %v", addr, want)
		}
	}
}

// TestFetchIPsFromURLParsesHashFragments 订阅行带 # 名称/注释时按地址部分校验，
// 并把 # 备注后缀原样保留供池配置展示（issue #245 / #256）。
func TestFetchIPsFromURLParsesHashFragments(t *testing.T) {
	body := "43.248.10.61:8443#Mia优选 | HK TG:@MiaChatChannel | 43.248.10.61:8443\n" +
		"1.2.3.4#node-a\n" +
		"[2606:4700::1111]:2053#v6\n" +
		"cf.example.com#preferred\n" +
		"# full line comment\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	ips, err := FetchIPsFromURL(srv.URL)
	if err != nil {
		t.Fatalf("FetchIPsFromURL: %v", err)
	}
	want := []string{
		"43.248.10.61:8443#Mia优选 | HK TG:@MiaChatChannel | 43.248.10.61:8443",
		"1.2.3.4#node-a",
		"[2606:4700::1111]:2053#v6",
		"cf.example.com#preferred",
	}
	if len(ips) != len(want) {
		t.Fatalf("ips = %v, want %v", ips, want)
	}
	for i := range want {
		if ips[i] != want[i] {
			t.Errorf("ips[%d] = %q, want %q", i, ips[i], want[i])
		}
	}
}

// TestDialParallelHonoursEntryPort 池条目自带的端口必须用于实际竞速拨号，
// 否则自建 SNI Proxy（非 443 端口）拨号会拼出非法地址并回落 DNS（issue #244）。
func TestDialParallelHonoursEntryPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()

	p := NewCloudflarePool([]string{ln.Addr().String()})
	conn, dialed, err := p.DialParallel(context.Background(), "tcp", "443", "")
	if err != nil {
		t.Fatalf("DialParallel: %v", err)
	}
	defer conn.Close()
	if dialed != ln.Addr().String() {
		t.Fatalf("dialed = %q, want %q", dialed, ln.Addr().String())
	}
}

// TestUpdateIPsStripsRemarkForNormalizedAddress 池条目携带 #备注 时，UpdateIPs
// 必须以规范化地址作为键与 stats.IP，拨号候选也用该地址（issue #256）。
func TestUpdateIPsStripsRemarkForNormalizedAddress(t *testing.T) {
	p := NewCloudflarePool([]string{"1.2.3.4:8443#Mia | HK"})
	defer p.Stop()

	p.mu.RLock()
	stats, ok := p.allIPs["1.2.3.4:8443"]
	p.mu.RUnlock()
	if !ok {
		t.Fatal("normalized address 1.2.3.4:8443 missing from pool")
	}
	if stats.IP != "1.2.3.4:8443" {
		t.Fatalf("stats.IP = %q, want %q", stats.IP, "1.2.3.4:8443")
	}

	want := "1.2.3.4:8443"
	found := false
	for _, addr := range p.CandidateAddrs("443", "") {
		if addr == want {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("CandidateAddrs did not contain %q, got %v", want, p.CandidateAddrs("443", ""))
	}
}

// TestTriggerHealthCheckWithoutStart 验证设置页手动点击测速时，即使池从未 Start，
// TriggerHealthCheck 仍会跑一次有界探测并写回 Latency（issue #256 follow-up）。
func TestTriggerHealthCheckWithoutStart(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	p := NewCloudflarePool([]string{ln.Addr().String()})
	// 故意不调用 Start：构造期 UpdateIPs 触发的 spawnCheck 在未运行时会被跳过。
	defer p.Stop()

	p.TriggerHealthCheck()

	deadline := time.Now().Add(5 * time.Second)
	for {
		gotLatency := ""
		for _, s := range p.GetAllIPsWithStats() {
			if s.Latency != "" {
				gotLatency = s.Latency
				break
			}
		}
		if gotLatency != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("TriggerHealthCheck did not produce latency on a never-started pool")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
