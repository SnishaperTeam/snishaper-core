package cfpool

import (
	"net/http"
	"net/http/httptest"
	"testing"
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
