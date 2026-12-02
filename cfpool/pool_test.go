package cfpool

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// TestGetAllIPsWithStatsReturnsSnapshot 验证返回值是快照而非共享指针，
// 与并发状态更新（失败上报/健康检查写回）同时运行不被 race detector 报警。
func TestGetAllIPsWithStatsReturnsSnapshot(t *testing.T) {
	pool := NewCloudflarePool([]string{"1.2.3.4", "5.6.7.8"})
	defer pool.Stop()

	// 先让池内有可读状态。
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	_ = srv // 仅占位；本测试不拨号，状态字段由 ReportFailure 直接驱动

	var wg sync.WaitGroup
	stop := make(chan struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				pool.ReportFailure("1.2.3.4")
				pool.ReportSuccess("5.6.7.8")
			}
		}
	}()

	for i := 0; i < 200; i++ {
		for _, s := range pool.GetAllIPsWithStats() {
			_ = s.IP + s.Latency + s.LastCheck
			_ = s.LatencyVal + time.Since(s.LastCheckTime)
			_ = s.Failures
		}
	}
	close(stop)
	wg.Wait()
}

// TestFetchCDNIPsCapsResponseSize 验证 IP 源 API 响应读取有上限：
// 超过上限的响应（劫持/投毒端点）必须报错而非耗尽内存。
func TestFetchCDNIPsCapsResponseSize(t *testing.T) {
	oversize := bytes.Repeat([]byte("a"), maxAPIResponseBytes+1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(oversize)
	}))
	defer srv.Close()

	if _, err := fetchCDNIPsFromURL(srv.URL); err == nil {
		t.Fatal("expected oversized response to be rejected")
	}
}

// TestFetchCDNIPsRejectsNonOKStatus 验证非 200 状态码直接报错。
func TestFetchCDNIPsRejectsNonOKStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	if _, err := fetchCDNIPsFromURL(srv.URL); err == nil {
		t.Fatal("expected non-200 status to be rejected")
	}
}

// TestFetchCDNIPsParsesValidResponse 验证正常 JSON 响应仍可解析。
func TestFetchCDNIPsParsesValidResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":true,"code":200,"msg":"","info":{"v4":[{"ip":"1.2.3.4"},{"ip":"5.6.7.8"}]}}`))
	}))
	defer srv.Close()

	ips, err := fetchCDNIPsFromURL(srv.URL)
	if err != nil {
		t.Fatalf("expected valid response to parse: %v", err)
	}
	if len(ips) != 2 || ips[0] != "1.2.3.4" || ips[1] != "5.6.7.8" {
		t.Fatalf("unexpected IPs: %v", ips)
	}
}
