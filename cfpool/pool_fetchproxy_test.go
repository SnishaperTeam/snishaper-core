package cfpool

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// TestFetchIPsFromURLViaProxy 订阅拉取必须能经由 SetFetchProxy 注入的本地代理
// 发出：bestcf.pages.dev 这类源直连被墙，直连失败时池永远为空、规则回落 DNS
// （issues #244 #245）。清空代理后恢复直连。
func TestFetchIPsFromURLViaProxy(t *testing.T) {
	var viaProxy atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		viaProxy.Store(true)
		_, _ = w.Write([]byte("1.2.3.4\n5.6.7.8:8443\n"))
	}))
	defer proxy.Close()

	SetFetchProxy(proxy.URL)
	t.Cleanup(func() { SetFetchProxy("") })

	// 目标地址指向一个不存在的服务器：直连必然失败，只有走代理才能拿到列表。
	ips, err := FetchIPsFromURL("http://10.255.255.1:443/list.txt")
	if err != nil {
		t.Fatalf("FetchIPsFromURL via proxy: %v", err)
	}
	if !viaProxy.Load() {
		t.Fatal("request did not go through the configured proxy")
	}
	if len(ips) != 2 || ips[0] != "1.2.3.4" || ips[1] != "5.6.7.8:8443" {
		t.Fatalf("ips = %v, want [1.2.3.4 5.6.7.8:8443]", ips)
	}
}

// TestSetFetchProxyEmptyRestoresDirect 清空代理后必须恢复直连，
// 否则代理停止后所有订阅拉取都会指向已失效的代理地址。
func TestSetFetchProxyEmptyRestoresDirect(t *testing.T) {
	var proxyHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("1.2.3.4\n"))
	}))
	defer target.Close()

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		_, _ = w.Write([]byte("9.9.9.9\n"))
	}))
	defer proxy.Close()

	SetFetchProxy(proxy.URL)
	if ips, err := FetchIPsFromURL(target.URL); err != nil || ips[0] != "9.9.9.9" {
		t.Fatalf("fetch via proxy: ips=%v err=%v", ips, err)
	}
	if got := proxyHits.Load(); got != 1 {
		t.Fatalf("proxy hits = %d, want 1", got)
	}

	SetFetchProxy("")
	ips, err := FetchIPsFromURL(target.URL)
	if err != nil {
		t.Fatalf("direct fetch after clearing proxy: %v", err)
	}
	if got := proxyHits.Load(); got != 1 {
		t.Fatalf("proxy hits = %d after clearing proxy, want 1 (must be direct)", got)
	}
	if len(ips) != 1 || ips[0] != "1.2.3.4" {
		t.Fatalf("ips = %v, want [1.2.3.4]", ips)
	}
}
