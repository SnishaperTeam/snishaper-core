package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestHandleHTTPStripsHopByHopHeaders guards the plain-HTTP forwarding path:
// proxy credentials and other hop-by-hop headers belong to the client<->proxy
// hop and must never reach the origin (or be reflected back to the client).
func TestHandleHTTPStripsHopByHopHeaders(t *testing.T) {
	var got http.Header
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Header().Set("Connection", "X-Origin-Hop")
		w.Header().Set("X-Origin-Hop", "secret")
		w.Header().Set("Proxy-Authenticate", "Basic realm=origin")
		w.Header().Set("X-Origin-Keep", "yes")
		_, _ = w.Write([]byte("ok"))
	}))
	defer origin.Close()

	p := &ProxyServer{listenAddr: "127.0.0.1:0", transport: &http.Transport{}}
	req := httptest.NewRequest(http.MethodGet, origin.URL+"/path", nil)
	req.Header.Set("Proxy-Authorization", "Basic c2VjcmV0")
	req.Header.Set("Proxy-Connection", "keep-alive")
	req.Header.Set("Connection", "X-Client-Hop")
	req.Header.Set("X-Client-Hop", "secret")
	req.Header.Set("Keep-Alive", "timeout=5")
	req.Header.Set("X-Client-Keep", "yes")

	rec := httptest.NewRecorder()
	p.handleHTTP(rec, req, Rule{Mode: "direct"})

	resp := rec.Result()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	for _, name := range []string{"Proxy-Authorization", "Proxy-Connection", "X-Client-Hop", "Keep-Alive"} {
		if v := got.Get(name); v != "" {
			t.Errorf("origin received hop-by-hop header %s: %q", name, v)
		}
	}
	if got.Get("X-Client-Keep") != "yes" {
		t.Errorf("origin lost end-to-end header X-Client-Keep")
	}
	for _, name := range []string{"X-Origin-Hop", "Proxy-Authenticate"} {
		if v := resp.Header.Get(name); v != "" {
			t.Errorf("client received hop-by-hop response header %s: %q", name, v)
		}
	}
	if resp.Header.Get("X-Origin-Keep") != "yes" {
		t.Errorf("client lost end-to-end response header X-Origin-Keep")
	}
}
