package proxy

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestProxyServerUnexpectedHTTPExitNotifiesOnStop covers the abnormal-exit
// path: closing the HTTP listener outside Stop must reach the injected
// callback with the server error, not leave the embedder uninformed.
func TestProxyServerUnexpectedHTTPExitNotifiesOnStop(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	rm := NewRuleManager(filepath.Join(dir, "settings.json"), filepath.Join(dir, "rules.json"))
	_ = rm.LoadConfig()

	stopped := make(chan error, 1)
	p := NewProxyServer("127.0.0.1:0", WithRuleManager(rm), WithOnStop(func(err error) {
		select {
		case stopped <- err:
		default:
		}
	}))
	if err := p.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = p.Stop() }()

	p.mu.RLock()
	ln := p.httpChanLn
	p.mu.RUnlock()
	if ln == nil {
		t.Fatal("HTTP listener was not installed during Start")
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("close HTTP listener: %v", err)
	}

	select {
	case err := <-stopped:
		if err == nil {
			t.Fatal("unexpected exit callback received no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("unexpected exit did not reach OnStop")
	}
}
