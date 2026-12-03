package certmanager

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// TestGetCAInstallStatusConcurrentPublish is a regression test for the
// unsynchronized caCert read in GetCAInstallStatus. The writer models
// LoadCA/GenerateCA publishing a CA under certMu; the value stays nil so the
// reader's LoadCA fails fast and never reaches the platform trust-store probe.
// Run with -race to detect the unsynchronized read.
func TestGetCAInstallStatusConcurrentPublish(t *testing.T) {
	dir := t.TempDir()
	cm := NewCertManager(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	for _, path := range []string{cm.caPath, cm.keyPath} {
		if err := os.WriteFile(path, []byte("garbage"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			cm.certMu.Lock()
			cm.caCert = nil
			cm.certMu.Unlock()
		}
	}()

	for i := 0; i < 200; i++ {
		// Expire the status cache so each iteration reads caCert.
		cm.certMu.Lock()
		cm.lastCheck = time.Time{}
		cm.certMu.Unlock()
		_ = cm.GetCAInstallStatus()
	}
	close(stop)
	wg.Wait()
}
