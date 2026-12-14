//go:build windows

package certmanager

import (
	"strings"
	"testing"

	"github.com/SnishaperTeam/snishaper-core/config"
)

// TestPlatformInstallCASilentRejectsBadPath 静默导入必须能对无效路径报错，
// 且全程不弹安全确认框、不显示终端窗口（pwsh 优先，powershell 兜底，
// Import-Certificate 经 HiddenWindow 运行）。不在测试里真装证书。
func TestPlatformInstallCASilentRejectsBadPath(t *testing.T) {
	err := platformInstallCA(config.Brand{}, `Z:\nonexistent\path\ca.cer`)
	if err == nil {
		t.Fatal("expected error for nonexistent certificate path")
	}
	if !strings.Contains(err.Error(), "install CA certificate") {
		t.Fatalf("error should wrap the install failure, got: %v", err)
	}
}
