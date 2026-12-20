//go:build windows

package proxy

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

// systemHostsPath returns the default Windows hosts file path. The system
// directory is queried through the Windows API rather than an environment
// variable to keep the library free of implicit environment reads.
func systemHostsPath() string {
	dir, err := windows.GetSystemDirectory()
	if err != nil || dir == "" {
		return `C:\Windows\System32\drivers\etc\hosts`
	}
	return filepath.Join(dir, "drivers", "etc", "hosts")
}
