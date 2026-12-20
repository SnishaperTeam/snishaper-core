//go:build !windows

package proxy

// systemHostsPath returns the default hosts file path on Unix-like systems,
// including macOS, Linux and Android.
func systemHostsPath() string {
	return "/etc/hosts"
}
