package proxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestLegacyUpstreamMigratesToUpstreams guards the single-field rule model:
// the deprecated singular upstream must be folded into upstreams on load and
// must no longer be written back to config.json.
func TestLegacyUpstreamMigratesToUpstreams(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "settings.json")
	rulesPath := filepath.Join(dir, "rules.json")
	seed := `{"site_groups":[{"id":"g1","name":"legacy","mode":"tls-rf","domains":["example.com"],"enabled":true,"upstream":"1.1.1.1，5.6.7.8:8443;9.9.9.9","upstreams":["9.9.9.9"]}],"upstreams":[]}`
	if err := os.WriteFile(rulesPath, []byte(seed), 0o644); err != nil {
		t.Fatalf("seed rules: %v", err)
	}

	rm := NewRuleManager(settingsPath, rulesPath)
	if err := rm.LoadConfig(); err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	groups := rm.GetSiteGroups()
	if len(groups) != 1 {
		t.Fatalf("groups = %+v", groups)
	}
	if groups[0].Upstream != "" {
		t.Fatalf("legacy upstream not cleared: %q", groups[0].Upstream)
	}
	want := []string{"9.9.9.9", "1.1.1.1", "5.6.7.8:8443"}
	if len(groups[0].Upstreams) != len(want) {
		t.Fatalf("upstreams = %v, want %v", groups[0].Upstreams, want)
	}
	for i := range want {
		if groups[0].Upstreams[i] != want[i] {
			t.Errorf("upstreams[%d] = %q, want %q", i, groups[0].Upstreams[i], want[i])
		}
	}

	raw, err := os.ReadFile(rulesPath)
	if err != nil {
		t.Fatalf("read rules: %v", err)
	}
	var cfg RulesConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("unmarshal rules: %v", err)
	}
	if len(cfg.SiteGroups) != 1 || cfg.SiteGroups[0].Upstream != "" {
		t.Fatalf("persisted legacy upstream: %+v", cfg.SiteGroups)
	}
	if len(cfg.SiteGroups[0].Upstreams) != len(want) {
		t.Fatalf("persisted upstreams = %v, want %v", cfg.SiteGroups[0].Upstreams, want)
	}
}

func TestResolveRuleUpstreamPrefersUpstreams(t *testing.T) {
	rule := Rule{Upstream: "legacy.example:443", Upstreams: []string{"$1.fast.example"}}
	got := resolveRuleUpstream("api.github.com", rule)
	if got != "api.fast.example" {
		t.Fatalf("resolveRuleUpstream = %q, want api.fast.example", got)
	}
}
