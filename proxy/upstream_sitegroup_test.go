package proxy

import (
	"path/filepath"
	"testing"
)

// TestGetUpstreamSiteGroup 恢复默认对话框需要上游版本来计算字段差异：
// override 返回上游副本（而非用户改过的版本），user 分组返回 nil（#238）。
func TestGetUpstreamSiteGroup(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "config.json")
	writeTestRules(t, rulesPath, RulesConfig{
		SiteGroups: []SiteGroup{{ID: "base", Name: "base", Mode: "mitm", Domains: []string{"base.example"}, Enabled: true}},
		Upstreams:  []Upstream{},
	})

	rm := NewRuleManager(filepath.Join(dir, "settings.json"), rulesPath)
	if err := rm.LoadConfig(); err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	if err := rm.UpdateSiteGroup(SiteGroup{ID: "base", Name: "mine", Mode: "quic", Domains: []string{"base.example"}, Enabled: true}); err != nil {
		t.Fatalf("UpdateSiteGroup: %v", err)
	}
	if err := rm.AddSiteGroup(SiteGroup{Name: "solo", Mode: "mitm", Domains: []string{"solo.example"}, Enabled: true}); err != nil {
		t.Fatalf("AddSiteGroup: %v", err)
	}
	soloID := ""
	for _, g := range rm.siteGroups {
		if g.Name == "solo" {
			soloID = g.ID
		}
	}

	up := rm.GetUpstreamSiteGroup("base")
	if up == nil {
		t.Fatal("override group must have an upstream copy")
	}
	if up.Name != "base" || up.Mode != "mitm" {
		t.Errorf("upstream copy = %q/%q, want base/mitm (must not reflect user edits)", up.Name, up.Mode)
	}

	if rm.GetUpstreamSiteGroup(soloID) != nil {
		t.Error("user-created group has no upstream version, want nil")
	}
	if rm.GetUpstreamSiteGroup("missing") != nil {
		t.Error("unknown id must return nil")
	}
}
