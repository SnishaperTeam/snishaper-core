package proxy

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

// TestExportConfigEmbedsNestedObjects: 导出必须是标准 JSON——mitm/transparent
// 为嵌套对象而非转义后的 JSON 字符串，且导出结果可被 ImportConfigWithSummary
// 重新导入（issue #219）。
func TestExportConfigEmbedsNestedObjects(t *testing.T) {
	dir := t.TempDir()
	rm := NewRuleManager(
		filepath.Join(dir, "settings.json"),
		filepath.Join(dir, "config.json"),
	)
	if err := rm.AddSiteGroup(SiteGroup{
		Name:    "mitm-one",
		Mode:    "mitm",
		Domains: []string{"example.com"},
		Enabled: true,
	}); err != nil {
		t.Fatalf("add mitm group: %v", err)
	}
	if err := rm.AddSiteGroup(SiteGroup{
		Name:    "trans-one",
		Mode:    "tls-rf",
		Domains: []string{"t.example.org"},
		Enabled: true,
	}); err != nil {
		t.Fatalf("add transparent group: %v", err)
	}

	out, err := rm.ExportConfig()
	if err != nil {
		t.Fatalf("export: %v", err)
	}

	var wrapper map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &wrapper); err != nil {
		t.Fatalf("export is not valid JSON: %v", err)
	}
	for _, key := range []string{"mitm", "transparent"} {
		raw, ok := wrapper[key]
		if !ok {
			t.Fatalf("missing %q section", key)
		}
		var cfg ConfigFile
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("%q section is not a nested JSON object: %v", key, err)
		}
		if cfg.Version != "1.0" || len(cfg.Rules) != 1 {
			t.Fatalf("unexpected %q section: %+v", key, cfg)
		}
	}

	summary, err := rm.ImportConfigWithSummary(out)
	if err != nil {
		t.Fatalf("re-import exported config: %v", err)
	}
	if summary.Overwritten != 2 || summary.Added != 0 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
}
