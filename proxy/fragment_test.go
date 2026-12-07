package proxy

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/SnishaperTeam/snishaper-core/tlsfrag"
)

func jsonMarshalSettingsFragment(v any) ([]byte, error) { return json.Marshal(v) }
func jsonUnmarshalSettingsFragment(b []byte) (FragmentConfig, error) {
	var out FragmentConfig
	err := json.Unmarshal(b, &out)
	return out, err
}

func boolPtr(v bool) *bool { return &v }

func intPtr(v int) *int { return &v }

func fragEqual(a, b FragmentConfig) bool {
	return a.NumRecords == b.NumRecords &&
		a.NumSegments == b.NumSegments &&
		a.IntervalMillis() == b.IntervalMillis() &&
		a.ModMinorVerEnabled() == b.ModMinorVerEnabled() &&
		a.OOBEnabled() == b.OOBEnabled() &&
		a.OOBExEnabled() == b.OOBExEnabled() &&
		a.HeaderSplitEnabled() == b.HeaderSplitEnabled() &&
		a.AltRecordVerEnabled() == b.AltRecordVerEnabled() &&
		a.PaddingLenInt() == b.PaddingLenInt() &&
		a.TrailingDotEnabled() == b.TrailingDotEnabled() &&
		a.HideSNIEnabled() == b.HideSNIEnabled()
}

func TestNormalizeFragmentConfig_MissingSectionKeepsLegacyPresets(t *testing.T) {
	got := normalizeFragmentConfig(FragmentConfig{})
	want := FragmentConfig{
		NumRecords:  tlsfrag.DefaultTLSRFNumRecords,  // 4
		NumSegments: tlsfrag.DefaultTLSRFNumSegments, // 1
		IntervalMs:  intPtr(int(tlsfrag.DefaultTLSRFSendInterval / time.Millisecond)),
		ModMinorVer: boolPtr(tlsfrag.DefaultTLSRFModMinorVer),
		OOB:         boolPtr(tlsfrag.DefaultTLSRFOOB),
		OOBEx:       boolPtr(tlsfrag.DefaultTLSRFOOBEx),
	}
	if !fragEqual(got, want) {
		t.Fatalf("missing-section mismatch:\n got records=%d segments=%d interval=%d minorVer=%t oob=%t oobex=%t",
			got.NumRecords, got.NumSegments, got.IntervalMillis(),
			got.ModMinorVerEnabled(), got.OOBEnabled(), got.OOBExEnabled())
	}
	if got.NumRecords != 4 || got.NumSegments != 1 || got.IntervalMillis() != 50 {
		t.Errorf("legacy preset drifted: records=%d segments=%d interval=%d", got.NumRecords, got.NumSegments, got.IntervalMs)
	}
	if !got.ModMinorVerEnabled() {
		t.Error("modMinorVer must default to true (legacy behaviour)")
	}
}

func TestNormalizeFragmentConfig_ClampsOutOfRange(t *testing.T) {
	cases := []struct {
		name       string
		in         FragmentConfig
		wantRecord int
		wantSeg    int
		wantInt    int
	}{
		{"records too high", FragmentConfig{NumRecords: 999, NumSegments: 2, IntervalMs: intPtr(50)}, fragmentRecordsMax, 2, 50},
		{"records negative falls back to legacy 4", FragmentConfig{NumRecords: -5, NumSegments: 2, IntervalMs: intPtr(50)}, tlsfrag.DefaultTLSRFNumRecords, 2, 50},
		{"segments too high", FragmentConfig{NumRecords: 1, NumSegments: 999, IntervalMs: intPtr(50)}, 1, fragmentSegmentsMax, 50},
		{"segments negative falls back to legacy 1", FragmentConfig{NumRecords: 1, NumSegments: -1, IntervalMs: intPtr(50)}, 1, tlsfrag.DefaultTLSRFNumSegments, 50},
		{"interval negative clamps to 0", FragmentConfig{NumRecords: 1, NumSegments: 2, IntervalMs: intPtr(-10)}, 1, 2, 0},
		{"interval too high", FragmentConfig{NumRecords: 1, NumSegments: 2, IntervalMs: intPtr(100000)}, 1, 2, fragmentIntervalMax},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := normalizeFragmentConfig(c.in)
			if got.NumRecords != c.wantRecord || got.NumSegments != c.wantSeg || got.IntervalMillis() != c.wantInt {
				t.Fatalf("\n got records=%d segments=%d interval=%d\nwant records=%d segments=%d interval=%d",
					got.NumRecords, got.NumSegments, got.IntervalMillis(), c.wantRecord, c.wantSeg, c.wantInt)
			}
		})
	}
}

func TestNormalizeFragmentConfig_DistinguishesMissingFromFalse(t *testing.T) {
	missing := normalizeFragmentConfig(FragmentConfig{NumRecords: 1, NumSegments: 2})
	if !missing.ModMinorVerEnabled() {
		t.Error("missing mod_minor_ver must fall back to default true")
	}

	explicitOff := normalizeFragmentConfig(FragmentConfig{
		NumRecords: 1, NumSegments: 2, ModMinorVer: boolPtr(false),
	})
	if explicitOff.ModMinorVerEnabled() {
		t.Error("explicit mod_minor_ver=false must be honoured")
	}

	explicitOn := normalizeFragmentConfig(FragmentConfig{
		NumRecords: 1, NumSegments: 2, ModMinorVer: boolPtr(true),
	})
	if !explicitOn.ModMinorVerEnabled() {
		t.Error("explicit mod_minor_ver=true must be honoured")
	}
}

func TestNormalizeFragmentConfig_FillsNilBooleans(t *testing.T) {
	got := normalizeFragmentConfig(FragmentConfig{NumRecords: 1, NumSegments: 2})
	if got.ModMinorVer == nil || got.OOB == nil || got.OOBEx == nil || got.HeaderSplit == nil || got.AltRecordVer == nil || got.TrailingDot == nil || got.HideSNI == nil || got.PaddingLen == nil {
		t.Fatalf("normalize left nil optionals: minorVer=%v oob=%v oobex=%v headerSplit=%v altRecordVer=%v trailingDot=%v hideSNI=%v paddingLen=%v",
			got.ModMinorVer, got.OOB, got.OOBEx, got.HeaderSplit, got.AltRecordVer, got.TrailingDot, got.HideSNI, got.PaddingLen)
	}
	if got.OOBEnabled() || got.OOBExEnabled() || got.HeaderSplitEnabled() || got.AltRecordVerEnabled() || got.TrailingDotEnabled() || got.HideSNIEnabled() {
		t.Error("optional evasion strategies must default to false")
	}
	if got.PaddingLenInt() != 0 {
		t.Errorf("padding must default to 0, got %d", got.PaddingLenInt())
	}
}

func TestNormalizeFragmentConfig_ClampsPadding(t *testing.T) {
	if got := normalizeFragmentConfig(FragmentConfig{PaddingLen: intPtr(-7)}); got.PaddingLenInt() != 0 {
		t.Errorf("negative padding must clamp to 0, got %d", got.PaddingLenInt())
	}
	if got := normalizeFragmentConfig(FragmentConfig{PaddingLen: intPtr(999999)}); got.PaddingLenInt() != fragmentPaddingMax {
		t.Errorf("oversized padding must clamp to %d, got %d", fragmentPaddingMax, got.PaddingLenInt())
	}
	if got := normalizeFragmentConfig(FragmentConfig{PaddingLen: intPtr(512)}); got.PaddingLenInt() != 512 {
		t.Errorf("in-range padding must survive, got %d", got.PaddingLenInt())
	}
}

func TestDefaultFragmentConfig(t *testing.T) {
	got := DefaultFragmentConfig()
	if got.NumRecords != 4 || got.NumSegments != 1 || got.IntervalMillis() != 50 || !got.ModMinorVerEnabled() {
		t.Fatalf("unexpected factory defaults: records=%d segments=%d interval=%d minorVer=%t",
			got.NumRecords, got.NumSegments, got.IntervalMillis(), got.ModMinorVerEnabled())
	}
}

func TestFragmentConfig_JSONTags(t *testing.T) {
	raw := `{"num_records":1,"num_segments":2,"interval_ms":80,"mod_minor_ver":false,"oob":true,"oob_ex":true,` +
		`"header_split":true,"alt_record_ver":true,"padding_len":333,"trailing_dot":true,"hide_sni":true}`
	var cfg FragmentConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	cfg = normalizeFragmentConfig(cfg)
	if cfg.NumRecords != 1 || cfg.NumSegments != 2 || cfg.IntervalMillis() != 80 {
		t.Fatalf("numeric fields mis-decoded: %+v", cfg)
	}
	if cfg.ModMinorVerEnabled() {
		t.Error("mod_minor_ver=false must survive decode")
	}
	if !cfg.OOBEnabled() || !cfg.OOBExEnabled() {
		t.Error("oob / oob_ex true must survive decode")
	}
	if !cfg.HeaderSplitEnabled() || !cfg.AltRecordVerEnabled() {
		t.Error("header_split / alt_record_ver true must survive decode")
	}
	if cfg.PaddingLenInt() != 333 {
		t.Errorf("padding_len mis-decoded: %d", cfg.PaddingLenInt())
	}
	if !cfg.TrailingDotEnabled() || !cfg.HideSNIEnabled() {
		t.Error("trailing_dot / hide_sni true must survive decode")
	}
}

func TestFragmentConfig_RoundTripPreservesValues(t *testing.T) {
	in := normalizeFragmentConfig(FragmentConfig{
		NumRecords:  1,
		NumSegments: 2,
		IntervalMs:  intPtr(80),
		ModMinorVer: boolPtr(false),
	})
	data, err := jsonMarshalSettingsFragment(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	out, err := jsonUnmarshalSettingsFragment(data)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	out = normalizeFragmentConfig(out)
	if !fragEqual(in, out) {
		t.Fatalf("round trip lost values: in=%+v out=%+v", in, out)
	}
}

func TestRollFragmentConfig_DisabledIsIdentity(t *testing.T) {
	in := normalizeFragmentConfig(FragmentConfig{NumRecords: 4, NumSegments: 3, IntervalMs: intPtr(50)})
	got := rollFragmentConfig(in, time.Now())
	if got.NumRecords != in.NumRecords || got.NumSegments != in.NumSegments || got.IntervalMillis() != in.IntervalMillis() {
		t.Fatalf("randomize off must not touch numeric params: in=%+v got=%+v", in, got)
	}
}

func TestRollFragmentConfig_DeterministicWithinWindow(t *testing.T) {
	in := normalizeFragmentConfig(FragmentConfig{
		NumRecords: 8, NumSegments: 16, IntervalMs: intPtr(100),
		Randomize: boolPtr(true), RandomMinSecs: 30, RandomMaxSecs: 300,
	})
	now := time.Date(2026, 12, 7, 12, 0, 3, 0, time.UTC)
	a := rollFragmentConfig(in, now)
	b := rollFragmentConfig(in, now.Add(10*time.Second))
	if a.NumRecords != b.NumRecords || a.NumSegments != b.NumSegments || a.IntervalMillis() != b.IntervalMillis() {
		t.Fatalf("same window must roll identically: a=%+v b=%+v", a, b)
	}
	if a.NumRecords < 2 || a.NumRecords > 8 {
		t.Errorf("records out of range: %d", a.NumRecords)
	}
	if a.NumSegments < 1 || a.NumSegments > 16 {
		t.Errorf("segments out of range: %d", a.NumSegments)
	}
	if ms := a.IntervalMillis(); ms < 50 || ms > 100 {
		t.Errorf("interval out of [half, max]: %d", ms)
	}
}

func TestRollFragmentConfig_VariesAcrossWindows(t *testing.T) {
	in := normalizeFragmentConfig(FragmentConfig{
		NumRecords: 8, NumSegments: 16, IntervalMs: intPtr(100),
		Randomize: boolPtr(true), RandomMinSecs: 1, RandomMaxSecs: 2,
	})
	seen := map[int]int{}
	for i := 0; i < 200; i++ {
		rolled := rollFragmentConfig(in, time.Unix(int64(i)*3, 0))
		seen[rolled.NumRecords]++
	}
	if len(seen) < 3 {
		t.Fatalf("records never varied across windows: %v", seen)
	}
}

func TestRollFragmentConfig_TcpOnlyKeepsSingleRecord(t *testing.T) {
	in := normalizeFragmentConfig(FragmentConfig{
		NumRecords: 1, NumSegments: 16, IntervalMs: intPtr(100),
		Randomize: boolPtr(true),
	})
	for i := 0; i < 50; i++ {
		rolled := rollFragmentConfig(in, time.Unix(int64(i)*61, 0))
		if rolled.NumRecords != 1 {
			t.Fatalf("tcp-only config must keep records=1, got %d", rolled.NumRecords)
		}
		if rolled.NumSegments < 1 || rolled.NumSegments > 16 {
			t.Fatalf("segments out of range: %d", rolled.NumSegments)
		}
	}
}

func TestRollFragmentConfig_WindowBoundsClamped(t *testing.T) {
	cases := []struct {
		name             string
		minSecs, maxSecs int
		wantMin, wantMax int
	}{
		{"defaults", 0, 0, fragmentRandomWindowDefMinSecs, fragmentRandomWindowDefMaxSecs},
		{"max below min falls back then clamps to min", 1000, 5, 1000, 1000},
		{"cap at one day", 1, 999999, 1, fragmentRandomWindowMaxCapSecs},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := FragmentConfig{RandomMinSecs: c.minSecs, RandomMaxSecs: c.maxSecs}
			gotMin, gotMax := cfg.randomWindowBounds()
			if gotMin != c.wantMin || gotMax != c.wantMax {
				t.Fatalf("bounds = [%d, %d], want [%d, %d]", gotMin, gotMax, c.wantMin, c.wantMax)
			}
		})
	}
}
