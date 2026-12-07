package proxy

import (
	"encoding/binary"
	"hash/fnv"
	"net"
	"time"

	"github.com/SnishaperTeam/snishaper-core/tlsfrag"
)

func (p *ProxyServer) handleTLSFragment(clientConn, upstreamConn net.Conn, host string, rule Rule) {
	cfg := rollFragmentConfig(p.effectiveFragmentConfig(rule), time.Now())
	scope := "global"
	if rule.Frag != nil {
		scope = "rule"
	}
	p.tracef("[TLS-RF] Handling %s via upstream %s (%s scope, records=%d segments=%d interval=%dms modMinorVer=%t headerSplit=%t altRecordVer=%t)",
		host, rule.Upstream, scope, cfg.NumRecords, cfg.NumSegments, cfg.IntervalMillis(), cfg.ModMinorVerEnabled(), cfg.HeaderSplitEnabled(), cfg.AltRecordVerEnabled())

	record, err := tlsfrag.ReadInitialTLSRecord(clientConn)
	if err != nil {
		p.tracef("[TLS-RF] Failed to read initial TLS record for %s: %v", host, err)
		clientConn.Close()
		upstreamConn.Close()
		return
	}

	record = p.rewriteClientHello(host, cfg, record)

	_, sniPos, sniLen, _, err := tlsfrag.ParseClientHello(record)
	if err != nil {
		p.tracef("[TLS-RF] Parse ClientHello failed for %s: %v", host, err)
		clientConn.Close()
		upstreamConn.Close()
		return
	}

	if sniPos <= 0 || sniLen <= 0 {
		if _, err := upstreamConn.Write(record); err != nil {
			p.tracef("[TLS-RF] Initial passthrough write failed for %s: %v", host, err)
			clientConn.Close()
			upstreamConn.Close()
			return
		}
		p.tracef("[TLS-RF] No SNI in ClientHello for %s, forwarded directly", host)
		p.directTunnel(clientConn, upstreamConn)
		return
	}

	interval := cfg.Interval()

	err = tlsfrag.SendRecords(
		upstreamConn,
		record,
		sniPos,
		sniLen,
		cfg.NumRecords,
		cfg.NumSegments,
		cfg.OOBEnabled(),
		cfg.OOBExEnabled(),
		cfg.ModMinorVerEnabled(),
		cfg.HeaderSplitEnabled(),
		cfg.AltRecordVerEnabled(),
		interval,
	)
	if err != nil {
		p.tracef("[TLS-RF] Fragmented send failed for %s: %v", host, err)
		upstreamConn.Close()
		clientConn.Close()
		return
	}

	if cfg.NumRecords <= 1 {
		p.tracef("[TLS-RF] TCP-only fragmentation: %d segment(s), SNI moved to packet 2 for %s",
			cfg.NumSegments, host)
	} else {
		p.tracef("[TLS-RF] ClientHello split into %d TLS records / %d TCP segments for %s",
			cfg.NumRecords, cfg.NumSegments, host)
	}
	p.directTunnel(clientConn, upstreamConn)
}

func (p *ProxyServer) effectiveFragmentConfig(rule Rule) FragmentConfig {
	if rule.Frag != nil {
		return normalizeFragmentConfig(*rule.Frag)
	}
	return p.rules.GetFragmentConfig()
}

// rewriteClientHello applies the configured CircumVolve ClientHello rewrites
// (hidden SNI, trailing dot, RFC 7685 padding). Any failed rewrite falls back
// to the unmodified record so a malformed ClientHello never breaks the tunnel.
func (p *ProxyServer) rewriteClientHello(host string, cfg FragmentConfig, record []byte) []byte {
	if cfg.HideSNIEnabled() {
		out, err := tlsfrag.RemoveSNIExtension(record)
		if err != nil {
			p.tracef("[TLS-RF] HideSNI failed for %s: %v", host, err)
			return record
		}
		p.tracef("[TLS-RF] SNI hidden for %s", host)
		return out
	}
	if cfg.TrailingDotEnabled() {
		if out, err := tlsfrag.TrailingDotSNI(record); err == nil {
			record = out
			p.tracef("[TLS-RF] Trailing dot applied to SNI for %s", host)
		} else {
			p.tracef("[TLS-RF] TrailingDot failed for %s: %v", host, err)
		}
	}
	if n := cfg.PaddingLenInt(); n > 0 {
		if out, err := tlsfrag.AppendPaddingExtension(record, n); err == nil {
			record = out
			p.tracef("[TLS-RF] RFC 7685 padding of %d bytes applied for %s", n, host)
		} else {
			p.tracef("[TLS-RF] Padding failed for %s: %v", host, err)
		}
	}
	return record
}

// Default bounds (and the hard cap) for the randomize re-roll window, in
// seconds. Windows longer than a day would make the fingerprint stale again,
// which defeats the point of randomizing.
const (
	fragmentRandomWindowDefMinSecs = 30
	fragmentRandomWindowDefMaxSecs = 300
	fragmentRandomWindowMaxCapSecs = 86400
)

// fragmentSalt values keep the independent draws (window length, records,
// segments, interval) from correlating with each other.
const (
	fragmentSaltWindow   uint64 = 0x5eed
	fragmentSaltRecords  uint64 = 0xfeed
	fragmentSaltSegments uint64 = 0x5e6d
	fragmentSaltInterval uint64 = 0x1a4
)

// fragmentHash mixes a window index and a salt into a deterministic uint64.
// The determinism is the point: every connection inside one window computes
// the same combination without any shared mutable state.
func fragmentHash(idx int64, salt uint64) uint64 {
	var buf [16]byte
	binary.LittleEndian.PutUint64(buf[0:8], uint64(idx))
	binary.LittleEndian.PutUint64(buf[8:16], salt)
	h := fnv.New64a()
	h.Write(buf[:])
	return h.Sum64()
}

// randomWindowBounds returns the clamped re-roll window bounds in seconds.
func (c FragmentConfig) randomWindowBounds() (minSecs, maxSecs int) {
	minSecs = c.RandomMinSecs
	if minSecs < 1 {
		minSecs = fragmentRandomWindowDefMinSecs
	}
	if minSecs > fragmentRandomWindowMaxCapSecs {
		minSecs = fragmentRandomWindowMaxCapSecs
	}
	maxSecs = c.RandomMaxSecs
	if maxSecs < minSecs {
		maxSecs = fragmentRandomWindowDefMaxSecs
	}
	if maxSecs < minSecs {
		maxSecs = minSecs
	}
	if maxSecs > fragmentRandomWindowMaxCapSecs {
		maxSecs = fragmentRandomWindowMaxCapSecs
	}
	return minSecs, maxSecs
}

// rollFragmentConfig re-rolls the numeric fragmentation parameters for the
// time window containing now. Windows tile the timeline with pseudo-random
// lengths in [minSecs, maxSecs]: every connection inside one window shares
// the same combination, and each new window draws a fresh one.
//
// The walk anchors at now truncated to maxSecs, so crossing an anchor grid
// boundary can re-roll once early — harmless, the combination is random
// either way. Worst-case walk is maxSecs/minSecs steps (bounded by the cap).
func rollFragmentConfig(cfg FragmentConfig, now time.Time) FragmentConfig {
	if !cfg.RandomizeEnabled() {
		return cfg
	}
	minSecs, maxSecs := cfg.randomWindowBounds()
	windowLen := func(idx int64) time.Duration {
		span := uint64(maxSecs - minSecs + 1)
		return time.Duration(minSecs+int(fragmentHash(idx, fragmentSaltWindow)%span)) * time.Second
	}
	anchor := now.Truncate(time.Duration(maxSecs) * time.Second)
	start := anchor
	idx := anchor.Unix() / int64(maxSecs)
	for {
		end := start.Add(windowLen(idx))
		if end.After(now) {
			break
		}
		start = end
		idx++
	}
	rollInt := func(salt uint64, lo, hi int) int {
		if hi <= lo {
			return lo
		}
		return lo + int(fragmentHash(idx, salt)%uint64(hi-lo+1))
	}
	rolled := cfg
	if cfg.NumRecords > 1 {
		// Never roll down to a single record: unsliced ClientHello defeats
		// the whole point. tcp-only configs (records=1) keep records fixed
		// and only roll segments / interval below.
		rolled.NumRecords = rollInt(fragmentSaltRecords, 2, cfg.NumRecords)
	}
	rolled.NumSegments = rollInt(fragmentSaltSegments, fragmentSegmentsMin, cfg.NumSegments)
	if ms := cfg.IntervalMillis(); ms > 0 {
		// Floor at half the configured pacing: near 0ms the split records
		// coalesce back into one TCP segment and the SNI leaks.
		v := rollInt(fragmentSaltInterval, ms/2, ms)
		rolled.IntervalMs = &v
	}
	return rolled
}
