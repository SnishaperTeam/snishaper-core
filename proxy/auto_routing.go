package proxy

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/SnishaperTeam/snishaper-core/dohresolver"
	"github.com/SnishaperTeam/snishaper-core/gfwlist"
	"github.com/SnishaperTeam/snishaper-core/log"
)

// AutoRoutingMode defines the auto-routing preset.
type AutoRoutingMode string

const (
	AutoRoutingOff     AutoRoutingMode = ""
	AutoRoutingDefault AutoRoutingMode = "default" // ECH / TLS-RF / direct
)

// AutoRoutingConfig is persisted in settings.json.
type AutoRoutingConfig struct {
	Mode AutoRoutingMode `json:"mode"`
}

// Cloudflare IPv4 CIDR ranges — https://www.cloudflare.com/ips-v4/
var cloudflareCIDRStrings = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
	"103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
	"190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
	"198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
}

// AutoRouter makes per-request routing decisions for domains not covered by
// manual SiteGroup rules.
type AutoRouter struct {
	config    AutoRoutingConfig
	configMu  sync.RWMutex
	gfwList   *gfwlist.GFWList
	cfNets    []*net.IPNet
	cfCache   map[string]cfCacheEntry
	cfCacheMu sync.RWMutex
	// cfInflight dedupes concurrent IsCloudflare lookups per host (singleflight):
	// the first caller runs the DoH query, late callers wait and reuse its result.
	cfInflight   map[string]*cfInflightCall
	cfInflightMu sync.Mutex
	dohResolver  *dohresolver.FailoverResolver
	stopChan     chan struct{}
	stopOnce     sync.Once
	logger       log.Logger
}

type cfCacheEntry struct {
	isCF      bool
	checkedAt time.Time
}

type cfInflightCall struct {
	done chan struct{}
	isCF bool
}

const cfCacheTTL = 30 * time.Minute

// logf routes AutoRouter logging to the injected logger (log.Nop by default).
func (ar *AutoRouter) logf(format string, args ...any) {
	if ar.logger != nil {
		ar.logger.Printf(format, args...)
	}
}

// NewAutoRouter creates an AutoRouter for the given preset. The optional
// dohResolver is used to classify Cloudflare domains.
func NewAutoRouter(config AutoRoutingConfig, dohResolver *dohresolver.FailoverResolver, opts ...Option) *AutoRouter {
	ar := &AutoRouter{
		config:      config,
		gfwList:     gfwlist.NewGFWList(),
		cfCache:     make(map[string]cfCacheEntry),
		cfInflight:  make(map[string]*cfInflightCall),
		dohResolver: dohResolver,
		stopChan:    make(chan struct{}),
		logger:      log.Nop,
	}
	var o options
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if o.logger != nil {
		ar.logger = o.logger
	}
	ar.cfNets = make([]*net.IPNet, 0, len(cloudflareCIDRStrings))
	for _, cidr := range cloudflareCIDRStrings {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			ar.logf("[AutoRoute] Bad CF CIDR %s: %v", cidr, err)
			continue
		}
		ar.cfNets = append(ar.cfNets, network)
	}
	// Periodic cache cleanup
	go ar.cacheCleanupLoop()
	return ar
}

// Stop halts the auto router and its background workers. Safe to call twice.
func (ar *AutoRouter) Stop() {
	ar.stopOnce.Do(func() { close(ar.stopChan) })
}

func (ar *AutoRouter) cacheCleanupLoop() {
	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			ar.cleanupCFCache()
		case <-ar.stopChan:
			return
		}
	}
}

func (ar *AutoRouter) cleanupCFCache() {
	ar.cfCacheMu.Lock()
	defer ar.cfCacheMu.Unlock()
	now := time.Now()
	for k, v := range ar.cfCache {
		if now.Sub(v.checkedAt) > cfCacheTTL*3 {
			delete(ar.cfCache, k)
		}
	}
}

func (ar *AutoRouter) isCloudflareIP(ip net.IP) bool {
	for _, n := range ar.cfNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// IsCloudflare resolves the host via DoH and checks if any returned IP falls
// within Cloudflare CIDR ranges. Results are cached for cfCacheTTL.
func (ar *AutoRouter) IsCloudflare(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}

	// Cache lookup
	ar.cfCacheMu.RLock()
	if entry, ok := ar.cfCache[host]; ok && time.Since(entry.checkedAt) < cfCacheTTL {
		ar.cfCacheMu.RUnlock()
		return entry.isCF
	}
	ar.cfCacheMu.RUnlock()

	// Singleflight: join an in-flight lookup for the same host instead of
	// firing a duplicate DoH query.
	ar.cfInflightMu.Lock()
	if call, ok := ar.cfInflight[host]; ok {
		ar.cfInflightMu.Unlock()
		<-call.done
		return call.isCF
	}
	call := &cfInflightCall{done: make(chan struct{})}
	ar.cfInflight[host] = call
	ar.cfInflightMu.Unlock()

	defer func() {
		ar.cfInflightMu.Lock()
		delete(ar.cfInflight, host)
		ar.cfInflightMu.Unlock()
		close(call.done)
	}()

	isCF := false
	if ar.dohResolver != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ips, err := ar.dohResolver.ResolveIPAddrs(ctx, host)
		if err == nil {
			for _, ip := range ips {
				if ar.isCloudflareIP(ip) {
					isCF = true
					break
				}
			}
		}
	}

	ar.cfCacheMu.Lock()
	ar.cfCache[host] = cfCacheEntry{isCF: isCF, checkedAt: time.Now()}
	ar.cfCacheMu.Unlock()

	if isCF {
		ar.logf("[AutoRoute] %s → Cloudflare", host)
	}
	call.isCF = isCF
	return isCF
}

// Decide returns a synthetic Rule for a GFWList-matched domain.
// Returns a "direct" rule if the domain is not in the GFW list.
func (ar *AutoRouter) Decide(host string) Rule {
	ar.configMu.RLock()
	mode := ar.config.Mode
	ar.configMu.RUnlock()
	if mode == AutoRoutingOff || mode == "" {
		return Rule{Mode: "direct", Enabled: true}
	}

	if !ar.gfwList.IsBlocked(host) {
		return Rule{Mode: "direct", Enabled: true}
	}

	// Domain is in GFWList — check if Cloudflare
	if ar.IsCloudflare(host) {
		return Rule{
			Mode:               "mitm",
			ECHEnabled:         true,
			ECHProfileID:       "legacy-cloudflare",
			ECHDiscoveryDomain: "crypto.cloudflare.com",
			ECHAutoUpdate:      true,
			UseCFPool:          true,
			Enabled:            true,
			AutoRouted:         true,
		}
	}

	// Non-CF blocked domain → TLS-RF, optionally with fallback
	rule := Rule{
		Mode:       "tls-rf",
		Enabled:    true,
		AutoRouted: true,
	}
	return rule
}

// GetGFWList returns the loaded GFW domain list.
func (ar *AutoRouter) GetGFWList() *gfwlist.GFWList {
	return ar.gfwList
}

// UpdateConfig replaces the auto-routing configuration.
func (ar *AutoRouter) UpdateConfig(config AutoRoutingConfig) {
	ar.configMu.Lock()
	ar.config = config
	ar.configMu.Unlock()
}

// GetConfig returns the current auto-routing configuration.
func (ar *AutoRouter) GetConfig() AutoRoutingConfig {
	ar.configMu.RLock()
	defer ar.configMu.RUnlock()
	return ar.config
}

// GFWListStatus is returned to the frontend.
type GFWListStatus struct {
	Enabled     bool   `json:"enabled"`
	Mode        string `json:"mode"`
	DomainCount int    `json:"domain_count"`
}

// GetStatus returns the auto-routing status exposed to the frontend.
func (ar *AutoRouter) GetStatus() GFWListStatus {
	ar.configMu.RLock()
	defer ar.configMu.RUnlock()
	return GFWListStatus{
		Enabled:     ar.config.Mode != "" && ar.config.Mode != AutoRoutingOff,
		Mode:        string(ar.config.Mode),
		DomainCount: ar.gfwList.Count(),
	}
}
