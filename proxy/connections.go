package proxy

import (
	"container/list"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// ConnInfo is one entry of the active-connection snapshot returned by
// ProxyServer.ActiveConnections. Fields the proxy cannot know are left empty:
// the UI must present an empty field as "unavailable", never as confirmed data.
type ConnInfo struct {
	ID         uint64    `json:"id"`
	Protocol   string    `json:"protocol"`              // "https" (CONNECT tunnel), "socks5"
	Host       string    `json:"host,omitempty"`        // requested host (domain or literal IP)
	DstAddr    string    `json:"dst_addr,omitempty"`    // dialed destination ip:port, when known
	Rule       string    `json:"rule,omitempty"`        // site-group ID of the matched rule
	RuleDomain string    `json:"rule_domain,omitempty"` // domain pattern that matched
	Mode       string    `json:"mode"`                  // effective proxy mode
	Source     string    `json:"source,omitempty"`      // "manual", "auto" or "default"
	State      string    `json:"state"`                 // "active" while the tunnel is open
	StartedAt  time.Time `json:"started_at"`
	BytesUp    int64     `json:"bytes_up"`   // client → remote
	BytesDown  int64     `json:"bytes_down"` // remote → client
}

// maxTrackedConns bounds the registry so connection inspection can never grow
// memory without limit. Eviction drops the oldest entry first.
const maxTrackedConns = 4096

type connRegistry struct {
	mu      sync.RWMutex
	nextID  uint64
	entries map[uint64]*trackedEntry
	// order keeps registration order: eviction drops the oldest, removal is O(1).
	order *list.List
}

type trackedEntry struct {
	// info is guarded by connRegistry.mu. DstAddr may be filled in after
	// registration once the upstream dial actually succeeds; all other
	// fields stay immutable. Counters live below.
	info ConnInfo
	up   atomic.Int64
	down atomic.Int64
	elem *list.Element
	// conn is the underlying client connection. closeOnce makes closing shared
	// between the tunnel's normal Close and an explicit CloseConnection idempotent.
	conn      net.Conn
	closeOnce sync.Once
}

func newConnRegistry() *connRegistry {
	return &connRegistry{entries: make(map[uint64]*trackedEntry), order: list.New()}
}

func (r *connRegistry) register(conn net.Conn, info ConnInfo) (uint64, *trackedEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nextID++
	id := r.nextID
	if len(r.entries) >= maxTrackedConns && r.order.Len() > 0 {
		if oldest := r.order.Front(); oldest != nil {
			r.order.Remove(oldest)
			if evicted, ok := oldest.Value.(uint64); ok {
				delete(r.entries, evicted)
			}
		}
	}
	info.ID = id
	entry := &trackedEntry{info: info, conn: conn}
	entry.elem = r.order.PushBack(id)
	r.entries[id] = entry
	return id, entry
}

// setDstAddr fills in the dialed destination of a previously registered
// connection. Some modes (e.g. QUIC replay) only learn the upstream address
// after the tunnel starts, so the address is backfilled on first successful
// dial. The update is skipped if the entry was already evicted or closed.
func (r *connRegistry) setDstAddr(id uint64, addr string) {
	if addr == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if entry, ok := r.entries[id]; ok {
		entry.info.DstAddr = addr
	}
}

// detachLocked unlinks entry from the registry. The caller must hold r.mu.
func (r *connRegistry) detachLocked(entry *trackedEntry, id uint64) {
	if entry.elem != nil {
		r.order.Remove(entry.elem)
		entry.elem = nil
	}
	delete(r.entries, id)
}

func (r *connRegistry) remove(id uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if entry, ok := r.entries[id]; ok {
		r.detachLocked(entry, id)
	}
}

// close closes the tracked connection with the given id. It reports whether a
// tracked entry was found, and closes the underlying conn at most once through
// the entry's sync.Once. The registry lock is never held while conn.Close runs.
func (r *connRegistry) close(id uint64) (bool, error) {
	r.mu.Lock()
	entry, ok := r.entries[id]
	if ok {
		r.detachLocked(entry, id)
	}
	r.mu.Unlock()
	if !ok {
		return false, nil
	}
	var err error
	entry.closeOnce.Do(func() {
		if entry.conn != nil {
			err = entry.conn.Close()
		}
	})
	return true, err
}

func (r *connRegistry) snapshot() []ConnInfo {
	r.mu.RLock()
	out := make([]ConnInfo, 0, len(r.entries))
	for _, e := range r.entries {
		info := e.info
		info.BytesUp = e.up.Load()
		info.BytesDown = e.down.Load()
		out = append(out, info)
	}
	r.mu.RUnlock()
	// Newest first: the viewer refreshes on an interval and the most recent
	// connections are the ones the user is looking for.
	sort.Slice(out, func(i, j int) bool {
		if out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].ID > out[j].ID
		}
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	return out
}

// trackingConn wraps the client side of a tunnel so byte counters and the
// entry lifetime follow the connection without any extra bookkeeping at the
// call sites beyond the initial wrap.
type trackingConn struct {
	net.Conn
	reg   *connRegistry
	id    uint64
	entry *trackedEntry
}

func (c *trackingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.entry.up.Add(int64(n))
	return n, err
}

func (c *trackingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.entry.down.Add(int64(n))
	return n, err
}

// SetDstAddr backfills the dialed destination address of this tracked
// connection. It is a no-op after the entry has been evicted or closed, and is
// safe to call concurrently with snapshot/Close.
func (c *trackingConn) SetDstAddr(addr string) {
	c.reg.setDstAddr(c.id, addr)
}

func (c *trackingConn) Close() error {
	closed, err := c.reg.close(c.id)
	if closed {
		return err
	}
	// The bounded registry may have evicted this entry while the tunnel was
	// still open. Release the socket through the same per-entry Once anyway.
	var e error
	c.entry.closeOnce.Do(func() { e = c.Conn.Close() })
	return e
}

// ruleSource classifies where a matched rule came from, mirroring the
// precedence in matchRule: an AutoRouted rule came from the auto-routing
// layer, a rule without a domain pattern is the built-in direct default,
// everything else is a manual rule.
func ruleSource(rule Rule) string {
	switch {
	case rule.AutoRouted:
		return "auto"
	case rule.Domain == "":
		return "default"
	default:
		return "manual"
	}
}

// clientProcess resolves the base name of the process behind a client
// connection, but only when a per-application rule needs it: the TCP-table
// scan costs real work per request, so without process rules it stays free.
// Returns "" when unsupported, unknown or unnecessary — per-application rules
// fail closed on "".
func (p *ProxyServer) clientProcess(remoteAddr string) string {
	if p.rules == nil || !p.rules.HasProcessRules() {
		return ""
	}
	return findProcessName(remoteAddr)
}

// ActiveConnections returns a snapshot of the connections currently tracked by
// the server, newest first. It is safe to call from any goroutine.
func (p *ProxyServer) ActiveConnections() []ConnInfo {
	if p.conns == nil {
		return nil
	}
	return p.conns.snapshot()
}

// CloseConnection closes the tracked client connection with the given id. It
// returns true only when a tracked connection was found and close was
// requested; a second call for the same id returns false. Closing is
// idempotent and safe to call from any goroutine.
func (p *ProxyServer) CloseConnection(id uint64) bool {
	if p.conns == nil {
		return false
	}
	ok, _ := p.conns.close(id)
	return ok
}

// trackConn registers a client tunnel connection for the connection viewer and
// returns a counting wrapper. The entry disappears when the wrapper is closed.
// protocol is "https" for CONNECT tunnels, "socks5" for SOCKS5 tunnels.
func (p *ProxyServer) trackConn(clientConn net.Conn, protocol, host, dstAddr string, rule Rule, effectiveMode string) net.Conn {
	if p.conns == nil || clientConn == nil {
		return clientConn
	}
	info := ConnInfo{
		Protocol:   protocol,
		Host:       host,
		DstAddr:    dstAddr,
		Rule:       rule.SiteID,
		RuleDomain: rule.Domain,
		Mode:       effectiveMode,
		Source:     ruleSource(rule),
		State:      "active",
		StartedAt:  time.Now(),
	}
	id, entry := p.conns.register(clientConn, info)
	return &trackingConn{Conn: clientConn, reg: p.conns, id: id, entry: entry}
}
