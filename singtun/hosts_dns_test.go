package singtun

import (
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

type capturePacketWriter struct {
	packed []byte
}

func (w *capturePacketWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	w.packed = append([]byte(nil), buffer.Bytes()...)
	buffer.Release()
	return nil
}

func queryHandlerDNS(t *testing.T, handler *Handler, name string, qtype uint16) *dns.Msg {
	t.Helper()
	msg := new(dns.Msg)
	msg.SetQuestion(name, qtype)
	payload, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	writer := &capturePacketWriter{}
	handler.handleRawDNSPacket(payload, M.Socksaddr{}, M.Socksaddr{}, writer)
	if len(writer.packed) == 0 {
		t.Fatal("no DNS response written")
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(writer.packed); err != nil {
		t.Fatalf("unpack response: %v", err)
	}
	return resp
}

func TestHandlerAnswersDNSFromHosts(t *testing.T) {
	handler := NewHandler("127.0.0.1:1", nil, func(string) {})
	defer handler.Close()
	handler.SetHostsLookup(func(domain string) ([]netip.Addr, bool) {
		switch strings.TrimSuffix(domain, ".") {
		case "blocked.example":
			return []netip.Addr{netip.MustParseAddr("0.0.0.0")}, true
		case "v6.example":
			return []netip.Addr{netip.MustParseAddr("::1")}, true
		}
		return nil, false
	})

	resp := queryHandlerDNS(t, handler, "blocked.example.", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("A answer count = %d, want 1", len(resp.Answer))
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("answer type = %d, want A", resp.Answer[0].Header().Rrtype)
	}
	if !a.A.Equal(net.IPv4zero) {
		t.Fatalf("A answer = %s, want 0.0.0.0", a.A)
	}

	// A hosts entry without an AAAA mapping must suppress AAAA (not fake-ip).
	resp = queryHandlerDNS(t, handler, "blocked.example.", dns.TypeAAAA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("AAAA for v4-only hosts entry: rcode=%s answers=%d, want NOERROR/0",
			dns.RcodeToString[resp.Rcode], len(resp.Answer))
	}

	// A v6-only hosts entry filters out of A queries.
	resp = queryHandlerDNS(t, handler, "v6.example.", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("A for v6-only hosts entry: rcode=%s answers=%d, want NOERROR/0",
			dns.RcodeToString[resp.Rcode], len(resp.Answer))
	}
	resp = queryHandlerDNS(t, handler, "v6.example.", dns.TypeAAAA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("AAAA for v6 hosts entry: rcode=%s answers=%d, want NOERROR/1",
			dns.RcodeToString[resp.Rcode], len(resp.Answer))
	}
	aaaa, ok := resp.Answer[0].(*dns.AAAA)
	if !ok || !aaaa.AAAA.Equal(net.IPv6loopback) {
		t.Fatalf("AAAA answer = %v, want ::1", resp.Answer[0])
	}

	// Non-address queries for hosts-mapped names return NOERROR with no answer
	// instead of being sent to DoH (a nil resolver would otherwise SERVFAIL).
	resp = queryHandlerDNS(t, handler, "blocked.example.", dns.TypeHTTPS)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("HTTPS for hosts entry: rcode=%s answers=%d, want NOERROR/0",
			dns.RcodeToString[resp.Rcode], len(resp.Answer))
	}

	// Unmapped names keep the existing fake-ip behavior.
	resp = queryHandlerDNS(t, handler, "plain.example.", dns.TypeA)
	if len(resp.Answer) != 1 {
		t.Fatalf("unmapped A answer count = %d, want 1", len(resp.Answer))
	}
	fake, ok := resp.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("unmapped answer type = %d, want A", resp.Answer[0].Header().Rrtype)
	}
	addr, valid := netip.AddrFromSlice(fake.A)
	if !valid || !handler.fakeIP.Contains(addr) {
		t.Fatalf("unmapped answer %s is not a fake-ip", fake.A)
	}
}
