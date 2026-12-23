package forwarder

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"mdns-relay/internal/classifier"
	"mdns-relay/internal/config"
	"mdns-relay/internal/filter"
)

// --- Mock packetConn ---

// mockPacketConn implements packetConn for testing without real network I/O.
type mockPacketConn struct {
	mu       sync.Mutex
	readCh   chan readResult
	written  [][]byte
	writeTo  []net.Addr
	closed   bool
	readErr  error
	writeErr error
}

type readResult struct {
	data []byte
	addr net.Addr
	err  error
}

func newMockPacketConn() *mockPacketConn {
	return &mockPacketConn{
		readCh: make(chan readResult, 16),
	}
}

func (m *mockPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	m.mu.Lock()
	readErr, closed := m.readErr, m.closed
	m.mu.Unlock()
	if readErr != nil {
		return 0, nil, readErr
	}
	if closed {
		return 0, nil, net.ErrClosed
	}
	select {
	case r := <-m.readCh:
		if r.err != nil {
			return 0, nil, r.err
		}
		n := copy(p, r.data)
		return n, r.addr, nil
	default:
		// Block briefly to simulate real socket behavior.
		// Return a temporary error so the read loop retries.
		time.Sleep(1 * time.Millisecond)
		return 0, nil, &net.OpError{Op: "read", Err: errWouldBlock}
	}
}

func (m *mockPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.writeErr != nil {
		return 0, m.writeErr
	}
	if m.closed {
		return 0, net.ErrClosed
	}
	cp := make([]byte, len(p))
	copy(cp, p)
	m.written = append(m.written, cp)
	m.writeTo = append(m.writeTo, addr)
	return len(p), nil
}

func (m *mockPacketConn) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}

// isClosed reports whether Close() has been called (thread-safe).
func (m *mockPacketConn) isClosed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closed
}

// writtenBytes returns a copy of all written packets (thread-safe).
func (m *mockPacketConn) writtenBytes() [][]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([][]byte, len(m.written))
	copy(out, m.written)
	return out
}

// feed sends a packet with source port 5353 (standard mDNS).
func (m *mockPacketConn) feed(data []byte) {
	m.readCh <- readResult{
		data: data,
		addr: &net.UDPAddr{IP: net.ParseIP("192.168.1.1"), Port: 5353},
	}
}

// feedWithPort sends a packet with a specific source port.
func (m *mockPacketConn) feedWithPort(data []byte, port int) {
	m.readCh <- readResult{
		data: data,
		addr: &net.UDPAddr{IP: net.ParseIP("192.168.1.1"), Port: port},
	}
}

// errWouldBlock is returned by mock when no data is available.
type wouldBlockError struct{}

func (e *wouldBlockError) Error() string   { return "would block" }
func (e *wouldBlockError) Timeout() bool   { return false }
func (e *wouldBlockError) Temporary() bool { return true }

var errWouldBlock = &wouldBlockError{}

// --- Test fixture builders ---

func makeA(name, ip string) *dns.A {
	return &dns.A{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
		A:   net.ParseIP(ip),
	}
}

func makeAAAA(name, ip string) *dns.AAAA {
	return &dns.AAAA{
		Hdr:  dns.RR_Header{Name: name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 120},
		AAAA: net.ParseIP(ip),
	}
}

func makeSRV(name, target string, port uint16) *dns.SRV {
	return &dns.SRV{
		Hdr:    dns.RR_Header{Name: name, Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 120},
		Target: target,
		Port:   port,
	}
}

func makePTR(name, target string) *dns.PTR {
	return &dns.PTR{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 120},
		Ptr: target,
	}
}

func makeTXT(name string, txt []string) *dns.TXT {
	return &dns.TXT{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 120},
		Txt: txt,
	}
}

// packMsg serializes a dns.Msg to bytes for feeding into processPacket.
func packMsg(t *testing.T, msg *dns.Msg) []byte {
	t.Helper()
	data, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack message: %v", err)
	}
	return data
}

// defaultTestConfig returns a config with both filters enabled and
// query forwarding enabled.
func defaultTestConfig() *config.Config {
	return &config.Config{
		ServiceInterface:   "eth0",
		DiscoveryInterface: "eth1",
		Forwarding: config.ForwardingConfig{
			Queries: true,
		},
		Filtering: config.FilteringConfig{
			IPv6LinkLocal: true,
			IPv4LinkLocal: true,
		},
		Logging: config.LoggingConfig{
			Level:      "info",
			LogPackets: false,
		},
	}
}

// testLogger returns a logger that discards output during tests.
func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(&discardWriter{}, nil))
}

type discardWriter struct{}

func (d *discardWriter) Write(p []byte) (int, error) { return len(p), nil }

// defaultFilterCfg returns the filter.Config derived from defaultTestConfig.
func defaultFilterCfg() filter.Config {
	return filterConfigFromConfig(defaultTestConfig())
}

// --- Tests for processPacket: forwarding decision matrix (SPEC.md §4.2) ---

// SPEC.md §4.2: Service side, QR=1 (Response) → Filter → forward to Discovery
func TestProcessPacket_ServiceResponse_ForwardedToDiscovery(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makePTR("_http._tcp.local.", "My Server._http._tcp.local."),
	}
	msg.Extra = []dns.RR{
		makeSRV("My Server._http._tcp.local.", "myhost.local.", 8080),
		makeTXT("My Server._http._tcp.local.", []string{"key=value"}),
		makeA("myhost.local.", "192.168.1.50"),
		makeAAAA("myhost.local.", "2001:db8::1"),
	}

	data := packMsg(t, msg)
	out, dst, action, _ := processPacket(data, Service, defaultFilterCfg(), true, testLogger())

	if action != Forward {
		t.Errorf("action = %v, want Forward", action)
	}
	if dst != Discovery {
		t.Errorf("dst = %v, want Discovery", dst)
	}
	if len(out) == 0 {
		t.Error("out is empty, want forwarded packet data")
	}
}

// SPEC.md §4.2: Service side, QR=0 (Query) → DROP
func TestProcessPacket_ServiceQuery_Dropped(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("_http._tcp.local.", dns.TypePTR)

	data := packMsg(t, msg)
	_, _, action, _ := processPacket(data, Service, defaultFilterCfg(), true, testLogger())

	if action != Drop {
		t.Errorf("action = %v, want Drop for query on service side", action)
	}
}

// SPEC.md §4.2: Discovery side, QR=0 (Query) → Filter → forward to Service
func TestProcessPacket_DiscoveryQuery_ForwardedToService(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("_http._tcp.local.", dns.TypePTR)

	data := packMsg(t, msg)
	out, dst, action, _ := processPacket(data, Discovery, defaultFilterCfg(), true, testLogger())

	if action != Forward {
		t.Errorf("action = %v, want Forward", action)
	}
	if dst != Service {
		t.Errorf("dst = %v, want Service", dst)
	}
	if len(out) == 0 {
		t.Error("out is empty, want forwarded packet data")
	}
}

// SPEC.md §4.2 + ADR-0003: Discovery side, QR=0 (Query) with
// forwarding.queries disabled → DROP with reason query_forwarding_disabled.
// The drop happens before filtering: strict one-way pipe.
func TestProcessPacket_DiscoveryQuery_ForwardingDisabled_Dropped(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("_http._tcp.local.", dns.TypePTR)

	data := packMsg(t, msg)
	_, _, action, reason := processPacket(data, Discovery, defaultFilterCfg(), false, testLogger())

	if action != Drop {
		t.Errorf("action = %v, want Drop for query on discovery side when forwarding.queries is false", action)
	}
	if reason != ReasonQueryForwardingDisabled {
		t.Errorf("reason = %q, want %q", reason, ReasonQueryForwardingDisabled)
	}
}

// ADR-0003: forwarding.queries only gates the Discovery → Service query
// rule. Responses on the service side are still forwarded when the
// toggle is off.
func TestProcessPacket_ServiceResponse_ForwardingDisabled_StillForwarded(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makeA("myhost.local.", "192.168.1.50"),
	}

	data := packMsg(t, msg)
	out, dst, action, _ := processPacket(data, Service, defaultFilterCfg(), false, testLogger())

	if action != Forward {
		t.Errorf("action = %v, want Forward for service response when forwarding.queries is false", action)
	}
	if dst != Discovery {
		t.Errorf("dst = %v, want Discovery", dst)
	}
	if len(out) == 0 {
		t.Error("out is empty, want forwarded packet data")
	}
}

// SPEC.md §4.2: Discovery side, QR=1 (Response) → DROP
func TestProcessPacket_DiscoveryResponse_Dropped(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makeA("myhost.local.", "192.168.1.50"),
	}

	data := packMsg(t, msg)
	_, _, action, _ := processPacket(data, Discovery, defaultFilterCfg(), true, testLogger())

	if action != Drop {
		t.Errorf("action = %v, want Drop for response on discovery side", action)
	}
}

// SPEC.md §4.2 + §5.2: Response on service side with only link-local
// addresses → all records filtered → DROP (empty packet after filtering).
func TestProcessPacket_ServiceResponse_AllLinkLocal_Dropped(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makePTR("_http._tcp.local.", "My Server._http._tcp.local."),
	}
	msg.Extra = []dns.RR{
		makeSRV("My Server._http._tcp.local.", "myhost.local.", 8080),
		makeTXT("My Server._http._tcp.local.", []string{"key=value"}),
		makeA("myhost.local.", "169.254.1.1"),   // IPv4 link-local
		makeAAAA("myhost.local.", "fe80::1234"), // IPv6 link-local
	}

	data := packMsg(t, msg)
	_, _, action, _ := processPacket(data, Service, defaultFilterCfg(), true, testLogger())

	if action != Drop {
		t.Errorf("action = %v, want Drop when all addresses are link-local", action)
	}
}

// SPEC.md §4.2 + §5.2: Response on service side with mixed addresses →
// link-local filtered, global survives → forward with filtered payload.
func TestProcessPacket_ServiceResponse_MixedAddresses_ForwardedFiltered(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makePTR("_http._tcp.local.", "My Server._http._tcp.local."),
	}
	msg.Extra = []dns.RR{
		makeSRV("My Server._http._tcp.local.", "myhost.local.", 8080),
		makeTXT("My Server._http._tcp.local.", []string{"key=value"}),
		makeA("myhost.local.", "192.168.1.50"),  // global — survives
		makeAAAA("myhost.local.", "fe80::1234"), // link-local — filtered
	}

	data := packMsg(t, msg)
	out, dst, action, _ := processPacket(data, Service, defaultFilterCfg(), true, testLogger())

	if action != Forward {
		t.Fatalf("action = %v, want Forward", action)
	}
	if dst != Discovery {
		t.Errorf("dst = %v, want Discovery", dst)
	}

	// Verify the forwarded packet has the AAAA filtered out
	filtered := new(dns.Msg)
	if err := filtered.Unpack(out); err != nil {
		t.Fatalf("unpack forwarded packet: %v", err)
	}
	for _, rr := range filtered.Extra {
		if rr.Header().Rrtype == dns.TypeAAAA {
			t.Error("AAAA record should have been filtered from forwarded packet")
		}
	}
}

// SPEC.md §9.1: Query with known-answer records on discovery side.
// Known-answer AAAA with link-local address is filtered before forwarding.
func TestProcessPacket_DiscoveryQuery_KnownAnswerFiltered(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("_http._tcp.local.", dns.TypePTR)
	msg.Answer = []dns.RR{
		makeAAAA("myhost.local.", "fe80::1234"), // link-local known-answer — filtered
		makeA("myhost.local.", "192.168.1.50"),  // global known-answer — survives
	}

	data := packMsg(t, msg)
	out, dst, action, _ := processPacket(data, Discovery, defaultFilterCfg(), true, testLogger())

	if action != Forward {
		t.Fatalf("action = %v, want Forward", action)
	}
	if dst != Service {
		t.Errorf("dst = %v, want Service", dst)
	}

	filtered := new(dns.Msg)
	if err := filtered.Unpack(out); err != nil {
		t.Fatalf("unpack forwarded packet: %v", err)
	}
	for _, rr := range filtered.Answer {
		if rr.Header().Rrtype == dns.TypeAAAA {
			t.Error("link-local AAAA should have been filtered from known-answers")
		}
	}
}

// SPEC.md §7.3: Malformed packets are dropped without crashing.
func TestProcessPacket_MalformedPacket_Dropped(t *testing.T) {
	data := []byte{0x00, 0x01, 0x02, 0x03, 0xFF, 0xFE, 0xFD, 0xFC}

	_, _, action, _ := processPacket(data, Service, defaultFilterCfg(), true, testLogger())

	if action != Drop {
		t.Errorf("action = %v, want Drop for malformed packet", action)
	}
}

// SPEC.md §7.3: Empty packet is dropped.
func TestProcessPacket_EmptyPacket_Dropped(t *testing.T) {
	_, _, action, _ := processPacket([]byte{}, Service, defaultFilterCfg(), true, testLogger())

	if action != Drop {
		t.Errorf("action = %v, want Drop for empty packet", action)
	}
}

// SPEC.md §9.3: Combined query/response (QR=1 with QDCOUNT>0) on service
// side is classified as Response and forwarded.
func TestProcessPacket_CombinedQueryResponse_ServiceForwarded(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Question = []dns.Question{
		{Name: "_http._tcp.local.", Qtype: dns.TypePTR, Qclass: dns.ClassINET},
	}
	msg.Answer = []dns.RR{
		makeA("myhost.local.", "192.168.1.50"),
	}

	data := packMsg(t, msg)
	_, dst, action, _ := processPacket(data, Service, defaultFilterCfg(), true, testLogger())

	if action != Forward {
		t.Errorf("action = %v, want Forward (QR=1 takes precedence)", action)
	}
	if dst != Discovery {
		t.Errorf("dst = %v, want Discovery", dst)
	}
}

// SPEC.md §9.3: Combined query/response (QR=1 with QDCOUNT>0) on discovery
// side is classified as Response and dropped.
func TestProcessPacket_CombinedQueryResponse_DiscoveryDropped(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Question = []dns.Question{
		{Name: "_http._tcp.local.", Qtype: dns.TypePTR, Qclass: dns.ClassINET},
	}
	msg.Answer = []dns.RR{
		makeA("myhost.local.", "192.168.1.50"),
	}

	data := packMsg(t, msg)
	_, _, action, _ := processPacket(data, Discovery, defaultFilterCfg(), true, testLogger())

	if action != Drop {
		t.Errorf("action = %v, want Drop (QR=1 on discovery)", action)
	}
}

// --- Tests for Forwarder.Run with mock connections ---

// Run should read from all 4 sockets and forward/drop per the rules.
func TestRun_ForwardsServiceResponseToDiscovery(t *testing.T) {
	svcV4 := newMockPacketConn()
	svcV6 := newMockPacketConn()
	discV4 := newMockPacketConn()
	discV6 := newMockPacketConn()

	f := newWithConns(defaultTestConfig(), svcV4, svcV6, discV4, discV6, testLogger())

	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makeA("myhost.local.", "192.168.1.50"),
	}
	data := packMsg(t, msg)

	svcV4.feed(data)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	go f.Run(ctx)
	time.Sleep(100 * time.Millisecond)

	if len(discV4.writtenBytes()) == 0 {
		t.Error("expected packet to be written to discovery IPv4 socket")
	}
}

// Run should drop queries received on the service side.
func TestRun_DropsServiceQuery(t *testing.T) {
	svcV4 := newMockPacketConn()
	svcV6 := newMockPacketConn()
	discV4 := newMockPacketConn()
	discV6 := newMockPacketConn()

	f := newWithConns(defaultTestConfig(), svcV4, svcV6, discV4, discV6, testLogger())

	msg := new(dns.Msg)
	msg.SetQuestion("_http._tcp.local.", dns.TypePTR)
	data := packMsg(t, msg)

	svcV4.feed(data)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	go f.Run(ctx)
	time.Sleep(100 * time.Millisecond)

	if len(discV4.writtenBytes()) > 0 || len(discV6.writtenBytes()) > 0 {
		t.Error("query on service side should be dropped, not forwarded")
	}
	if len(svcV4.writtenBytes()) > 0 || len(svcV6.writtenBytes()) > 0 {
		t.Error("query on service side should be dropped, not forwarded back")
	}
}

// Run should forward queries from discovery to service.
func TestRun_ForwardsDiscoveryQueryToService(t *testing.T) {
	svcV4 := newMockPacketConn()
	svcV6 := newMockPacketConn()
	discV4 := newMockPacketConn()
	discV6 := newMockPacketConn()

	f := newWithConns(defaultTestConfig(), svcV4, svcV6, discV4, discV6, testLogger())

	msg := new(dns.Msg)
	msg.SetQuestion("_http._tcp.local.", dns.TypePTR)
	data := packMsg(t, msg)

	discV4.feed(data)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	go f.Run(ctx)
	time.Sleep(100 * time.Millisecond)

	if len(svcV4.writtenBytes()) == 0 {
		t.Error("expected query to be written to service IPv4 socket")
	}
}

// Run should drop queries from discovery to service when
// forwarding.queries is disabled (strict one-way pipe, ADR-0003).
func TestRun_DropsDiscoveryQueryWhenForwardingDisabled(t *testing.T) {
	svcV4 := newMockPacketConn()
	svcV6 := newMockPacketConn()
	discV4 := newMockPacketConn()
	discV6 := newMockPacketConn()

	cfg := defaultTestConfig()
	cfg.Forwarding.Queries = false
	f := newWithConns(cfg, svcV4, svcV6, discV4, discV6, testLogger())

	msg := new(dns.Msg)
	msg.SetQuestion("_http._tcp.local.", dns.TypePTR)
	data := packMsg(t, msg)

	discV4.feed(data)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	go f.Run(ctx)
	time.Sleep(100 * time.Millisecond)

	if len(svcV4.writtenBytes()) > 0 || len(svcV6.writtenBytes()) > 0 {
		t.Error("query on discovery side should be dropped when forwarding.queries is false")
	}
}

// Run should still forward service responses to discovery when
// forwarding.queries is disabled — the toggle gates only the
// Discovery → Service query rule (ADR-0003).
func TestRun_ForwardsServiceResponseWhenForwardingDisabled(t *testing.T) {
	svcV4 := newMockPacketConn()
	svcV6 := newMockPacketConn()
	discV4 := newMockPacketConn()
	discV6 := newMockPacketConn()

	cfg := defaultTestConfig()
	cfg.Forwarding.Queries = false
	f := newWithConns(cfg, svcV4, svcV6, discV4, discV6, testLogger())

	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makeA("myhost.local.", "192.168.1.50"),
	}
	data := packMsg(t, msg)

	svcV4.feed(data)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	go f.Run(ctx)
	time.Sleep(100 * time.Millisecond)

	if len(discV4.writtenBytes()) == 0 {
		t.Error("expected service response to be forwarded to discovery even when forwarding.queries is false")
	}
}

// Run should drop responses received on the discovery side.
func TestRun_DropsDiscoveryResponse(t *testing.T) {
	svcV4 := newMockPacketConn()
	svcV6 := newMockPacketConn()
	discV4 := newMockPacketConn()
	discV6 := newMockPacketConn()

	f := newWithConns(defaultTestConfig(), svcV4, svcV6, discV4, discV6, testLogger())

	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makeA("myhost.local.", "192.168.1.50"),
	}
	data := packMsg(t, msg)

	discV4.feed(data)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	go f.Run(ctx)
	time.Sleep(100 * time.Millisecond)

	if len(svcV4.writtenBytes()) > 0 || len(svcV6.writtenBytes()) > 0 {
		t.Error("response on discovery side should be dropped, not forwarded")
	}
}

// Run should handle malformed packets without crashing.
func TestRun_MalformedPacket_DoesNotCrash(t *testing.T) {
	svcV4 := newMockPacketConn()
	svcV6 := newMockPacketConn()
	discV4 := newMockPacketConn()
	discV6 := newMockPacketConn()

	f := newWithConns(defaultTestConfig(), svcV4, svcV6, discV4, discV6, testLogger())

	svcV4.feed([]byte{0xDE, 0xAD, 0xBE, 0xEF})

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	go f.Run(ctx)
	time.Sleep(100 * time.Millisecond)

	if len(discV4.writtenBytes()) > 0 || len(discV6.writtenBytes()) > 0 {
		t.Error("malformed packet should be dropped, not forwarded")
	}
}

// Run should exit when context is cancelled. With the fix, Run closes
// sockets on ctx.Done(), which unblocks ReadFrom and allows wg.Wait() to return.
func TestRun_ContextCancellation(t *testing.T) {
	svcV4 := newMockPacketConn()
	svcV6 := newMockPacketConn()
	discV4 := newMockPacketConn()
	discV6 := newMockPacketConn()

	f := newWithConns(defaultTestConfig(), svcV4, svcV6, discV4, discV6, testLogger())

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		done <- f.Run(ctx)
	}()

	// Cancel after a brief moment.
	time.Sleep(50 * time.Millisecond)
	cancel()

	// Run should return within a reasonable time.
	// The fix ensures sockets are closed on ctx.Done(), unblocking ReadFrom.
	select {
	case err := <-done:
		if err != nil && err != context.Canceled {
			t.Logf("Run returned: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("Run did not exit after context cancellation")
	}
}

// SPEC.md §9.4: Legacy unicast queries from ephemeral source ports are ignored.
func TestRun_LegacyUnicastQuery_IgnoredBySourcePort(t *testing.T) {
	svcV4 := newMockPacketConn()
	svcV6 := newMockPacketConn()
	discV4 := newMockPacketConn()
	discV6 := newMockPacketConn()

	f := newWithConns(defaultTestConfig(), svcV4, svcV6, discV4, discV6, testLogger())

	// Build a query packet
	msg := new(dns.Msg)
	msg.SetQuestion("_http._tcp.local.", dns.TypePTR)
	data := packMsg(t, msg)

	// Feed it from an ephemeral source port (not 5353) on discovery side.
	// This simulates a legacy unicast query per RFC 6762 §6.7.
	discV4.feedWithPort(data, 12345)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	go f.Run(ctx)
	time.Sleep(100 * time.Millisecond)

	// Nothing should have been forwarded — legacy unicast is ignored.
	if len(svcV4.writtenBytes()) > 0 || len(svcV6.writtenBytes()) > 0 {
		t.Error("legacy unicast query (ephemeral source port) should be ignored per SPEC.md §9.4")
	}
}

// --- Tests for Forwarder.Close ---

// Close should close all 4 sockets.
func TestClose_ClosesAllSockets(t *testing.T) {
	svcV4 := newMockPacketConn()
	svcV6 := newMockPacketConn()
	discV4 := newMockPacketConn()
	discV6 := newMockPacketConn()

	f := newWithConns(defaultTestConfig(), svcV4, svcV6, discV4, discV6, testLogger())

	if err := f.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if !svcV4.isClosed() {
		t.Error("service IPv4 socket not closed")
	}
	if !svcV6.isClosed() {
		t.Error("service IPv6 socket not closed")
	}
	if !discV4.isClosed() {
		t.Error("discovery IPv4 socket not closed")
	}
	if !discV6.isClosed() {
		t.Error("discovery IPv6 socket not closed")
	}
}

// Close() is safe to call multiple times — only the first call closes sockets.
func TestClose_MultipleCallsSafe(t *testing.T) {
	svcV4 := newMockPacketConn()
	svcV6 := newMockPacketConn()
	discV4 := newMockPacketConn()
	discV6 := newMockPacketConn()

	f := newWithConns(defaultTestConfig(), svcV4, svcV6, discV4, discV6, testLogger())

	if err := f.Close(); err != nil {
		t.Fatalf("first Close() error = %v", err)
	}
	// Second and third calls should not panic or error.
	if err := f.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("third Close() error = %v", err)
	}

	if !svcV4.isClosed() || !svcV6.isClosed() || !discV4.isClosed() || !discV6.isClosed() {
		t.Error("not all sockets were closed")
	}
}

// Close() is safe to call concurrently from multiple goroutines.
func TestClose_ConcurrentCallsSafe(t *testing.T) {
	svcV4 := newMockPacketConn()
	svcV6 := newMockPacketConn()
	discV4 := newMockPacketConn()
	discV6 := newMockPacketConn()

	f := newWithConns(defaultTestConfig(), svcV4, svcV6, discV4, discV6, testLogger())

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = f.Close()
		}()
	}
	wg.Wait()

	if !svcV4.isClosed() || !svcV6.isClosed() || !discV4.isClosed() || !discV6.isClosed() {
		t.Error("not all sockets were closed after concurrent Close()")
	}
}

// Security: packets with more than maxRecordsPerPacket resource records are
// dropped to prevent CPU/memory amplification.
func TestProcessPacket_TooManyRecords_Dropped(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	// Add maxRecordsPerPacket + 1 A records — should be dropped.
	for i := 0; i <= maxRecordsPerPacket; i++ {
		msg.Answer = append(msg.Answer, makeA("host.local.", "192.168.1.1"))
	}
	data, err := msg.Pack()
	if err != nil {
		t.Fatalf("Pack() error = %v", err)
	}

	_, _, action, _ := processPacket(data, Service, defaultFilterCfg(), true, testLogger())
	if action != Drop {
		t.Errorf("action = %v, want Drop for packet with %d records (max %d)", action, maxRecordsPerPacket+1, maxRecordsPerPacket)
	}
}

// Security: packets with exactly maxRecordsPerPacket records are accepted.
func TestProcessPacket_MaxRecords_Accepted(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	for i := 0; i < maxRecordsPerPacket; i++ {
		msg.Answer = append(msg.Answer, makeA("host.local.", "192.168.1.1"))
	}
	data, err := msg.Pack()
	if err != nil {
		t.Fatalf("Pack() error = %v", err)
	}

	_, _, action, _ := processPacket(data, Service, defaultFilterCfg(), true, testLogger())
	if action != Forward {
		t.Errorf("action = %v, want Forward for packet with exactly %d records", action, maxRecordsPerPacket)
	}
}

// --- Verify classifier integration ---

func TestProcessPacket_UsesClassifier(t *testing.T) {
	queryMsg := new(dns.Msg)
	queryMsg.SetQuestion("_http._tcp.local.", dns.TypePTR)
	queryData := packMsg(t, queryMsg)

	respMsg := new(dns.Msg)
	respMsg.Response = true
	respMsg.Answer = []dns.RR{makeA("myhost.local.", "192.168.1.50")}
	respData := packMsg(t, respMsg)

	parsedQuery := new(dns.Msg)
	parsedQuery.Unpack(queryData)
	if classifier.Classify(parsedQuery) != classifier.Query {
		t.Fatal("test setup error: query not classified as Query")
	}

	parsedResp := new(dns.Msg)
	parsedResp.Unpack(respData)
	if classifier.Classify(parsedResp) != classifier.Response {
		t.Fatal("test setup error: response not classified as Response")
	}

	fc := defaultFilterCfg()
	logger := testLogger()

	// Query on service → drop
	_, _, action, _ := processPacket(queryData, Service, fc, true, logger)
	if action != Drop {
		t.Error("query on service should be dropped")
	}

	// Response on service → forward
	_, _, action, _ = processPacket(respData, Service, fc, true, logger)
	if action != Forward {
		t.Error("response on service should be forwarded")
	}

	// Query on discovery → forward
	_, _, action, _ = processPacket(queryData, Discovery, fc, true, logger)
	if action != Forward {
		t.Error("query on discovery should be forwarded")
	}

	// Response on discovery → drop
	_, _, action, _ = processPacket(respData, Discovery, fc, true, logger)
	if action != Drop {
		t.Error("response on discovery should be dropped")
	}
}

// Ensure processPacket correctly uses the filter package.
func TestProcessPacket_UsesFilter(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makeA("myhost.local.", "169.254.1.1"), // IPv4 link-local
	}
	data := packMsg(t, msg)

	// With filters enabled, this should be dropped (all addresses filtered)
	_, _, action, _ := processPacket(data, Service, defaultFilterCfg(), true, testLogger())
	if action != Drop {
		t.Error("packet with only link-local addresses should be dropped by filter")
	}

	// With filters disabled, this should be forwarded
	cfg := defaultTestConfig()
	cfg.Filtering.IPv4LinkLocal = false
	cfg.Filtering.IPv6LinkLocal = false
	fc := filterConfigFromConfig(cfg)
	_, _, action, _ = processPacket(data, Service, fc, true, testLogger())
	if action != Forward {
		t.Error("packet should be forwarded when filters are disabled")
	}
}

// Verify the filter.Config is correctly derived from config.Config.
func TestProcessPacket_FilterConfigMapping(t *testing.T) {
	cfg := &config.Config{
		ServiceInterface:   "eth0",
		DiscoveryInterface: "eth1",
		Filtering: config.FilteringConfig{
			IPv6LinkLocal: false,
			IPv4LinkLocal: true,
		},
	}
	fc := filterConfigFromConfig(cfg)
	logger := testLogger()

	// Response with IPv6 link-local only — should survive (IPv6 filter disabled)
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makeAAAA("myhost.local.", "fe80::1234"),
	}
	data := packMsg(t, msg)

	_, _, action, _ := processPacket(data, Service, fc, true, logger)
	if action != Forward {
		t.Error("IPv6 link-local should survive when IPv6LinkLocal filter is disabled")
	}

	// Response with IPv4 link-local only — should be dropped (IPv4 filter enabled)
	msg2 := new(dns.Msg)
	msg2.Response = true
	msg2.Answer = []dns.RR{
		makeA("myhost.local.", "169.254.1.1"),
	}
	data2 := packMsg(t, msg2)

	_, _, action, _ = processPacket(data2, Service, fc, true, logger)
	if action != Drop {
		t.Error("IPv4 link-local should be dropped when IPv4LinkLocal filter is enabled")
	}
}

// Ensure the filter.Config conversion helper works correctly.
func TestFilterConfigFromConfig(t *testing.T) {
	cfg := &config.Config{
		Filtering: config.FilteringConfig{
			IPv6LinkLocal: true,
			IPv4LinkLocal: false,
		},
	}

	fc := filterConfigFromConfig(cfg)
	if fc.IPv6LinkLocal != true {
		t.Error("IPv6LinkLocal not mapped correctly")
	}
	if fc.IPv4LinkLocal != false {
		t.Error("IPv4LinkLocal not mapped correctly")
	}

	// Verify it produces the same type as filter.Config
	var _ filter.Config = fc
}
