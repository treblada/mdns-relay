package filter

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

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
		Hdr:    dns.RR_Header{Name: name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 120},
		Ptr:    target,
	}
}

func makeTXT(name string, txt []string) *dns.TXT {
	return &dns.TXT{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 120},
		Txt: txt,
	}
}

func makeNSEC(name, nextDomain string) *dns.NSEC {
	return &dns.NSEC{
		Hdr:        dns.RR_Header{Name: name, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 120},
		NextDomain: nextDomain,
	}
}

// defaultConfig returns a Config with both link-local filters enabled.
func defaultConfig() Config {
	return Config{IPv6LinkLocal: true, IPv4LinkLocal: true}
}

// noFilterConfig returns a Config with both filters disabled.
func noFilterConfig() Config {
	return Config{IPv6LinkLocal: false, IPv4LinkLocal: false}
}

// --- Tests ---

// SPEC.md §10.2: Typical service advertisement (PTR + SRV + TXT + A + AAAA)
// with global addresses — nothing should be filtered.
func TestFilter_TypicalAdvertisement_NoFiltering(t *testing.T) {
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

	filtered, drop := Filter(msg, defaultConfig())

	if drop {
		t.Fatal("Filter() drop = true, want false for typical advertisement with global addresses")
	}
	if len(filtered.Answer) != 1 {
		t.Errorf("Answer count = %d, want 1", len(filtered.Answer))
	}
	if len(filtered.Extra) != 4 {
		t.Errorf("Extra count = %d, want 4", len(filtered.Extra))
	}
}

// SPEC.md §10.2: Advertisement with only link-local addresses.
// All addresses filtered → SRV dangles → PTR/TXT orphaned → all sections empty → DROP.
func TestFilter_OnlyLinkLocalAddresses_Drop(t *testing.T) {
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

	_, drop := Filter(msg, defaultConfig())

	if !drop {
		t.Error("Filter() drop = false, want true when all addresses are link-local and all records dangle")
	}
}

// SPEC.md §10.2: Advertisement with mixed addresses (some filtered, some kept).
// The link-local AAAA is removed, but the global A survives → SRV/PTR/TXT stay.
func TestFilter_MixedAddresses_PartialFiltering(t *testing.T) {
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

	filtered, drop := Filter(msg, defaultConfig())

	if drop {
		t.Fatal("Filter() drop = true, want false when a global A record survives")
	}

	// PTR should survive (SRV target still has a surviving A record)
	if len(filtered.Answer) != 1 {
		t.Errorf("Answer count = %d, want 1 (PTR survives)", len(filtered.Answer))
	}

	// SRV, TXT, and A survive; AAAA is filtered
	extra := filtered.Extra
	if len(extra) != 3 {
		t.Fatalf("Extra count = %d, want 3 (SRV + TXT + A, AAAA filtered)", len(extra))
	}

	// Verify the AAAA was the one removed
	for _, rr := range extra {
		if rr.Header().Rrtype == dns.TypeAAAA {
			t.Error("AAAA record should have been filtered (link-local)")
		}
	}
}

// SPEC.md §10.2 / §9.1: Query with known-answer records (QR=0, Answer section).
// Filtering applies uniformly to all sections including Answer in queries.
func TestFilter_QueryWithKnownAnswers(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("_http._tcp.local.", dns.TypePTR)
	// msg.Response = false (QR=0) — this is a query
	msg.Answer = []dns.RR{
		makeAAAA("myhost.local.", "fe80::1234"), // link-local known-answer — should be filtered
		makeA("myhost.local.", "192.168.1.50"),  // global known-answer — survives
	}

	filtered, drop := Filter(msg, defaultConfig())

	if drop {
		t.Fatal("Filter() drop = true, want false — question section is non-empty")
	}

	// The link-local AAAA in the Answer section should be filtered
	if len(filtered.Answer) != 1 {
		t.Fatalf("Answer count = %d, want 1 (link-local AAAA filtered from known-answers)", len(filtered.Answer))
	}
	if filtered.Answer[0].Header().Rrtype != dns.TypeA {
		t.Errorf("Surviving Answer record type = %d, want A (%d)", filtered.Answer[0].Header().Rrtype, dns.TypeA)
	}
}

// SPEC.md §10.2 / §9.2: Goodbye packet (TTL=0 on all records).
// TTL=0 is preserved — filtering does not touch TTL values.
func TestFilter_GoodbyePacket(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true

	ptr := makePTR("_http._tcp.local.", "My Server._http._tcp.local.")
	ptr.Hdr.Ttl = 0
	srv := makeSRV("My Server._http._tcp.local.", "myhost.local.", 8080)
	srv.Hdr.Ttl = 0
	a := makeA("myhost.local.", "192.168.1.50")
	a.Hdr.Ttl = 0

	msg.Answer = []dns.RR{ptr}
	msg.Extra = []dns.RR{srv, a}

	filtered, drop := Filter(msg, defaultConfig())

	if drop {
		t.Fatal("Filter() drop = true, want false for goodbye packet with global address")
	}

	// Verify TTL=0 is preserved
	for _, rr := range filtered.Answer {
		if rr.Header().Ttl != 0 {
			t.Errorf("Answer TTL = %d, want 0 (goodbye packet TTL preserved)", rr.Header().Ttl)
		}
	}
	for _, rr := range filtered.Extra {
		if rr.Header().Ttl != 0 {
			t.Errorf("Extra TTL = %d, want 0 (goodbye packet TTL preserved)", rr.Header().Ttl)
		}
	}
}

// SPEC.md §10.2: Packet with only A/AAAA records (no SRV/PTR).
// Address filtering applies, but no dangling reference removal needed.
func TestFilter_OnlyAddressRecords(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makeA("host1.local.", "192.168.1.10"),  // global — survives
		makeA("host2.local.", "169.254.1.1"),   // link-local — filtered
		makeAAAA("host3.local.", "fe80::1"),    // link-local — filtered
		makeAAAA("host4.local.", "2001:db8::1"), // global — survives
	}

	filtered, drop := Filter(msg, defaultConfig())

	if drop {
		t.Fatal("Filter() drop = true, want false — two global addresses survive")
	}
	if len(filtered.Answer) != 2 {
		t.Fatalf("Answer count = %d, want 2 (two link-local filtered)", len(filtered.Answer))
	}
}

// SPEC.md §10.2 / §9.6: NSEC records passed through unchanged.
func TestFilter_NSECPassthrough(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makeNSEC("myhost.local.", "next.local."),
		makeA("myhost.local.", "192.168.1.50"),
	}

	filtered, drop := Filter(msg, defaultConfig())

	if drop {
		t.Fatal("Filter() drop = true, want false")
	}
	if len(filtered.Answer) != 2 {
		t.Fatalf("Answer count = %d, want 2 (NSEC passed through)", len(filtered.Answer))
	}

	// Verify NSEC is still present
	found := false
	for _, rr := range filtered.Answer {
		if rr.Header().Rrtype == dns.TypeNSEC {
			found = true
			break
		}
	}
	if !found {
		t.Error("NSEC record should pass through unchanged")
	}
}

// SPEC.md §10.2: Malformed/empty packet handling.
func TestFilter_EmptyMessage_Drop(t *testing.T) {
	msg := new(dns.Msg)
	// Completely empty: no questions, no answers, no authority, no additional

	_, drop := Filter(msg, defaultConfig())

	if !drop {
		t.Error("Filter() drop = false, want true for completely empty message")
	}
}

// Empty message with only a question — should NOT be dropped (question survives).
func TestFilter_OnlyQuestion_NotDropped(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("_http._tcp.local.", dns.TypePTR)

	_, drop := Filter(msg, defaultConfig())

	if drop {
		t.Error("Filter() drop = true, want false — question section is non-empty")
	}
}

// Test that IPv4 link-local filter can be disabled via config.
func TestFilter_IPv4LinkLocal_Disabled(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makeA("myhost.local.", "169.254.1.1"), // link-local but filter disabled
	}

	cfg := Config{IPv6LinkLocal: true, IPv4LinkLocal: false}
	filtered, drop := Filter(msg, cfg)

	if drop {
		t.Fatal("Filter() drop = true, want false when IPv4 link-local filter is disabled")
	}
	if len(filtered.Answer) != 1 {
		t.Errorf("Answer count = %d, want 1 (IPv4 link-local filter disabled)", len(filtered.Answer))
	}
}

// Test that IPv6 link-local filter can be disabled via config.
func TestFilter_IPv6LinkLocal_Disabled(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makeAAAA("myhost.local.", "fe80::1234"), // link-local but filter disabled
	}

	cfg := Config{IPv6LinkLocal: false, IPv4LinkLocal: true}
	filtered, drop := Filter(msg, cfg)

	if drop {
		t.Fatal("Filter() drop = true, want false when IPv6 link-local filter is disabled")
	}
	if len(filtered.Answer) != 1 {
		t.Errorf("Answer count = %d, want 1 (IPv6 link-local filter disabled)", len(filtered.Answer))
	}
}

// Test the full dependency chain: when ALL addresses for a host are filtered,
// the SRV targeting that host is removed, and the PTR/TXT for that service
// instance are orphaned and removed. SPEC.md §5.4.
func TestFilter_DependencyChain_FullRemoval(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makePTR("_http._tcp.local.", "My Server._http._tcp.local."),
	}
	msg.Ns = []dns.RR{
		makeTXT("My Server._http._tcp.local.", []string{"key=value"}),
	}
	msg.Extra = []dns.RR{
		makeSRV("My Server._http._tcp.local.", "myhost.local.", 8080),
		makeA("myhost.local.", "169.254.1.1"),   // IPv4 link-local — filtered
		makeAAAA("myhost.local.", "fe80::1234"), // IPv6 link-local — filtered
	}

	_, drop := Filter(msg, defaultConfig())

	if !drop {
		t.Error("Filter() drop = false, want true — all records dangle after address filtering")
	}
}

// Test that a host with multiple A records where only some are link-local
// still survives (surviving host set logic).
func TestFilter_MultipleARecords_PartialSurvival(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makePTR("_http._tcp.local.", "My Server._http._tcp.local."),
	}
	msg.Extra = []dns.RR{
		makeSRV("My Server._http._tcp.local.", "myhost.local.", 8080),
		makeA("myhost.local.", "169.254.1.1"),  // link-local — filtered
		makeA("myhost.local.", "192.168.1.50"), // global — survives
	}

	filtered, drop := Filter(msg, defaultConfig())

	if drop {
		t.Fatal("Filter() drop = true, want false — one global A survives")
	}

	// PTR and SRV should survive because myhost.local. has a surviving A record
	if len(filtered.Answer) != 1 {
		t.Errorf("Answer count = %d, want 1 (PTR survives)", len(filtered.Answer))
	}
	// SRV + one A survive; one A filtered
	if len(filtered.Extra) != 2 {
		t.Errorf("Extra count = %d, want 2 (SRV + surviving A)", len(filtered.Extra))
	}
}

// Test that records in the Authority section are also filtered.
func TestFilter_AuthoritySection(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Ns = []dns.RR{
		makeA("myhost.local.", "169.254.1.1"),   // link-local — filtered
		makeAAAA("myhost.local.", "2001:db8::1"), // global — survives
	}

	filtered, drop := Filter(msg, defaultConfig())

	if drop {
		t.Fatal("Filter() drop = true, want false — global AAAA survives")
	}
	if len(filtered.Ns) != 1 {
		t.Errorf("Authority count = %d, want 1 (link-local A filtered)", len(filtered.Ns))
	}
}

// Test that when both filters are disabled, nothing is removed.
func TestFilter_NoFiltersDisabled_NothingRemoved(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makePTR("_http._tcp.local.", "My Server._http._tcp.local."),
		makeA("myhost.local.", "169.254.1.1"),
		makeAAAA("myhost.local.", "fe80::1234"),
	}

	filtered, drop := Filter(msg, noFilterConfig())

	if drop {
		t.Fatal("Filter() drop = true, want false")
	}
	if len(filtered.Answer) != 3 {
		t.Errorf("Answer count = %d, want 3 (no filtering when both disabled)", len(filtered.Answer))
	}
}

// Test edge case: SRV record whose target has no address records at all.
// The SRV should be removed as dangling.
func TestFilter_SRVWithNoAddressRecords(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makePTR("_http._tcp.local.", "My Server._http._tcp.local."),
	}
	msg.Extra = []dns.RR{
		makeSRV("My Server._http._tcp.local.", "nonexistent.local.", 8080),
		// No A/AAAA records for nonexistent.local. at all
		makeA("otherhost.local.", "192.168.1.1"), // unrelated host
	}

	filtered, drop := Filter(msg, defaultConfig())

	if drop {
		t.Fatal("Filter() drop = true, want false — otherhost A record survives")
	}

	// PTR should be removed (its SRV target was orphaned)
	if len(filtered.Answer) != 0 {
		t.Errorf("Answer count = %d, want 0 (PTR orphaned and removed)", len(filtered.Answer))
	}

	// SRV should be removed (target has no surviving addresses)
	// Only the unrelated A record survives
	if len(filtered.Extra) != 1 {
		t.Errorf("Extra count = %d, want 1 (only unrelated A survives)", len(filtered.Extra))
	}
}

// Test that hostname matching is case-insensitive per RFC 1035 §2.3.3.
// An A record for "MyHost.local." should match an SRV target of "myhost.local.".
func TestFilter_CaseInsensitiveHostnames(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		makePTR("_http._tcp.local.", "My Server._http._tcp.local."),
	}
	msg.Extra = []dns.RR{
		// SRV target is lowercase
		makeSRV("My Server._http._tcp.local.", "myhost.local.", 8080),
		// A record owner name has mixed case — should still match
		makeA("MyHost.LOCAL.", "192.168.1.50"),
	}

	filtered, drop := Filter(msg, defaultConfig())

	if drop {
		t.Fatal("Filter() drop = true, want false — case-insensitive match should keep SRV")
	}

	// PTR should survive (SRV target matches A record owner case-insensitively)
	if len(filtered.Answer) != 1 {
		t.Errorf("Answer count = %d, want 1 (PTR survives via case-insensitive match)", len(filtered.Answer))
	}

	// SRV and A should both survive
	if len(filtered.Extra) != 2 {
		t.Errorf("Extra count = %d, want 2 (SRV + A survive via case-insensitive match)", len(filtered.Extra))
	}
}

// Test that PTR target matching is also case-insensitive.
func TestFilter_CaseInsensitivePTR(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		// PTR target has different case than SRV owner name
		makePTR("_http._tcp.local.", "my server._http._tcp.local."),
	}
	msg.Extra = []dns.RR{
		makeSRV("My Server._http._tcp.local.", "myhost.local.", 8080),
		makeA("myhost.local.", "169.254.1.1"), // link-local — filtered, orphaning the SRV
	}

	_, drop := Filter(msg, defaultConfig())

	// All records should be removed: A is filtered, SRV dangles, PTR is orphaned.
	// Case-insensitive matching ensures the PTR is correctly identified as orphaned.
	if !drop {
		t.Error("Filter() drop = false, want true — case-insensitive orphan detection should remove all records")
	}
}

// Test that nil message is handled gracefully (defensive programming).
// SPEC.md §7.3: malformed packets are dropped silently.
func TestFilter_NilMessage(t *testing.T) {
	_, drop := Filter(nil, defaultConfig())
	if !drop {
		t.Error("Filter(nil) drop = false, want true — nil message should be dropped")
	}
}
