package main

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

// findRecord returns the first record of the given type, or nil.
func findRecord(msg *dns.Msg, rrtype uint16) dns.RR {
	for _, rr := range msg.Answer {
		if rr.Header().Rrtype == rrtype {
			return rr
		}
	}
	return nil
}

func TestBuildMessage_IPv4(t *testing.T) {
	msg, err := buildMessage("leaktest42", "_http._tcp", 8080, false)
	if err != nil {
		t.Fatalf("buildMessage: %v", err)
	}

	if !msg.Response {
		t.Error("expected QR=1 (response)")
	}
	if !msg.Authoritative {
		t.Error("expected AA=1")
	}
	if msg.Id != 0 {
		t.Errorf("expected ID 0, got %d", msg.Id)
	}
	if len(msg.Answer) != 4 {
		t.Fatalf("expected 4 answer records (PTR, SRV, TXT, A), got %d", len(msg.Answer))
	}

	ptr, ok := findRecord(msg, dns.TypePTR).(*dns.PTR)
	if !ok {
		t.Fatal("missing PTR record")
	}
	if ptr.Hdr.Name != "_http._tcp.local." {
		t.Errorf("PTR name: got %q", ptr.Hdr.Name)
	}
	if ptr.Ptr != "leaktest42._http._tcp.local." {
		t.Errorf("PTR target: got %q", ptr.Ptr)
	}
	if ptr.Hdr.Class != dns.ClassINET {
		t.Errorf("PTR class: got %#x, want %#x (no cache-flush on shared records)", ptr.Hdr.Class, dns.ClassINET)
	}

	srv, ok := findRecord(msg, dns.TypeSRV).(*dns.SRV)
	if !ok {
		t.Fatal("missing SRV record")
	}
	if srv.Hdr.Name != "leaktest42._http._tcp.local." {
		t.Errorf("SRV name: got %q", srv.Hdr.Name)
	}
	if srv.Target != "leaktest42.local." || srv.Port != 8080 {
		t.Errorf("SRV target: got %q:%d", srv.Target, srv.Port)
	}
	if srv.Hdr.Class != cacheFlushClass {
		t.Errorf("SRV class: got %#x, want cache-flush %#x", srv.Hdr.Class, cacheFlushClass)
	}

	a, ok := findRecord(msg, dns.TypeA).(*dns.A)
	if !ok {
		t.Fatal("missing A record")
	}
	if a.Hdr.Name != "leaktest42.local." {
		t.Errorf("A name: got %q", a.Hdr.Name)
	}
	if !a.A.Equal(net.ParseIP(testAddrIPv4)) {
		t.Errorf("A address: got %s, want %s", a.A, testAddrIPv4)
	}

	if findRecord(msg, dns.TypeAAAA) != nil {
		t.Error("IPv4 mode must not contain an AAAA record")
	}
}

func TestBuildMessage_IPv6(t *testing.T) {
	msg, err := buildMessage("leaktest42", "_http._tcp", 8080, true)
	if err != nil {
		t.Fatalf("buildMessage: %v", err)
	}

	aaaa, ok := findRecord(msg, dns.TypeAAAA).(*dns.AAAA)
	if !ok {
		t.Fatal("missing AAAA record")
	}
	if aaaa.Hdr.Name != "leaktest42.local." {
		t.Errorf("AAAA name: got %q", aaaa.Hdr.Name)
	}
	if !aaaa.AAAA.Equal(net.ParseIP(testAddrIPv6)) {
		t.Errorf("AAAA address: got %s, want %s", aaaa.AAAA, testAddrIPv6)
	}

	if findRecord(msg, dns.TypeA) != nil {
		t.Error("IPv6 mode must not contain an A record")
	}
}

// TestBuildMessage_AddressesNotLinkLocal guards the property that makes the
// leak test meaningful: the advertised addresses must survive the relay's
// address filter (SPEC.md §5). A link-local address would be stripped, the
// packet dropped, and a broken forwarder would look like a correct one.
func TestBuildMessage_AddressesNotLinkLocal(t *testing.T) {
	v4LinkLocal := &net.IPNet{IP: net.ParseIP("169.254.0.0"), Mask: net.CIDRMask(16, 32)}
	v6LinkLocal := &net.IPNet{IP: net.ParseIP("fe80::"), Mask: net.CIDRMask(10, 128)}

	msg4, err := buildMessage("m", "_http._tcp", 80, false)
	if err != nil {
		t.Fatalf("buildMessage: %v", err)
	}
	a := findRecord(msg4, dns.TypeA).(*dns.A)
	if v4LinkLocal.Contains(a.A) {
		t.Errorf("A record %s is link-local and would be filtered", a.A)
	}

	msg6, err := buildMessage("m", "_http._tcp", 80, true)
	if err != nil {
		t.Fatalf("buildMessage: %v", err)
	}
	aaaa := findRecord(msg6, dns.TypeAAAA).(*dns.AAAA)
	if v6LinkLocal.Contains(aaaa.AAAA) {
		t.Errorf("AAAA record %s is link-local and would be filtered", aaaa.AAAA)
	}
}

// TestBuildMessage_RoundTrip verifies the message survives
// serialization/parsing — the relay parses what we send.
func TestBuildMessage_RoundTrip(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		msg, err := buildMessage("leaktest42", "_http._tcp", 8080, ipv6)
		if err != nil {
			t.Fatalf("buildMessage: %v", err)
		}
		payload, err := msg.Pack()
		if err != nil {
			t.Fatalf("Pack (ipv6=%v): %v", ipv6, err)
		}
		back := new(dns.Msg)
		if err := back.Unpack(payload); err != nil {
			t.Fatalf("Unpack (ipv6=%v): %v", ipv6, err)
		}
		if !back.Response || len(back.Answer) != 4 {
			t.Errorf("round trip (ipv6=%v): Response=%v, answers=%d",
				ipv6, back.Response, len(back.Answer))
		}
	}
}

func TestBuildMessage_InvalidPort(t *testing.T) {
	if _, err := buildMessage("m", "_http._tcp", 70000, false); err == nil {
		t.Error("expected error for port out of range")
	}
	if _, err := buildMessage("m", "_http._tcp", -1, false); err == nil {
		t.Error("expected error for negative port")
	}
}
