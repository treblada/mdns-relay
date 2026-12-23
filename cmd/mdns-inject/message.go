package main

import (
	"fmt"
	"net"

	"github.com/miekg/dns"
)

// Documentation addresses (RFC 5737 / RFC 3849) advertised in the injected
// records. They are deliberately NOT link-local: the relay's address filter
// strips 169.254.0.0/16 and fe80::/10 (SPEC.md §5), and a packet whose
// records are all filtered out is dropped even when forwarding is broken —
// which would turn the leak test into a false pass.
const (
	testAddrIPv4 = "192.0.2.1"   // TEST-NET-1 (RFC 5737)
	testAddrIPv6 = "2001:db8::1" // documentation prefix (RFC 3849)

	recordTTL = 120
)

// cacheFlushClass is class IN with the cache-flush bit set (RFC 6762 §10.2).
// Unique records (SRV, TXT, A, AAAA) carry it; shared records (PTR) must not.
const cacheFlushClass = 0x8001

// buildMessage constructs the mDNS response injected by this tool:
//
//	PTR  <service>.local.          -> <marker>.<service>.local.
//	SRV  <marker>.<service>.local. -> <marker>.local.:<port>
//	TXT  <marker>.<service>.local. -> "mdns-inject"
//	A    <marker>.local.           -> 192.0.2.1   (IPv4 mode)
//	AAAA <marker>.local.           -> 2001:db8::1 (IPv6 mode)
//
// The marker appears in every record name, so a capture grep for the marker
// unambiguously identifies packets that originated from this tool. The
// address record matches the transport family: an IPv6 injection advertises
// only AAAA, an IPv4 injection only A.
func buildMessage(marker, service string, port int, ipv6 bool) (*dns.Msg, error) {
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("port %d out of range (0-65535)", port)
	}

	serviceName := dns.Fqdn(service + ".local")
	instance := dns.Fqdn(marker + "." + service + ".local")
	host := dns.Fqdn(marker + ".local")

	msg := new(dns.Msg)
	msg.Id = 0 // mDNS multicast messages use ID 0 (RFC 6762 §6.1)
	msg.Response = true
	msg.Authoritative = true

	// PTR — shared record: cache-flush bit must NOT be set (RFC 6762 §10.2).
	msg.Answer = append(msg.Answer, &dns.PTR{
		Hdr: dns.RR_Header{Name: serviceName, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: recordTTL},
		Ptr: instance,
	})

	// SRV — unique record: cache-flush bit set.
	msg.Answer = append(msg.Answer, &dns.SRV{
		Hdr:      dns.RR_Header{Name: instance, Rrtype: dns.TypeSRV, Class: cacheFlushClass, Ttl: recordTTL},
		Priority: 0,
		Weight:   0,
		Port:     uint16(port),
		Target:   host,
	})

	// TXT — unique record: cache-flush bit set.
	msg.Answer = append(msg.Answer, &dns.TXT{
		Hdr: dns.RR_Header{Name: instance, Rrtype: dns.TypeTXT, Class: cacheFlushClass, Ttl: recordTTL},
		Txt: []string{"mdns-inject"},
	})

	// Address record — unique record: cache-flush bit set. Family-matched
	// to the transport so each injection tests exactly one code path.
	if ipv6 {
		msg.Answer = append(msg.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: host, Rrtype: dns.TypeAAAA, Class: cacheFlushClass, Ttl: recordTTL},
			AAAA: net.ParseIP(testAddrIPv6),
		})
	} else {
		msg.Answer = append(msg.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: host, Rrtype: dns.TypeA, Class: cacheFlushClass, Ttl: recordTTL},
			A:   net.ParseIP(testAddrIPv4).To4(),
		})
	}

	return msg, nil
}
