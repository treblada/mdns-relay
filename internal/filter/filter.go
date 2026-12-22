package filter

import (
	"net"

	"github.com/miekg/dns"
)

// Config holds the address filtering configuration.
type Config struct {
	// IPv6LinkLocal enables filtering of AAAA records with addresses in fe80::/10.
	IPv6LinkLocal bool
	// IPv4LinkLocal enables filtering of A records with addresses in 169.254.0.0/16.
	IPv4LinkLocal bool
}

var (
	// ipv4LinkLocalNet is 169.254.0.0/16 — IPv4 link-local (RFC 3927).
	ipv4LinkLocalNet = &net.IPNet{
		IP:   net.IPv4(169, 254, 0, 0),
		Mask: net.CIDRMask(16, 32),
	}
	// ipv6LinkLocalNet is fe80::/10 — IPv6 link-local (RFC 4291).
	ipv6LinkLocalNet = &net.IPNet{
		IP:   net.ParseIP("fe80::"),
		Mask: net.CIDRMask(10, 128),
	}
)

// rrEntry pairs a resource record with a flag indicating whether it is an
// address record (A or AAAA) and whether it has been marked for removal.
type rrEntry struct {
	rr            dns.RR
	isAddress        bool
	markedForRemoval bool
}

// Filter applies the 7-step address filtering algorithm from SPEC.md §5.2
// to a parsed DNS message. It returns the filtered message and a boolean
// indicating whether the message should be dropped (all sections empty and
// no questions remaining).
//
// The algorithm:
//  1. COLLECT: Build map of hostname → list of (RR, is_address_record)
//  2. FILTER ADDRESSES: Mark link-local A/AAAA records for removal
//  3. BUILD SURVIVING HOST SET: Collect hostnames with surviving A/AAAA
//  4. REMOVE DANGLING SRV: Remove SRV records targeting non-surviving hosts
//  5. REMOVE DANGLING PTR AND TXT: Remove PTR/TXT for orphaned instances
//  6. APPLY REMOVALS: Remove marked RRs from all sections
//  7. CHECK EMPTINESS: Return DROP if all sections empty and no questions
func Filter(msg *dns.Msg, cfg Config) (*dns.Msg, bool) {
	// Step 1: COLLECT — build map of hostname → list of rrEntry
	hostMap := make(map[string][]*rrEntry)
	allEntries := make([]*rrEntry, 0)

	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			entry := &rrEntry{rr: rr}
			switch r := rr.(type) {
			case *dns.A:
				entry.isAddress = true
				hostMap[r.Hdr.Name] = append(hostMap[r.Hdr.Name], entry)
			case *dns.AAAA:
				entry.isAddress = true
				hostMap[r.Hdr.Name] = append(hostMap[r.Hdr.Name], entry)
			case *dns.SRV:
				// SRV records are indexed by their target hostname
				hostMap[r.Target] = append(hostMap[r.Target], entry)
			default:
				// Non-address, non-SRV records are not indexed by hostname
			}
			allEntries = append(allEntries, entry)
		}
	}

	// Step 2: FILTER ADDRESSES — mark link-local A/AAAA records for removal
	for _, entries := range hostMap {
		for _, entry := range entries {
			if !entry.isAddress {
				continue
			}
			switch r := entry.rr.(type) {
			case *dns.A:
				if cfg.IPv4LinkLocal && ipv4LinkLocalNet.Contains(r.A) {
					entry.markedForRemoval = true
				}
			case *dns.AAAA:
				if cfg.IPv6LinkLocal && ipv6LinkLocalNet.Contains(r.AAAA) {
					entry.markedForRemoval = true
				}
			}
		}
	}

	// Step 3: BUILD SURVIVING HOST SET — hostnames with at least one
	// surviving (non-removed) A or AAAA record
	survivingHosts := make(map[string]bool)
	for hostname, entries := range hostMap {
		for _, entry := range entries {
			if entry.isAddress && !entry.markedForRemoval {
				survivingHosts[hostname] = true
				break
			}
		}
	}

	// Step 4: REMOVE DANGLING SRV — SRV records whose target is not in
	// the surviving host set. Record orphaned service instance names.
	orphanedInstances := make(map[string]bool)
	for _, entry := range allEntries {
		if srv, ok := entry.rr.(*dns.SRV); ok {
			if !survivingHosts[srv.Target] {
				entry.markedForRemoval = true
				orphanedInstances[srv.Hdr.Name] = true
			}
		}
	}

	// Step 5: REMOVE DANGLING PTR AND TXT — records referencing orphaned
	// service instances
	for _, entry := range allEntries {
		switch r := entry.rr.(type) {
		case *dns.PTR:
			if orphanedInstances[r.Ptr] {
				entry.markedForRemoval = true
			}
		case *dns.TXT:
			if orphanedInstances[r.Hdr.Name] {
				entry.markedForRemoval = true
			}
		}
	}

	// Step 6: APPLY REMOVALS — build filtered sections without marked RRs
	filtered := new(dns.Msg)
	*filtered = *msg // shallow copy to preserve header fields

	filtered.Answer = filterSection(msg.Answer, allEntries)
	filtered.Ns = filterSection(msg.Ns, allEntries)
	filtered.Extra = filterSection(msg.Extra, allEntries)

	// Step 7: CHECK EMPTINESS — drop if all sections empty and no questions
	if len(filtered.Answer) == 0 &&
		len(filtered.Ns) == 0 &&
		len(filtered.Extra) == 0 &&
		len(filtered.Question) == 0 {
		return nil, true
	}

	return filtered, false
}

// filterSection returns a new slice containing only the RRs from the given
// section that have not been marked for removal.
func filterSection(section []dns.RR, entries []*rrEntry) []dns.RR {
	// Build a set of marked RRs for O(1) lookup
	marked := make(map[dns.RR]bool)
	for _, entry := range entries {
		if entry.markedForRemoval {
			marked[entry.rr] = true
		}
	}

	result := make([]dns.RR, 0, len(section))
	for _, rr := range section {
		if !marked[rr] {
			result = append(result, rr)
		}
	}
	return result
}
