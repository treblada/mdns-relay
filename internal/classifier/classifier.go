package classifier

import "github.com/miekg/dns"

// PacketType classifies an mDNS message as either a Query or a Response
// based solely on the QR bit in the DNS header (RFC 6762 §6).
type PacketType int

const (
	// Query indicates an mDNS query (QR=0). May contain questions and
	// known-answer records. Forwarded from discovery to service interface.
	Query PacketType = iota
	// Response indicates an mDNS response (QR=1). Contains answer, authority,
	// and additional records. Forwarded from service to discovery interface.
	Response
)

// Classify returns the PacketType of a DNS message based on the QR bit.
// The QR bit is the sole classifier — packet counts (QDCOUNT, ANCOUNT) are
// not consulted. A message with QR=0 is a Query regardless of whether it
// carries known-answer records. A message with QR=1 is a Response even if
// it also contains questions (combined query/response, SPEC.md §9.3).
func Classify(msg *dns.Msg) PacketType {
	if msg.Response {
		return Response
	}
	return Query
}
