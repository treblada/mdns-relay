package classifier

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

// testARecord returns an A record for example.local. pointing to 192.168.1.1.
// Used across tests to reduce duplication of record construction boilerplate.
func testARecord() dns.RR {
	return &dns.A{
		Hdr: dns.RR_Header{Name: "example.local.", Rrtype: dns.TypeA},
		A:   net.ParseIP("192.168.1.1"),
	}
}

func TestClassify_Query(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("example.local.", dns.TypeA)
	// msg.Response is false by default (QR=0)

	got := Classify(msg)
	if got != Query {
		t.Errorf("Classify() = %v, want %v (Query)", got, Query)
	}
}

func TestClassify_Response(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetReply(&dns.Msg{})
	msg.Answer = []dns.RR{testARecord()}

	got := Classify(msg)
	if got != Response {
		t.Errorf("Classify() = %v, want %v (Response)", got, Response)
	}
}

func TestClassify_QueryWithKnownAnswers(t *testing.T) {
	// QR=0 but ANCOUNT>0 — known-answer suppression.
	// Still classified as Query because QR bit is the sole classifier.
	msg := new(dns.Msg)
	msg.SetQuestion("example.local.", dns.TypeA)
	msg.Answer = []dns.RR{testARecord()}
	// msg.Response is false (QR=0)

	got := Classify(msg)
	if got != Query {
		t.Errorf("Classify() = %v, want %v (Query) — known-answer records do not change classification", got, Query)
	}
}

func TestClassify_CombinedQueryResponse(t *testing.T) {
	// QR=1 with QDCOUNT>0 — combined query/response packet.
	// Classified as Response because QR bit is the sole classifier.
	msg := new(dns.Msg)
	msg.SetReply(&dns.Msg{})
	msg.Question = []dns.Question{
		{Name: "example.local.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
	}
	msg.Answer = []dns.RR{testARecord()}

	got := Classify(msg)
	if got != Response {
		t.Errorf("Classify() = %v, want %v (Response) — QR=1 takes precedence over QDCOUNT>0", got, Response)
	}
}

func TestClassify_EmptyMessage(t *testing.T) {
	// Edge case: completely empty message. QR bit still determines classification.
	msg := new(dns.Msg)
	// msg.Response is false (QR=0)

	got := Classify(msg)
	if got != Query {
		t.Errorf("Classify() = %v, want %v (Query) for empty message with QR=0", got, Query)
	}
}

func TestClassify_EmptyResponse(t *testing.T) {
	// Edge case: empty message with QR=1.
	msg := new(dns.Msg)
	msg.Response = true

	got := Classify(msg)
	if got != Response {
		t.Errorf("Classify() = %v, want %v (Response) for empty message with QR=1", got, Response)
	}
}
