package forwarder

import (
	"net"
	"testing"
)

// The bind address must be the mDNS multicast group address, not the
// wildcard address: a wildcard bind requires SO_REUSEPORT sharing, which
// Linux restricts to identical effective UIDs, so it fails with EADDRINUSE
// alongside avahi-daemon (whose socket is owned by the avahi user).
// See mdnsBindIP and SPEC.md §6.1.
func TestMdnsBindIP_IPv4(t *testing.T) {
	ip := mdnsBindIP(false)
	if !ip.Equal(net.ParseIP(mdnsGroupIPv4)) {
		t.Errorf("mdnsBindIP(false) = %s, want %s", ip, mdnsGroupIPv4)
	}
	if ip.IsUnspecified() {
		t.Error("mdnsBindIP(false) must not be the wildcard address")
	}
}

func TestMdnsBindIP_IPv6(t *testing.T) {
	ip := mdnsBindIP(true)
	if !ip.Equal(net.ParseIP(mdnsGroupIPv6)) {
		t.Errorf("mdnsBindIP(true) = %s, want %s", ip, mdnsGroupIPv6)
	}
	if ip.IsUnspecified() {
		t.Error("mdnsBindIP(true) must not be the wildcard address")
	}
}
