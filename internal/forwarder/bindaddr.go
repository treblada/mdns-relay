package forwarder

import "net"

// mDNS multicast group addresses and port (RFC 6762 §5).
const (
	mdnsPort      = 5353
	mdnsGroupIPv4 = "224.0.0.251"
	mdnsGroupIPv6 = "ff02::fb"
)

// mdnsBindIP returns the local address that newSocket binds to: the mDNS
// multicast group address, not the wildcard address.
//
// Binding the group address is what allows coexistence with other mDNS
// stacks (e.g. avahi-daemon) that hold the wildcard address on port 5353.
// Verified on Linux 6.x against avahi-daemon 0.8: a group-address bind
// with SO_REUSEADDR + SO_REUSEPORT succeeds alongside avahi's wildcard
// socket regardless of eUID, while a wildcard bind fails with EADDRINUSE
// unless the eUID matches the holder's — Linux only permits SO_REUSEPORT
// port sharing between sockets with the same effective UID, and avahi's
// socket is owned by the avahi user (so root and systemd DynamicUser
// both mismatch).
func mdnsBindIP(ipv6 bool) net.IP {
	if ipv6 {
		return net.ParseIP(mdnsGroupIPv6)
	}
	return net.ParseIP(mdnsGroupIPv4)
}
