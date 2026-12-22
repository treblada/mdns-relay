//go:build linux

package forwarder

import (
	"fmt"
	"log/slog"
	"net"
	"os"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// newSocket creates a UDP socket bound to the given interface, configured
// for mDNS per SPEC.md §6.1:
//
//   - SO_BINDTODEVICE set to the interface name
//   - SO_REUSEADDR + SO_REUSEPORT enabled
//   - IP_MULTICAST_TTL set to 255 (RFC 6762 requirement)
//   - IP_MULTICAST_LOOP disabled (don't receive own forwarded packets)
//   - Bound to the mDNS group address 224.0.0.251:5353 (IPv4) or
//     [ff02::fb]:5353 (IPv6) — NOT the wildcard address; see mdnsBindIP
//   - Joined to multicast group 224.0.0.251 (IPv4) or ff02::fb (IPv6)
//
// The socket is created via unix.Socket directly (not net.ListenPacket) so
// that the socket options can be set BEFORE bind().
//
// Coexistence with avahi-daemon on port 5353: avahi holds the wildcard
// address (0.0.0.0:5353 / [::]:5353) under its own eUID (the avahi user).
// Linux only permits SO_REUSEPORT port sharing between sockets with the
// same effective UID, so a wildcard bind here fails with EADDRINUSE for
// any other UID — root and systemd DynamicUser included. Binding the
// multicast group address with SO_REUSEADDR set sidesteps the UID check
// entirely (verified against avahi-daemon 0.8 on Linux 6.x).
func newSocket(iface string, ipv6 bool, logger *slog.Logger) (packetConn, error) {
	ifaceObj, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", iface, err)
	}

	var domain int
	if ipv6 {
		domain = unix.AF_INET6
	} else {
		domain = unix.AF_INET
	}
	groupIP := mdnsBindIP(ipv6)

	// Step 1: Create the raw socket.
	fd, err := unix.Socket(domain, unix.SOCK_DGRAM, 0)
	if err != nil {
		return nil, fmt.Errorf("socket: %w", err)
	}

	// Ensure the fd is closed on error paths below.
	cleanup := func() { unix.Close(fd) }

	// Step 2: Set socket options BEFORE bind.
	// SO_REUSEADDR — together with the group-address bind (step 3), this
	// permits coexistence with wildcard holders of port 5353 such as
	// avahi-daemon, regardless of the holder's eUID.
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		cleanup()
		return nil, fmt.Errorf("SO_REUSEADDR: %w", err)
	}

	// SO_REUSEPORT — allows same-UID mDNS stacks to share port 5353.
	// Not the primary coexistence mechanism (that is SO_REUSEADDR plus
	// the group-address bind); kept because it is harmless and helps
	// same-UID stacks.
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
		cleanup()
		return nil, fmt.Errorf("SO_REUSEPORT: %w", err)
	}

	// SO_BINDTODEVICE — bind socket to the specific interface.
	if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface); err != nil {
		cleanup()
		return nil, fmt.Errorf("SO_BINDTODEVICE %q: %w", iface, err)
	}

	// Step 3: Bind to the mDNS multicast group address on port 5353
	// (not the wildcard address) — see mdnsBindIP for the rationale.
	var sa unix.Sockaddr
	if ipv6 {
		var addr [16]byte
		copy(addr[:], groupIP.To16())
		sa = &unix.SockaddrInet6{Port: mdnsPort, Addr: addr}
	} else {
		var addr [4]byte
		copy(addr[:], groupIP.To4())
		sa = &unix.SockaddrInet4{Port: mdnsPort, Addr: addr}
	}
	if err := unix.Bind(fd, sa); err != nil {
		cleanup()
		return nil, fmt.Errorf("bind %s:%d: %w", groupIP, mdnsPort, err)
	}

	// Step 4: Convert the raw fd to a *net.UDPConn for use with golang.org/x/net.
	file := os.NewFile(uintptr(fd), "mdns-socket")
	conn, err := net.FilePacketConn(file)
	file.Close() // net.FilePacketConn dups the fd; close our copy.
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("FilePacketConn: %w", err)
	}

	udpConn, ok := conn.(*net.UDPConn)
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("expected *net.UDPConn, got %T", conn)
	}

	// Step 5: Configure multicast options.
	if ipv6 {
		if err := setupIPv6Socket(udpConn, ifaceObj, groupIP); err != nil {
			udpConn.Close()
			return nil, err
		}
	} else {
		if err := setupIPv4Socket(udpConn, ifaceObj, groupIP); err != nil {
			udpConn.Close()
			return nil, err
		}
	}

	logger.Debug("socket created",
		"interface", iface,
		"ipv6", ipv6,
		"bind", fmt.Sprintf("%s:%d", groupIP, mdnsPort),
		"group", groupIP.String(),
	)

	return &udpPacketConn{conn: udpConn}, nil
}

// setupIPv4Socket configures IPv4 multicast options per SPEC.md §6.1.
func setupIPv4Socket(conn *net.UDPConn, iface *net.Interface, groupIP net.IP) error {
	p := ipv4.NewPacketConn(conn)

	// IP_MULTICAST_TTL = 255 (RFC 6762 requirement for mDNS).
	if err := p.SetMulticastTTL(255); err != nil {
		return fmt.Errorf("SetMulticastTTL: %w", err)
	}

	// IP_MULTICAST_LOOP = 0 (disabled) — don't receive own forwarded packets.
	if err := p.SetMulticastLoopback(false); err != nil {
		return fmt.Errorf("SetMulticastLoopback: %w", err)
	}

	// Set the multicast interface for sending.
	if err := p.SetMulticastInterface(iface); err != nil {
		return fmt.Errorf("SetMulticastInterface: %w", err)
	}

	// Join the mDNS multicast group 224.0.0.251 on this interface.
	if err := p.JoinGroup(iface, &net.UDPAddr{IP: groupIP, Port: mdnsPort}); err != nil {
		return fmt.Errorf("JoinGroup %s: %w", groupIP, err)
	}

	return nil
}

// setupIPv6Socket configures IPv6 multicast options per SPEC.md §6.1.
func setupIPv6Socket(conn *net.UDPConn, iface *net.Interface, groupIP net.IP) error {
	p := ipv6.NewPacketConn(conn)

	// IPV6_MULTICAST_HOPS = 255 (RFC 6762 requirement for mDNS).
	if err := p.SetMulticastHopLimit(255); err != nil {
		return fmt.Errorf("SetMulticastHopLimit: %w", err)
	}

	// IPV6_MULTICAST_LOOP = 0 (disabled) — don't receive own forwarded packets.
	if err := p.SetMulticastLoopback(false); err != nil {
		return fmt.Errorf("SetMulticastLoopback: %w", err)
	}

	// Set the multicast interface for sending.
	if err := p.SetMulticastInterface(iface); err != nil {
		return fmt.Errorf("SetMulticastInterface: %w", err)
	}

	// Join the mDNS multicast group ff02::fb on this interface.
	if err := p.JoinGroup(iface, &net.UDPAddr{IP: groupIP, Port: mdnsPort}); err != nil {
		return fmt.Errorf("JoinGroup %s: %w", groupIP, err)
	}

	return nil
}

// udpPacketConn wraps *net.UDPConn to satisfy the packetConn interface.
type udpPacketConn struct {
	conn *net.UDPConn
}

func (u *udpPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return u.conn.ReadFromUDP(p)
}

func (u *udpPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("expected *net.UDPAddr, got %T", addr)
	}
	return u.conn.WriteToUDP(p, udpAddr)
}

func (u *udpPacketConn) Close() error {
	return u.conn.Close()
}
