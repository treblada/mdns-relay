//go:build linux

package forwarder

import (
	"fmt"
	"log/slog"
	"net"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// newSocket creates a UDP socket bound to the given interface, configured
// for mDNS per SPEC.md §6.1:
//
//   - SO_BINDTODEVICE set to the interface name
//   - SO_REUSEPORT enabled (coexist with avahi/systemd-resolved)
//   - IP_MULTICAST_TTL set to 255 (RFC 6762 requirement)
//   - IP_MULTICAST_LOOP disabled (don't receive own forwarded packets)
//   - Bound to 0.0.0.0:5353 (IPv4) or [::]:5353 (IPv6)
//   - Joined to multicast group 224.0.0.251 (IPv4) or ff02::fb (IPv6)
//
// When ipv6 is true, an IPv6 socket is created; otherwise IPv4.
func newSocket(iface string, ipv6 bool, logger *slog.Logger) (packetConn, error) {
	var network, bindAddr, groupAddr string
	if ipv6 {
		network = "udp6"
		bindAddr = "[::]:5353"
		groupAddr = "ff02::fb"
	} else {
		network = "udp4"
		bindAddr = "0.0.0.0:5353"
		groupAddr = "224.0.0.251"
	}

	// Resolve the interface by name to get its index.
	ifaceObj, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", iface, err)
	}

	// Create the UDP socket.
	conn, err := net.ListenPacket(network, bindAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s on %s: %w", network, bindAddr, err)
	}

	udpConn, ok := conn.(*net.UDPConn)
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("expected *net.UDPConn, got %T", conn)
	}

	// Get the raw file descriptor for setting socket options.
	rawConn, err := udpConn.SyscallConn()
	if err != nil {
		udpConn.Close()
		return nil, fmt.Errorf("syscall conn: %w", err)
	}

	var sockErr error
	err = rawConn.Control(func(fd uintptr) {
		// SO_BINDTODEVICE — bind socket to the specific interface.
		// This ensures packets are only sent/received on this interface.
		if err := unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface); err != nil {
			sockErr = fmt.Errorf("SO_BINDTODEVICE %q: %w", iface, err)
			return
		}

		// SO_REUSEPORT — allow coexistence with avahi/systemd-resolved
		// on the same port 5353.
		if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
			sockErr = fmt.Errorf("SO_REUSEPORT: %w", err)
			return
		}
	})
	if err != nil {
		udpConn.Close()
		return nil, fmt.Errorf("socket control: %w", err)
	}
	if sockErr != nil {
		udpConn.Close()
		return nil, sockErr
	}

	if ipv6 {
		// IPv6-specific socket options.
		if err := setupIPv6Socket(udpConn, ifaceObj, groupAddr); err != nil {
			udpConn.Close()
			return nil, err
		}
	} else {
		// IPv4-specific socket options.
		if err := setupIPv4Socket(udpConn, ifaceObj, groupAddr); err != nil {
			udpConn.Close()
			return nil, err
		}
	}

	logger.Debug("socket created",
		"interface", iface,
		"network", network,
		"bind", bindAddr,
		"group", groupAddr,
	)

	return &udpPacketConn{conn: udpConn}, nil
}

// setupIPv4Socket configures IPv4 multicast options per SPEC.md §6.1.
func setupIPv4Socket(conn *net.UDPConn, iface *net.Interface, groupAddr string) error {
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
	groupIP := net.ParseIP(groupAddr)
	if err := p.JoinGroup(iface, &net.UDPAddr{IP: groupIP, Port: 5353}); err != nil {
		return fmt.Errorf("JoinGroup %s: %w", groupAddr, err)
	}

	return nil
}

// setupIPv6Socket configures IPv6 multicast options per SPEC.md §6.1.
func setupIPv6Socket(conn *net.UDPConn, iface *net.Interface, groupAddr string) error {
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
	groupIP := net.ParseIP(groupAddr)
	if err := p.JoinGroup(iface, &net.UDPAddr{IP: groupIP, Port: 5353}); err != nil {
		return fmt.Errorf("JoinGroup %s: %w", groupAddr, err)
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
