//go:build linux

package main

import (
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// mDNS port and multicast group addresses (RFC 6762 §5).
const (
	mdnsPort      = 5353
	mdnsGroupIPv4 = "224.0.0.251"
	mdnsGroupIPv6 = "ff02::fb"
)

// inject sends payload count times to the mDNS multicast group on iface,
// waiting interval between packets. The source port is 5353 — the relay
// ignores packets from any other source port (SPEC.md §9.4), so an
// ephemeral source port would turn every test into a false pass.
func inject(iface string, useIPv6 bool, payload []byte, count int, interval time.Duration) error {
	ifaceObj, err := net.InterfaceByName(iface)
	if err != nil {
		return fmt.Errorf("interface %q: %w", iface, err)
	}

	bindIP, err := interfaceBindIP(ifaceObj, useIPv6)
	if err != nil {
		return err
	}

	conn, err := newSendSocket(ifaceObj, bindIP, useIPv6)
	if err != nil {
		return err
	}
	defer conn.Close()

	dst := &net.UDPAddr{IP: net.ParseIP(mdnsGroupIPv4), Port: mdnsPort}
	if useIPv6 {
		// Zone selects the egress interface for the link-local multicast
		// destination (ff02::fb is link-scoped).
		dst = &net.UDPAddr{IP: net.ParseIP(mdnsGroupIPv6), Port: mdnsPort, Zone: iface}
	}

	for i := 0; i < count; i++ {
		if _, err := conn.WriteToUDP(payload, dst); err != nil {
			return fmt.Errorf("send packet %d/%d: %w", i+1, count, err)
		}
		fmt.Printf("sent packet %d/%d to %s%%%s port %d (source %s port %d)\n",
			i+1, count, dst.IP, iface, mdnsPort, bindIP, mdnsPort)
		if i < count-1 {
			time.Sleep(interval)
		}
	}
	return nil
}

// interfaceBindIP returns the local address the injector binds to: the
// interface's own unicast address, so injected packets look like they came
// from a real responder on that segment. IPv6 prefers a link-local address
// (fe80::/10), the mDNS norm; falls back to any IPv6 unicast address.
func interfaceBindIP(iface *net.Interface, useIPv6 bool) (net.IP, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("interface %q addresses: %w", iface.Name, err)
	}

	var fallback net.IP
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if useIPv6 {
			if ipNet.IP.To4() != nil || ipNet.IP.IsUnspecified() {
				continue
			}
			if ipNet.IP.IsLinkLocalUnicast() {
				return ipNet.IP, nil
			}
			if fallback == nil {
				fallback = ipNet.IP
			}
		} else if ip4 := ipNet.IP.To4(); ip4 != nil {
			return ip4, nil
		}
	}

	if fallback != nil {
		return fallback, nil
	}
	family := "IPv4"
	if useIPv6 {
		family = "IPv6"
	}
	return nil, fmt.Errorf("interface %q has no %s unicast address", iface.Name, family)
}

// newSendSocket creates a UDP socket for injecting mDNS packets, configured
// per SPEC.md §6.1 with one deliberate difference from the relay's sockets:
//
//   - SO_BINDTODEVICE set to the interface name (requires CAP_NET_RAW)
//   - SO_REUSEADDR + SO_REUSEPORT enabled
//   - Bound to the interface's unicast address on port 5353 — a
//     specific-address bind, which Linux admits alongside avahi's wildcard
//     socket regardless of eUID (same coexistence mechanism as SPEC.md §6.1;
//     a wildcard bind would fail with EADDRINUSE)
//   - IP_MULTICAST_TTL / IPV6_MULTICAST_HOPS set to 255 (RFC 6762)
//   - Multicast loopback ENABLED — the relay runs on the same host and must
//     receive the injected packet via loopback. The relay disables loopback
//     on its own sockets to avoid receiving its own forwarded packets; the
//     injector needs the opposite. Disabling it here would turn every test
//     into a false pass.
//
// The socket is send-only: it does not join the multicast group.
func newSendSocket(iface *net.Interface, bindIP net.IP, useIPv6 bool) (*net.UDPConn, error) {
	domain := unix.AF_INET
	if useIPv6 {
		domain = unix.AF_INET6
	}

	// Step 1: Create the raw socket so options can be set BEFORE bind().
	fd, err := unix.Socket(domain, unix.SOCK_DGRAM, 0)
	if err != nil {
		return nil, fmt.Errorf("socket: %w", err)
	}
	cleanup := func() { unix.Close(fd) }

	// Step 2: Socket options before bind (same rationale as SPEC.md §6.1).
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		cleanup()
		return nil, fmt.Errorf("SO_REUSEADDR: %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
		cleanup()
		return nil, fmt.Errorf("SO_REUSEPORT: %w", err)
	}
	if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface.Name); err != nil {
		cleanup()
		return nil, fmt.Errorf("SO_BINDTODEVICE %q: %w (run as root)", iface.Name, err)
	}

	// Step 3: Bind to the interface's unicast address, port 5353.
	// The source port MUST be 5353 (SPEC.md §9.4).
	var sa unix.Sockaddr
	if useIPv6 {
		var addr [16]byte
		copy(addr[:], bindIP.To16())
		sa = &unix.SockaddrInet6{Port: mdnsPort, Addr: addr, ZoneId: uint32(iface.Index)}
	} else {
		var addr [4]byte
		copy(addr[:], bindIP.To4())
		sa = &unix.SockaddrInet4{Port: mdnsPort, Addr: addr}
	}
	if err := unix.Bind(fd, sa); err != nil {
		cleanup()
		return nil, fmt.Errorf("bind %s:%d: %w (run as root; on EADDRINUSE check for conflicting mDNS stacks)", bindIP, mdnsPort, err)
	}

	// Step 4: Convert the raw fd to a *net.UDPConn for use with golang.org/x/net.
	file := os.NewFile(uintptr(fd), "mdns-inject-socket")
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

	// Step 5: Multicast options. Loopback stays enabled — see function doc.
	if useIPv6 {
		p := ipv6.NewPacketConn(udpConn)
		if err := p.SetMulticastHopLimit(255); err != nil {
			udpConn.Close()
			return nil, fmt.Errorf("SetMulticastHopLimit: %w", err)
		}
		if err := p.SetMulticastInterface(iface); err != nil {
			udpConn.Close()
			return nil, fmt.Errorf("SetMulticastInterface: %w", err)
		}
		if err := p.SetMulticastLoopback(true); err != nil {
			udpConn.Close()
			return nil, fmt.Errorf("SetMulticastLoopback: %w", err)
		}
	} else {
		p := ipv4.NewPacketConn(udpConn)
		if err := p.SetMulticastTTL(255); err != nil {
			udpConn.Close()
			return nil, fmt.Errorf("SetMulticastTTL: %w", err)
		}
		if err := p.SetMulticastInterface(iface); err != nil {
			udpConn.Close()
			return nil, fmt.Errorf("SetMulticastInterface: %w", err)
		}
		if err := p.SetMulticastLoopback(true); err != nil {
			udpConn.Close()
			return nil, fmt.Errorf("SetMulticastLoopback: %w", err)
		}
	}

	return udpConn, nil
}
