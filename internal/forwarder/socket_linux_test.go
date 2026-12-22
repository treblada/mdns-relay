//go:build linux

package forwarder

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// multicastTestInterface returns the first up, non-loopback,
// multicast-capable interface, or skips the test if none exists.
func multicastTestInterface(t *testing.T) *net.Interface {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("cannot list interfaces: %v", err)
	}
	for i := range ifaces {
		if ifaces[i].Flags&net.FlagUp != 0 &&
			ifaces[i].Flags&net.FlagLoopback == 0 &&
			ifaces[i].Flags&net.FlagMulticast != 0 {
			return &ifaces[i]
		}
	}
	t.Skip("no multicast-capable non-loopback interface available")
	return nil
}

// requireBindToDevice skips the test when SO_BINDTODEVICE is not permitted.
// Since Linux 5.7 this option is unprivileged on a fresh socket; older
// kernels need CAP_NET_RAW (re-run with sudo).
func requireBindToDevice(t *testing.T, iface string) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Skipf("cannot create probe socket: %v", err)
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface); err != nil {
		t.Skipf("SO_BINDTODEVICE not permitted (needs Linux >= 5.7 or CAP_NET_RAW): %v", err)
	}
}

// holdWildcardPort occupies the wildcard address on the mDNS port with
// SO_REUSEADDR only (no SO_REUSEPORT) — a "strict" holder that does not
// share the port. If the port is already held by another process (e.g.
// avahi-daemon), that holder serves the same role and the test runs
// against it, which is the most faithful reproduction of the original bug.
// Returns a cleanup function.
func holdWildcardPort(t *testing.T, ipv6 bool) func() {
	t.Helper()
	domain := unix.AF_INET
	if ipv6 {
		domain = unix.AF_INET6
	}
	fd, err := unix.Socket(domain, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("holder socket: %v", err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		unix.Close(fd)
		t.Fatalf("holder SO_REUSEADDR: %v", err)
	}
	var sa unix.Sockaddr
	if ipv6 {
		sa = &unix.SockaddrInet6{Port: mdnsPort}
	} else {
		sa = &unix.SockaddrInet4{Port: mdnsPort}
	}
	if err := unix.Bind(fd, sa); err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EADDRINUSE) {
			// Another process already holds the wildcard address
			// (e.g. avahi-daemon); it acts as the holder for this test.
			t.Logf("port %d already held by another process; testing against it", mdnsPort)
			return func() {}
		}
		t.Fatalf("holder bind: %v", err)
	}
	return func() { unix.Close(fd) }
}

// TestNewSocket_CoexistsWithWildcardHolder is the regression test for the
// avahi coexistence bug (EADDRINUSE on bind 0.0.0.0:5353). A wildcard
// holder of the mDNS port must not prevent newSocket from binding:
// newSocket binds the multicast group address with SO_REUSEADDR, which
// Linux admits alongside a wildcard holder regardless of eUID. The old
// wildcard bind failed here with EADDRINUSE.
//
// Needs a multicast-capable interface; SO_BINDTODEVICE needs Linux >= 5.7
// or CAP_NET_RAW (run with sudo on older kernels). Cross-compile and run
// on a target with: GOOS=linux GOARCH=arm64 go test -c ./internal/forwarder
func TestNewSocket_CoexistsWithWildcardHolder_IPv4(t *testing.T) {
	iface := multicastTestInterface(t)
	requireBindToDevice(t, iface.Name)
	defer holdWildcardPort(t, false)()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn, err := newSocket(iface.Name, false, logger)
	if err != nil {
		t.Fatalf("newSocket(IPv4) failed alongside wildcard holder of port %d: %v", mdnsPort, err)
	}
	conn.Close()
}

func TestNewSocket_CoexistsWithWildcardHolder_IPv6(t *testing.T) {
	iface := multicastTestInterface(t)
	requireBindToDevice(t, iface.Name)
	defer holdWildcardPort(t, true)()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn, err := newSocket(iface.Name, true, logger)
	if err != nil {
		t.Fatalf("newSocket(IPv6) failed alongside wildcard holder of port %d: %v", mdnsPort, err)
	}
	conn.Close()
}
