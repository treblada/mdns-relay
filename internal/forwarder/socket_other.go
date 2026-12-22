//go:build !linux

package forwarder

import (
	"fmt"
	"log/slog"
)

// newSocket is a stub for non-Linux platforms. The forwarder requires
// Linux-specific socket options (SO_BINDTODEVICE, SO_REUSEPORT) and is
// only supported on Linux per SPEC.md §3 NG4.
func newSocket(iface string, ipv6 bool, logger *slog.Logger) (packetConn, error) {
	return nil, fmt.Errorf("forwarder requires Linux (SO_BINDTODEVICE, SO_REUSEPORT); %s is not supported", iface)
}
