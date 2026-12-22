//go:build !linux

package forwarder

import (
	"fmt"
	"log/slog"
)

// newSocket is a build stub for non-Linux platforms. The forwarder requires
// Linux-specific socket options (SO_BINDTODEVICE, SO_REUSEPORT) and only
// runs on Linux per SPEC.md §3 NG4. This stub exists so the package compiles
// on development machines; calling New() on non-Linux returns an error.
func newSocket(iface string, ipv6 bool, logger *slog.Logger) (packetConn, error) {
	return nil, fmt.Errorf("mdns-relay requires Linux (SO_BINDTODEVICE, SO_REUSEPORT)")
}
