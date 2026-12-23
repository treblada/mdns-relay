//go:build !linux

package main

import (
	"fmt"
	"time"
)

// inject is a build stub for non-Linux platforms. The injector requires
// Linux-specific socket options (SO_BINDTODEVICE, SO_REUSEPORT) and only
// runs on Linux, like mdns-relay itself (SPEC.md §3 NG4). This stub exists
// so the package compiles on development machines.
func inject(iface string, useIPv6 bool, payload []byte, count int, interval time.Duration) error {
	return fmt.Errorf("mdns-inject requires Linux (SO_BINDTODEVICE, SO_REUSEPORT)")
}
