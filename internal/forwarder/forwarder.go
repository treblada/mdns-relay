package forwarder

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"

	"github.com/miekg/dns"

	"mdns-relay/internal/classifier"
	"mdns-relay/internal/config"
	"mdns-relay/internal/filter"
)

// Interface identifies which network interface a packet was received on.
type Interface int

const (
	// Service is the interface where mDNS services originate.
	// Responses (QR=1) are received here and forwarded to Discovery.
	Service Interface = iota
	// Discovery is the interface where services should become discoverable.
	// Queries (QR=0) are received here and forwarded to Service.
	Discovery
)

// Action is the disposition of a processed packet.
type Action int

const (
	// Drop means the packet is discarded and not forwarded.
	Drop Action = iota
	// Forward means the packet is sent to the opposite interface.
	Forward
)

// packetConn abstracts a UDP socket for sending and receiving mDNS packets.
// It exists as an interface so tests can substitute mock connections.
type packetConn interface {
	ReadFrom(p []byte) (n int, addr net.Addr, err error)
	WriteTo(p []byte, addr net.Addr) (n int, err error)
	Close() error
}

// Forwarder forwards mDNS packets between a service interface and a
// discovery interface, applying address filtering per SPEC.md §5.
//
// Four sockets are maintained: IPv4 and IPv6 on each interface.
// This is the only package in the project that performs network I/O.
type Forwarder struct {
	cfg       *config.Config
	filterCfg filter.Config

	serviceV4   packetConn
	serviceV6   packetConn
	discoveryV4 packetConn
	discoveryV6 packetConn

	logger *slog.Logger
}

// filterConfigFromConfig maps the config.FilteringConfig to filter.Config.
func filterConfigFromConfig(c *config.Config) filter.Config {
	return filter.Config{
		IPv6LinkLocal: c.Filtering.IPv6LinkLocal,
		IPv4LinkLocal: c.Filtering.IPv4LinkLocal,
	}
}

// New creates a Forwarder with real network sockets bound to the interfaces
// specified in the config. It creates four sockets: IPv4+IPv6 on the service
// interface and IPv4+IPv6 on the discovery interface, configured per
// SPEC.md §6.1.
func New(cfg *config.Config, logger *slog.Logger) (*Forwarder, error) {
	if logger == nil {
		logger = slog.Default()
	}

	svcV4, err := newSocket(cfg.ServiceInterface, false, logger)
	if err != nil {
		return nil, fmt.Errorf("service IPv4 socket: %w", err)
	}

	svcV6, err := newSocket(cfg.ServiceInterface, true, logger)
	if err != nil {
		svcV4.Close()
		return nil, fmt.Errorf("service IPv6 socket: %w", err)
	}

	discV4, err := newSocket(cfg.DiscoveryInterface, false, logger)
	if err != nil {
		svcV4.Close()
		svcV6.Close()
		return nil, fmt.Errorf("discovery IPv4 socket: %w", err)
	}

	discV6, err := newSocket(cfg.DiscoveryInterface, true, logger)
	if err != nil {
		svcV4.Close()
		svcV6.Close()
		discV4.Close()
		return nil, fmt.Errorf("discovery IPv6 socket: %w", err)
	}

	return &Forwarder{
		cfg:         cfg,
		filterCfg:   filterConfigFromConfig(cfg),
		serviceV4:   svcV4,
		serviceV6:   svcV6,
		discoveryV4: discV4,
		discoveryV6: discV6,
		logger:      logger,
	}, nil
}

// newWithConns creates a Forwarder with the given packet connections.
// Used by tests to inject mock connections instead of real sockets.
func newWithConns(cfg *config.Config, svcV4, svcV6, discV4, discV6 packetConn) *Forwarder {
	return &Forwarder{
		cfg:         cfg,
		filterCfg:   filterConfigFromConfig(cfg),
		serviceV4:   svcV4,
		serviceV6:   svcV6,
		discoveryV4: discV4,
		discoveryV6: discV6,
		logger:      slog.Default(),
	}
}

// processPacket parses a raw mDNS packet, classifies it, applies forwarding
// rules per SPEC.md §4.2, and filters addresses per SPEC.md §5.
//
// It returns the serialized output packet (nil if dropped), the destination
// interface (only meaningful when action is Forward), and the action to take.
//
// Malformed packets are dropped silently per SPEC.md §7.3.
func processPacket(data []byte, srcInterface Interface, cfg *config.Config) (out []byte, dst Interface, action Action) {
	if len(data) == 0 {
		return nil, 0, Drop
	}

	msg := new(dns.Msg)
	if err := msg.Unpack(data); err != nil {
		// Malformed packet — drop silently per SPEC.md §7.3
		return nil, 0, Drop
	}

	pktType := classifier.Classify(msg)

	// Apply forwarding rules per SPEC.md §4.2 packet flow table:
	//
	// | Interface | QR=0 (Query)           | QR=1 (Response)          |
	// |-----------|------------------------|--------------------------|
	// | Service   | Drop                   | Filter → forward to Disc |
	// | Discovery | Filter → forward to Svc| Drop                     |
	//
	switch srcInterface {
	case Service:
		if pktType != classifier.Response {
			// Queries on the service interface are dropped.
			return nil, 0, Drop
		}
		dst = Discovery
	case Discovery:
		if pktType != classifier.Query {
			// Responses on the discovery interface are dropped.
			return nil, 0, Drop
		}
		dst = Service
	default:
		return nil, 0, Drop
	}

	// Apply address filtering per SPEC.md §5.
	filtered, shouldDrop := filter.Filter(msg, filterConfigFromConfig(cfg))
	if shouldDrop {
		// All records filtered out — drop per SPEC.md §7.4
		return nil, 0, Drop
	}

	out, err := filtered.Pack()
	if err != nil {
		// Serialization failure — drop silently
		return nil, 0, Drop
	}

	return out, dst, Forward
}

// multicastAddr returns the destination address for sending forwarded packets
// on the given interface. IPv4 uses 224.0.0.251:5353, IPv6 uses [ff02::fb]:5353.
func multicastAddr(ipv6 bool) *net.UDPAddr {
	if ipv6 {
		return &net.UDPAddr{IP: net.ParseIP("ff02::fb"), Port: 5353}
	}
	return &net.UDPAddr{IP: net.ParseIP("224.0.0.251"), Port: 5353}
}

// Run starts the main receive loop. It reads packets from all four sockets,
// processes each one, and forwards or drops according to the rules in
// SPEC.md §4.2.
//
// The loop runs until the context is cancelled or a fatal error occurs.
// Interface-down errors are logged and the loop continues per SPEC.md §9.5.
func (f *Forwarder) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	// Launch a reader goroutine for each socket.
	readers := []struct {
		conn      packetConn
		srcIface  Interface
		dstV4     packetConn
		dstV6     packetConn
		name      string
	}{
		{f.serviceV4, Service, f.discoveryV4, f.discoveryV6, "service-ipv4"},
		{f.serviceV6, Service, f.discoveryV4, f.discoveryV6, "service-ipv6"},
		{f.discoveryV4, Discovery, f.serviceV4, f.serviceV6, "discovery-ipv4"},
		{f.discoveryV6, Discovery, f.serviceV4, f.serviceV6, "discovery-ipv6"},
	}

	for _, r := range readers {
		wg.Add(1)
		go func(r struct {
			conn     packetConn
			srcIface Interface
			dstV4    packetConn
			dstV6    packetConn
			name     string
		}) {
			defer wg.Done()
			f.readLoop(ctx, r.conn, r.srcIface, r.dstV4, r.dstV6, r.name, errCh)
		}(r)
	}

	// Wait for context cancellation or a fatal error.
	select {
	case <-ctx.Done():
		wg.Wait()
		return ctx.Err()
	case err := <-errCh:
		wg.Wait()
		return err
	}
}

// readLoop reads packets from a single socket and processes them until the
// context is cancelled or a fatal error occurs.
func (f *Forwarder) readLoop(
	ctx context.Context,
	conn packetConn,
	srcIface Interface,
	dstV4, dstV6 packetConn,
	name string,
	errCh chan<- error,
) {
	buf := make([]byte, 9000) // mDNS messages can be up to 9000 bytes

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			// Check if this is a temporary error (e.g. would-block from mock)
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Temporary() {
				continue
			}
			// Check for context cancellation
			select {
			case <-ctx.Done():
				return
			default:
			}
			// Interface down or other error — log and continue per SPEC.md §9.5
			f.logger.Error("read error", "socket", name, "error", err)
			continue
		}

		if n == 0 {
			continue
		}

		data := make([]byte, n)
		copy(data, buf[:n])

		out, dst, action := processPacket(data, srcIface, f.cfg)
		if action == Drop {
			if f.cfg.Logging.LogPackets {
				f.logger.Debug("packet dropped", "socket", name, "src_interface", srcIface)
			}
			continue
		}

		// Determine which destination socket to use based on the source socket.
		// IPv4 packets go to the IPv4 socket on the destination interface,
		// IPv6 packets go to the IPv6 socket.
		var dstConn packetConn
		var dstAddr *net.UDPAddr
		if name == "service-ipv4" || name == "discovery-ipv4" {
			dstConn = dstV4
			dstAddr = multicastAddr(false)
		} else {
			dstConn = dstV6
			dstAddr = multicastAddr(true)
		}

		if _, err := dstConn.WriteTo(out, dstAddr); err != nil {
			// Send error — log and continue per SPEC.md §9.5
			f.logger.Error("write error", "socket", name, "dst_interface", dst, "error", err)
			continue
		}

		if f.cfg.Logging.LogPackets {
			f.logger.Debug("packet forwarded", "socket", name, "src_interface", srcIface, "dst_interface", dst)
		}
	}
}

// Close shuts down all four sockets. It is safe to call multiple times.
func (f *Forwarder) Close() error {
	var errs []error

	for _, conn := range []packetConn{f.serviceV4, f.serviceV6, f.discoveryV4, f.discoveryV6} {
		if conn != nil {
			if err := conn.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("close errors: %v", errs)
	}
	return nil
}
