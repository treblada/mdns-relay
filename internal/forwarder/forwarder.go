package forwarder

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"

	"mdns-relay/internal/classifier"
	"mdns-relay/internal/config"
	"mdns-relay/internal/filter"
)

// Side identifies which network interface a packet was received on.
// Named "Side" to avoid collision with net.Interface.
type Side int

const (
	// Service is the side where mDNS services originate.
	// Responses (QR=1) are received here and forwarded to Discovery.
	Service Side = iota
	// Discovery is the side where services should become discoverable.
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

// DropReason identifies why a packet was dropped. It is empty for
// forwarded packets. Logged as the "reason" field of "packet dropped"
// entries when logging.log_packets is enabled, so operators can
// distinguish a config-induced drop from a filter-induced drop.
type DropReason string

const (
	ReasonEmpty                   DropReason = "empty"
	ReasonMalformed               DropReason = "malformed"
	ReasonTooManyRecords          DropReason = "too_many_records"
	ReasonInvalidSide             DropReason = "invalid_side"
	ReasonUnexpectedType          DropReason = "unexpected_type"
	ReasonQueryForwardingDisabled DropReason = "query_forwarding_disabled"
	ReasonAllRecordsFiltered      DropReason = "all_records_filtered"
	ReasonSerializeFailed         DropReason = "serialize_failed"
)

// packetConn abstracts a UDP socket for sending and receiving mDNS packets.
// It exists as an interface so tests can substitute mock connections.
type packetConn interface {
	ReadFrom(p []byte) (n int, addr net.Addr, err error)
	WriteTo(p []byte, addr net.Addr) (n int, err error)
	Close() error
}

// socketPair bundles the IPv4 and IPv6 sockets for one interface.
type socketPair struct {
	v4 packetConn
	v6 packetConn
}

// Forwarder forwards mDNS packets between a service interface and a
// discovery interface, applying address filtering per SPEC.md §5.
//
// Four sockets are maintained: IPv4 and IPv6 on each interface.
// This is the only package in the project that performs network I/O.
type Forwarder struct {
	cfg       *config.Config
	filterCfg filter.Config

	service   socketPair
	discovery socketPair

	logger    *slog.Logger
	closeOnce sync.Once
	closeErr  error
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
		cfg:       cfg,
		filterCfg: filterConfigFromConfig(cfg),
		service:   socketPair{v4: svcV4, v6: svcV6},
		discovery: socketPair{v4: discV4, v6: discV6},
		logger:    logger,
	}, nil
}

// newWithConns creates a Forwarder with the given packet connections.
// Used by tests to inject mock connections instead of real sockets.
func newWithConns(cfg *config.Config, svcV4, svcV6, discV4, discV6 packetConn, logger *slog.Logger) *Forwarder {
	if logger == nil {
		logger = slog.Default()
	}
	return &Forwarder{
		cfg:       cfg,
		filterCfg: filterConfigFromConfig(cfg),
		service:   socketPair{v4: svcV4, v6: svcV6},
		discovery: socketPair{v4: discV4, v6: discV6},
		logger:    logger,
	}
}

// maxRecordsPerPacket caps the total number of resource records (Answer +
// Authority + Additional) accepted in a single mDNS message. This prevents
// CPU/memory amplification from crafted packets containing thousands of
// tiny records inside a 9000-byte UDP payload.
const maxRecordsPerPacket = 256

// processPacket parses a raw mDNS packet, classifies it, applies forwarding
// rules per SPEC.md §4.2, and filters addresses per SPEC.md §5.
//
// It returns the serialized output packet (nil if dropped), the destination
// side (only meaningful when action is Forward), the action to take, and
// the drop reason (only meaningful when action is Drop).
//
// Malformed packets are dropped per SPEC.md §7.3.
//
// forwardQueries is the forwarding.queries config value: when false,
// queries received on the discovery side are dropped before filtering,
// making the relay a strict one-way pipe (ADR-0003).
func processPacket(data []byte, srcSide Side, filterCfg filter.Config, forwardQueries bool, logger *slog.Logger) (out []byte, dst Side, action Action, reason DropReason) {
	if len(data) == 0 {
		return nil, 0, Drop, ReasonEmpty
	}

	msg := new(dns.Msg)
	if err := msg.Unpack(data); err != nil {
		// Malformed packet — drop and log at debug level per SPEC.md §7.3
		logger.Debug("malformed packet dropped", "side", srcSide, "error", err)
		return nil, 0, Drop, ReasonMalformed
	}

	// Reject packets with an excessive number of records to prevent
	// resource exhaustion (CPU/memory amplification via many tiny RRs).
	totalRecords := len(msg.Answer) + len(msg.Ns) + len(msg.Extra)
	if totalRecords > maxRecordsPerPacket {
		logger.Debug("packet with too many records dropped",
			"side", srcSide, "records", totalRecords, "max", maxRecordsPerPacket)
		return nil, 0, Drop, ReasonTooManyRecords
	}

	pktType := classifier.Classify(msg)

	// Apply forwarding rules per SPEC.md §4.2 packet flow table:
	//
	// | Side      | QR=0 (Query)            | QR=1 (Response)           |
	// |-----------|-------------------------|---------------------------|
	// | Service   | Drop                    | Filter → forward to Disc  |
	// | Discovery | Filter → forward to Svc | Drop                      |
	//
	// The Discovery → Service query rule applies only when
	// forwarding.queries is enabled; otherwise discovery-side queries
	// are dropped (strict one-way pipe, ADR-0003).
	//
	switch srcSide {
	case Service:
		if pktType != classifier.Response {
			return nil, 0, Drop, ReasonUnexpectedType
		}
		dst = Discovery
	case Discovery:
		if pktType != classifier.Query {
			return nil, 0, Drop, ReasonUnexpectedType
		}
		if !forwardQueries {
			return nil, 0, Drop, ReasonQueryForwardingDisabled
		}
		dst = Service
	default:
		return nil, 0, Drop, ReasonInvalidSide
	}

	// Apply address filtering per SPEC.md §5.
	filtered, shouldDrop := filter.Filter(msg, filterCfg)
	if shouldDrop {
		// All records filtered out — drop per SPEC.md §7.4
		return nil, 0, Drop, ReasonAllRecordsFiltered
	}

	out, err := filtered.Pack()
	if err != nil {
		logger.Debug("packet serialization failed", "side", srcSide, "error", err)
		return nil, 0, Drop, ReasonSerializeFailed
	}

	return out, dst, Forward, ""
}

// multicastAddr returns the destination address for sending forwarded packets.
// IPv4 uses 224.0.0.251:5353, IPv6 uses [ff02::fb]:5353.
func multicastAddr(ipv6 bool) *net.UDPAddr {
	if ipv6 {
		return &net.UDPAddr{IP: net.ParseIP(mdnsGroupIPv6), Port: mdnsPort}
	}
	return &net.UDPAddr{IP: net.ParseIP(mdnsGroupIPv4), Port: mdnsPort}
}

// readerConfig holds the configuration for a single socket reader goroutine.
type readerConfig struct {
	conn    packetConn
	srcSide Side
	ipv6    bool
	dstPair socketPair
	name    string
}

// Run starts the main receive loop. It reads packets from all four sockets,
// processes each one, and forwards or drops according to the rules in
// SPEC.md §4.2.
//
// The loop runs until the context is cancelled. On cancellation, all sockets
// are closed to unblock any pending ReadFrom calls, then Run returns.
// Interface-down errors are logged with backoff and the loop continues
// per SPEC.md §9.5.
func (f *Forwarder) Run(ctx context.Context) error {
	readers := []readerConfig{
		{f.service.v4, Service, false, f.discovery, "service-ipv4"},
		{f.service.v6, Service, true, f.discovery, "service-ipv6"},
		{f.discovery.v4, Discovery, false, f.service, "discovery-ipv4"},
		{f.discovery.v6, Discovery, true, f.service, "discovery-ipv6"},
	}

	var wg sync.WaitGroup
	for _, r := range readers {
		wg.Add(1)
		go func(r readerConfig) {
			defer wg.Done()
			f.readLoop(ctx, r)
		}(r)
	}

	// When the context is cancelled, close all sockets to unblock ReadFrom.
	go func() {
		<-ctx.Done()
		f.Close()
	}()

	wg.Wait()
	return ctx.Err()
}

// readLoop reads packets from a single socket and processes them until the
// context is cancelled or the socket is closed.
func (f *Forwarder) readLoop(ctx context.Context, r readerConfig) {
	buf := make([]byte, 9000) // mDNS messages can be up to 9000 bytes

	var consecutiveErrors int
	const maxConsecutiveErrors = 5
	const errorBackoff = 100 * time.Millisecond

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		n, srcAddr, err := r.conn.ReadFrom(buf)
		if err != nil {
			// Socket closed (during shutdown) — exit cleanly.
			if errors.Is(err, net.ErrClosed) {
				return
			}

			// Check for context cancellation.
			select {
			case <-ctx.Done():
				return
			default:
			}

			// Temporary error (e.g. would-block from mock) — retry immediately.
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Temporary() {
				continue
			}

			// Persistent error (e.g. interface down) — log with backoff
			// per SPEC.md §9.5, then continue running.
			consecutiveErrors++
			f.logger.Error("read error", "socket", r.name, "error", err, "consecutive", consecutiveErrors)
			if consecutiveErrors >= maxConsecutiveErrors {
				time.Sleep(errorBackoff * time.Duration(consecutiveErrors))
			}
			continue
		}

		// Reset error counter on successful read.
		consecutiveErrors = 0

		if n == 0 {
			continue
		}

		// SPEC.md §9.4: Legacy unicast queries from ephemeral source ports
		// are ignored. Only multicast traffic (source port 5353) is processed.
		//
		// NOTE: This is a spec-compliance filter, NOT a security control.
		// mDNS has no authentication (RFC 6762) — UDP source ports are
		// trivially spoofable. Any host on the multicast group can send from
		// port 5353. Do not rely on this check as an origin validator.
		if udpAddr, ok := srcAddr.(*net.UDPAddr); ok {
			if udpAddr.Port != mdnsPort {
				continue
			}
		}

		out, dst, action, reason := processPacket(buf[:n], r.srcSide, f.filterCfg, f.cfg.Forwarding.Queries, f.logger)
		if action == Drop {
			if f.cfg.Logging.LogPackets {
				f.logger.Debug("packet dropped", "socket", r.name, "src_side", r.srcSide, "reason", reason)
			}
			continue
		}

		// Select the destination socket matching the address family.
		var dstConn packetConn
		if r.ipv6 {
			dstConn = r.dstPair.v6
		} else {
			dstConn = r.dstPair.v4
		}

		if _, err := dstConn.WriteTo(out, multicastAddr(r.ipv6)); err != nil {
			// Send error — log and continue per SPEC.md §9.5.
			if errors.Is(err, net.ErrClosed) {
				return
			}
			f.logger.Error("write error", "socket", r.name, "dst_side", dst, "error", err)
			continue
		}

		if f.cfg.Logging.LogPackets {
			f.logger.Debug("packet forwarded", "socket", r.name, "src_side", r.srcSide, "dst_side", dst)
		}
	}
}

// Close shuts down all four sockets. It is safe to call multiple times
// and from multiple goroutines — only the first call performs the actual
// close; subsequent calls return the same result.
func (f *Forwarder) Close() error {
	f.closeOnce.Do(func() {
		var errs []error

		for _, conn := range []packetConn{f.service.v4, f.service.v6, f.discovery.v4, f.discovery.v6} {
			if conn != nil {
				if err := conn.Close(); err != nil {
					errs = append(errs, err)
				}
			}
		}

		if len(errs) > 0 {
			f.closeErr = fmt.Errorf("close errors: %v", errs)
		}
	})
	return f.closeErr
}
