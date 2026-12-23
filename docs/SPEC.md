# mdns-relay — Technical Specification

Version: 0.1 (pre-implementation)
Status: Design complete, awaiting implementation

---

## 1. Overview

mdns-relay is a unidirectional mDNS (multicast DNS) forwarder for Linux. It listens for mDNS traffic on two network interfaces and selectively forwards packets between them, making services on one network discoverable on another while keeping the reverse direction invisible.

Unlike avahi's reflector (which mirrors bidirectionally), mdns-relay enforces **one-way service visibility**: services on the service interface are discoverable on the discovery interface, but services on the discovery interface are never advertised on the service interface.

Additionally, mdns-relay **filters link-local IP addresses** from forwarded packets. Addresses like IPv6 link-local (`fe80::/10`) are only valid on the local link and would be unreachable on the destination network.

## 2. Goals

- **G1**: One-way service visibility — services on the service interface are discoverable on the discovery interface, but not vice versa.
- **G2**: Address filtering — strip link-local addresses (IPv6 `fe80::/10`, IPv4 `169.254.0.0/16`) from forwarded packets.
- **G3**: Dangling reference removal — when all addresses for a host are filtered, remove its SRV and PTR records.
- **G4**: Loop prevention — forwarded packets must never circulate indefinitely.
- **G5**: Coexistence — run alongside avahi/systemd-resolved on the same host without conflict.
- **G6**: Simplicity — single binary, YAML config, systemd deployment.

## 3. Non-Goals

- **NG1**: Bidirectional mirroring — this is explicitly not avahi's reflector.
- **NG2**: Full mDNS stack — mdns-relay does not terminate mDNS, maintain a service cache, or answer queries itself.
- **NG3**: Unicast mDNS — only multicast traffic (224.0.0.251:5353, [ff02::fb]:5353) is processed.
- **NG4**: Non-Linux platforms — Linux only (uses `SO_BINDTODEVICE`, `SO_REUSEADDR`, `SO_REUSEPORT`).
- **NG5**: mDNS query initiation — mdns-relay never generates its own queries.
- **NG6**: Service caching — no state is maintained between packets.

## 4. Architecture

### 4.1 Modifying Forwarder

mdns-relay is a **modifying forwarder**, not a full mDNS proxy. It:

1. Receives raw mDNS packets via UDP multicast sockets bound to each interface
2. Parses the DNS message payload
3. Classifies the packet (query vs response via QR bit)
4. Applies address filtering to the payload records
5. Re-serializes the modified DNS message
6. Sends it to the multicast group on the opposite interface

It does **not** terminate mDNS, maintain state, or generate its own queries. Each packet is processed independently.

See [ADR-0001](adr/0001-modifying-forwarder.md) for rationale.

### 4.2 Packet Flow

```
Service interface (eth0)          Discovery interface (eth1)
       │                                  │
  QR=1 (responses) ──→ filter ──→ rewrite ──→ send to multicast group
       │                                  │
  QR=0 (queries)    ──→ DROP       QR=1 (responses) ──→ DROP
       │                                  │
  QR=0 (queries)    ←── filter ←── rewrite ←── QR=0 (queries)
```

| Interface | QR=0 (Query) | QR=1 (Response) |
|-----------|-------------|-----------------|
| Service   | **Drop**    | Filter → forward to Discovery |
| Discovery | Filter → forward to Service * | **Drop** |

\* The Discovery → Service query rule applies only when
`forwarding.queries` is `true` (the default). When `forwarding.queries`
is `false`, discovery-side queries are dropped before filtering and the
relay acts as a strict one-way pipe: no packet received on the discovery
interface is ever written to the service network. See ADR-0003.

### 4.3 Loop Prevention

Loop prevention is **inherent** in the one-way service visibility model:

- Responses only flow Service → Discovery. On the Discovery interface, responses (QR=1) are dropped. A forwarded response never meets a forward rule on the Discovery interface.
- Queries only flow Discovery → Service (when `forwarding.queries` is `true`; otherwise they are dropped). On the Service interface, queries (QR=0) are dropped. A forwarded query never meets a forward rule on the Service interface.

No packet tracking, TTL decrementing, or deduplication is needed.

### 4.4 Query/Response Classification

Classification uses the **QR bit** in the DNS header (RFC 6762 §6):

- **QR=0** → Query. May contain questions (QDCOUNT>0) and known-answer records (ANCOUNT>0). Known-answer suppression does not change the QR bit.
- **QR=1** → Response. Contains answer, authority, and additional records.

The QR bit is the **sole** classifier. Packet counts (QDCOUNT, ANCOUNT) are not used for classification.

## 5. Address Filtering

### 5.1 Filter Rules

| Record type | Filter condition | Config key |
|------------|-----------------|------------|
| AAAA | Address in `fe80::/10` (IPv6 link-local) | `filtering.ipv6_link_local` |
| A | Address in `169.254.0.0/16` (IPv4 link-local) | `filtering.ipv4_link_local` |

All other addresses are preserved: IPv6 ULA (`fc00::/7`), IPv6 global (`2000::/3`), IPv4 private (RFC 1918), IPv4 public.

### 5.2 Filtering Algorithm

The filtering algorithm operates on a parsed `dns.Msg` and produces a filtered `dns.Msg` or a drop decision.

```
Input:  parsed dns.Msg, filter config
Output: filtered dns.Msg, or DROP

Step 1: COLLECT
  Iterate all RRs in Answer, Authority, Additional sections.
  Build a map: hostname → list of (RR, is_address_record).

Step 2: FILTER ADDRESSES
  For each A record:
    If filtering.ipv4_link_local AND address ∈ 169.254.0.0/16:
      Mark RR for removal.
  For each AAAA record:
    If filtering.ipv6_link_local AND address ∈ fe80::/10:
      Mark RR for removal.

Step 3: BUILD SURVIVING HOST SET
  Collect all hostnames that have at least one surviving (non-removed)
  A or AAAA record.

Step 4: REMOVE DANGLING SRV
  For each SRV record:
    If SRV.Target is not in the surviving host set:
      Mark RR for removal.
      Record the SRV's name (service instance) as orphaned.

Step 5: REMOVE DANGLING PTR AND TXT
  For each PTR record:
    If PTR target (service instance name) was orphaned in Step 4:
      Mark RR for removal.
  For each TXT record:
    If TXT name (service instance name) was orphaned in Step 4:
      Mark RR for removal.

Step 6: APPLY REMOVALS
  Remove all marked RRs from Answer, Authority, Additional sections.

Step 7: CHECK EMPTINESS
  If all three sections (Answer, Authority, Additional) are empty
  AND the question section is empty:
    Return DROP (do not forward an empty mDNS message).
  Otherwise:
    Return the filtered dns.Msg.
```

### 5.3 Filtering Scope

Filtering applies to **all sections** uniformly: Answer, Authority, and Additional. This includes known-answer records in queries (which appear in the Answer section with QR=0).

### 5.4 Dependency Chain

```
PTR:  _http._tcp.local. → "My Server._http._tcp.local."  (service type → instance)
SRV:  "My Server._http._tcp.local." → myhost.local.:8080  (instance → hostname:port)
TXT:  "My Server._http._tcp.local." → ["key=value"]        (instance → metadata)
A:    myhost.local. → 192.168.1.50                          (hostname → IPv4)
AAAA: myhost.local. → fe80::1234                            (hostname → IPv6, filtered)
```

When the AAAA record for `myhost.local.` is filtered (link-local) and no A record survives, the SRV record targeting `myhost.local.` is removed, and the PTR and TXT records for `My Server._http._tcp.local.` are removed.

## 6. Network Layer

### 6.1 Socket Configuration

Two UDP sockets are created, one per interface:

| Setting | Value | Purpose |
|---------|-------|---------|
| `SO_BINDTODEVICE` | interface name | Bind socket to specific interface |
| `SO_REUSEADDR` | enabled | Coexist with wildcard holders of port 5353 regardless of eUID (with group-address bind, see note) |
| `SO_REUSEPORT` | enabled | Allow same-UID mDNS stacks to share port 5353 (secondary mechanism) |
| `IP_MULTICAST_TTL` | 255 | RFC 6762 requirement for mDNS |
| `IP_MULTICAST_LOOP` | disabled (0) | Don't receive own forwarded packets |
| Bind address | `224.0.0.251:5353` / `[ff02::fb]:5353` (group address, **not** wildcard) | Receive mDNS multicast; coexist with wildcard holders via `SO_REUSEADDR` |
| Multicast group join | `224.0.0.251` / `ff02::fb` | Join mDNS multicast group on the interface |

Four sockets total: IPv4+IPv6 on service interface, IPv4+IPv6 on discovery interface.

**Coexistence note (added after field diagnosis, 2026-12):** avahi-daemon holds the
wildcard address `0.0.0.0:5353` / `[::]:5353` under its own eUID (the `avahi` user).
Linux only permits `SO_REUSEPORT` port sharing between sockets with the **same
effective UID**, so a wildcard bind here fails with `EADDRINUSE` for any other UID —
root and systemd `DynamicUser` included. Binding the multicast **group address**
with `SO_REUSEADDR` set sidesteps the UID check entirely; verified against
avahi-daemon 0.8 on Linux 6.x (bind succeeds as root, as the avahi user, and as an
arbitrary unprivileged UID). A wildcard bind must not be reintroduced.

### 6.2 Sending

When forwarding a packet to the opposite interface:

- Destination: `224.0.0.251:5353` (IPv4) or `[ff02::fb]:5353` (IPv6)
- Source IP: the kernel automatically uses the egress interface's primary address (because the socket is bound to that interface via `SO_BINDTODEVICE`)
- Source port: 5353 (the socket is bound to port 5353)
- TTL: 255 (set via `IP_MULTICAST_TTL`)

### 6.3 Receiving

- Packets are received on the bound socket for each interface
- Only multicast packets are processed (destination is the mDNS multicast group)
- Because the socket binds the group address (not the wildcard), only packets destined to the mDNS multicast group are received; unicast to the host's own address is not received (consistent with NG3)
- Unicast mDNS traffic is ignored
- TTL of received packets is **not** checked (lenient per design decision Q13)

### 6.4 IPv4 and IPv6

Both IPv4 and IPv6 mDNS are handled. The filtering rules apply independently:
- IPv4 packets: A records filtered for `169.254.0.0/16`
- IPv6 packets: AAAA records filtered for `fe80::/10`

A single mDNS message can contain both A and AAAA records regardless of the transport protocol.

## 7. DNS Message Processing

### 7.1 Parsing

Uses the `miekg/dns` library for parsing and serialization. This handles:
- DNS name decompression (compression pointers in received packets)
- All record type parsing (A, AAAA, PTR, SRV, TXT, NSEC, etc.)
- Re-serialization with correct compression (critical when records are removed)

### 7.2 Re-serialization

After filtering, the modified `dns.Msg` is re-serialized via `msg.Pack()`. The miekg/dns library handles compression pointer recalculation automatically — this is critical because removing records can invalidate compression pointers that reference them.

### 7.3 Malformed Packets

If a received packet fails to parse (malformed DNS message), it is **dropped silently** (or logged at debug level). The tool does not crash or stop forwarding.

### 7.4 Empty Packets After Filtering

If filtering removes all records from all sections and there are no questions, the packet is **dropped** (not forwarded). An empty mDNS message serves no purpose.

## 8. Configuration

### 8.1 File Format

YAML file, default path `/etc/mdns-relay.yaml`. Path can be overridden via `-config` flag.

### 8.2 Schema

```yaml
service_interface: string   # required: interface where services originate
discovery_interface: string # required: interface where services become visible

forwarding:
  queries: bool             # default: true — forward discovery-side queries
                            # to the service interface; false = strict
                            # one-way pipe (ADR-0003)

filtering:
  ipv6_link_local: bool     # default: true — strip fe80::/10 from AAAA records
  ipv4_link_local: bool     # default: true — strip 169.254.0.0/16 from A records

logging:
  level: string             # default: "info" — debug, info, warn, error
  log_packets: bool         # default: false — log every forwarded/dropped packet
```

### 8.3 Validation

- `service_interface` and `discovery_interface` must be different
- Both interfaces must exist on the system
- Both interfaces must be up (have a carrier)
- `logging.level` must be one of: debug, info, warn, error

Invalid configuration causes the tool to exit with an error message at startup.

## 9. Edge Cases

### 9.1 Known-Answer Suppression in Queries

Queries forwarded from Discovery to Service (when `forwarding.queries` is `true`) may contain known-answer records (Answer section with QR=0). These are filtered using the same rules as all other sections. If a known-answer AAAA record contains a link-local address, it is removed. The worst-case effect is that a Service-side responder re-sends a record the querier already knows — a minor inefficiency, not a correctness issue.

### 9.2 Goodbye Packets

Goodbye packets (responses with TTL=0 on all records) are forwarded normally. They have QR=1 and flow Service → Discovery like any other response. The TTL=0 in the DNS record is distinct from the IP TTL and is preserved.

### 9.3 Combined Query/Response Packets

Some mDNS implementations send packets with both questions and answers. Classification still uses the QR bit alone. A packet with QR=1 and QDCOUNT>0 is a response and is forwarded Service → Discovery.

### 9.4 Legacy Unicast Queries

Queries from ephemeral source ports (legacy resolver behavior, RFC 6762 §6.7) are ignored. Only multicast traffic is processed.

### 9.5 Interface Down

If an interface goes down while the tool is running, the socket will return errors on send/receive. The tool logs the error and continues running. It does not attempt to rebind. A restart is required to recover.

### 9.6 NSEC Records

NSEC records (used for negative caching) are passed through unchanged. They do not contain IP addresses and are not affected by filtering.

## 10. Testing Strategy

### 10.1 Unit Tests

All core logic is implemented as pure functions on parsed `dns.Msg` objects, enabling thorough unit testing without network I/O:

| Component | Test focus |
|-----------|-----------|
| `classifier` | QR bit extraction, query vs response classification |
| `filter` | Address filtering (IPv4 LL, IPv6 LL), dangling SRV/PTR/TXT removal, empty packet detection |
| `config` | YAML parsing, validation, defaults |

### 10.2 Test Fixtures

Sample mDNS packets (as binary fixtures or constructed `dns.Msg` objects) covering:
- Typical service advertisement (PTR + SRV + TXT + A + AAAA)
- Advertisement with only link-local addresses (should result in full removal)
- Advertisement with mixed addresses (some filtered, some kept)
- Query with known-answer records
- Goodbye packet
- Malformed packet
- Packet with only A/AAAA records (no SRV/PTR)

### 10.3 Manual Testing

Network-layer behavior (multicast send/receive, interface binding, coexistence with avahi) is tested manually on a Linux system with two interfaces (physical or veth pairs).

## 11. Project Structure

```
mdns-relay/
├── GLOSSARY.md
├── LICENSE                          # GPL-3.0
├── README.md
├── go.mod
├── cmd/mdns-relay/
│   └── main.go                      # Entry point: flag parsing, config loading, startup
├── internal/
│   ├── config/
│   │   ├── config.go                # YAML config parsing and validation
│   │   └── config_test.go
│   ├── classifier/
│   │   ├── classifier.go            # QR bit classification
│   │   └── classifier_test.go
│   ├── filter/
│   │   ├── filter.go                # Address filtering engine
│   │   └── filter_test.go
│   └── forwarder/
│       ├── forwarder.go             # Socket setup, packet receive/send loop
│       ├── socket_linux.go          # Linux-specific socket options
│       └── forwarder_test.go
├── deploy/
│   ├── mdns-relay.service           # systemd unit file
│   └── mdns-relay.yaml.example      # example configuration
└── docs/
    ├── SPEC.md                      # This file
    └── adr/
        ├── 0001-modifying-forwarder.md
        └── 0002-one-way-service-visibility.md
```

### 11.1 Package Responsibilities

| Package | Responsibility |
|---------|---------------|
| `cmd/mdns-relay` | Entry point. Parses flags, loads config, wires up forwarder, handles signals. |
| `internal/config` | YAML parsing, validation, default values. Pure functions. |
| `internal/classifier` | QR bit extraction and query/response classification. Pure functions. |
| `internal/filter` | Address filtering engine. Takes a `dns.Msg`, returns filtered `dns.Msg` or drop decision. Pure functions. |
| `internal/forwarder` | Socket lifecycle, multicast group membership, packet receive loop, packet send. The only package with network I/O. |

### 11.2 Dependencies

| Dependency | Purpose |
|------------|---------|
| `github.com/miekg/dns` | DNS message parsing and serialization |
| `gopkg.in/yaml.v3` | YAML config parsing |
| `golang.org/x/net/ipv4` | IPv4 multicast socket options |
| `golang.org/x/net/ipv6` | IPv6 multicast socket options |
| `golang.org/x/sys/unix` | Linux socket options (SO_BINDTODEVICE, SO_REUSEADDR, SO_REUSEPORT) |

## 12. Deployment

### 12.1 Building

Use the Makefile to cross-compile for all supported platforms:

```bash
make build              # all platforms into dist/
make build-linux-amd64  # single platform
```

Or build directly with Go:

```bash
go build -o mdns-relay ./cmd/mdns-relay
```

### 12.2 systemd Service

See [deploy/mdns-relay.service](../../deploy/mdns-relay.service). The service runs as a
systemd `DynamicUser` (unprivileged, transient UID) with `AmbientCapabilities` — it does
**not** run as root.

### 12.3 Capabilities

On Linux ≥ 5.7 no capabilities are strictly required: `SO_BINDTODEVICE` on a fresh
socket is unprivileged since kernel 5.7, and multicast group membership needs no
privilege. The unit still grants `CAP_NET_RAW` and `CAP_NET_ADMIN` via
`AmbientCapabilities` to cover older kernels (`SO_BINDTODEVICE` required `CAP_NET_RAW`
before 5.7). These can also be granted via `setcap` if running outside systemd.

## 13. Future Considerations

Items explicitly deferred:

- **Multiple interface pairs per instance** — currently one pair per process. Could be added as a YAML list.
- **macOS support** — would require `IP_BOUND_IF` instead of `SO_BINDTODEVICE`.
- **Prometheus metrics** — packet counts, filter statistics.
- **Unicast mDNS support** — for legacy resolver compatibility.
- **Dynamic interface detection** — auto-select interfaces based on routing table.
