# mdns-relay

A unidirectional mDNS forwarder for Linux. Makes services on one network discoverable on another, while keeping the reverse direction invisible. Filters out link-local addresses that would be unreachable on the destination network.

## What it does

```mermaid
flowchart LR
    subgraph ETH0["Service interface (eth0)"]
        R0["mDNS responses (QR=1)"]
        Q0["mDNS queries (QR=0)"]
        G0[("multicast group<br/>224.0.0.251 / ff02::fb")]
    end

    subgraph RELAY["mdns-relay"]
        direction LR
        F1["Filter + rewrite<br/>strip link-local A/AAAA"]
        F2["Filter + rewrite<br/>strip link-local A/AAAA"]
        X["Drop"]
    end

    subgraph ETH1["Discovery interface (eth1)"]
        Q1["mDNS queries (QR=0)"]
        R1["mDNS responses (QR=1)"]
        G1[("multicast group<br/>224.0.0.251 / ff02::fb")]
    end

    R0 --> F1 --> G1
    Q1 --> F2 --> G0
    Q0 --> X
    R1 --> X
```

Services advertised on the **service interface** become discoverable on the **discovery interface**. Services on the discovery interface remain **invisible** on the service interface.

Query forwarding (Discovery → Service) can be disabled with `forwarding.queries: false`, turning the relay into a strict one-way pipe where no discovery-side packet reaches the service network — see [ADR-0003](docs/adr/0003-optional-one-way-pipe-mode.md).

### Address filtering

mDNS packets carry IP addresses in their payload (A and AAAA records). Some of these addresses are only valid on the local link and would be unreachable on the other network:

| Address range | Type | Action |
|--------------|------|--------|
| `fe80::/10` | IPv6 link-local | **Stripped** from AAAA records |
| `169.254.0.0/16` | IPv4 link-local | **Stripped** from A records |
| `fc00::/7` | IPv6 ULA | Kept |
| `2000::/3` | IPv6 global | Kept |
| Private/public IPv4 | IPv4 | Kept |

When all addresses for a host are stripped, its SRV and PTR records are also removed to avoid dangling references.

## Why not avahi's reflector?

Avahi's `enable-reflector` mirrors mDNS **bidirectionally** — both networks see each other's services. mdns-relay enforces **one-way visibility**: the discovery network sees the service network's services, but the service network never learns about discovery-network services. This is useful for segmented networks (e.g., IoT VLAN → main LAN) where you want controlled exposure.

See [ADR-0002](docs/adr/0002-one-way-service-visibility.md) for the full rationale.

## Limitations

mDNS forwarding solves **discovery only**. A service that is visible on another network is not necessarily reachable for a session.

### AirPlay

AirPlay mirroring streams the screen **directly from the source device to the receiver**. During session setup, the devices negotiate **dynamic (ephemeral) ports** for the data streams — not only the well-known ports (UDP 5353, TCP 7000/7100). The handshake also carries the source device's IP address, which is unreachable across NAT. Result: the receiver becomes visible, but the connection itself is rejected. AirPlay across networks requires a VPN or a shared Layer-2 network.

### YouTube "Play on TV"

YouTube's "Play on TV" discovers TVs via **SSDP (UDP 1900 multicast)**, which does not cross networks either, and launches playback through a **direct HTTP connection to the TV**. Both fail across networks, so the TV is not even found. The only exception is cloud pairing with a TV code (`youtube.com/pair`): the TV then fetches the stream directly from YouTube's servers, and only control commands travel between the devices.

## Documentation

- **[SPEC.md](docs/SPEC.md)** — Full technical specification
- **[GLOSSARY.md](GLOSSARY.md)** — Domain vocabulary
- **[ADR-0001](docs/adr/0001-modifying-forwarder.md)** — Why a modifying forwarder, not a full proxy
- **[ADR-0002](docs/adr/0002-one-way-service-visibility.md)** — Why one-way service visibility
- **[ADR-0003](docs/adr/0003-optional-one-way-pipe-mode.md)** — Optional strict one-way pipe mode (`forwarding.queries`)
- **[Live verification](docs/live-verification.md)** — Test procedure for a live system, using the `mdns-inject` tool (`cmd/mdns-inject`)

## Configuration

```yaml
service_interface: eth0       # where services originate
discovery_interface: eth1     # where services become visible

forwarding:
  queries: true               # forward discovery-side queries to the service
                              # interface; false = strict one-way pipe (ADR-0003)

filtering:
  ipv6_link_local: true       # strip fe80::/10 from AAAA records
  ipv4_link_local: true       # strip 169.254.0.0/16 from A records

logging:
  level: info                 # debug, info, warn, error
  log_packets: false          # log every forwarded/dropped packet
```

See [deploy/mdns-relay.yaml.example](deploy/mdns-relay.yaml.example).

## Deployment

Standalone Go binary + systemd unit. Requires Linux (uses `SO_BINDTODEVICE`, `SO_REUSEADDR`, `SO_REUSEPORT`).

The service runs unprivileged (systemd `DynamicUser`) and coexists with avahi-daemon on port 5353: the socket binds the mDNS **multicast group address** rather than the wildcard address, which Linux admits alongside avahi's wildcard socket regardless of UID. (A wildcard bind would require matching avahi's eUID — Linux only allows `SO_REUSEPORT` port sharing between identical effective UIDs — and fails with `EADDRINUSE`.) See SPEC.md §6.1.

Build using the Makefile (see [Makefile](Makefile) for all targets):

```bash
make build        # cross-compile for all platforms into dist/
make build-linux-amd64  # or build for a single platform
```

Then deploy:

```bash
sudo cp dist/mdns-relay-linux-amd64 /usr/local/bin/mdns-relay
sudo cp deploy/mdns-relay.service /etc/systemd/system/
sudo cp deploy/mdns-relay.yaml.example /etc/mdns-relay.yaml
sudo systemctl daemon-reload   # re-read unit files after copying/editing them
sudo systemctl enable --now mdns-relay
```

See [deploy/mdns-relay.service](deploy/mdns-relay.service).

## Releases

CI runs on every push (`.github/workflows/ci.yml`): the `lint` and `test` jobs run in parallel on every branch and tag push.

To cut a release, push a semver tag:

```bash
git tag v1.2.3
git push origin v1.2.3
```

The tag push re-runs `lint` and `test`; if both pass, the `release` job:

1. Verifies the tag has the form `vX.Y.Z` (otherwise it fails).
2. Builds all binaries with the tag name stamped in as the version (`-ldflags -X main.version=...`; check with `<binary> -version`).
3. Generates `dist/checksums.txt` (SHA-256 over all binaries).
4. Creates a **draft** GitHub Release with the binaries and checksums attached.

Verify the draft's assets in the GitHub UI, then publish it with one click. Non-semver `v*` tags fail the release job deliberately.

## License

GPL-3.0. See [LICENSE](LICENSE).
