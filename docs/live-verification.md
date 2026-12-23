# Live System Verification

Procedure to verify mdns-relay on a live Linux system. The tool `mdns-inject`
(`cmd/mdns-inject`) sends a uniquely-named mDNS response on one interface.
You then check whether that marker appears on the other interface.

Throughout this document, `$SVC` is the service interface and `$DISC` is the
discovery interface from your `/etc/mdns-relay.yaml`. The examples use the
same placeholder values as `deploy/mdns-relay.yaml.example`:

```bash
SVC=eth0    # service interface: services originate here
DISC=eth1   # discovery interface: services become visible here
```

Set both to your actual interface names before running any command.
All commands below assume these variables are set in the current shell.

For an automated version of this procedure that prints OK / FAILED per
check, see section 10.

## 1. Property Under Test

Per SPEC.md §4.2, the packet flow rules are:

| Interface | QR=0 (Query) | QR=1 (Response) |
|-----------|--------------|-----------------|
| Service   | Drop         | Filter, forward to Discovery |
| Discovery | Filter, forward to Service | **Drop** |

This procedure verifies the drop rule: **responses (advertisements) that
originate on the discovery interface must never appear on the service
interface.** Queries from the discovery interface *are* forwarded to the
service interface when `forwarding.queries` is `true` (the default).
Their presence on the service interface is then correct behavior, not a
leak. With `forwarding.queries: false` they are dropped as well (strict
one-way pipe, see ADR-0003).

## 2. Why a Marker Injection Test

A plain capture on the service interface is inconclusive:

- Native responses from service-segment hosts are expected there.
- Queries forwarded from the discovery interface are expected there.
- Silence proves nothing. The relay could be broken entirely.

The marker test gives a clear yes/no answer. The injector puts a unique
string (the marker) into every record name of a crafted mDNS response.
A capture grep for the marker identifies packets from this tool only.

Three design points make the test valid. Do not change them:

1. **Source port 5353.** The relay ignores packets from other source
   ports (SPEC.md §9.4). An injector with an ephemeral source port would
   produce a false pass. `mdns-inject` binds port 5353.
2. **Non-link-local addresses.** The injected A/AAAA records use
   documentation addresses (`192.0.2.1`, `2001:db8::1`). The relay's
   address filter strips link-local addresses (SPEC.md §5). A link-local
   address would be stripped and the packet dropped even if forwarding
   were broken — another false pass.
3. **Multicast loopback enabled.** The injector runs on the same host as
   the relay. The relay must receive the injected packet via multicast
   loopback. `mdns-inject` keeps loopback enabled (the relay disables it
   on its own sockets, which is correct for the relay but wrong here).

Do not use `avahi-publish` for this test. It advertises on all interfaces.
A sighting on the service interface would be ambiguous.

## 3. Build the Injector

On the relay host (or cross-compile and copy the binary). Use the Makefile:

```bash
make build-linux-amd64    # or your target platform
sudo cp dist/mdns-inject-linux-amd64 /usr/local/bin/mdns-inject
```

Or build directly with Go:

```bash
go build -o mdns-inject ./cmd/mdns-inject
sudo cp mdns-inject /usr/local/bin/
```

Run it as root. `SO_BINDTODEVICE` requires `CAP_NET_RAW`.

Usage:

```text
mdns-inject -iface <name> -marker <name> [options]

  -6                  use IPv6 (ff02::fb) instead of IPv4 (224.0.0.251)
  -count int          number of packets to send (default 3)
  -interval duration  delay between packets (default 1s)
  -service string     service type, without .local (default "_http._tcp")
  -port int           port in the SRV record (default 8080)
```

The injected response contains:

```text
PTR  _http._tcp.local.           -> <marker>._http._tcp.local.
SRV  <marker>._http._tcp.local.  -> <marker>.local.:<port>
TXT  <marker>._http._tcp.local.  -> "mdns-inject"
A    <marker>.local.             -> 192.0.2.1    (IPv4 mode)
AAAA <marker>.local.             -> 2001:db8::1  (IPv6 mode)
```

## 4. Step 0 — Preparation

Run on the relay host:

```bash
# Confirm the interface roles, then set SVC and DISC to match
# (see the variable definitions at the top of this document).
cat /etc/mdns-relay.yaml

# The avahi reflector must be disabled. Otherwise avahi itself forwards
# responses and confuses the attribution of a leak.
grep -i reflector /etc/avahi/avahi-daemon.conf

# Optional but recommended: make the relay log its drop/forward decisions.
# Requires level: debug.
sudo edit /etc/mdns-relay.yaml   # logging: {level: debug, log_packets: true}
sudo systemctl restart mdns-relay
```

## 5. Step 1 — Leak Test

Goal: inject on the discovery interface (`$DISC`). The marker must **not**
appear on the service interface (`$SVC`).

```bash
# Terminal A — capture on the service interface.
sudo tcpdump -vv -n -e -i "$SVC" -w /tmp/svc.pcap 'udp port 5353'

# Terminal B — sanity capture on the discovery interface.
# Proves the injection actually reached the wire.
sudo tcpdump -vv -n -e -i "$DISC" -w /tmp/disc0.pcap 'udp port 5353'

# Terminal C — inject, IPv4 and IPv6.
sudo mdns-inject -iface "$DISC" -marker leaktest4
sudo mdns-inject -iface "$DISC" -marker leaktest6 -6
```

Stop both captures. Then check:

```bash
# 1. Sanity: the markers MUST be visible on $DISC.
#    If not, the injection failed and the test proved nothing.
tcpdump -A -n -r /tmp/disc0.pcap | grep -i leaktest

# 2. Leak check: the markers MUST NOT appear on $SVC.
tcpdump -A -n -r /tmp/svc.pcap | grep -i leaktest

# 3. Corroboration: the relay saw the packets and dropped them.
sudo journalctl -u mdns-relay --since "-5 min" | grep "packet dropped"
# Expect entries with socket=discovery-ipv4 and socket=discovery-ipv6.
```

## 6. Step 2 — Control Test

Goal: prove the forward path works. Without this control, "no leak" is
indistinguishable from "relay is broken".

Inject on the service interface (`$SVC`). The marker **must** appear on
the discovery interface (`$DISC`), re-originated by the relay.

```bash
# Terminal A — capture on the discovery interface.
sudo tcpdump -vv -n -e -i "$DISC" -w /tmp/disc.pcap 'udp port 5353'

# Terminal B — inject, IPv4 and IPv6.
sudo mdns-inject -iface "$SVC" -marker control4
sudo mdns-inject -iface "$SVC" -marker control6 -6
```

Stop the capture. Then check:

```bash
# The markers MUST be visible on $DISC.
tcpdump -A -n -r /tmp/disc.pcap | grep -i control

# The relay logged the forwards.
sudo journalctl -u mdns-relay --since "-5 min" | grep "packet forwarded"
# Expect entries with socket=service-ipv4 and socket=service-ipv6.
```

If the control test fails, fix the forward path first. A passing leak
test means nothing while the control test fails.

## 7. Step 3 — Passive Monitoring (Optional)

Watch the service interface for responses only. The QR bit is the most
significant bit of the DNS flags byte, at UDP payload offset 10:

```bash
sudo tcpdump -vv -n -e -i "$SVC" 'udp port 5353 and (udp[10] & 0x80 != 0)'
```

- Expected: responses with source MACs of service-segment hosts.
- Leak signature: responses with the relay host's own MAC on `$SVC`.
  Caveat: the relay host's local avahi-daemon shares that MAC.
- Forwarded queries (QR=0) with the relay's MAC are correct behavior
  when `forwarding.queries` is `true` (the default); with `false` no
  forwarded queries appear on `$SVC`.

## 8. Pass Criteria

| # | Check | Expected result |
| --- | ------- | ----------------- |
| 1 | Marker on `$DISC` after injecting on `$DISC` (IPv4 + IPv6) | Visible (sanity) |
| 2 | Marker on `$SVC` after injecting on `$DISC` (IPv4 + IPv6) | **Not visible** |
| 3 | Relay log: `packet dropped` on `discovery-*` sockets | Present |
| 4 | Marker on `$DISC` after injecting on `$SVC` (IPv4 + IPv6) | Visible (control) |
| 5 | Relay log: `packet forwarded` on `service-*` sockets | Present |

## 9. Troubleshooting

**`bind ...: address already in use` (EADDRINUSE).** Another mDNS stack
holds port 5353 in a conflicting way. Check what holds the port:
`sudo ss -ulpn | grep 5353`. The injector uses a specific-address bind
with SO_REUSEADDR, which coexists with avahi's wildcard socket. A
wildcard holder without SO_REUSEADDR blocks it.

**Sanity capture shows no marker.** The injection did not reach the
wire. Check: interface name, interface has an IP address of the tested
family (`ip -4 addr`, `ip -6 addr`), and that you ran as root.

**Sanity capture shows the marker, but the relay log shows nothing.**
The relay did not receive the packet. Check that the relay is running
(`systemctl status mdns-relay`), that its sockets bound successfully
(journalctl at startup), and that multicast loopback is not disabled
system-wide on the interface.

**Control test fails.** The forward path is broken. Check the relay log
for filter decisions: if all records were stripped, the packet is
dropped per SPEC.md §7.4. The injector uses non-link-local addresses
specifically to avoid this.

## 10. Automated Procedure

`scripts/verify-live.sh` runs the leak test and the control test
automatically and prints OK / FAILED / SKIP for each check, with a
short explanation when a check fails:

```bash
sudo scripts/verify-live.sh <service-iface> <discovery-iface>
```

The arguments must match the interface roles in the relay
configuration; the script verifies this and aborts on a mismatch,
because a wrong direction makes every result misleading.

Environment overrides:

| Variable | Default | Purpose |
|----------|---------|---------|
| `MDNS_INJECT` | `mdns-inject` (PATH) | Path to the injector binary |
| `MDNS_RELAY_CONFIG` | `/etc/mdns-relay.yaml` | Path to the relay config |
| `VERIFY_RUNID` | generated | Marker base for the run |

The script keeps its packet captures in a temporary directory and
prints the path. Exit code: 0 when all applicable checks pass, 1 when
any check fails. SKIP means a check was not applicable (for example no
IPv6 address on the interface, or packet logging not enabled) and does
not affect the exit code.
