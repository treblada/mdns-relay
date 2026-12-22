# ADR-0001: Modifying Forwarder over Full mDNS Proxy

mdns-relay is a **modifying forwarder**: it parses each mDNS packet, filters address records in the payload, and re-originates the packet on the opposite interface. It does not terminate mDNS, maintain a service cache, or answer queries itself.

The alternative — a full mDNS proxy like avahi's reflector — would terminate mDNS on both interfaces, cache all discovered services, and re-answer queries from that cache. This is significantly more complex: it requires implementing an mDNS responder, handling cache invalidation, managing TTLs, and dealing with goodbye packets.

We chose the modifying forwarder model because:

1. **Simplicity**: Each packet is processed independently. No state to manage, no cache to invalidate.
2. **Lower latency**: Packets are forwarded immediately, not cached and re-answered.
3. **Sufficient for the use case**: One-way service visibility with address filtering doesn't require a full mDNS stack. The filtering logic operates on individual packets.
4. **Loop prevention is structural**: The QR-bit classification inherently prevents loops without needing packet tracking or TTL manipulation.

The trade-off is that mdns-relay cannot optimize query traffic (e.g., suppressing duplicate queries) and forwards everything that matches the flow rules, including redundant advertisements.
