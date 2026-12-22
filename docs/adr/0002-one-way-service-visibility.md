# ADR-0002: One-Way Service Visibility over One-Way Pipe

mdns-relay enforces **one-way service visibility**: services on the service interface are discoverable on the discovery interface, but services on the discovery interface are invisible on the service interface.

This is distinct from a **one-way pipe** (where all packets from interface A are copied to interface B and nothing flows back). A one-way pipe would prevent discovery-side devices from actively querying service-side devices — they could only passively learn from periodic advertisements.

One-way service visibility requires bidirectional packet flow with directional filtering:

- **Queries** flow Discovery → Service (so discovery-side devices can actively query)
- **Responses** flow Service → Discovery (so discovery-side devices receive answers)
- **Queries** from Service → Discovery are **dropped** (service-side devices can't discover discovery-side services)
- **Responses** from Discovery → Service are **dropped** (service-side devices never learn about discovery-side services)

We chose this over a simple one-way pipe because:

1. **Active querying works**: Discovery-side devices can send mDNS queries and receive responses, not just passively wait for advertisements.
2. **Standard segmentation use case**: The typical deployment (IoT VLAN, guest network, container network) needs one-directional visibility, not a one-directional pipe.
3. **Loop prevention is free**: The directional filtering inherently prevents loops — forwarded packets never match a forward rule on the opposite interface.

The trade-off is increased complexity: the tool must classify packets by QR bit and apply different rules per interface, rather than blindly forwarding in one direction.
