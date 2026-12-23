# mdns-relay

A unidirectional mDNS forwarder that makes services on one network discoverable on another, with address filtering for cross-network reachability.

## Language

**Service interface**:
The network interface connected to the segment where mDNS services originate. **Responses** are received here and forwarded to the **Discovery interface**.
_Avoid_: ingress interface, source interface, side A

**Discovery interface**:
The network interface connected to the segment where services should become discoverable. **Queries** are received here and forwarded to the **Service interface**; **Responses** from the **Service interface** are sent out here.
_Avoid_: egress interface, target interface, side B

**Service visibility**:
The property that services advertised on the **Service interface** are discoverable on the **Discovery interface**, while services on the **Discovery interface** remain invisible on the **Service interface**.
_Avoid_: mirroring, reflection (too close to avahi's bidirectional reflector)

**Modifying forwarder**:
A packet processing model where mDNS packets are parsed, have their payload records filtered, and are re-originated on the opposite interface — as opposed to fully terminating mDNS and re-answering from a cache.
_Avoid_: proxy, reflector, repeater

**Address filtering**:
The removal of resource records containing IP addresses that are unreachable on the destination network (e.g. IPv6 link-local `fe80::/10`, IPv4 link-local `169.254.0.0/16`), along with any **SRV**/**PTR** records that become dangling as a result.
_Avoid_: packet sanitization, address rewriting

**Query**:
An mDNS message with the QR bit clear (QR=0). Contains questions, optionally with known-answer records. Forwarded from **Discovery interface** to **Service interface** only, and only when `forwarding.queries` is enabled; dropped otherwise (strict one-way pipe, see ADR-0003).
_Avoid_: request, probe

**Response**:
An mDNS message with the QR bit set (QR=1). Contains answers, authority, and additional records. Forwarded from **Service interface** to **Discovery interface** only.
_Avoid_: reply, advertisement (advertisements are a subset of responses)

**Known-answer suppression**:
An mDNS optimization where a **Query** includes resource records the querier already knows, to prevent responders from re-sending them. Queries with known answers still have QR=0 and are classified as **Queries**.
_Avoid_: cached answers, piggybacked responses
