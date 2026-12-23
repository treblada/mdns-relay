# ADR-0003: Optional One-Way Pipe Mode via forwarding.queries

ADR-0002 chose **one-way service visibility** over a **one-way pipe**: queries flow Discovery → Service so discovery-side devices can actively query service-side devices, and only responses flow back. That choice remains the default.

Some deployments need the strict guarantee ADR-0002 declined: no packet received on the discovery interface may ever be written to the service network. A discovery-side host must not be able to inject any traffic — including crafted queries — into the service segment.

We added the `forwarding.queries` configuration setting (default `true`):

- `true` (default): behavior is exactly ADR-0002 — one-way service visibility with active querying.
- `false`: discovery-side queries are dropped before address filtering. The relay becomes a one-way pipe: responses still flow Service → Discovery, so discovery-side devices passively learn from advertisements (startup announcements, goodbye packets, unsolicited responses), but their active queries go unanswered.

We chose a config setting over a separate mode or binary because:

1. **One code path**: the drop happens at the single classification choke point in packet processing, before filtering — the strict guarantee is structural, not a filter rule that could be bypassed or misconfigured.
2. **Backward compatibility**: existing configs lack the key and default to `true`, so upgrades change nothing.
3. **Operational visibility**: when disabled, the relay logs an info line at startup, and packet logs tag the drops with `reason="query_forwarding_disabled"`, so operators can distinguish a config-induced drop from a filter-induced drop at a glance.

The trade-off is the one ADR-0002 identified: with `forwarding.queries: false`, discovery-side devices cannot actively query service-side devices. Active browsing finds nothing new; only passive advertisements arrive. Deployments that need active querying must keep the default. This amends ADR-0002, which rejected the one-way pipe as the only mode — it remains rejected as the default, but is now available as an explicit opt-in.
