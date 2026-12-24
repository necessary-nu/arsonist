---
id [dec:ars:tls-publish]
epitome "Services share a host TCP port by TLS server name, through a proxy in its own network namespace that passes each stream on unterminated from the client's own address."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-12T16:33:00Z"
scope {
    elements ([arch:ars:stacks] [arch:ars:configuration] [arch:ars:network])
    rules (
        [spec:ars:req:stack.network.publish]
        [spec:ars:req:stack.network.tls]
        [spec:ars:req:stack.network.tls.names]
    )
}
edges {
    requires ([dec:ars:stacks] [dec:ars:service-vms])
    related_to ([dec:ars:network-names])
}
alternatives (
    {option "Have the proxy connect from its own address and tell each unit the client's with PROXY protocol v2.", rejected_because "Every unit would have to speak PROXY protocol, and trust it only from the proxy, to learn what a tcp publish gives it for nothing; an iroh relay or a UI server that does not would log and rate-limit by the proxy's address. Transparent connections keep a tls publish indistinguishable from a tcp one to the unit."}
    {option "A router unit in the stack that owns the port and forwards by SNI.", rejected_because "Every application that wants two names on one port would ship and configure its own router, the router would hold the port for services of other stacks too, and units behind it would see the router's address unless it too spoke PROXY protocol."}
    {option "Server names in the stack file.", rejected_because "Names are the deployment's, as network names are ([dec:ars:network-names]): a released stack file would carry a domain it cannot know, and two stacks could claim one name with nothing to decide between them."}
    {option "The proxy in the host's own network namespace, with an exception in the slot table that lets slots reach the host on tls ports (a mark the stack table sets and the slot table accepts in its input chain).", rejected_because "Slot traffic would reach a host process, which host.network.destination-isolation forbids, so that rule and host.network.stack-taps would change; builders would reach tls ports only once the revision cicada's provisioner embeds carried the slot-side change; and the proxy, which parses what any client sends, would hold CAP_NET_ADMIN or CAP_NET_RAW on the host's own network. Brendan chose the proxy's own namespace instead."}
    {option "The proxy in the host's own network namespace, with no reach from slots to tls ports.", rejected_because "A tls publish would not have the reach of a tcp one: builders could not reach a control plane by the public name it serves on 443, as they reach its tcp ports."}
    {option "Terminate TLS in the proxy.", rejected_because "The host would hold every unit's keys and answer ACME for them; units keep their own certificates and renewals by receiving the ClientHello untouched."}
)
consequences {
    accepted (
        "A stack file publishes `PORT/tls` alongside `tcp` and `udp`; any number of units on the host share a tls port, while a port is either tcp or tls."
        "The host's grant gives each service its server names and each port at most one default; names are unique on the host, checked when the configuration loads, so registration never meets two claims to one name."
        "arsonist-publish.service runs while any tls publish is registered: the proxy reads each ClientHello, picks the unit by its name, connects from the client's address and port, and splices the whole stream through; a ClientHello that is malformed, over 16 KiB or later than 10 seconds, or that picks no unit, is closed."
        "The proxy holds one /30 of stacks.subnet from the first tls publish on, and the host carries two policy rules (1442 and 1443), one route table (1443) and one connection-mark bit (0x20000000) for its answers."
        "The proxy runs as a dynamic user with CAP_NET_RAW and CAP_NET_BIND_SERVICE in its own namespace, reading nothing but its routes; the stack table lets its veth send only to the tls units' ports."
    )
    deferred (
        "Routing UDP or QUIC publishes by server name."
        "Routing by ALPN as well as by name."
        "IPv6 tls publishes, with the rest of stack networking."
    )
}
---

## Rationale

Brendan chose the proxy in a network namespace of its own on 2026-12-12,
over the proxy on the host's network with a slot-table exception, and over
leaving tls ports unreachable from slots, once an unprivileged experiment
showed transparent connections and answers routed back by connection mark
working from there.

cicada serves its UI and its iroh relay on 443, each under its own name
and each with its own Let's Encrypt certificate by TLS-ALPN-01. A publish
was a DNAT rule, so one unit owned a host port. Reading the server name
from the ClientHello is the one way to tell the two apart on one port
without holding their keys, and TLS-ALPN-01 sends the name it validates in
that ClientHello, so ACME needs nothing more.

The proxy is the only new thing on the data path, and it sits where a unit
would: behind a tap in the stacks subnet, reached by translation, confined
by the same table. The units see their clients' addresses because the proxy
connects as the client and the host routes the answers back to it by
connection mark, so no unit changes.

The host carried one policy rule at first. Brendan approved the second on
2026-12-24: without it, a strict reverse-path filter on the units' taps
drops their answers on a host that sets `src_valid_mark`, and clients time
out with nothing to say why. It answers only the filter's own lookups.

See the
[requirements](../../docs/spec/stacks.md) and the
[design](../../docs/design/stacks.md#publishing-by-server-name).
