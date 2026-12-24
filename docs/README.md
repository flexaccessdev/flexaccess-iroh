# Shared iroh transport: design notes

Design notes for the transport layer FlexAccess applications share: iroh
endpoints, relays, address lookup, and NAT traversal. It is documented once,
here, next to the crate that implements it. The guides for using relays are on
the website: [Relays](https://flexaccess.dev/relays) and
[Self-host a relay](https://flexaccess.dev/relays/self-hosting).

## The shared crate

This design is also **code**, once: [`flexaccess-iroh`](../README.md), the
Rust crate in this repository, which applications depend on by git tag.
It carries `RelayConfig` (one
or more custom relays, a single one in reduced-redundancy mode) and the per-relay startup probe, the common endpoint
builder (and relay-only mode), endpoint creation that runs the probe beside
the endpoint and takes the relays that fail it out of the relay map, the server-side in-place home-relay failover that restores them, and
the TLS crypto provider (ML-KEM-1024 required between peers, no classical key
exchange anywhere) and the mutual, session-bound
ML-DSA-87 auth transcript over
[`flexaccess-keys`](https://github.com/flexaccessdev/flexaccess-keys). A fix to
any of that lands in the crate and reaches every application on its next tag
bump, instead of being ported by hand. The crate also carries the e2e
suites for this layer ([`e2e/`](../e2e/README.md), run in its CI), so a
product's own e2e suite only has to cover what the product adds.

What stays in each application is what makes it that application: ALPNs, handshake
formats, QUIC transport tuning, identity and key *files* (the crate takes
values, never paths), connection-path status UIs, and the serve loops that
run the failover alongside their accept loops. An application on a fork of iroh
redirects the crate's `iroh` to that fork with `[patch.crates-io]` so the graph
holds one `iroh`.

## Contents

- **[cryptography.md](cryptography.md)** — every algorithm the transport and
  its authentication use, mapped to NSA's post-quantum advisory: ML-KEM-1024
  required on accepted connections, the post-quantum hybrid X25519MLKEM768 to
  relays, mutual ML-DSA-87 session-bound authentication, what stays classical
  (iroh's Ed25519 endpoint identity, relay certificates), and what relay TLS
  still lacks for the CNSA 2.0 level.
- **[relays-and-address-lookup.md](relays-and-address-lookup.md)** — the core
  shared design. Default vs custom relays, n0 internet discovery and mDNS,
  relay hints, the shared relay auth token,
  the strict per-relay startup probe, and relay-only mode. **Start here.**
- **[relay-failover.md](relay-failover.md)** — how a custom-relay server
  stays reachable when its home relay stops working: what iroh 1.1.0 recovers
  on its own, the in-place failover for the case it does not (take the wedged
  relay out of the relay map, restore it once connectable), how a process
  that starts during such an outage still comes online (take the relay the
  probe cannot connect out of the relay map), why that needs at least two custom relays (one runs in reduced-redundancy mode)
  and no address lookup service, and the crate's e2e suite that proves it,
  behind a relay-only and a live direct connection alike.
- **[nat-traversal-and-transport.md](nat-traversal-and-transport.md)** — what an
  application gets from `iroh::Endpoint` and never implements itself:
  connection establishment, hole punching and relay fallback, NAT traversal by
  NAT type (including symmetric NAT, and why Kubernetes networking depends on the
  CNI rather than on Kubernetes itself), the QUIC/TLS 1.3 encryption stack, and
  performance characteristics.
- **[self-hosting.md](self-hosting.md)** — development notes on self-hosting a
  relay: the checks that need a checkout of this crate, and the
  measurements behind the website's
  [Self-host a relay](https://flexaccess.dev/relays/self-hosting) guide.
- **[relay-discovery-findings.md](relay-discovery-findings.md)** — the analysis
  (against iroh 1.0.2 internals) behind turning internet discovery off
  with custom relays.
- **[iroh-relay-connection-trace.md](iroh-relay-connection-trace.md)** — what
  actually happens on `endpoint.online()`, the relay WebSocket upgrade, and how
  to troubleshoot a relay by hand with `curl`.

## Scope

In scope: anything about the iroh transport layer that is (or should be) the same
in every application — **relay configuration and validation**, address lookup and
discovery, NAT traversal behavior, relay operations.

Out of scope: each application's own architecture, protocol, authentication, and
**product-specific configuration** (tunnel sources and targets, VPN addressing,
proxy listeners, and every other setting that is not the iroh transport). Those
stay in their own repos. The app-independent ML-DSA-87 key format and tooling used
by those product-specific authentication protocols lives separately in
[`flexaccess-keys`](https://github.com/flexaccessdev/flexaccess-keys).

## Keeping this in sync

Applications link here rather than duplicating this material, and depend on
[`flexaccess-iroh`](../README.md) rather than carrying their own copies of the
code. When the shared relay/discovery behavior changes, change the crate and
these documents in the same pull request and tag a release. What a particular
application sets or exposes is documented in its own repo, not here.
