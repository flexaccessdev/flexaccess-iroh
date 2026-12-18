# Shared iroh transport: design notes

Design notes for the iroh-based programs in this org. The guides for using
relays with ezvpn and flextunnel are on the website:
[Relays](https://flexaccess.dev/relays) and
[Self-host a relay](https://flexaccess.dev/relays/self-hosting).
These three ship different products but share one transport foundation — iroh
endpoints, relays, address lookup, and NAT traversal — so that layer is
documented once, here, next to the crate that implements it, instead of
drifting across three repos.

| Repo | What it is |
|---|---|
| [tunnel-rs] | TCP/UDP port forwarding over iroh. **Reference program for relay-only setups** |
| [ezvpn] | Full VPN (TUN device, IP routing) over iroh |
| [flextunnel] | SOCKS5/HTTP proxy and port forwarding over iroh |

## The shared crate

This design is also **code**, once: [`flexaccess-iroh`](../README.md), the
Rust crate in this repository, which all three programs depend on by git tag.
It carries `RelayConfig` (one
or more custom relays, a single one in reduced-redundancy mode) and the per-relay startup probe, the common endpoint
builder (and relay-only mode), endpoint creation that runs the probe beside
the endpoint and takes the relays that fail it out of the relay map, the server-side in-place home-relay failover that restores them, and
the TLS crypto provider (ML-KEM-1024 required between peers, no classical key
exchange anywhere) and the mutual, session-bound
ML-DSA-87 auth transcript over
[`flexaccess-keys`](https://github.com/flexaccessdev/flexaccess-keys). A fix to
any of that lands in the crate and reaches every program on its next tag bump,
instead of being ported by hand three times. The crate also carries the e2e
suites for this layer ([`e2e/`](../e2e/README.md), run in its CI), so a
product's own e2e suite only has to cover what the product adds.

What stays in each program is what makes it that program: ALPNs, handshake
formats, QUIC transport tuning, identity and key *files* (the crate takes
values, never paths), connection-path status UIs, and the serve loops that
run the failover alongside their accept loops. ezvpn, which builds on a fork of iroh, redirects the
crate's `iroh` to that fork with `[patch.crates-io]` so the graph holds one
`iroh`.

## Contents

- **[cryptography.md](cryptography.md)** — every algorithm the transport and
  its authentication use, mapped to NSA's post-quantum advisory: ML-KEM-1024
  required on accepted connections, the post-quantum hybrid X25519MLKEM768 to
  relays, mutual ML-DSA-87 session-bound authentication, what stays classical
  (iroh's Ed25519 endpoint identity, relay certificates), and what relay TLS
  still lacks for the CNSA 2.0 level.
- **[relays-and-address-lookup.md](relays-and-address-lookup.md)** — the core
  shared design. Default vs custom relays, how that single choice also decides
  whether n0 internet discovery is on, relay hints, the shared relay auth token,
  the strict per-relay startup probe, and relay-only mode. **Start here.**
- **[relay-failover.md](relay-failover.md)** — how a custom-relay server
  stays reachable when its home relay stops working: what iroh 1.1.0 recovers
  on its own, the in-place failover for the case it does not (take the wedged
  relay out of the relay map, restore it once connectable), how a process
  that starts during such an outage still comes online (take the relay the
  probe cannot connect out of the relay map), why that needs at least two custom relays (one runs in reduced-redundancy mode)
  and no address lookup service, and the crate's e2e suite that proves it,
  behind a relay-only and a live direct connection alike.
- **[nat-traversal-and-transport.md](nat-traversal-and-transport.md)** — what the
  three programs get from `iroh::Endpoint` and never implement themselves:
  connection establishment, hole punching and relay fallback, NAT traversal by
  NAT type (including symmetric NAT, and why Kubernetes networking depends on the
  CNI rather than on Kubernetes itself), the QUIC/TLS 1.3 encryption stack, and
  performance characteristics.
- **[self-hosting.md](self-hosting.md)** — development notes on self-hosting a
  relay: the checks that need a checkout of this crate or of tunnel-rs, and the
  measurements behind the website's
  [Self-host a relay](https://flexaccess.dev/relays/self-hosting) guide.
- **[relay-discovery-findings.md](relay-discovery-findings.md)** — the analysis
  (against iroh 1.0.2 internals) behind making internet discovery
  non-configurable and tying it to the relay mode.
- **[iroh-relay-connection-trace.md](iroh-relay-connection-trace.md)** — what
  actually happens on `endpoint.online()`, the relay WebSocket upgrade, and how
  to troubleshoot a relay by hand with `curl`.

## Relay-only and tunnel-rs

[tunnel-rs] is the reference implementation for relay-only deployments: it is the
only one of the three exposing relay-only as a first-class user-facing mode
(`--relay-only`), it carries the sequential per-relay failover dial path, and it
is the first consumer of the shared relay failover. The fully offline two-relay
suites that exercise the relay layer itself live with the crate
([`e2e/`](../e2e/README.md)); tunnel-rs's `run_e2e.sh --relay-only` is the
check that a real tunnel runs over a relay. When bringing up a self-hosted
relay, validate it with tunnel-rs first — the relay it proves out serves all
three programs. See [self-hosting.md](self-hosting.md#verifying-a-relay).

## Scope

In scope: anything about the iroh transport layer that is (or should be) the same
in all three — **relay configuration and validation**, address lookup and
discovery, NAT traversal behavior, relay operations.

Out of scope: each program's own architecture, protocol, authentication, and
**product-specific configuration** (tunnel sources and targets, VPN addressing,
proxy listeners, and every other setting that is not the iroh transport). Those
stay in their own repos. The app-independent ML-DSA-87 key format and tooling used
by those product-specific authentication protocols lives separately in
[`flexaccess-keys`](https://github.com/flexaccessdev/flexaccess-keys).

## Keeping this in sync

The three repos link here rather than duplicating this material, and they
depend on [`flexaccess-iroh`](../README.md) rather than carrying their own
copies of the code. When the shared relay/discovery behavior changes, change
the crate and these documents in the same pull request, tag a release, and
bump the tag in each program. Note any
deliberate per-repo divergence in the "Where this lives in each repo" table in
[relays-and-address-lookup.md](relays-and-address-lookup.md#where-this-lives-in-each-repo).

[tunnel-rs]: https://github.com/flexaccessdev/tunnel-rs
[ezvpn]: https://github.com/flexaccessdev/ezvpn
[flextunnel]: https://github.com/flexaccessdev/flextunnel
