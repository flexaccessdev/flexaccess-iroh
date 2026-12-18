# Self-hosting a relay: development notes

The guide to running an iroh relay for ezvpn and flextunnel is on the website:
**[Self-host a relay](https://flexaccess.dev/relays/self-hosting)** — a local
relay for testing, a relay with its own TLS, a relay behind a Cloudflare
Tunnel, the relay access token, the relay's own `relay_urls`, and checking a
relay with `curl` and `openssl`. How the tools use relays, and their settings,
are on [Relays](https://flexaccess.dev/relays).

This page keeps what the website does not: the checks that need a checkout of
this crate or of [tunnel-rs], and the measurements behind the guide. It
applies to [tunnel-rs], [ezvpn], and [flextunnel] alike; the relay design is in
[relays-and-address-lookup.md](relays-and-address-lookup.md).

## Production relay with TLS

The programs reach an `https://` or `wss://` relay only over TLS 1.3 with an
AES-GCM suite and a post-quantum key exchange, X25519MLKEM768 or ML-KEM-1024
(see [cryptography.md](cryptography.md#tls-requirements-for-https-relays)).
iroh-relay's own TLS offers the hybrid since 1.7.0; Cloudflare's edge does by
default. The website shows the setup and an `openssl s_client` check of the
key exchange:
[Post-quantum TLS](https://flexaccess.dev/relays/self-hosting#post-quantum-tls).

This crate's e2e harness makes the handshake on the programs' own TLS
provider and verifies the relay's certificate and hostname as they do:

```bash
cargo run --example e2e -- relay-tls https://relay.example.com
```

A relay that fails it answers `curl` and a browser, which fall back to a
classical key exchange, while the programs report it at startup as
`did not come online within 10s: no home relay selected`; `relay-tls` prints
`FAILED: TLS handshake: received fatal alert: HandshakeFailure`.

Behind a Cloudflare Tunnel the client's TLS ends at Cloudflare's edge, so any
iroh-relay version meets the requirement. Checked on 2026-12-10 with
iroh-relay 1.7.0 and cloudflared 2026.8.2 behind a quick tunnel, with and
without `--post-quantum`: clients settle on X25519MLKEM768 with the edge, and
cloudflared logs `Tunnel connection curve preferences: [X25519MLKEM768 …]`.

## Relay access token

The website covers generating the token, the relay's `access.shared_token` and
`IROH_RELAY_ACCESS_TOKEN`, and rotation:
[Relay access token](https://flexaccess.dev/relays/self-hosting#relay-access-token).
The rules on the programs' side — custom relays only, `https://` or `wss://`
across a network, `http://` or `ws://` only at a loopback address or
`localhost` — are in
[relays-and-address-lookup.md](relays-and-address-lookup.md#optional-shared-relay-token).

The loopback exception holds while the endpoint dials the relay itself:

- **No HTTP proxy on that endpoint.** iroh sends a loopback relay connection
  through an HTTP proxy set on the endpoint (`proxy_url` or `proxy_from_env`
  on its builder) as well, and the proxy then reads the token in the clear.
  None of the three programs sets one.
- **No custom DNS resolver on that endpoint, for `localhost`.** A resolver
  set with `dns_resolver` on the endpoint's builder resolves the relay host
  in place of iroh's default one, and may answer `localhost` with an address
  off the machine. A loopback IP address (`http://127.0.0.1:3340`) is not
  resolved at all. None of the three programs sets a resolver.

| Repo | Config key | CLI | Env |
|---|---|---|---|
| [tunnel-rs] | `[iroh].relay_auth_token` | `--relay-auth-token` | `TUNNEL_RS_RELAY_AUTH_TOKEN` |
| [ezvpn] | `[iroh].relay_auth_token` | `--relay-token` (client) | — |
| [flextunnel] | `relay_auth_token` | `--relay-auth-token` | — |

The per-relay startup probe validates the token: a relay that rejects it never
comes online, is named in a warning and taken out of the relay map, and
startup fails once no relay accepts it.

## Relay URLs and relay protocol v3

iroh 1.6.0 and iroh-relay 1.6.0 added relay protocol v3, in which a client
signs the relay's challenge together with the URL it dialed. The relay accepts
such a signature only for a URL in its `relay_urls`; the website says how to
set it ([The relay's own URLs](https://flexaccess.dev/relays/self-hosting#relay-urls)).
Details the guide leaves out:

- The relay still serves v1 and v2 beside v3; `min_protocol_version =
  "iroh-relay-v3"` (top level, with URLs configured or derived) makes it
  refuse clients without v3, which is any program built on iroh before 1.6.0.
- With `relay_urls` unset, iroh-relay derives one from `tls.hostname`
  (`https://<hostname>/`, with the `https_bind_addr` port when that is not
  443). Nothing is derived with `--dev`, without `[tls]`, without
  `tls.hostname`, or with `https_bind_addr` on port 0; the relay then logs
  `no relay_urls configured, relay protocol v3 is disabled` and serves v2.
- The URL is checked in the challenge-response handshake only, the one a
  client falls back to when TLS does not reach the relay itself (plain HTTP,
  or a front that terminates TLS). A relay that terminates TLS itself
  authenticates a client from the TLS session first (iroh-relay 1.6.0,
  `protos/handshake.rs`), and then `relay_urls` is not consulted.
- Checked on 2026-12-03 with iroh-relay 1.6.0: a tokenless plain-HTTP relay
  with `relay_urls = ["http://127.0.0.1:<port>/"]` served a client configured
  with that URL and denied one configured with `http://localhost:<port>`
  (`authentication denied by the relay (signature invalid)`).

## Verifying a relay

The website checks a relay with `curl` (`/healthz`, the WebSocket upgrade) and
then with a server's startup:
[Check a relay](https://flexaccess.dev/relays/self-hosting#verify). With a
checkout, these go further.

**End to end, with tunnel-rs**, the reference relay-only path. It runs a real
tunnel over the relay with direct paths disabled, so a pass means the relay
alone carried the traffic:

```bash
# From a tunnel-rs checkout
./test-scripts/run_e2e.sh --relay-url https://relay.example.com --relay-only
```

For a relay with `access.shared_token`, give tunnel-rs the token through
`TUNNEL_RS_RELAY_AUTH_TOKEN` or `--relay-auth-token`; without it the relay
rejects the connection and startup fails. This run is the real token check:
the WebSocket upgrade answers `101` before the relay checks the token (see
[iroh-relay-connection-trace.md](iroh-relay-connection-trace.md)).

**This crate's own relay-only suite**, the shared endpoint builder and auth
transcript through the relay with nothing product-specific on top:

```bash
./e2e/run_e2e.sh --relay-url https://relay.example.com --relay-only
```

**Two-relay failover**, fully offline against local `iroh-relay --dev`
instances: iroh's own re-homing, the shared in-place failover, and starting
during an outage (see [relay-failover.md](relay-failover.md)):

```bash
cargo install iroh-relay --features server   # one-time
./e2e/run_relay_failover.sh
```

## Plain-HTTP relays

A plain-HTTP relay (`http://localhost`, `http://127.0.0.1`) has no TLS, so the
post-quantum key-exchange requirement does not apply to it. Checked on
2026-12-17 with a local `iroh-relay --dev` (1.6.0): an endpoint came online on
`http://localhost:<port>`, and a relay-only client authenticated and echoed
through it. `--dev` serves no QUIC address discovery, so an endpoint with it on
waits out iroh's 3 s probe timeout first.

## Relay behavior

The relay is used for both **signaling and coordination** and as a **data
transport fallback**: the first connection goes through it, iroh then attempts
coordinated hole punching, and traffic moves to a direct path when that works
and stays on the relay when it does not. How often hole punching succeeds
depends on NAT type and filtering on both sides, the address family, and any
upstream CGNAT; see
[nat-traversal-and-transport.md](nat-traversal-and-transport.md#nat-traversal-capability-by-nat-type).
iroh has no signaling-only mode, so size a relay's bandwidth for the traffic of
peers that cannot hole-punch.

[tunnel-rs]: https://github.com/flexaccessdev/tunnel-rs
[ezvpn]: https://github.com/flexaccessdev/ezvpn
[flextunnel]: https://github.com/flexaccessdev/flextunnel
