# Self-Hosting Iroh Infrastructure

How to self-host iroh relay servers for fully independent operation. This
applies to [tunnel-rs], [ezvpn], and [flextunnel] alike — they share the relay
design described in
[relays-and-address-lookup.md](relays-and-address-lookup.md).

Configuring any custom relay disables internet discovery automatically, so a
self-hosted relay is all the infrastructure you need: **no discovery service, no
contact with public iroh infrastructure.**

> **Reference program: [tunnel-rs].** It is the only one of the three with a
> first-class relay-only mode (`--relay-only`) and a fully offline two-relay e2e
> suite, which makes it the fastest way to prove a freshly deployed relay
> actually works before pointing a VPN or proxy at it. The verification commands
> below use it for that reason; the resulting relay serves all three programs.

## Before you start: the startup contract

Every configured custom relay is probed **individually** at startup. Each
relay whose probe fails is named in a warning and taken out of the relay map
until the server's failover finds it connectable again (a client keeps it out
for its lifetime), unless the endpoint is connected through it or it is the
last relay left. The process refuses to start when every probe fails and the
endpoint is not connected, or when the endpoint is still not online 10 s after
startup began or a probe last took a relay out of the map (13 s and 16 s with
QUIC address discovery on and direct paths enabled, to cover iroh's 3 s QAD
probe timeout per net report; only taking a relay out restarts the window), with any probe still running then waited for first. A startup timeout does not by
itself mean that every relay failed its probe. A dead backup relay is therefore loud at startup but not fatal, so
watch the logs: a relay list that is only half up has no failover left. **One custom relay is enough.**
Failover requires at least two distinct relays. A single-relay configuration
logs a warning about reduced redundancy. Configure **both sides with the full list**.
See the warning in
[relays-and-address-lookup.md](relays-and-address-lookup.md#custom-relays)
and [relay-failover.md](relay-failover.md).

## Quick start: local relay

```bash
cargo install iroh-relay --version 1.0.2
iroh-relay --dev  # local testing on http://localhost:3340
```

> **Ports (verified against iroh-relay 1.0.2):** `--dev` runs the relay over
> plain HTTP on port **3340** (`http_bind_addr`) and starts a Prometheus
> **metrics** server on **9090** (`metrics_bind_addr`); it does **not** start a
> QUIC endpoint, because QUIC address discovery requires TLS, which `--dev`
> ignores. If port 9090 is already in use (e.g. by Cockpit), turn the metrics
> server off with `enable_metrics = false` in a config file, or move it with
> `metrics_bind_addr = "127.0.0.1:9099"` — `--dev` still honors non-TLS config
> fields. For production with TLS the relay serves HTTP on **80**, HTTPS on
> **443**, and QUIC address discovery on **7842** (`quic_bind_addr`) when
> `enable_quic_addr_discovery = true`.

> [!NOTE]
> **Plain-HTTP relays still work on flexaccess-iroh 0.4.0**, `http://localhost`
> and `http://127.0.0.1` alike. The post-quantum key exchange that 0.4.0
> requires (see [below](#production-relay-with-tls)) applies only to a relay
> reached over TLS; iroh dials an `http://` or `ws://` relay URL without TLS,
> so nothing about the key exchange applies to it. Checked on 2026-12-17 with
> a local `iroh-relay --dev` (1.6.0): an endpoint came online on
> `http://localhost:<port>`, and a relay-only client authenticated and
> echoed through it. Two limits come with it:
>
> - **A relay auth token only on this machine.** Since 0.4.1 a token is
>   accepted with an `http://` or `ws://` relay URL whose host is a loopback
>   address or `localhost`, and refused with any other (`relay_auth_token
>   requires https:// or wss:// relay URLs, or http:// or ws:// ones on this
>   machine`): iroh sends the token as a header on the relay connection,
>   readable to anyone on the path without TLS. 0.1.0 to 0.4.0 refused it on
>   loopback too. See [Relay access token](#relay-access-token).
> - **No QUIC address discovery.** `--dev` serves none, so an endpoint with
>   QAD on (the default) waits out iroh's 3 s probe timeout before it comes
>   online. Turn QAD off for such relays to skip the wait
>   ([relays-and-address-lookup.md](relays-and-address-lookup.md#quic-address-discovery-on-custom-relays)).

> [!NOTE]
> **Endpoint-ID allowlisting is usually the wrong tool here.** iroh-relay 1.0.2
> *does* support `access.allowlist` and `access.denylist` (lists of
> `EndpointId`s), alongside `access.http` for an external authorization endpoint.
> But all three programs give clients **ephemeral** endpoint identities that
> change on every run, so a static allowlist cannot enumerate them and would
> reject legitimate clients — only long-lived identities (a server's
> `secret_file`) are stable enough to list.
>
> Primary access control therefore belongs to each program's own application
> authentication — ML-DSA-87 public-key auth in tunnel-rs and flextunnel, the VPN
> handshake in ezvpn — with the [shared bearer token](#relay-access-token) below
> gating the relay itself. `access.allowlist` / `access.denylist` remain useful as
> defense in depth where the identities *are* stable (pinning a known set of
> servers, or blocking a specific abusive endpoint).

## Production relay with TLS

Clients reach a relay at an `https://` or `wss://` URL only over **TLS 1.3**
with an AES-GCM suite and a post-quantum key exchange, the hybrid
X25519MLKEM768 or ML-KEM-1024 (see
[cryptography.md](cryptography.md#tls-requirements-for-https-relays)). They
offer no classical key exchange, so there is nothing to fall back to. A
plain-HTTP relay has no TLS and none of this applies to it (see
[Quick start](#quick-start-local-relay)).
iroh-relay's own TLS offers the hybrid **since 1.7.0**, and Cloudflare's edge
does by default; an earlier iroh-relay serving its own TLS, or a proxy in
front of the relay limited to TLS 1.2 or to classical key exchange (X25519,
P-256, P-384), makes every client's startup probe and `/healthz` check fail
against a healthy relay.

> [!IMPORTANT]
> **Upgrade a relay that serves its own TLS to iroh-relay 1.7.0 before the
> programs move to flexaccess-iroh 0.4.0** (iroh 1.7). A 1.7.0 relay still
> serves older clients, which offer X25519; a 0.4.0 client does not reach a
> relay before 1.7.0. A relay behind a Cloudflare Tunnel needs no upgrade for
> this: the client's TLS ends at Cloudflare's edge.

```bash
cargo install iroh-relay --version 1.7.0 --features server
iroh-relay --config-path relay.toml   # -c is the short form; there is no --config
```

Check the key exchange a client gets with this repository's e2e harness, which
makes the handshake on the programs' own TLS provider and verifies the relay's
certificate and hostname as they do. OpenSSL 3.5 or later, given the groups
and cipher suites that provider offers, shows the key exchange alone: the
command below prints the group even when the certificate does not verify.

```bash
cargo run --example e2e -- relay-tls https://relay.example.com
# The key exchange only, not the certificate:
openssl s_client -connect relay.example.com:443 -tls1_3 \
  -groups MLKEM1024:X25519MLKEM768 \
  -ciphersuites TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256 </dev/null 2>/dev/null \
  | grep 'Negotiated TLS1.3 group'      # Negotiated TLS1.3 group: X25519MLKEM768
```

A relay that fails this check answers `curl` and a browser, which fall back to
a classical key exchange, while the programs report it at startup as
`did not come online within 10s: no home relay selected`: the TLS handshake of
every probe is refused, so the relay never becomes a home relay. `relay-tls`
then prints `FAILED: TLS handshake: received fatal alert: HandshakeFailure`.

Example `relay.toml`:

```toml
# Enable QUIC address discovery
enable_quic_addr_discovery = true

# TLS configuration (required for production)
[tls]
cert_mode = "Manual"
manual_cert_path = "/etc/letsencrypt/live/relay.example.com/fullchain.pem"
manual_key_path = "/etc/letsencrypt/live/relay.example.com/privkey.pem"

# Alternative: use Let's Encrypt automatic certificates
# [tls]
# cert_mode = "LetsEncrypt"
# hostname = "relay.example.com"
```

Keep UDP 7842 reachable from where clients run: with QUIC address discovery on
(the default), every endpoint probes it on the custom relays, and relays that
do not answer can delay an endpoint's start by up to iroh's 3 s probe timeout. The
setting is all or none (`RelayConfig::with_quic_addr_discovery`), so a relay
list mixing this setup with the Cloudflare Tunnel one below pays that timeout
for the tunnelled relays, or turns QUIC address discovery off for all.

## Simple production setup: relay behind Cloudflare Tunnel (single TCP port)

If you don't want to manage TLS certificates or open inbound ports, run the
relay over **plain HTTP on a single TCP port** and let Cloudflare Tunnel
terminate TLS at the edge and forward decrypted HTTP to it. Only outbound
connectivity is needed on the relay host — no public IP, no 443, no QUIC/UDP.

**How it works:** omitting the `[tls]` section makes iroh-relay serve *all*
services (the `/relay` WebSocket and the `healthz` routes) over plain HTTP on
`http_bind_addr`. QUIC address discovery defaults to off, so no TLS is required
and the relay starts cleanly without `--dev`. This is the non-`--dev` equivalent
of the local dev config — verified against iroh-relay 1.0.2.

```toml
# Plain-HTTP relay on 3340 (the non-dev default is port 80). Must match the
# cloudflared ingress service and the relay URL the clients use.
http_bind_addr = "[::]:3340"

# Metrics server defaults to port 9090 and often collides with other services;
# turn it off (or move it to a private address you do NOT expose via the tunnel).
enable_metrics = false
# metrics_bind_addr = "127.0.0.1:9099"

# Recommended for a publicly reachable relay: require a bearer token.
# Generate a real one before starting (see "Relay access token" below) — never
# ship the literal placeholder:
# access.shared_token = ["<paste output of: openssl rand -base64 32>"]
```

**1. Run the relay** (no `--dev`):

```bash
iroh-relay -c relay-prod.toml
```

**2. Point cloudflared at it.** The tunnel's ingress must forward the hostname
to `http://localhost:3340`. With a token-based (dashboard-managed) tunnel this
is one line in the dashboard; for a locally-managed tunnel, `config.yml`:

```yaml
tunnel: <tunnel-uuid>
credentials-file: /root/.cloudflared/<tunnel-uuid>.json

ingress:
  - hostname: relay.example.com
    service: http://localhost:3340
  - service: http_status:404
```

```bash
# Locally-managed tunnel:
cloudflared tunnel run <tunnel-name>
# Or dashboard/token-managed tunnel:
cloudflared tunnel run --token <token>
```

**3. Verify** end to end (see [Verifying a relay](#verifying-a-relay) below).

> [!NOTE]
> No paid Cloudflare plan or HTTP/1.1 override is needed — the iroh relay client
> sends no TLS ALPN, so Cloudflare's edge negotiates HTTP/1.1 and the WebSocket
> upgrade works through both quick and named tunnels. A bare
> `curl https://relay.example.com/relay` returning `400` is expected (the relay
> answers 400 to any non-WebSocket request); it is not a tunnel problem. See
> [iroh-relay-connection-trace.md](iroh-relay-connection-trace.md) for the full
> trace.

> **Post-quantum key exchange:** the client's TLS ends at Cloudflare's edge,
> which speaks X25519MLKEM768, so this setup meets the clients' TLS
> requirement with any iroh-relay version behind it. The second leg, cloudflared
> to Cloudflare, prefers the same hybrid and can fall back to P-256; run
> cloudflared with `--post-quantum` to refuse the fallback
> (`cloudflared tunnel --post-quantum run …`). The third, cloudflared to the
> relay, is plain HTTP on the host. Checked on 2026-12-10 with iroh-relay 1.7.0
> and cloudflared 2026.8.2 behind a quick tunnel, with and without
> `--post-quantum`: clients settle on X25519MLKEM768 with the edge, and
> cloudflared logs `Tunnel connection curve preferences: [X25519MLKEM768 …]`.

> **Trade-off:** this routes all relayed traffic through Cloudflare and, because
> there is no QUIC endpoint, disables QUIC address discovery (one of the signals
> iroh uses to help peers hole-punch to a direct connection). For a relay whose
> job is a pure relay-only fallback this is fine; if you want to maximize direct
> P2P success, use the TLS + QUIC production config above instead. Configure
> the programs with QUIC address discovery off for such relays
> (`RelayConfig::with_quic_addr_discovery(false)`): left on, iroh probes them
> for it and an endpoint's start can wait up to its 3 s probe timeout (see
> [relays-and-address-lookup.md](relays-and-address-lookup.md#quic-address-discovery-on-custom-relays)).

## Relay access token

For a publicly reachable relay, require a shared bearer token so only your
deployments can use it. **Generate a unique secret before first start** — a
guessable or copy-pasted token is the same as having no access control:

```bash
openssl rand -base64 32   # or: head -c 32 /dev/urandom | base64
```

Put it in the config file:

```toml
access.shared_token = ["<the generated secret>"]
```

…or keep it out of the config entirely by setting the environment variable, which
**takes precedence over `access.shared_token`** and sets a single allowed token:

```bash
IROH_RELAY_ACCESS_TOKEN="<the generated secret>" iroh-relay -c relay-prod.toml
```

Either way the relay refuses to start if the token list is empty or contains an
empty string, so a misconfigured token fails loudly rather than silently
disabling access control. Use the config-file form (which accepts a *list*) when
you need to rotate: serve both the old and new token, migrate the clients, then
drop the old one.

Then configure the same token on **both** sides of every program. It is only
ever accepted alongside custom relay URLs — supplying it without them is a hard
configuration error in all three programs. So is supplying it with a relay URL
that is dialed without TLS (`http://` or `ws://`) across a network: the token
is a header on the relay connection, and without TLS anyone on the path reads
it. A relay with a token is reached over the network at an `https://` URL (its
own TLS, or the proxy or tunnel in front of it).

The exception, since flexaccess-iroh 0.4.1, is a relay on the same machine: an
`http://` or `ws://` URL whose host is a loopback address (`127.0.0.0/8`,
`::1`) or `localhost` takes a token, since that connection never leaves the
host (iroh's default resolver answers `localhost` with loopback itself,
whatever DNS says). This is
what lets a program's server run beside a relay behind a Cloudflare Tunnel,
which serves plain HTTP on the host: the server dials
`http://localhost:3340`, the clients dial `https://relay.example.com` through
the tunnel, and both send the same token. Three things to keep in mind:

- **No HTTP proxy on that endpoint.** iroh sends a loopback relay connection
  through an HTTP proxy set on the endpoint (`proxy_url` or `proxy_from_env`
  on its builder) as well, and the proxy then reads the token in the clear.
  None of the three programs sets one.
- **No custom DNS resolver on that endpoint, for `localhost`.** A resolver
  set with `dns_resolver` on the endpoint's builder resolves the relay host
  in place of iroh's default one, and may answer `localhost` with an address
  off the machine, where the token goes in the clear. A loopback IP address
  (`http://127.0.0.1:3340`) is not resolved at all. None of the three
  programs sets a resolver.
- **List both URLs in the relay's `relay_urls`** once it has the list (see
  [Relay URLs](#relay-urls-relay_urls-iroh-relay-160-and-later)):
  a relay behind a tunnel checks the URL each client dialed, so
  `relay_urls = ["https://relay.example.com/", "http://localhost:3340/"]`.
  `localhost` and `127.0.0.1` are different entries.

| Repo | Config key | CLI | Env |
|---|---|---|---|
| [tunnel-rs] | `[iroh].relay_auth_token` | `--relay-auth-token` | `TUNNEL_RS_RELAY_AUTH_TOKEN` |
| [ezvpn] | `[iroh].relay_auth_token` | — | — |
| [flextunnel] | `relay_auth_token` | `--relay-auth-token` | — |

The token rides the relay WebSocket upgrade as `Authorization: Bearer <token>`,
which means the per-relay startup probe validates it: a relay that rejects the
token never comes online, is named in a warning and taken out of the relay map,
and startup fails once no relay accepts it.

## Relay URLs (`relay_urls`, iroh-relay 1.6.0 and later)

iroh 1.6.0 and iroh-relay 1.6.0 add relay protocol v3, in which a client signs
the relay's challenge together with the URL it dialed, so that a malicious
relay cannot replay the signature to another relay. The relay accepts such a
signature only for a URL in its `relay_urls`. The setting needs iroh-relay
1.6.0 or later, so upgrade the relay first (to 1.7.0, which a relay serving
its own TLS needs anyway; see [Production relay with TLS](#production-relay-with-tls)):

```bash
cargo install iroh-relay --version 1.7.0 --features server
```

```toml
# Every public URL clients dial this relay at. At the top level of the file,
# above any table header such as [tls]: below one it is read as a field of
# that table and ignored.
relay_urls = ["https://relay.example.com/"]
```

The relay still serves v1 and v2 beside v3, so listing its URLs does not by
itself make it refuse a replayed signature. A relay that must refuse them
requires v3, also at the top level and only with URLs configured or derived:

```toml
min_protocol_version = "iroh-relay-v3"
```

That rejects every client without v3, which is any program built on iroh
before 1.6.0.

The relay offers v3 only when it has such a list. When `relay_urls` is unset,
iroh-relay derives one from `tls.hostname` (`https://<hostname>/`, with the
`https_bind_addr` port when that is not 443), so a relay with `tls.hostname`
set negotiates v3 on 1.6.0 with no further configuration. The derived port is
the one the relay binds, not the one clients dial: where they differ (a port
forward from 443 to another `https_bind_addr` port, say), or where clients use
another hostname, the derived URL is not the public one, and a client that
authenticates by challenge (see below) is denied. Set `relay_urls` explicitly
whenever the public URLs differ from the derived ones. Nothing is derived
with `--dev`, without a `[tls]` section, without `tls.hostname`, or with
`https_bind_addr` on port 0 (a port the system picks, so the relay does not
know its public one). Only then, with no list configured and none derived,
does the relay log `no relay_urls configured, relay protocol v3 is disabled`
and serve v2 as before. The Cloudflare Tunnel setup above is such a relay: it
stays on v2 until `relay_urls` is set.

The URL is checked in the challenge-response handshake only, the one a client
falls back to when TLS does not reach the relay itself: a plain-HTTP relay, or
one behind a front that terminates TLS, such as a Cloudflare Tunnel. A relay
that terminates TLS itself authenticates a client from the TLS session first
(iroh-relay 1.6.0, `protos/handshake.rs`), and when that succeeds `relay_urls`
is not consulted. A browser client cannot authenticate that way and always
takes the challenge.

Where the URL is checked, **list every URL clients dial**. URLs are compared
in a canonical form made of scheme, host, port and path: `wss://` equals
`https://` and `ws://` equals `http://`, and the hostname's case, a trailing
dot on it, a default port and a trailing slash on the path do not matter.
Userinfo, a query and a fragment are not compared at all. A second hostname
for the same relay, a port other than the default (a port forward, say) and a
path prefix each need an entry of their own.

A client whose URL fails that check is denied, and the programs report it as
`authentication denied by the relay (signature invalid)`. The auth token is
not the cause: a rejected token reads `not authorized`. Checked on 2026-12-03
with iroh-relay 1.6.0: a tokenless plain-HTTP relay with
`relay_urls = ["http://127.0.0.1:<port>/"]` served a client configured with
that URL and denied one configured with `http://localhost:<port>`.

## Verifying a relay

**End to end, with tunnel-rs** (the reference relay-only path — this exercises a
real tunnel over the relay with direct P2P disabled, so a pass means the relay
alone is carrying traffic):

```bash
# From a tunnel-rs checkout
./test-scripts/run_e2e.sh --relay-url https://relay.example.com --relay-only
```

> The snippets in this section assume a **tokenless** relay. If the relay has
> `access.shared_token` set, the token must also be supplied — for tunnel-rs, via
> `TUNNEL_RS_RELAY_AUTH_TOKEN` or `--relay-auth-token` (see the table above);
> without it the relay rejects the connection and startup fails.

**Two-relay failover behavior** (iroh's own re-homing, the shared in-place
failover, and starting during an outage, see
[relay-failover.md](relay-failover.md)), fully offline, against local
`iroh-relay --dev` instances. This lives with the crate, not with tunnel-rs:

```bash
# From a flexaccess-iroh checkout (cargo install iroh-relay --features server first)
./e2e/run_relay_failover.sh
```

**Just the HTTP/WebSocket upgrade**, without running a tunnel. `--no-alpn`
disables the TLS ALPN extension, matching what the iroh relay client sends:

```bash
# Should return 101 Switching Protocols, with the relay protocol version the
# relay selected in the response's sec-websocket-protocol header
curl -v --no-alpn \
  -H "Connection: Upgrade" \
  -H "Upgrade: websocket" \
  -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
  -H "Sec-WebSocket-Version: 13" \
  -H "Sec-WebSocket-Protocol: iroh-relay-v3, iroh-relay-v2, iroh-relay-v1" \
  -H "Authorization: Bearer $IROH_RELAY_TOKEN" \
  https://relay.example.com/relay
```

The offer is the one an iroh 1.6.0 client makes. The relay answers
`sec-websocket-protocol: iroh-relay-v3` when it has
[relay URLs](#relay-urls-relay_urls-iroh-relay-160-and-later) and
`iroh-relay-v2` when it has none. A relay that requires v3 answers `426 Upgrade
Required` to an offer without `iroh-relay-v3` (checked on 2026-12-03 with
iroh-relay 1.6.0).

> [!IMPORTANT]
> **A 101 does not mean your token was accepted.** This checks the HTTP and
> WebSocket upgrade only — that the relay (and anything proxying it) is reachable
> and speaks the upgrade correctly. In iroh-relay 1.0.2 the server returns `101
> Switching Protocols` *before* the relay handshake runs, and the access-control
> check (`access.shared_token`, `allowlist`, `denylist`, `http`) happens after
> that, inside the relay protocol handshake. A relay with a token configured
> answers `101` to this request even with the `Authorization` header omitted or
> wrong; the connection is dropped a moment later.
>
> Validating the token needs a relay-protocol-aware client configured with it —
> which is exactly what the per-relay startup probe is, so **the end-to-end
> tunnel-rs run above is the real token check.** Include the header here anyway,
> so the command matches what a genuine client sends.

A bare `curl https://relay.example.com/relay` returns `400 Bad Request` — that is
the relay answering any non-WebSocket request, not a proxy problem. Only the full
upgrade request above is a meaningful reachability check. The relay's `/healthz`
route is likewise unauthenticated, so it too confirms the relay is *up* and
nothing more.

## Using your infrastructure

Point both sides at the relay. Exact flags differ per program; the shape is the
same:

```bash
# tunnel-rs
tunnel-rs server --relay-url https://relay.example.com \
  --secret-file ./server.key --allowed-tcp 127.0.0.0/8 \
  --authorized-clients-file ./authorized_clients

tunnel-rs client --relay-url https://relay.example.com \
  --server-node-id <ID> --source tcp://127.0.0.1:22 \
  --target 127.0.0.1:2222 --private-key-file ./client.key
```

For ezvpn and flextunnel, set `relay_urls` (plus `relay_auth_token` if used) in
the server and client config files. See each repo's own configuration docs.

## Relay behavior

The relay is used for both **signaling/coordination** and as a **data transport
fallback**:

1. The initial connection goes through the relay for signaling.
2. iroh attempts coordinated hole punching (similar to libp2p's DCUtR).
3. If it succeeds, traffic flows directly between peers. How often that happens
   varies with network conditions — NAT type and filtering behavior on both
   sides, address family, and any upstream CGNAT all matter; see
   [nat-traversal-and-transport.md](nat-traversal-and-transport.md#nat-traversal-capability-by-nat-type).
4. If hole punching fails, **traffic continues through the relay**.

> [!NOTE]
> **Bandwidth:** signaling-only coordination *without* relay data fallback is not
> supported by iroh. The relay always acts as fallback when a direct connection
> cannot be established. Size relay bandwidth for the traffic of peers that
> cannot hole-punch.

[tunnel-rs]: https://github.com/flexaccessdev/tunnel-rs
[ezvpn]: https://github.com/flexaccessdev/ezvpn
[flextunnel]: https://github.com/flexaccessdev/flextunnel
