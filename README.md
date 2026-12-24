# flexaccess-iroh

Shared iroh transport layer for FlexAccess applications, as a Rust crate.

The programs built on iroh in this org — [tunnel-rs], [ezvpn], [flextunnel] —
share one transport foundation. Its design is documented once in
[`docs/`](docs/README.md); this crate is that design as code, so a fix to the
relay failover or the relay probe lands here once, together with its
documentation, instead of being ported by hand into every repo.

[tunnel-rs]: https://github.com/flexaccessdev/tunnel-rs
[ezvpn]: https://github.com/flexaccessdev/ezvpn
[flextunnel]: https://github.com/flexaccessdev/flextunnel

## What is in it

| Module | Contents |
|---|---|
| `relay` | `RelayConfig` (default vs custom relays; duplicate custom relays are collapsed, and a single one runs in reduced-redundancy mode, with a startup warning and no failover), the shared relay auth token (sent only over TLS, or to a relay on this machine: a token with a relay URL that is neither `https://` or `wss://`, nor `http://` or `ws://` at a loopback address or `localhost`, is a configuration error), whether the custom relays serve QUIC address discovery, all or none (`with_quic_addr_discovery`, or `from_settings` for the URLs, the token and this setting as an application has them; on by default as in iroh, off for relays behind a Cloudflare Tunnel or another HTTP-only front, which could otherwise delay an endpoint's start by up to iroh's 3 s probe timeout; custom relays only), the per-relay startup probe, run beside the endpoint (fails only when no relay is reachable, and reports which relays did not come online) |
| `endpoint` | the common endpoint builder, on which the application sets direct paths, n0 internet discovery and mDNS each on its own (`EndpointOptions`), and `create_endpoint`, which binds with every relay and returns once the endpoint is online, while the startup probe runs beside it and takes each relay that fails it out of the live relay map (a relay that answers probes but cannot be connected would otherwise be preferred as home relay and keep the endpoint from ever coming online, so every client restarting during such an outage would fail to start) and hands them on for the failover to restore. An endpoint it gives up on, or a relay probe's, is closed with a bounded wait (`close_endpoint`, also for a consumer closing an endpoint on an error exit); a close that outlives the wait, and the probe's own task, keep running and are kept in the caller's `PendingCloses`, which a caller whose runtime ends with its request waits for. `tear_down_runtime` is that wait for a caller that cannot wait without a limit (a session being stopped): it hands the runtime to a thread that runs the teardown on it and keeps it until that is over, and waits for that thread only so long |
| `relay_failover` | the server-side home-relay failover: after 60 s without a connected home relay, take the wedged relay out of the relay map so the forced net report homes the endpoint on another configured relay, in place; put it back once a probe shows it connectable (likewise for relays left out at startup) |
| `relay_health` (feature `relay-health`) | the on-demand `/healthz` check of the custom relays that status UIs show: unauthenticated, so it confirms a relay is up rather than that the token is accepted, and made under each relay URL's path prefix, where iroh dials the relay |
| `local_network` (feature `mdns`, not on iOS) | whether this process can send on its local network, checked every 30 s while an endpoint with the mDNS lookup is open: Local Network access turned off on macOS (`AccessDenied`), no network, or reachable; logged once per change, the latest result kept for status views (`local_network_status`). Pairs with the log directive `swarm_discovery::socket=error`, which drops the mDNS crate's line per failed send |
| `crypto` | the TLS crypto provider every connection uses (aws-lc-rs): ML-KEM-1024 required on every connection an endpoint accepts, so on every connection between two endpoints of this crate; the post-quantum hybrid X25519MLKEM768 on connections it opens when the other side picks it (a relay, or a peer not built with this crate); no classical key exchange, so a relay or front that speaks neither is not reached; AES-256-GCM preferred; HTTPS relays need TLS 1.3 with X25519MLKEM768 (iroh-relay 1.7.0 or later, or a front such as Cloudflare) or ML-KEM-1024; see [docs/cryptography.md](docs/cryptography.md) |
| `auth` | the mutual, session-bound ML-DSA-87 auth transcript over the [flexaccess-keys] format: the server proves its key first and the client checks it against a pinned `SHA384:` fingerprint before sending any application data, then the client proves its own, and whether that key is one the server admits is the application's check, against wherever it keeps its keys; each proof signs its connection's TLS exporter output, so it verifies on that connection only and never rests on iroh's Ed25519 endpoint ids; each application passes its own domain-separation context |

Deliberately **not** in it: ALPNs, handshake wire formats, QUIC transport
tuning, connection-path status UIs, and anything else product-specific. Those
stay in each application. Nor does it load anything: identity and auth key
files — paths, formats, error hints, permissions — are the application's
(client key files come through [flexaccess-keys]' own loaders), and the crate
takes the resulting `iroh::SecretKey` / `flexaccess_keys` values.

Errors are typed, one enum for each part that can fail: `auth::AuthError`,
`relay::RelayConfigError` and `endpoint::EndpointError`. Each failure an
application may need to tell from another is a variant of its own. Where the
key library refused or failed, its own `flexaccess_keys::Error` comes with it
(a mistyped private key is `AuthError::PrivateKey` holding a
`flexaccess_keys::Error::Token` whose kind is `Mistyped`), and where every
custom relay failed its startup probe, each comes as a `relay::RelayFailure`
with its URL and how it failed (`RelayFailureKind::AuthDenied`, which does not
clear up by retrying, is told from a connection that failed). So telling two
failures apart takes no new release of this crate. `Display` gives the whole
message, the cause included. The enums are `#[non_exhaustive]`, so a patch
release can add a variant.

[flexaccess-keys]: https://github.com/flexaccessdev/flexaccess-keys

## Depending on it

```toml
[dependencies]
flexaccess-iroh = { git = "https://github.com/flexaccessdev/flexaccess-iroh", tag = "v0.5.0" }
# or, with mDNS local-network discovery compiled in (never on iOS), for the
# endpoints whose `EndpointOptions::mdns` turns it on; `local_network` reports
# whether the process can send on its local network:
flexaccess-iroh = { git = "...", tag = "v0.5.0", features = ["mdns"] }
# or, with the custom-relay `/healthz` check for a status view:
flexaccess-iroh = { git = "...", tag = "v0.5.0", features = ["relay-health"] }
```

The `flexaccess_keys` crate is re-exported so a consumer signs and verifies
with exactly the version this crate does.

The TLS backend is aws-lc-rs, the only rustls backend with ML-KEM-1024: this
crate turns iroh's default `tls-ring-ml-kem` off (ring with the hybrid
X25519MLKEM768 alone) and `tls-aws-lc-rs` on, so a consumer builds AWS-LC's C
code for every target, iOS and Android included. Every
endpoint and TLS client built here is handed this crate's provider
explicitly, so neither depends on which backend is the process default.

The consumer's own process may, though. A consumer that keeps iroh's default
features links ring as well, and with both backends enabled rustls cannot pick
a process-default provider on its own: `rustls::ClientConfig::builder()` and
`ServerConfig::builder()` then panic, in the consumer's code or in any
dependency that calls them, unless one was installed first. Do one of:

- **Keep one backend.** Depend on iroh with `default-features = false`, listing
  the features you need with `tls-aws-lc-rs` and without `tls-ring` or
  `tls-ring-ml-kem`, and keep rustls' `ring` feature off everywhere else in
  the graph.
- **Install a default at startup**, before any TLS is set up:

  ```rust
  rustls::crypto::aws_lc_rs::default_provider()
      .install_default()
      .expect("no other process-default crypto provider was installed");
  ```

  Install rustls' stock aws-lc-rs provider, not
  `flexaccess_iroh::crypto::crypto_provider()`: that one has no classical key
  exchange, answers ML-KEM-1024 alone on a connection it accepts and speaks
  TLS 1.3 only, which is right for iroh endpoints and wrong for the rest of a
  process. (iroh's `tls-aws-lc-rs` turns on rustls' `prefer-post-quantum`, so
  the stock provider offers X25519MLKEM768 first, then the classical groups.)

## iroh version policy

This crate requires `iroh` as a **range** — currently `>=1.7.0, <1.8.0` —
never an exact pin. Cargo resolves one `iroh` 1.7.x per consumer workspace and
this crate compiles against whatever that is. The obligation on this side is
to only use APIs present in the minimum version; CI builds against it.

The crate uses no unstable iroh API. Only the e2e harness (a dev-dependency)
turns on iroh's `unstable-net-report` feature, to log whether an endpoint's
QUIC address discovery answered; consumers never get it.

### Consumers on a fork of iroh

A consumer that depends on a git fork of iroh must redirect this crate's
`iroh` to that fork too, otherwise the graph contains two distinct `iroh`
packages and their `Endpoint` types do not unify. Do it with a patch entry in
the consumer's **root** manifest, and depend on the crates.io version:

```toml
[dependencies]
iroh = "1.7.0"

[patch.crates-io]
iroh = { git = "https://github.com/<you>/iroh.git", branch = "<fork-branch>" }
```

The fork's own `version` must satisfy this crate's range. If the fork also
changes `iroh-base` or `iroh-relay`, patch those too. `Cargo.lock` still pins
the fork commit exactly as a direct git dependency would.

This crate also depends on `noq`, iroh's QUIC stack, directly:
`crypto::is_ml_kem_1024` reads a connection's key exchange by downcasting
iroh's handshake data to its `HandshakeData` type, which `noq` re-exports
from `noq-proto`. The downcast only works when the `noq-proto` behind iroh's
connections and the one this crate's `noq` dependency resolves to are the same
package; another `noq-proto` elsewhere in the workspace does not matter. If
the fork takes `noq-proto` from anywhere other than crates.io — its own
workspace or another git source — patch it to that same source, and `noq`
with it when the fork changes that too:

```toml
[patch.crates-io]
iroh = { git = "https://github.com/<you>/iroh.git", branch = "<fork-branch>" }
noq-proto = { git = "https://github.com/<you>/noq.git", branch = "<fork-branch>" }
noq = { git = "https://github.com/<you>/noq.git", branch = "<fork-branch>" }
```

Otherwise the check fails closed: both verifiers in `auth` refuse every proof,
even on ML-KEM-1024 sessions, and no client authenticates. To check, list the
`noq-proto` packages in this crate's own dependency tree, which holds both
paths:

```sh
cargo tree -p flexaccess-iroh -e normal --prefix none | grep '^noq-proto ' | grep -v '(\*)'
```

One line settles it. More than one is not a problem by itself — a fork can
pull in an unrelated `noq-proto` — but a prompt to trace the two paths. Run
`cargo pkgid noq-proto`, which lists the full spec of each copy when there are
several, and invert the tree on each:

```sh
cargo tree -p flexaccess-iroh -e normal -i '<spec>' --depth 2
```

The paths agree when one copy's tree shows both `flexaccess-iroh` and `iroh`
reaching it through `noq`.

### Raising the minimum

Bump the lower bound only when this crate starts using an API introduced in
that version; bump the upper bound once every consumer has moved past it.
Raising the lower bound within the range is a patch release of this crate;
moving to a new `iroh` minor range is a minor release (see
[Versioning](#versioning)).

## Design notes and operating guides

[`docs/`](docs/README.md) holds the design of this layer. The guides for using
it are on the website: [Relays](https://flexaccess.dev/relays) and
[Self-host a relay](https://flexaccess.dev/relays/self-hosting).

| Document | What it covers |
|---|---|
| [relays-and-address-lookup.md](docs/relays-and-address-lookup.md) | default vs custom relays, n0 internet discovery and mDNS and how each program sets them, relay hints, the relay auth token, the startup probe, relay-only mode — start here |
| [relay-failover.md](docs/relay-failover.md) | how a custom-relay server stays reachable when its home relay stops working, and the e2e suite that proves it |
| [nat-traversal-and-transport.md](docs/nat-traversal-and-transport.md) | what the programs get from `iroh::Endpoint`: hole punching, relay fallback, NAT types, the QUIC/TLS 1.3 stack, performance |
| [self-hosting.md](docs/self-hosting.md) | development notes on self-hosting a relay: the checks that need a checkout, and the measurements behind [the website's guide](https://flexaccess.dev/relays/self-hosting) |
| [relay-discovery-findings.md](docs/relay-discovery-findings.md) | the analysis behind the programs turning internet discovery off with custom relays |
| [iroh-relay-connection-trace.md](docs/iroh-relay-connection-trace.md) | what happens on `endpoint.online()`, and troubleshooting a relay by hand |

## Development

```sh
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

### End-to-end tests

The e2e tests for the shared iroh layer live in [`e2e/`](e2e/README.md), run
against real relays through a minimal harness (`examples/e2e`) rather than
through a product: `run_e2e.sh` covers the auth transcript and connectivity
(default relays, custom relays, relay-only), `run_relay_failover.sh` covers
the startup probe and the in-place home-relay failover against two local
`iroh-relay` instances, fully offline. CI runs the offline suites.
`run_mdns_lan.sh` covers mDNS between two hosts on one network, on demand.

```sh
cargo install iroh-relay --features server   # one-time
./e2e/run_e2e.sh --local-relays --relay-only
./e2e/run_relay_failover.sh
```

To iterate against a consumer before tagging, point the consumer at a local
checkout without committing it:

```toml
[patch."https://github.com/flexaccessdev/flexaccess-iroh"]
flexaccess-iroh = { path = "../flexaccess-iroh" }
```

## Roadmap

See [ROADMAP.md](ROADMAP.md) for what is under consideration, including
folding [flexaccess-keys] into this repository as a subcrate.

## Versioning

Versions follow Cargo's semver rules for 0.x. A patch release (0.1.0 to 0.1.1)
is backward compatible with every earlier release of its minor version: the
public Rust API keeps compiling, and endpoints on different patch releases of
one minor version still connect and authenticate with each other. A minor
release (0.1.x to 0.2.0) may break either, with no compatibility path for what
it changes. Moving to a new [flexaccess-keys] minor version, which this crate
re-exports, or to a new `iroh` minor range is a minor release.

## Releasing

Bump `version` in `Cargo.toml` as [Versioning](#versioning) says, merge, and
run the **Release** workflow: it tags `v<version>` from `Cargo.toml` and
publishes a GitHub release. Consumers depend on the tag.

## License

MIT — see [LICENSE](LICENSE).
