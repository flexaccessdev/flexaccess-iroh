# Cryptography inventory

Every algorithm the shared transport and its authentication use, where it is
set, and what remains classical. NSA's advisory *Immediate Actions to Push
Toward Post-Quantum* (PP-26-4956, December 2026) asks for this inventory first
(its step 1), then TLS 1.3 with approved profiles (step 2), PQC signatures
(step 4), and a record of what cannot yet be upgraded (step 6). The algorithms
below are the CNSA 2.0 ones that advisory names.

## What protects what

| Use | Algorithm | Set by | CNSA 2.0 |
|---|---|---|---|
| Key exchange of every connection an endpoint **accepts** | ML-KEM-1024, required | [`crypto::crypto_provider`](../src/crypto.rs) | yes |
| Key exchange of every connection between two endpoints of this crate | ML-KEM-1024: each offers it first, and each requires it when accepting | [`crypto::crypto_provider`](../src/crypto.rs) | yes |
| Traffic encryption of those connections | AES-256-GCM, SHA-384: each offers it first, and the acceptor follows the dialer's order | [`crypto::crypto_provider`](../src/crypto.rs) | yes |
| Traffic encryption of a connection whose dialer offers only AES-128-GCM | AES-128-GCM, SHA-256: iroh requires the provider to carry it, so an acceptor cannot refuse it | [`crypto::crypto_provider`](../src/crypto.rs) | **no** |
| QUIC Initial packets | AES-128-GCM under keys derived from public values (RFC 9001); protects no secret | QUIC | n/a |
| Client authentication | ML-DSA-87 signature of the TLS session's exported keying material; as strong as that session's key exchange | [`auth`](../src/auth.rs), [flexaccess-keys] | yes |
| Endpoint identity (`EndpointId`), the TLS handshake signature | Ed25519 | iroh | **no** |
| Key exchange of a connection an endpoint **dials** to a peer not built with this crate | X25519, if that peer picks it | [`crypto::crypto_provider`](../src/crypto.rs) | **no** |
| Key exchange of the TLS to a relay, DNS-over-HTTPS and pkarr servers | X25519, when the server offers nothing better | [`crypto::crypto_provider`](../src/crypto.rs) | **no** |

Peer data never depends on the relay's TLS: a relayed connection is the same
end-to-end QUIC connection as a direct one, and the relay forwards its
already-encrypted packets. Store-now-decrypt-later of peer traffic is
therefore closed by the ML-KEM-1024 key exchange alone, relay or not.

## Key exchange: required, not preferred

iroh 1.6 builds every TLS configuration from one rustls crypto provider: its
peer QUIC connections, and the TLS of its relay, DNS-over-HTTPS and pkarr
connections. Neither n0's public relays nor the upstream `iroh-relay` binary
speak ML-KEM (the binary hard-codes rustls' ring backend, which has none), so
a provider listing ML-KEM-1024 alone could reach no relay at all; n0's own
[`pq-only-key-exchange` example] says as much.

This crate's provider therefore lists ML-KEM-1024 first and X25519 second, but
its X25519 only ever *starts* a key exchange and refuses to *answer* one:

- An endpoint accepting a connection — every peer connection has one — answers
  only ML-KEM-1024. A classical peer is refused with `illegal_parameter`
  (`NoKxGroupsInCommon`).
- An endpoint dialing out offers ML-KEM-1024 first; a classical server answers
  with a HelloRetryRequest for X25519, which it then completes. That is how it
  reaches a relay. A relay connection therefore costs one extra round trip at
  start, once per relay.
- Between two endpoints of this crate, the acceptor always picks ML-KEM-1024.
  An attacker cannot force X25519 without forging the acceptor's Ed25519
  handshake signature *during* the connection, which no store-now-decrypt-later
  attacker can do.

Cost: an ML-KEM-1024 key share is 1568 bytes, so the ClientHello and the
server's reply each span more than one UDP datagram (n0 notes the same for
X25519MLKEM768 in [iroh#4191]).

iroh offers no way to read which group a connection negotiated
([iroh#4195]); the requirement is enforced by the provider, as n0 recommends,
not checked after the fact.

## Authentication: bound to the session, not the endpoint id

The client signs the TLS exporter output of its connection (label
`EXPORTER-flexaccess-auth`, the application's context as exporter context)
with its ML-DSA-87 key. That value is unique to one TLS session, so the
signature verifies on that connection only: a captured handshake replayed on
another connection fails, and so does one relayed by an endpoint in the middle,
whose two connections have two sessions.

Signing the endpoint id instead, as this crate did before and as n0 suggests
for a post-quantum identity layer in the [iroh#4532] discussion, ties the
proof to iroh's Ed25519 identity: an attacker able to forge Ed25519 can pose as
the client's endpoint id and replay the signature. Binding to the session
removes that dependency.

Keys are ML-DSA-87 only ([flexaccess-keys]); an `ed25519-` token is not a key.

## Not yet upgradable (advisory step 6)

- **Endpoint identity is Ed25519.** iroh has no other identity algorithm and
  does not plan crypto agility; n0 intends a new major version with a new
  identity algorithm before Ed25519 is practically broken ([iroh#4532]). Until
  then, nothing this crate authenticates rests on it: client authentication is
  ML-DSA-87 over the session. Server authentication to the client still is the
  dialed `EndpointId`.
- **Relay, DNS-over-HTTPS and pkarr TLS use X25519.** It carries no peer
  data, but it does carry metadata — which endpoint ids use which relay — and,
  for custom relays with a token, the shared relay bearer token, sent as
  `Authorization: Bearer` on the WebSocket upgrade. A future break of X25519
  would expose that token from a recorded connection and grant relay access
  for as long as the token stays valid; rotating the token limits that window.
  Closing it needs either relays that speak ML-KEM or an iroh that takes a
  separate provider for these connections.
- **A dial to a peer not built with this crate can be X25519**, and the
  session binding of [`auth`](../src/auth.rs) on it is then only as strong as
  X25519. Every connection between two endpoints of this crate is ML-KEM-1024.
- **AES-128-GCM can be negotiated** by a dialer that offers nothing else,
  because iroh requires the provider to carry it for QUIC Initial packets.
  Between two endpoints of this crate the traffic cipher is AES-256-GCM.

## TLS requirements for HTTPS relays

The provider speaks TLS 1.3 only, with the key exchange groups ML-KEM-1024 and
X25519 and the suites AES-256-GCM-SHA384 and AES-128-GCM-SHA256. A relay
reached over HTTPS — iroh-relay's own TLS, or a proxy or CDN in front of it —
must offer TLS 1.3, one of those suites, and X25519 or ML-KEM-1024. A frontend
limited to TLS 1.2, or to P-256 / P-384 key exchange, refuses the handshake, so
the startup probe and the `relay-health` check fail against an otherwise
healthy relay. Upstream `iroh-relay` and Cloudflare meet these requirements as
configured by default; see [self-hosting.md](self-hosting.md).

[flexaccess-keys]: https://github.com/flexaccessdev/flexaccess-keys
[`pq-only-key-exchange` example]: https://github.com/n0-computer/iroh/blob/main/iroh/examples/pq-only-key-exchange.rs
[iroh#4191]: https://github.com/n0-computer/iroh/issues/4191
[iroh#4195]: https://github.com/n0-computer/iroh/issues/4195
[iroh#4532]: https://github.com/n0-computer/iroh/discussions/4532
