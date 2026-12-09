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
| Server authentication: the proof | ML-DSA-87 signature of the TLS session's exported keying material, accepted only on an ML-KEM-1024 session | [`auth`](../src/auth.rs), [flexaccess-keys] | yes |
| Server authentication: the pin that selects the trusted key | SHA-384 fingerprint of the server's public key | [flexaccess-keys] | yes |
| Client authentication | ML-DSA-87 signature of the TLS session's exported keying material, under a key whose public key ID (its SHA-384, with a checksum) is in the server's authorized-clients file, accepted only on an ML-KEM-1024 session | [`auth`](../src/auth.rs), [flexaccess-keys] | yes |
| Endpoint identity (`EndpointId`), the TLS handshake signature | Ed25519: routing only, no authentication rests on it | iroh | **no** |
| Key exchange of a connection an endpoint **dials** to a peer not built with this crate | X25519, if that peer picks it; [`auth`](../src/auth.rs) refuses any proof on such a session, so a client sends no application data over it | [`crypto::crypto_provider`](../src/crypto.rs) | **no** |
| Key exchange of the TLS to a relay, DNS-over-HTTPS and pkarr servers | X25519, when the server offers nothing better | [`crypto::crypto_provider`](../src/crypto.rs) | **no** |

Peer data never depends on the relay's TLS: a relayed connection is the same
end-to-end QUIC connection as a direct one, and the relay forwards its
already-encrypted packets. Nor does it depend on how the peer was found: mDNS,
DNS and pkarr only find addresses, and a connection to an address found any way
is the same QUIC session, so turning any of them off changes no cryptography.
Store-now-decrypt-later of peer traffic is closed by the ML-KEM-1024 key
exchange alone; impersonation, by the mutual ML-DSA-87 proofs.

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

A dialing endpoint still completes X25519 with a peer that picks it — a
server of this crate never does, but anything else holding its key could. So
the requirement is also checked after the fact: iroh 1.6 reports the group a
connection negotiated in its handshake data,
[`crypto::is_ml_kem_1024`](../src/crypto.rs) reads it, and both verifiers of
[`auth`](../src/auth.rs) refuse a proof on any session that is not
ML-KEM-1024. A client therefore sends its proof and its data only over
ML-KEM-1024, whatever stack the server runs.

## Authentication: mutual, bound to the session, not the endpoint id

Each side signs the TLS exporter output of the connection with its ML-DSA-87
key, under its own label (`EXPORTER-flexaccess-auth-server`,
`EXPORTER-flexaccess-auth-client`) and the application's context as exporter
context. That value is unique to one TLS session, so a proof verifies on that
connection only: a captured handshake replayed on another connection fails,
and so does one relayed by an endpoint in the middle, whose two connections
have two sessions. The two labels keep a proof from ever passing in the other
direction.

The order matters, and [`auth`](../src/auth.rs) documents it for applications:

1. The server sends its public key and proof as soon as it accepts the
   connection.
2. The client checks them against the server key it pinned — in practice the
   71-character `SHA384:` fingerprint, which the server's operator reads with
   `flexaccess-keys show-auth-key --fingerprint` — and closes the connection if
   they fail, before sending any application data, its own proof included:
   an impostor never sees the client's ML-DSA-87 key, proof or payload. It
   does see the client's Ed25519 endpoint id, which iroh's TLS handshake
   presents before any proof can be checked, so a long-lived client endpoint
   id lets it link that client's connections.
3. The client sends its public key and proof; the server checks that the
   key's `mldsa87-id:` public key ID, its SHA-384 and a checksum (which
   `flexaccess-keys show-auth-key` prints), is listed in its
   authorized-clients file, and then the proof, before serving anything. The
   first check is the application's, against wherever it keeps its clients; `auth::verify_client_session_signature` is the
   second only. Anyone can make a keypair and prove it, so a proof alone
   admits nobody, and a key that is looked up first and not listed costs the
   server one hash and no signature check.

Signing the endpoint id instead, as this crate once did and as n0 suggests for
a post-quantum identity layer in the [iroh#4532] discussion, ties the proof to
iroh's Ed25519 identity: an attacker able to forge Ed25519 can pose as an
endpoint id and replay the signature. And checking only the dialed endpoint id,
as iroh does, lets that attacker pose as the server. With both proofs bound to
the session, an Ed25519 forger can still complete a TLS handshake under the
server's endpoint id, but not the server's proof, so the client sends it
neither its ML-DSA-87 key nor its proof nor any payload. (The handshake has
already shown it the client's Ed25519 endpoint id; see step 2.)

### Session resumption and 0-RTT

iroh 1.6 leaves TLS 1.3 session resumption and early data on, at both ends.
Neither weakens the transcript:

- A resumed session is still a key exchange. rustls resumes only with a fresh
  key share (`psk_dhe_ke`), which an accepting endpoint of this crate answers
  through the same provider, so it is ML-KEM-1024 or refused, and
  `crypto::is_ml_kem_1024` reads the group of the session at hand. Its
  exporter output is its own, so a proof made on the session a ticket came
  from does not verify on the session that resumes it.
- A proof cannot be early data. It signs the exporter of the *completed*
  handshake, which the client does not have while it sends 0-RTT, so a
  replayed early-data flight never carries a proof that verifies.

What 0-RTT would break is the order, and that is the application's to keep:
a client that dialed with `Connecting::into_0rtt` would send its early data
before it had seen the server's proof, to whoever answered. A client of this
transcript dials with a plain `Endpoint::connect`; none of the three programs
uses 0-RTT. [`auth`](../src/auth.rs) says the same to applications.

### What the server gives before it knows the client

The server proves itself first, so that a client never shows its key to an
impostor. The price is on the server's side: whoever reaches its endpoint with
its ALPN costs it an ML-KEM-1024 key exchange and an ML-DSA-87 signature, and
learns its ML-DSA-87 public key, before the server knows anything about them.
The signature is of no use elsewhere: it covers this session's exporter output
under the server's label, which the peer cannot choose. What limits the cost
is what limits who reaches the endpoint at all (the relay token, an endpoint
id that is not public) and a deadline on the proof exchange, which is the
application's: the transcript's wire format is, and this crate sets none. It
runs from accepting the connection to the server's answer to the client's
proof, and covers the server's own writes, which wait on stream and
flow-control credit that the peer grants. The e2e harness's server gives a
connection 30 s for all of it.

Keys are ML-DSA-87 only ([flexaccess-keys]); an `ed25519-` token is not a key.
The pin and the public key IDs name a key by its SHA-384, a CNSA 2.0 hash:
forging a key that matches either is a second preimage of SHA-384. A `SHA256:` fingerprint
is not a pin, and a public key ID's `mldsa87-id:` prefix differs from a
pin's `SHA384:` so that neither is accepted in place of the other. A private
token and a public key ID each end in a 4-byte checksum, which catches a
mistyped one where it is read; it is no part of the authentication.

## Not yet upgradable (advisory step 6)

- **Endpoint identity is Ed25519.** iroh has no other identity algorithm and
  does not plan crypto agility; n0 intends a new major version with a new
  identity algorithm before Ed25519 is practically broken ([iroh#4532]). Until
  then, it only routes: both directions of authentication are ML-DSA-87 over
  the session. An attacker able to forge Ed25519 could still claim a server's
  endpoint id at a relay or on the network and take its connections — denial of
  service and metadata (who dials whom), never peer data or a successful
  impersonation.
- **Relay, DNS-over-HTTPS and pkarr TLS use X25519.** It carries no peer
  data, but it does carry metadata — which endpoint ids use which relay — and,
  for custom relays with a token, the shared relay bearer token, sent as
  `Authorization: Bearer` on the WebSocket upgrade (never without TLS:
  `relay::RelayConfig` refuses a token with any relay URL but an `https://`
  or `wss://` one, and can hold no such pairing, its custom relays being
  private to it).
  A future break of X25519
  would expose that token from a recorded connection and grant relay access
  for as long as the token stays valid; rotating the token limits that window.
  Their certificates are classical too, so an attacker with a quantum computer
  at connection time could pose as a relay and receive the token. Closing it
  needs relays that speak ML-KEM and hold ML-DSA certificates (see below).
- **A dial can complete X25519** with an endpoint that picks it. [`auth`](../src/auth.rs)
  refuses every proof on such a session, so a client of this crate closes it
  before sending any application data. A program that dials without checking a server
  proof has no such guard.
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

## Not implemented: closing the relay TLS too

The mutual proofs leave one classical layer in a self-hosted setup: the TLS of
an endpoint's connections to its relays, which carries the relay bearer token
and which endpoint ids use which relay. Closing it needs that TLS to be
post-quantum in both of its jobs — its key exchange against recording, and the
relay's certificate against impersonation — and this crate does not do that
yet. The path, for a deployment that wants it:

1. **A relay that speaks ML-KEM-1024.** Upstream's `iroh-relay` binary
   hard-codes rustls' ring backend, but the `iroh-relay` *library* takes a
   complete rustls server configuration for its HTTPS
   (`CertConfig::Manual`, or a configuration builder with Let's Encrypt) and for
   its QUIC address discovery (`QuicConfig::server_config`). A small relay
   binary built on it, handing both a configuration on an aws-lc-rs provider
   that requires ML-KEM-1024 when accepting, would serve the whole relay
   post-quantum. The alternative, a TLS frontend in front of a plain
   `iroh-relay`, covers only the HTTPS side: QUIC address discovery would have
   to stay off, and most post-quantum frontends today, Cloudflare's included,
   speak the hybrid X25519MLKEM768 rather than ML-KEM-1024, which the client
   provider would then have to offer as well.
2. **A post-quantum-only mode in this crate.** With every configured relay
   speaking ML-KEM, an endpoint no longer needs X25519 at all: a
   `RelayConfig` setting would select a provider without it, so a relay — or
   anything posing as one — that does not speak ML-KEM fails the handshake
   instead of falling back. It applies to custom relays only, which already
   turn off n0's DNS and pkarr lookups; n0's public relays do not speak ML-KEM.
   mDNS plays no part: it finds addresses and sends no TLS.
3. **ML-DSA relay certificates.** ML-KEM-1024 keeps a *recorded* relay
   connection from being decrypted later, but the relay still proves who it is
   with a classical (ECDSA or RSA) certificate, so an attacker with a quantum
   computer at connection time could pose as the relay and receive the bearer
   token. The relay therefore also needs a certificate chain signed with
   ML-DSA-87 — in practice from a private CA the deployment runs — and its
   endpoints need to trust that CA, through iroh's
   `Endpoint::Builder::ca_tls_config`. rustls' aws-lc-rs provider, which this
   crate already uses, signs and verifies ML-DSA-87 in TLS 1.3; the
   [CNSA 2.0 TLS profile draft] specifies that combination.

What it would add is post-quantum protection of the relay token and of relay
metadata, against both recording and impersonation; peer data and authentication are post-quantum without it. What it
would still leave is iroh's Ed25519 endpoint identity, which only a new iroh
can replace. It is not implemented because it means building, shipping and
maintaining a relay binary of our own, for metadata only.

[flexaccess-keys]: https://github.com/flexaccessdev/flexaccess-keys
[`pq-only-key-exchange` example]: https://github.com/n0-computer/iroh/blob/main/iroh/examples/pq-only-key-exchange.rs
[iroh#4191]: https://github.com/n0-computer/iroh/issues/4191
[CNSA 2.0 TLS profile draft]: https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/
[iroh#4532]: https://github.com/n0-computer/iroh/discussions/4532
