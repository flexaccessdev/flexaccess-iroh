//! Shared iroh transport layer for FlexAccess applications.
//!
//! The programs built on iroh in this org (tunnel-rs, ezvpn, flextunnel) share
//! one transport foundation, documented once in this repository's
//! [`docs/`](https://github.com/flexaccessdev/flexaccess-iroh/tree/main/docs). This crate is
//! that foundation as code, so a fix lands once instead of being ported by hand
//! across repos:
//!
//! - [`relay`]: the default-vs-custom [`relay::RelayConfig`] (custom relays
//!   are deduplicated, and a single one runs in reduced-redundancy mode, with
//!   no failover), the shared
//!   relay auth token (sent only to relays reached over TLS), the all-or-none QUIC address discovery setting of the
//!   custom relays, and the per-relay startup probe.
//! - [`endpoint`]: the common endpoint builder, on which the application sets
//!   direct paths, internet discovery and mDNS each on its own, and the
//!   bind-and-come-online policy.
//! - [`relay_failover`]: the server-side home-relay failover that moves the
//!   endpoint onto another configured relay, in place, when its home relay is
//!   lost and iroh does not recover it on its own.
//! - `relay_health` (feature `relay-health`): the on-demand `/healthz` check of
//!   the custom relays that status UIs show, made under each relay URL's path
//!   prefix.
//! - `local_network` (feature `mdns`, not on iOS): whether this process can
//!   send on its local network while an endpoint with the mDNS lookup is
//!   open — Local Network access turned off on macOS, say — logged once per
//!   change and kept for status views.
//! - [`crypto`]: the TLS crypto provider every connection uses: ML-KEM-1024
//!   required on every connection an endpoint accepts, the post-quantum hybrid
//!   X25519MLKEM768 to relays, no classical key exchange, AES-256-GCM
//!   preferred.
//! - [`auth`]: the mutual, session-bound ML-DSA-87 authentication transcript
//!   over the shared [`flexaccess_keys`] format — the server proves its key to
//!   a client that pinned its fingerprint, then the client proves its own; each
//!   application supplies its own domain-separation context.
//!
//! Everything product-specific — ALPNs, handshake wire formats, QUIC transport
//! tuning, connection-path status UIs — stays in the application.
//!
//! # iroh version
//!
//! `iroh` is required as a range (`>=1.7.0, <1.8.0`), never an exact pin, so
//! each consumer resolves the single `iroh` its own workspace locks and this
//! crate compiles against that. A consumer on a fork of iroh redirects this
//! crate's dependency to the fork as well with a `[patch.crates-io]` entry in
//! its root manifest; see the README.

pub mod auth;
pub mod crypto;
pub mod endpoint;
#[cfg(all(feature = "mdns", not(target_os = "ios")))]
pub mod local_network;
pub mod relay;
pub mod relay_failover;
#[cfg(feature = "relay-health")]
pub mod relay_health;

pub use flexaccess_keys;

/// An error and its sources on one line, each after a `: `, for an error
/// type of this crate whose `Display` is the whole message.
pub(crate) fn error_chain(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(&format!(": {cause}"));
        source = cause.source();
    }
    message
}
