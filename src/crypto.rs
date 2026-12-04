//! The TLS crypto provider every connection this crate makes uses: the iroh
//! endpoint's peer connections, its relay, DNS-over-HTTPS and pkarr
//! connections, the startup relay probes, and the `relay-health` check.
//!
//! It follows NSA's CNSA 2.0 profile for TLS 1.3 as far as iroh allows:
//!
//! - **Key exchange: ML-KEM-1024, required on every connection an endpoint
//!   accepts.** A peer that offers no ML-KEM-1024 key share is refused with
//!   `illegal_parameter`. Every endpoint built by this crate offers it first, so
//!   every connection between two of them is ML-KEM-1024, whichever side dials.
//!   This is what protects peer traffic, relayed or direct, against
//!   store-now-decrypt-later: the relay only ever forwards the peers' already
//!   encrypted QUIC packets.
//! - **Classical X25519, only on connections this side opens.** iroh 1.6 has
//!   one provider for its peer connections and for the TLS of its relay,
//!   DNS-over-HTTPS and pkarr connections, and neither n0's relays nor the
//!   upstream `iroh-relay` binary (which hard-codes ring) speak ML-KEM. So the
//!   provider also lists X25519, but as a group that only ever starts a key
//!   exchange and never answers one: an endpoint can still reach a classical
//!   relay (whose TLS carries only metadata, never peer data), while a
//!   classical peer still cannot get a classical connection from it. A dialing
//!   endpoint accepts X25519 from a peer that picks it, which no endpoint of
//!   this crate ever does, so a dial to a peer not built with this crate can
//!   be classical.
//! - **Cipher suites: AES-256-GCM with SHA-384**, preferred, and
//!   AES-128-GCM with SHA-256, which iroh requires the provider to carry for
//!   QUIC's Initial packets. The client's order decides, so two endpoints of
//!   this crate always settle on AES-256-GCM, while a dialer offering only
//!   AES-128-GCM gets it. ChaCha20-Poly1305 is not offered.
//! - **TLS 1.3 only**, with no other key exchange groups: an HTTPS relay (or
//!   the proxy in front of it) must offer TLS 1.3, an AES-GCM suite, and X25519
//!   or ML-KEM-1024. One limited to TLS 1.2, or to P-256 / P-384, fails the
//!   startup probe and the `relay-health` check.
//!
//! The provider decides what an endpoint *offers and accepts*; what a given
//! connection *ended up with* is [`is_ml_kem_1024`]. [`crate::auth`] checks it
//! before it accepts a proof, so a dial that completed X25519 is never trusted,
//! whatever stack the peer runs.
//!
//! Endpoint identity stays iroh's Ed25519 key: iroh 1.6 has no other.
//! Application authentication does not rest on it: [`crate::auth`] signs the
//! TLS session itself with ML-DSA-87.

use std::sync::Arc;

use iroh::endpoint::Connection;

use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerIncompatible};

/// The crate's crypto provider; see the [module documentation](self).
pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![kx_group::MLKEM1024, &OUTBOUND_X25519],
        ..aws_lc_rs::default_provider()
    })
}

/// Whether `conn`'s TLS key exchange was ML-KEM-1024, as its handshake
/// reports it. `false` before the handshake completes, and if iroh's session
/// ever stops reporting it in the form this crate reads — including when the
/// `noq-proto` behind iroh's connections, where the type lives, is not the
/// one this crate's `noq` resolves to (a fork of iroh's QUIC stack patched in
/// for iroh but not for this crate; see the README): the check fails closed.
pub fn is_ml_kem_1024(conn: &Connection) -> bool {
    conn.handshake_data()
        .and_then(|data| data.downcast::<noq::crypto::rustls::HandshakeData>().ok())
        .is_some_and(|data| data.negotiated_key_exchange_group == Some(NamedGroup::MLKEM1024))
}

/// X25519 that starts a key exchange (this side's ClientHello, or its answer
/// to a HelloRetryRequest) but refuses to complete one a peer started, which
/// is the only way rustls uses a group when accepting a TLS 1.3 connection.
#[derive(Debug)]
struct OutboundX25519;

static OUTBOUND_X25519: OutboundX25519 = OutboundX25519;

impl SupportedKxGroup for OutboundX25519 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        kx_group::X25519.start()
    }

    fn start_and_complete(&self, _peer_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        Err(Error::PeerIncompatible(
            PeerIncompatible::NoKxGroupsInCommon,
        ))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn fips(&self) -> bool {
        kx_group::X25519.fips()
    }
}

#[cfg(test)]
mod tests {
    use iroh::RelayMode;
    use iroh::endpoint::{Endpoint, presets};

    use super::*;

    const ALPN: &[u8] = b"flexaccess-iroh/test/crypto/0";

    async fn endpoint(provider: Arc<CryptoProvider>) -> Endpoint {
        Endpoint::builder(presets::Empty)
            .relay_mode(RelayMode::Disabled)
            .crypto_provider(provider)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap()
    }

    /// A provider that only speaks classical X25519, as a peer built without
    /// this crate could.
    fn classical_provider() -> Arc<CryptoProvider> {
        Arc::new(CryptoProvider {
            kx_groups: vec![kx_group::X25519],
            ..aws_lc_rs::default_provider()
        })
    }

    /// Dial `acceptor` from `dialer`, which accepts in the background for as
    /// long as the dial runs: `Ok` if a connection came up, else why not.
    async fn dial(dialer: &Endpoint, acceptor: &Endpoint) -> Result<(), String> {
        let accepting = acceptor.clone();
        let accept = tokio::spawn(async move {
            let conn = accepting.accept().await?.await.ok()?;
            conn.closed().await;
            Some(())
        });
        let outcome = dialer.connect(acceptor.addr(), ALPN).await;
        if let Ok(conn) = &outcome {
            conn.close(0u32.into(), b"done");
        }
        accept.abort();
        outcome.map(drop).map_err(|e| format!("{e:#}"))
    }

    #[tokio::test]
    async fn endpoints_of_this_crate_connect_to_each_other() {
        let a = endpoint(crypto_provider()).await;
        let b = endpoint(crypto_provider()).await;
        dial(&a, &b).await.unwrap();
        dial(&b, &a).await.unwrap();
        a.close().await;
        b.close().await;
    }

    #[tokio::test]
    async fn an_endpoint_refuses_a_classical_dialer() {
        let classical = endpoint(classical_provider()).await;
        let ours = endpoint(crypto_provider()).await;
        let refused = dial(&classical, &ours).await.unwrap_err();
        assert!(
            refused.contains("NoKxGroupsInCommon"),
            "refused for another reason: {refused}"
        );
        classical.close().await;
        ours.close().await;
    }

    /// The outbound X25519 completes a key exchange against a classical
    /// answer — the relay case — and refuses to answer one itself.
    /// A connection between two endpoints of this crate reports ML-KEM-1024
    /// on both ends; a dial that a classical acceptor answered with X25519
    /// comes up, and reports that it is not.
    #[tokio::test]
    async fn connections_report_their_key_exchange() {
        let a = endpoint(crypto_provider()).await;
        let b = endpoint(crypto_provider()).await;
        let accepting = b.clone();
        let accept = tokio::spawn(async move { accepting.accept().await.unwrap().await.unwrap() });
        let dialed = a.connect(b.addr(), ALPN).await.unwrap();
        let accepted = accept.await.unwrap();
        assert!(is_ml_kem_1024(&dialed));
        assert!(is_ml_kem_1024(&accepted));

        let classical = endpoint(classical_provider()).await;
        let accepting = classical.clone();
        let accept = tokio::spawn(async move { accepting.accept().await.unwrap().await.unwrap() });
        let dialed = a.connect(classical.addr(), ALPN).await.unwrap();
        let accepted = accept.await.unwrap();
        assert!(!is_ml_kem_1024(&dialed));
        assert!(!is_ml_kem_1024(&accepted));

        a.close().await;
        b.close().await;
        classical.close().await;
    }

    #[test]
    fn x25519_only_starts_key_exchanges() {
        let ours = OUTBOUND_X25519.start().unwrap();
        let theirs = kx_group::X25519.start_and_complete(ours.pub_key()).unwrap();
        let ours = ours.complete(&theirs.pub_key).unwrap();
        assert_eq!(
            ours.secret_bytes(),
            theirs.secret.secret_bytes(),
            "both sides derive the same secret"
        );

        let peer = kx_group::X25519.start().unwrap();
        assert!(matches!(
            OUTBOUND_X25519.start_and_complete(peer.pub_key()),
            Err(Error::PeerIncompatible(
                PeerIncompatible::NoKxGroupsInCommon
            ))
        ));
    }

    #[test]
    fn the_provider_offers_only_cnsa_suites_and_ml_kem_first() {
        let provider = crypto_provider();
        let suites: Vec<_> = provider
            .cipher_suites
            .iter()
            .map(|suite| suite.suite())
            .collect();
        assert_eq!(
            suites,
            [
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
            ]
        );
        let groups: Vec<_> = provider
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(groups, [NamedGroup::MLKEM1024, NamedGroup::X25519]);
    }
}
