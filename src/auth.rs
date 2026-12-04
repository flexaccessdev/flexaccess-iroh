//! Session-bound ML-DSA-87 authentication over the shared [`flexaccess_keys`]
//! format.
//!
//! Key management lives in
//! [flexaccess-keys](https://github.com/flexaccessdev/flexaccess-keys): the
//! `mldsa87-sec:` / `mldsa87-pub:` token format, key files, authorized-keys
//! parsing, and the `generate-auth-key` / `show-auth-key` CLI. Reading key
//! files is the application's job (with `flexaccess_keys::load_private_key`
//! and `flexaccess_keys::load_authorized_keys`); this module owns only the one
//! transcript every FlexAccess program uses to prove a keypair over an iroh
//! connection, and the application supplies its domain-separation context.
//!
//! ## Transcript
//! Once the connection is up, both ends derive the same
//! [`SESSION_BINDING_LENGTH`] bytes from its TLS session with the TLS exporter
//! (RFC 8446 §7.5), under the label [`EXPORTER_LABEL`] and the application's
//! context (for example `b"flextunnel-client-auth-v1"`). The client signs the
//! context followed by those bytes with its ML-DSA-87 key and sends its
//! public key and the signature ([`ClientKey::sign_session`]). The server
//! derives the same bytes on its end of the connection, verifies the signature
//! under the presented public key ([`verify_session_signature`]), and checks
//! that the key is on its authorized-keys file.
//!
//! The exported bytes are unique to one TLS session, so a signature verifies
//! on that connection only: a captured handshake replayed on another
//! connection, or relayed between two connections by an endpoint in the
//! middle, fails, since each of its two connections has a session of its own.
//! That binding rests on the session's key exchange, not on iroh's Ed25519
//! endpoint ids. Between two endpoints of this crate that is ML-KEM-1024
//! ([`crate::crypto`]), so there the proof holds even against an attacker able
//! to forge Ed25519. A dial to a peer not built with this crate completes
//! X25519 if that peer picks it, and its binding is then only as strong as
//! X25519. The context guarantees a
//! signature made for one application can never satisfy another that shares
//! the key format.

use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use flexaccess_keys::{PrivateKey, PublicKey};
use iroh::endpoint::Connection;

pub use flexaccess_keys::AuthorizedKeys;

/// The TLS exporter label of the session binding.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-flexaccess-auth";

/// How many bytes the session binding exports.
pub const SESSION_BINDING_LENGTH: usize = 64;

/// A client authentication keypair: a shared-format [`PrivateKey`] that signs
/// the session-binding transcript.
#[derive(Clone)]
pub struct ClientKey {
    private: PrivateKey,
}

/// `Debug` shows only the public key's fingerprint — the secret must never
/// leak into logs or error context.
impl std::fmt::Debug for ClientKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientKey")
            .field("public", &self.public_key().fingerprint())
            .finish_non_exhaustive()
    }
}

impl From<PrivateKey> for ClientKey {
    fn from(private: PrivateKey) -> Self {
        Self { private }
    }
}

impl ClientKey {
    /// Generate a fresh random keypair. Fails only when the system RNG is
    /// unavailable — fallible rather than panicking because FFI surfaces call
    /// this, and a panic there aborts the host app process.
    pub fn generate() -> Result<Self> {
        let private = PrivateKey::generate()
            .map_err(anyhow::Error::from)
            .context("Failed to generate an authentication keypair")?;
        Ok(private.into())
    }

    /// Parse an encoded secret key (`mldsa87-sec:...`).
    pub fn from_secret_str(s: &str) -> Result<Self> {
        let private = s
            .parse::<PrivateKey>()
            .map_err(anyhow::Error::from)
            .context("Invalid authentication private key")?;
        Ok(private.into())
    }

    /// The encoded secret key (`mldsa87-sec:...`).
    pub fn secret_str(&self) -> String {
        self.private.to_token()
    }

    /// The encoded public key (`mldsa87-pub:...`).
    pub fn public_str(&self) -> String {
        self.private.public_key().to_token()
    }

    /// The verifying half of this keypair.
    pub fn public_key(&self) -> PublicKey {
        self.private.public_key()
    }

    /// Sign `conn`'s session binding under the application's
    /// domain-separation `context`, returning the base64url signature.
    pub fn sign_session(&self, context: &[u8], conn: &Connection) -> Result<String> {
        let binding = session_binding(context, conn)?;
        self.sign_binding(context, &binding)
    }

    fn sign_binding(
        &self,
        context: &[u8],
        binding: &[u8; SESSION_BINDING_LENGTH],
    ) -> Result<String> {
        let signature = self
            .private
            .sign(&auth_message(context, binding))
            .map_err(anyhow::Error::from)
            .context("Failed to sign the session binding")?;
        Ok(URL_SAFE_NO_PAD.encode(signature))
    }
}

/// The bytes both ends of `conn` export for the application's `context`.
fn session_binding(context: &[u8], conn: &Connection) -> Result<[u8; SESSION_BINDING_LENGTH]> {
    let mut binding = [0; SESSION_BINDING_LENGTH];
    conn.export_keying_material(&mut binding, EXPORTER_LABEL, context)
        .map_err(|error| anyhow::anyhow!("{error:?}"))
        .context("Failed to export the session binding")?;
    Ok(binding)
}

/// The signed message: the domain-separation context followed by the
/// fixed-length session binding, so the split is unambiguous.
fn auth_message(context: &[u8], binding: &[u8; SESSION_BINDING_LENGTH]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(context.len() + SESSION_BINDING_LENGTH);
    msg.extend_from_slice(context);
    msg.extend_from_slice(binding);
    msg
}

/// Verify a base64url signature of `conn`'s session binding under `public`
/// and the application's domain-separation `context`. Malformed input is
/// simply `false`.
pub fn verify_session_signature(
    public: &PublicKey,
    context: &[u8],
    conn: &Connection,
    signature_b64: &str,
) -> bool {
    session_binding(context, conn)
        .is_ok_and(|binding| verify_binding(public, context, &binding, signature_b64))
}

fn verify_binding(
    public: &PublicKey,
    context: &[u8],
    binding: &[u8; SESSION_BINDING_LENGTH],
    signature_b64: &str,
) -> bool {
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(signature_b64) else {
        return false;
    };
    public.verify(&auth_message(context, binding), &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flexaccess_keys::{PRIVATE_KEY_PREFIX, PUBLIC_KEY_PREFIX};
    use iroh::RelayMode;
    use iroh::endpoint::{Endpoint, presets};

    const CONTEXT: &[u8] = b"test-client-auth-v1";
    const ALPN: &[u8] = b"flexaccess-iroh/test/auth/0";

    #[test]
    fn keypair_roundtrip() {
        let key = ClientKey::generate().unwrap();
        let secret = key.secret_str();
        assert!(secret.starts_with(PRIVATE_KEY_PREFIX));
        let public = key.public_str();
        assert!(public.starts_with(PUBLIC_KEY_PREFIX));

        let reparsed = ClientKey::from_secret_str(&secret).unwrap();
        assert_eq!(reparsed.public_str(), public);
        assert_eq!(public.parse::<PublicKey>().unwrap(), key.public_key());
    }

    #[test]
    fn debug_hides_the_secret() {
        let key = ClientKey::generate().unwrap();
        let shown = format!("{key:?}");
        assert!(shown.contains(&key.public_key().fingerprint()));
        assert!(!shown.contains(&key.secret_str()));
    }

    #[test]
    fn secret_str_rejects_bad_inputs() {
        // Wrong prefix (a public key is not a secret key).
        let key = ClientKey::generate().unwrap();
        assert!(ClientKey::from_secret_str(&key.public_str()).is_err());
        // Bad base64.
        assert!(ClientKey::from_secret_str("mldsa87-sec:!!!").is_err());
        // Wrong length.
        let short = format!(
            "{}{}",
            PRIVATE_KEY_PREFIX,
            URL_SAFE_NO_PAD.encode([0u8; 16])
        );
        assert!(ClientKey::from_secret_str(&short).is_err());
        // Another algorithm's key.
        let ed25519 = format!("ed25519-sec:{}", URL_SAFE_NO_PAD.encode([0u8; 32]));
        assert!(ClientKey::from_secret_str(&ed25519).is_err());
    }

    #[test]
    fn signature_binds_session_and_context() {
        let key = ClientKey::generate().unwrap();
        let binding = [7; SESSION_BINDING_LENGTH];
        let sig = key.sign_binding(CONTEXT, &binding).unwrap();
        assert!(verify_binding(&key.public_key(), CONTEXT, &binding, &sig));

        // Another session's binding (a replay or relay onto another
        // connection) fails.
        assert!(!verify_binding(
            &key.public_key(),
            CONTEXT,
            &[8; SESSION_BINDING_LENGTH],
            &sig
        ));

        // A different key fails.
        let other_key = ClientKey::generate().unwrap();
        assert!(!verify_binding(
            &other_key.public_key(),
            CONTEXT,
            &binding,
            &sig
        ));

        // A different application's context fails: the same key, session,
        // and signature never carry over between programs sharing the key
        // format.
        assert!(!verify_binding(
            &key.public_key(),
            b"other-app-client-auth-v1",
            &binding,
            &sig
        ));

        // Garbage signatures fail instead of erroring.
        assert!(!verify_binding(&key.public_key(), CONTEXT, &binding, "!!!"));
        assert!(!verify_binding(&key.public_key(), CONTEXT, &binding, ""));
    }

    async fn endpoint() -> Endpoint {
        Endpoint::builder(presets::Empty)
            .relay_mode(RelayMode::Disabled)
            .crypto_provider(crate::crypto::crypto_provider())
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap()
    }

    /// A connection from `client` to `server`, as both ends see it.
    async fn connect(client: &Endpoint, server: &Endpoint) -> (Connection, Connection) {
        let accepting = server.clone();
        let accept = tokio::spawn(async move { accepting.accept().await.unwrap().await.unwrap() });
        let dialed = client.connect(server.addr(), ALPN).await.unwrap();
        (dialed, accept.await.unwrap())
    }

    /// Over real connections: a signature verifies on the connection it was
    /// made for, as the server sees it, and on no other — not even another
    /// connection between the same two endpoints.
    #[tokio::test]
    async fn a_session_signature_verifies_on_its_own_connection_only() {
        let client = endpoint().await;
        let server = endpoint().await;
        let key = ClientKey::generate().unwrap();

        let (dialed, accepted) = connect(&client, &server).await;
        let sig = key.sign_session(CONTEXT, &dialed).unwrap();
        assert!(verify_session_signature(
            &key.public_key(),
            CONTEXT,
            &accepted,
            &sig
        ));
        assert!(!verify_session_signature(
            &key.public_key(),
            b"other-app-client-auth-v1",
            &accepted,
            &sig
        ));

        let (_, other_accepted) = connect(&client, &server).await;
        assert!(!verify_session_signature(
            &key.public_key(),
            CONTEXT,
            &other_accepted,
            &sig
        ));

        client.close().await;
        server.close().await;
    }
}
