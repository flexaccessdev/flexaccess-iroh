//! Mutual, session-bound ML-DSA-87 authentication over the shared
//! [`flexaccess_keys`] format.
//!
//! Key management lives in
//! [flexaccess-keys](https://github.com/flexaccessdev/flexaccess-keys): the
//! `mldsa87-sec:` / `mldsa87-pub:` token format, the public key's SHA-384 as a
//! checksummed `mldsa87-id:` public key ID or a `SHA384:` server fingerprint,
//! key files, authorized-clients parsing, and the client and server key CLI.
//! Reading key files is the application's job (with
//! `flexaccess_keys::load_private_key` and
//! `flexaccess_keys::load_authorized_clients`); this module owns only the
//! transcript every FlexAccess program uses to prove a keypair over an iroh
//! connection, in each direction, and the application supplies its
//! domain-separation context.
//!
//! ## Transcript
//! Once the connection is up, both ends derive the same
//! [`SESSION_BINDING_LENGTH`] bytes from its TLS session with the TLS exporter
//! (RFC 8446 §7.5), once per direction: under [`SERVER_EXPORTER_LABEL`] for the
//! server's proof and [`CLIENT_EXPORTER_LABEL`] for the client's, each with the
//! application's context (for example `b"flextunnel-auth-v1"`) as exporter
//! context. A proof is the context followed by those bytes, signed with the
//! prover's ML-DSA-87 key and sent with its public key. The two labels keep a
//! proof made in one direction from ever passing in the other.
//!
//! Applications run it in this order:
//!
//! 1. The server, as soon as it accepts a connection, sends its public key and
//!    its proof ([`ServerKey::sign_session`]).
//! 2. The client checks them against the server key it pinned, usually as a
//!    `SHA384:` [`Fingerprint`] ([`verify_server_session_signature`]), and
//!    closes the connection if they fail — *before* it sends any application
//!    data, its own proof included, so an impostor never sees the client's
//!    ML-DSA-87 key, its proof, or its payload. It does see what iroh's TLS
//!    handshake already sent: the client's Ed25519 endpoint id, which links
//!    its connections together when that id is long-lived.
//! 3. The client sends its public key and its proof
//!    ([`ClientKey::sign_session`]); the server checks that the key is one it
//!    admits, which is its own check, and that the proof is the key's
//!    ([`verify_client_session_signature`]), before it serves anything.
//!
//! ## What the application owes it
//! - **No 0-RTT.** iroh leaves TLS session resumption and early data on, at
//!   both ends. A proof cannot travel as early data: it signs the exporter of
//!   the *completed* handshake, which the client does not have while it sends
//!   0-RTT, and which differs on every connection, a resumed one included, so
//!   a replayed early-data flight never carries a proof that verifies. But
//!   step 2 is only as good as the client's order: one that dials with
//!   `Connecting::into_0rtt` sends its early data before it has seen the
//!   server's proof, to whoever answers. A client of this transcript dials
//!   with a plain `Endpoint::connect` and sends nothing before step 2; a
//!   server that accepts with `Accepting::into_0rtt` must not act on a stream
//!   before step 3 (`RecvStream::is_0rtt` tells an early one).
//! - **A deadline on each proof.** The server proves itself first, to a peer
//!   it knows nothing about: whoever reaches its endpoint with its ALPN costs
//!   it an ML-KEM-1024 key exchange and an ML-DSA-87 signature, and learns
//!   its public key. That is the price of the client never showing its key to
//!   an impostor, and it is why a server puts one deadline on the whole
//!   exchange, from accepting the connection to its answer to step 3: this
//!   module sets none, since the wire format around the proofs is the
//!   application's. The deadline covers the server's own writes too, step 1
//!   included, which wait on stream and flow-control credit that the peer
//!   grants. Likewise a client bounds its wait for step 1.
//!
//! ## What it protects against
//! The exported bytes are unique to one TLS session, so a proof verifies on
//! that connection only: a captured handshake replayed on another connection,
//! or relayed between two connections by an endpoint in the middle, fails,
//! since each of its two connections has a session of its own. Neither proof
//! rests on iroh's Ed25519 endpoint ids: an attacker able to forge Ed25519 can
//! pose as the server's endpoint id, but cannot sign as its ML-DSA-87 key, so
//! the client closes the connection before it sends its ML-DSA-87 key, its
//! proof, or any payload.
//!
//! Both verifiers also refuse any proof on a session whose key exchange was
//! not ML-KEM-1024 ([`crate::crypto::is_ml_kem_1024`]). A dialing endpoint
//! completes X25519 if the endpoint it reaches picks it ([`crate::crypto`]);
//! a server of this crate never does, but a holder of the server's key running
//! another TLS stack could, and its proof would otherwise verify. With the
//! check, every session a client sends its proof or data over is ML-KEM-1024
//! and authenticated with ML-DSA-87 both ways, whatever the server runs. The
//! context guarantees a proof made for one application can never satisfy
//! another that shares the key format.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use flexaccess_keys::{Fingerprint, PrivateKey, PublicKey};
use iroh::endpoint::Connection;

pub use flexaccess_keys::AuthorizedClients;

/// The TLS exporter label of the client's proof.
pub const CLIENT_EXPORTER_LABEL: &[u8] = b"EXPORTER-flexaccess-auth-client";

/// The TLS exporter label of the server's proof.
pub const SERVER_EXPORTER_LABEL: &[u8] = b"EXPORTER-flexaccess-auth-server";

/// How many bytes a session binding exports.
pub const SESSION_BINDING_LENGTH: usize = 64;

/// Why a key was not made or read, or a proof not signed.
///
/// A key that was refused or a fault of the key library comes with the key
/// library's own error, whose variants and kinds say which it was: an
/// application telling a mistyped key from text that is no key reads
/// [`AuthError::PrivateKey`]'s [`flexaccess_keys::Error`] and needs nothing
/// new from this crate.
///
/// `Display` gives the whole message, the cause included, and
/// [`source`](std::error::Error::source) is always `None`, so a caller that
/// prints an error's chain prints nothing twice. `#[non_exhaustive]`: a later
/// release may add a variant.
#[derive(Debug)]
#[non_exhaustive]
pub enum AuthError {
    /// [`ClientKey::generate`]: the key library could not make a keypair.
    GenerateKey(flexaccess_keys::Error),
    /// [`ClientKey::from_secret_str`]: the text is no private key (a
    /// [`flexaccess_keys::Error::Token`], whose kind says how it was
    /// refused), or the key library failed on one that is (a
    /// [`flexaccess_keys::Error::Fault`]).
    PrivateKey(flexaccess_keys::Error),
    /// The connection's TLS session gave no session binding to sign: its
    /// exporter refused, and says no more than that.
    SessionBinding,
    /// The key library could not sign the session binding.
    Sign(flexaccess_keys::Error),
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GenerateKey(error) => {
                write!(f, "Failed to generate an authentication keypair: {error}")
            }
            Self::PrivateKey(error) => write!(f, "Invalid authentication private key: {error}"),
            Self::SessionBinding => f.write_str("Failed to export the session binding"),
            Self::Sign(error) => write!(f, "Failed to sign the session binding: {error}"),
        }
    }
}

impl std::error::Error for AuthError {}

/// Which side a proof is for; each has its own exporter label.
#[derive(Clone, Copy)]
enum Role {
    Client,
    Server,
}

impl Role {
    fn exporter_label(self) -> &'static [u8] {
        match self {
            Self::Client => CLIENT_EXPORTER_LABEL,
            Self::Server => SERVER_EXPORTER_LABEL,
        }
    }
}

/// A client authentication keypair: a shared-format [`PrivateKey`] that signs
/// the client's session binding.
#[derive(Clone)]
pub struct ClientKey {
    private: PrivateKey,
}

/// `Debug` shows only the public key's fingerprint — the secret must never
/// leak into logs or error context.
impl std::fmt::Debug for ClientKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientKey")
            .field("public", &self.public_key().fingerprint().to_string())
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
    pub fn generate() -> Result<Self, AuthError> {
        let private = PrivateKey::generate().map_err(AuthError::GenerateKey)?;
        Ok(private.into())
    }

    /// Parse an encoded secret key (`mldsa87-sec:...`).
    pub fn from_secret_str(s: &str) -> Result<Self, AuthError> {
        let private = s.parse::<PrivateKey>().map_err(AuthError::PrivateKey)?;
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

    /// The client's proof for `conn` under the application's
    /// domain-separation `context`: a base64url signature of its session
    /// binding. Send it only after the server's proof checked out.
    pub fn sign_session(&self, context: &[u8], conn: &Connection) -> Result<String, AuthError> {
        sign_session(&self.private, Role::Client, context, conn)
    }
}

/// A server authentication keypair: a shared-format [`PrivateKey`] that signs
/// the server's session binding. Clients pin its public key, usually as its
/// [`Fingerprint`].
#[derive(Clone)]
pub struct ServerKey {
    private: PrivateKey,
}

/// `Debug` shows only the public key's fingerprint.
impl std::fmt::Debug for ServerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerKey")
            .field("public", &self.fingerprint().to_string())
            .finish_non_exhaustive()
    }
}

impl From<PrivateKey> for ServerKey {
    fn from(private: PrivateKey) -> Self {
        Self { private }
    }
}

impl ServerKey {
    /// The encoded public key (`mldsa87-pub:...`), sent with each proof.
    pub fn public_str(&self) -> String {
        self.private.public_key().to_token()
    }

    /// The verifying half of this keypair.
    pub fn public_key(&self) -> PublicKey {
        self.private.public_key()
    }

    /// The fingerprint clients pin: show it to whoever configures them.
    pub fn fingerprint(&self) -> Fingerprint {
        self.public_key().fingerprint()
    }

    /// The server's proof for `conn` under the application's
    /// domain-separation `context`: a base64url signature of its session
    /// binding, to send as soon as the connection is accepted.
    pub fn sign_session(&self, context: &[u8], conn: &Connection) -> Result<String, AuthError> {
        sign_session(&self.private, Role::Server, context, conn)
    }
}

fn sign_session(
    private: &PrivateKey,
    role: Role,
    context: &[u8],
    conn: &Connection,
) -> Result<String, AuthError> {
    let binding = session_binding(role, context, conn)?;
    sign_binding(private, context, &binding)
}

fn sign_binding(
    private: &PrivateKey,
    context: &[u8],
    binding: &[u8; SESSION_BINDING_LENGTH],
) -> Result<String, AuthError> {
    let signature = private
        .sign(&auth_message(context, binding))
        .map_err(AuthError::Sign)?;
    Ok(URL_SAFE_NO_PAD.encode(signature))
}

/// The bytes both ends of `conn` export for `role` and the application's
/// `context`.
fn session_binding(
    role: Role,
    context: &[u8],
    conn: &Connection,
) -> Result<[u8; SESSION_BINDING_LENGTH], AuthError> {
    let mut binding = [0; SESSION_BINDING_LENGTH];
    conn.export_keying_material(&mut binding, role.exporter_label(), context)
        .map_err(|_| AuthError::SessionBinding)?;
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

/// Verify a client's base64url proof for `conn` under the presented `public`
/// key and the application's domain-separation `context`; `false` unless
/// `conn` is ML-KEM-1024. Malformed input is simply `false`.
///
/// Whether `public` is a key the server admits is the caller's check, against
/// wherever it keeps its clients (an [`AuthorizedClients`] file, a single
/// public key ID, a database), and it is the check that admits a client: anyone can make a
/// keypair and prove it, so this alone admits nobody. Made first, it also
/// spares the server a signature check for a key it does not know.
pub fn verify_client_session_signature(
    public: &PublicKey,
    context: &[u8],
    conn: &Connection,
    signature_b64: &str,
) -> bool {
    verify_session(public, Role::Client, context, conn, signature_b64)
}

/// Verify a server's base64url proof for `conn`: `conn` must be ML-KEM-1024,
/// the presented `public` key must be the one `pinned` names, and the proof
/// must verify under it and the application's domain-separation `context`.
/// Malformed input is simply `false`.
pub fn verify_server_session_signature(
    pinned: &Fingerprint,
    public: &PublicKey,
    context: &[u8],
    conn: &Connection,
    signature_b64: &str,
) -> bool {
    pinned.matches(public) && verify_session(public, Role::Server, context, conn, signature_b64)
}

fn verify_session(
    public: &PublicKey,
    role: Role,
    context: &[u8],
    conn: &Connection,
    signature_b64: &str,
) -> bool {
    crate::crypto::is_ml_kem_1024(conn)
        && session_binding(role, context, conn)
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

    const CONTEXT: &[u8] = b"test-auth-v1";
    const ALPN: &[u8] = b"flexaccess-iroh/test/auth/0";

    fn server_key() -> ServerKey {
        PrivateKey::generate().unwrap().into()
    }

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
    fn debug_hides_the_secrets() {
        let key = ClientKey::generate().unwrap();
        let shown = format!("{key:?}");
        assert!(shown.contains(&key.public_key().fingerprint().to_string()));
        assert!(!shown.contains(&key.secret_str()));

        let private = PrivateKey::generate().unwrap();
        let secret = private.to_token();
        let server = ServerKey::from(private);
        let shown = format!("{server:?}");
        assert!(shown.contains(&server.fingerprint().to_string()));
        assert!(!shown.contains(&secret));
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

    /// A refused key comes with the key library's own error, which says how
    /// it was refused: a mistyped key is told from text that is no key.
    #[test]
    fn a_refused_secret_says_how_it_was_refused() {
        use flexaccess_keys::{Error, Token, TokenErrorKind};

        let refusal = |secret: &str| match ClientKey::from_secret_str(secret) {
            Err(AuthError::PrivateKey(Error::Token(refused))) => {
                assert_eq!(refused.token(), Token::PrivateKey);
                let message = AuthError::PrivateKey(Error::Token(refused.clone())).to_string();
                assert_eq!(
                    message,
                    format!("Invalid authentication private key: {refused}")
                );
                refused.kind()
            }
            other => panic!("{other:?}"),
        };

        let secret = ClientKey::generate().unwrap().secret_str();
        // The last character carries checksum bits only.
        let last = if secret.ends_with('A') { 'B' } else { 'A' };
        let mistyped = format!("{}{last}", &secret[..secret.len() - 1]);
        assert_eq!(refusal(&mistyped), TokenErrorKind::Mistyped);
        assert_eq!(refusal("nope"), TokenErrorKind::Prefix);
        assert_eq!(refusal("mldsa87-sec:!!!"), TokenErrorKind::Encoding);
        assert_eq!(refusal("mldsa87-sec:AAAA"), TokenErrorKind::Length);

        // Each error crosses threads and converts into an `anyhow` error.
        fn portable<T: std::error::Error + Send + Sync + 'static>() {}
        portable::<AuthError>();
        portable::<crate::relay::RelayConfigError>();
        portable::<crate::endpoint::EndpointError>();
    }

    #[test]
    fn signature_binds_session_and_context() {
        let key = ClientKey::generate().unwrap();
        let binding = [7; SESSION_BINDING_LENGTH];
        let sig = sign_binding(&key.private, CONTEXT, &binding).unwrap();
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
            b"other-app-auth-v1",
            &binding,
            &sig
        ));

        // Garbage signatures fail instead of erroring.
        assert!(!verify_binding(&key.public_key(), CONTEXT, &binding, "!!!"));
        assert!(!verify_binding(&key.public_key(), CONTEXT, &binding, ""));
    }

    async fn endpoint() -> Endpoint {
        endpoint_with(crate::crypto::crypto_provider()).await
    }

    async fn endpoint_with(provider: std::sync::Arc<rustls::crypto::CryptoProvider>) -> Endpoint {
        Endpoint::builder(presets::Empty)
            .relay_mode(RelayMode::Disabled)
            .crypto_provider(provider)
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

    /// Over real connections: a client proof verifies on the connection it
    /// was made for, as the server sees it, and on no other — not even
    /// another connection between the same two endpoints.
    #[tokio::test]
    async fn a_client_proof_verifies_on_its_own_connection_only() {
        let client = endpoint().await;
        let server = endpoint().await;
        let key = ClientKey::generate().unwrap();

        let (dialed, accepted) = connect(&client, &server).await;
        let sig = key.sign_session(CONTEXT, &dialed).unwrap();
        assert!(verify_client_session_signature(
            &key.public_key(),
            CONTEXT,
            &accepted,
            &sig
        ));
        assert!(!verify_client_session_signature(
            &key.public_key(),
            b"other-app-auth-v1",
            &accepted,
            &sig
        ));

        let (_, other_accepted) = connect(&client, &server).await;
        assert!(!verify_client_session_signature(
            &key.public_key(),
            CONTEXT,
            &other_accepted,
            &sig
        ));

        client.close().await;
        server.close().await;
    }

    /// Over real connections: a server proof verifies against the pinned
    /// fingerprint on its own connection, and fails under another pin, on
    /// another connection, and in the client's direction.
    #[tokio::test]
    async fn a_server_proof_verifies_against_its_pin_on_its_own_connection_only() {
        let client = endpoint().await;
        let server = endpoint().await;
        let key = server_key();
        let pinned = key.fingerprint();

        let (dialed, accepted) = connect(&client, &server).await;
        let sig = key.sign_session(CONTEXT, &accepted).unwrap();
        assert!(verify_server_session_signature(
            &pinned,
            &key.public_key(),
            CONTEXT,
            &dialed,
            &sig
        ));

        // A genuine proof by a key that is not the pinned one fails.
        let impostor = server_key();
        let impostor_sig = impostor.sign_session(CONTEXT, &accepted).unwrap();
        assert!(!verify_server_session_signature(
            &pinned,
            &impostor.public_key(),
            CONTEXT,
            &dialed,
            &impostor_sig
        ));

        // A server proof is never a client proof, nor the reverse.
        assert!(!verify_client_session_signature(
            &key.public_key(),
            CONTEXT,
            &accepted,
            &sig
        ));
        let client_key = ClientKey::from(key.private.clone());
        let client_sig = client_key.sign_session(CONTEXT, &dialed).unwrap();
        assert!(!verify_server_session_signature(
            &pinned,
            &key.public_key(),
            CONTEXT,
            &dialed,
            &client_sig
        ));

        let (other_dialed, _) = connect(&client, &server).await;
        assert!(!verify_server_session_signature(
            &pinned,
            &key.public_key(),
            CONTEXT,
            &other_dialed,
            &sig
        ));

        client.close().await;
        server.close().await;
    }

    /// The genuine server key, proving itself correctly, on a session its
    /// classical TLS stack settled on X25519: refused, so a client never sends
    /// its proof or data over a classical session.
    #[tokio::test]
    async fn a_server_proof_on_a_classical_session_is_refused() {
        use rustls::crypto::{CryptoProvider, aws_lc_rs};
        let client = endpoint().await;
        let classical_server = endpoint_with(std::sync::Arc::new(CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::X25519],
            ..aws_lc_rs::default_provider()
        }))
        .await;
        let key = server_key();

        let (dialed, accepted) = connect(&client, &classical_server).await;
        assert!(!crate::crypto::is_ml_kem_1024(&dialed));
        let sig = key.sign_session(CONTEXT, &accepted).unwrap();
        assert!(!verify_server_session_signature(
            &key.fingerprint(),
            &key.public_key(),
            CONTEXT,
            &dialed,
            &sig
        ));

        client.close().await;
        classical_server.close().await;
    }
}
