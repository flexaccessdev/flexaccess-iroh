//! The end-to-end harness for this crate: the smallest program that puts
//! every module through real relays, driven by the scripts in `e2e/`.
//!
//! It is deliberately not an application. A `server` binds an endpoint with
//! the shared builder, runs the shared home-relay failover beside its accept
//! loop, and answers each connection with the mutual auth transcript from
//! [`flexaccess_iroh::auth`] — its own proof first, then a check of the
//! client's, which it waits for only so long — followed by an echo of the client's message, then echoes every
//! further stream the client opens. A `client` builds an ephemeral endpoint the
//! same way, dials the server through the configured relays, checks the
//! server's proof against the pinned fingerprint before sending any data,
//! proves its own key, and exits `0` on a clean echo, [`EXIT_AUTH_REJECTED`]
//! when the server refuses the key, or [`EXIT_SERVER_UNVERIFIED`] when the
//! server's proof fails; with `--hold-secs`
//! it keeps the authenticated connection open and echoes again every few
//! seconds, logging the path each echo ran over, so a script can watch a live
//! connection through a relay outage. It logs how long its endpoint took to
//! come online, and with `--qad-wait-secs` whether the endpoint's net report
//! saw QUIC address discovery answer (which `--no-quic-addr-discovery` turns
//! off on every custom relay). Everything an application would add on
//! top — a product ALPN, QUIC tuning, config files, forwarding — is left out
//! so a failure here is a failure of this crate or of iroh, never of a product.
//!
//! The remaining subcommands are the test fixtures the relay-failover suite
//! needs, kept in Rust so the suite depends on nothing but `cargo` and
//! `iroh-relay`: `keygen` writes a key in the shared format, `fake-relay`
//! is a relay that answers net-report probes but refuses relay connections,
//! `delay-proxy` makes a relay measurably slower, and `pick-port` allocates
//! free localhost ports.
//!
//! `relay-tls` stands apart: it makes one TLS handshake with each HTTPS relay
//! it is given, on this crate's crypto provider, and prints the key exchange
//! group the two settled on — the check that a relay, or the front it sits
//! behind, speaks the post-quantum key exchange an endpoint needs to reach it.

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use flexaccess_iroh::auth::{
    ClientKey, ServerKey, verify_client_session_signature, verify_server_session_signature,
};
use flexaccess_iroh::endpoint::{
    CreatedEndpoint, Discovery, EndpointOptions, PendingCloses, create_endpoint, endpoint_builder,
};
use flexaccess_iroh::flexaccess_keys::{
    self, AuthorizedClient, AuthorizedClients, Fingerprint, PrivateKey, PublicKey,
};
use flexaccess_iroh::relay::RelayConfig;
use flexaccess_iroh::relay_failover::fail_over_home_relay;
use iroh::endpoint::{Connection, Incoming, QuicTransportConfig};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayUrl, SecretKey, TransportAddr, Watcher};
use log::{error, info, warn};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The harness's own ALPN; no product speaks it.
const ALPN: &[u8] = b"flexaccess-iroh/e2e/1";

/// The harness's domain-separation context for the auth transcript, both
/// directions.
const AUTH_CONTEXT: &[u8] = b"flexaccess-iroh-e2e-auth-v1";

/// Client exit status when the server rejects its authentication key.
const EXIT_AUTH_REJECTED: u8 = 3;

/// Client exit status when the server's proof does not check out against the
/// pinned fingerprint; the client sent it no application data.
const EXIT_SERVER_UNVERIFIED: u8 = 4;

/// Upper bound on one message: what a client sends and the server echoes.
const MAX_MESSAGE: usize = 64 * 1024;

/// Allowance for the status line on top of [`MAX_MESSAGE`] in the first
/// response: `OK <comment>` or `REJECTED <reason>`, its newline, and the
/// newline after the echoed message. The server cuts a longer comment.
const MAX_STATUS_LINE: usize = 4 * 1024;

/// Allowance for an auth line (the server's proof, or the client's on top of
/// [`MAX_MESSAGE`] in the first request): an ML-DSA-87 public-key token (3468
/// bytes), a space, a base64url signature (6170 bytes) and a newline are 9640
/// bytes, so it never eats into the message.
const MAX_AUTH_LINE: usize = 16 * 1024;

/// How long a server gives a connection, from accepting it, to get through
/// the proof exchange: its own proof sent, the client's first request read,
/// and its answer to that written.
const AUTH_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a server waits for a client to close after answering it.
const CLIENT_CLOSE_GRACE: Duration = Duration::from_secs(10);

#[derive(Parser)]
#[command(about = "End-to-end harness for the flexaccess-iroh crate", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Bind an endpoint, run the home-relay failover, and answer clients.
    Server(ServerArgs),
    /// Dial a server, prove the client key, and check one echo.
    Client(ClientArgs),
    /// Write an authentication key in the shared flexaccess-keys format.
    Keygen(KeygenArgs),
    /// A relay that answers net-report probes (`GET /ping`) but refuses
    /// relay connections (404 on everything else).
    FakeRelay {
        /// Port to listen on (127.0.0.1).
        #[arg(long)]
        port: u16,
    },
    /// A TCP proxy that delays every new connection before forwarding it,
    /// so the relay behind it always measures slower in the net report.
    DelayProxy {
        /// Port to listen on (127.0.0.1).
        #[arg(long)]
        listen: u16,
        /// Port to forward to (127.0.0.1).
        #[arg(long)]
        upstream: u16,
        /// Delay added before each new connection is forwarded.
        #[arg(long)]
        delay_ms: u64,
    },
    /// Print free localhost TCP ports, one per line, all distinct.
    PickPort {
        #[arg(long, default_value_t = 1)]
        count: usize,
    },
    /// Make a TLS handshake with each relay on this crate's crypto provider,
    /// as an endpoint does to reach it, and print the key exchange group it
    /// settled on. Fails if any relay cannot be reached that way.
    RelayTls {
        /// `https://` or `wss://` relay URL (repeatable).
        #[arg(required = true)]
        urls: Vec<RelayUrl>,
    },
}

/// The relay choice shared by `server` and `client`, mapped straight onto
/// [`RelayConfig`] and [`EndpointOptions`].
#[derive(Args)]
struct RelayArgs {
    /// Custom relay URL (repeatable; one alone is reduced-redundancy mode, or
    /// none for the default relays). n0 internet discovery is on with the
    /// default relays and off with custom ones.
    #[arg(long = "relay-url")]
    relay_urls: Vec<String>,
    /// Shared relay auth token, sent to every custom relay.
    #[arg(long, env = "E2E_RELAY_AUTH_TOKEN")]
    relay_auth_token: Option<String>,
    /// Reach peers only through the relays: no direct paths.
    #[arg(long)]
    relay_only: bool,
    /// mDNS on the local network. Off unless asked for: with server and client
    /// on one host, the client would find the server's address over it and
    /// dial it directly, so the relays (and the failover behind a direct
    /// connection) would never be exercised.
    #[arg(long, value_enum, default_value_t = Mdns::Off)]
    mdns: Mdns,
    /// The custom relays serve no QUIC address discovery: never probe any of
    /// them for it. Requires custom relays.
    #[arg(long)]
    no_quic_addr_discovery: bool,
}

/// [`Discovery`] as `--mdns` takes it.
#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Mdns {
    Off,
    Lookup,
    Publish,
}

impl RelayArgs {
    fn resolve(&self) -> Result<RelayConfig> {
        if self.mdns != Mdns::Off && !cfg!(feature = "mdns") {
            bail!("--mdns needs a harness built with the `mdns` feature");
        }
        Ok(RelayConfig::from_settings(
            &self.relay_urls,
            self.relay_auth_token.clone(),
            self.no_quic_addr_discovery.then_some(false),
        )?)
    }

    fn options(&self, relay_config: &RelayConfig, server: bool) -> EndpointOptions {
        EndpointOptions {
            transport_config: QuicTransportConfig::default(),
            direct_paths: !self.relay_only,
            internet_discovery: match (relay_config.is_custom(), server) {
                (true, _) => Discovery::Off,
                (false, true) => Discovery::LookupAndPublish,
                (false, false) => Discovery::Lookup,
            },
            mdns: match self.mdns {
                Mdns::Off => Discovery::Off,
                Mdns::Lookup => Discovery::Lookup,
                Mdns::Publish => Discovery::LookupAndPublish,
            },
        }
    }
}

#[derive(Args)]
struct ServerArgs {
    #[command(flatten)]
    relay: RelayArgs,
    /// Authorized-clients file (flexaccess-keys format).
    #[arg(long)]
    authorized_clients: PathBuf,
    /// The server's own key file (flexaccess-keys format), proved to every
    /// client; its fingerprint is logged at startup.
    #[arg(long, env = "E2E_SERVER_KEY_FILE")]
    server_key_file: PathBuf,
    /// The server identity as a base64 32-byte iroh secret key. A fresh
    /// identity is generated when absent; either way the EndpointId is logged.
    #[arg(long, env = "E2E_SERVER_SECRET", hide_env_values = true)]
    secret: Option<String>,
}

#[derive(Args)]
struct ClientArgs {
    #[command(flatten)]
    relay: RelayArgs,
    /// The server's EndpointId, as logged by `server`.
    #[arg(long)]
    server_id: EndpointId,
    /// Dial the server by its EndpointId alone, with no relay hints, so that
    /// only discovery can find it.
    #[arg(long)]
    by_id: bool,
    /// Client authentication key file (flexaccess-keys format).
    #[arg(long)]
    private_key_file: PathBuf,
    /// The fingerprint of the server's key (`SHA384:...`), as `server` logs
    /// it: the server's proof must check out against it.
    #[arg(long, env = "E2E_SERVER_FINGERPRINT")]
    server_fingerprint: Fingerprint,
    /// Payload the server must echo back (a single line).
    #[arg(long, default_value = "hello")]
    message: String,
    /// Seconds to wait for the connection to the server.
    #[arg(long, default_value_t = 30)]
    connect_timeout: u64,
    /// After the first echo, keep the connection open for this many seconds,
    /// echoing again every `--echo-interval-secs` on a fresh stream and
    /// logging the path each echo ran over. Any failed echo exits non-zero.
    #[arg(long)]
    hold_secs: Option<u64>,
    /// Seconds between echoes while holding the connection open.
    #[arg(long, default_value_t = 5)]
    echo_interval_secs: u64,
    /// Before the exchange, wait up to this many seconds for the endpoint's
    /// net report to show QUIC address discovery answering, and log whether
    /// it did (`QUIC address discovery answered` / `did not answer`).
    #[arg(long)]
    qad_wait_secs: Option<u64>,
}

#[derive(Args)]
struct KeygenArgs {
    /// Comment naming the client in its authorized-clients entry.
    comment: String,
    /// Where to write the private key file (created with mode 0600).
    #[arg(long)]
    private_key_file: PathBuf,
    /// Append the key's public key ID, with the comment, to this file.
    #[arg(long)]
    authorized_clients: Option<PathBuf>,
    /// Print the key's `SHA384:` server fingerprint instead of its
    /// `mldsa87-id:` public key ID.
    #[arg(long)]
    fingerprint: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    // The scripts assert on this crate's and the harness's own lines; iroh's
    // tracing (bridged into `log`, spans included) is opt-in via RUST_LOG.
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("info,iroh=warn,iroh_relay=warn,tracing=off"),
    )
    .init();
    let cli = Cli::parse();
    match run(cli.command).await {
        Ok(code) => code,
        Err(e) => {
            error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(command: Command) -> Result<ExitCode> {
    match command {
        Command::Server(args) => run_server(args).await.map(|()| ExitCode::SUCCESS),
        Command::Client(args) => run_client(args).await,
        Command::Keygen(args) => keygen(args).map(|()| ExitCode::SUCCESS),
        Command::FakeRelay { port } => fake_relay(port).await.map(|()| ExitCode::SUCCESS),
        Command::DelayProxy {
            listen,
            upstream,
            delay_ms,
        } => delay_proxy(listen, upstream, Duration::from_millis(delay_ms))
            .await
            .map(|()| ExitCode::SUCCESS),
        Command::PickPort { count } => pick_ports(count).map(|()| ExitCode::SUCCESS),
        Command::RelayTls { urls } => tokio::task::spawn_blocking(move || relay_tls(&urls))
            .await
            .context("the relay TLS check panicked")?,
    }
}

// ---------------------------------------------------------------------------
// server
// ---------------------------------------------------------------------------

async fn run_server(args: ServerArgs) -> Result<()> {
    let authorized = flexaccess_keys::load_authorized_clients(&args.authorized_clients)
        .map_err(anyhow::Error::from)?;
    if authorized.is_empty() {
        warn!(
            "{} lists no clients; every client will be rejected",
            args.authorized_clients.display()
        );
    }
    let server_key: ServerKey = flexaccess_keys::load_private_key(&args.server_key_file)
        .map_err(anyhow::Error::from)?
        .into();
    info!("Server key fingerprint: {}", server_key.fingerprint());
    let relay_config = args.relay.resolve()?;
    let secret = match &args.secret {
        Some(secret) => parse_secret(secret)?,
        None => SecretKey::generate(),
    };
    info!("EndpointId: {}", secret.public());

    let builder = endpoint_builder(&relay_config, args.relay.options(&relay_config, true))
        .alpns(vec![ALPN.to_vec()])
        .secret_key(secret);
    let CreatedEndpoint { endpoint, relays } =
        create_endpoint(&relay_config, builder, &PendingCloses::new()).await?;
    info!("Waiting for clients to connect");

    let auth = Arc::new((server_key, authorized));
    let outcome = tokio::select! {
        outcome = accept_loop(&endpoint, &auth) => outcome,
        () = fail_over_home_relay(&endpoint, &relay_config, &relays) => Ok(()),
    };
    endpoint.close().await;
    outcome
}

/// A base64 32-byte secret key. Any 32 bytes are a valid Ed25519 seed, so a
/// script can mint one with `head -c 32 /dev/urandom | base64`.
fn parse_secret(encoded: &str) -> Result<SecretKey> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .context("--secret is not valid base64")?;
    SecretKey::try_from(&bytes[..]).context("--secret must decode to 32 bytes")
}

async fn accept_loop(
    endpoint: &Endpoint,
    auth: &Arc<(ServerKey, AuthorizedClients)>,
) -> Result<()> {
    while let Some(incoming) = endpoint.accept().await {
        let auth = Arc::clone(auth);
        tokio::spawn(async move {
            let (server_key, authorized) = &*auth;
            if let Err(e) = serve(incoming, server_key, authorized).await {
                warn!("Connection failed: {e:#}");
            }
        });
    }
    bail!("the endpoint stopped accepting connections")
}

/// The server's proof goes out first, on a stream of its own; the client's
/// first stream carries its auth line and the message to echo; every later
/// stream on the same authenticated connection is echoed as is.
async fn serve(
    incoming: Incoming,
    server_key: &ServerKey,
    authorized: &AuthorizedClients,
) -> Result<()> {
    let conn: Connection = incoming.await.context("accepting connection")?;
    let remote = conn.remote_id();
    // One deadline for the whole proof exchange, from here to the answer to
    // the client's proof: until then the peer is unknown, and every step
    // waits on it, the server's own writes included (a peer that grants no
    // stream or flow-control credit holds those up too).
    let authenticated = tokio::time::timeout(
        AUTH_TIMEOUT,
        exchange_proofs(&conn, remote, server_key, authorized),
    )
    .await
    .context("the proof exchange did not finish in time")??;
    if !authenticated {
        // The client closes once it has read the response; give it a moment
        // so the response is not lost to an early close from this side.
        let _ = tokio::time::timeout(CLIENT_CLOSE_GRACE, conn.closed()).await;
        return Ok(());
    }

    // Further echoes until the client closes; a one-shot client closes right
    // after reading its response, a holding client keeps opening streams.
    let mut echoes = 0u64;
    loop {
        let (mut send, mut recv) = match conn.accept_bi().await {
            Ok(stream) => stream,
            Err(e) => {
                info!("Client {remote} disconnected after {echoes} further echo(es) ({e})");
                return Ok(());
            }
        };
        let payload = recv
            .read_to_end(MAX_MESSAGE)
            .await
            .context("reading echo request")?;
        send.write_all(&payload).await.context("writing echo")?;
        send.finish().context("finishing echo")?;
        echoes += 1;
    }
}

/// The proof exchange on a freshly accepted connection: send the server's
/// proof, read the client's first request, check its proof, and answer with
/// the echo of its message or a rejection. Whether the client authenticated.
async fn exchange_proofs(
    conn: &Connection,
    remote: EndpointId,
    server_key: &ServerKey,
    authorized: &AuthorizedClients,
) -> Result<bool> {
    let proof = server_key.sign_session(AUTH_CONTEXT, conn)?;
    let mut proof_stream = conn.open_uni().await.context("opening proof stream")?;
    proof_stream
        .write_all(format!("{} {proof}\n", server_key.public_str()).as_bytes())
        .await
        .context("sending proof")?;
    proof_stream.finish().context("finishing proof")?;
    let (mut send, mut recv) = conn.accept_bi().await.context("accepting stream")?;
    let request = recv
        .read_to_end(MAX_AUTH_LINE + MAX_MESSAGE)
        .await
        .context("reading request")?;
    let request = String::from_utf8(request).context("request is not UTF-8")?;
    let mut lines = request.lines();
    let auth_line = lines.next().context("request without an auth line")?;
    let message = lines.next().unwrap_or_default();
    // The same limit as every later echo: the read above also budgets the
    // auth line, which must not lend the message its room.
    if message.len() > MAX_MESSAGE {
        bail!("message of {} bytes exceeds {MAX_MESSAGE}", message.len());
    }

    let comment = match authenticate(auth_line, conn, authorized) {
        Ok(comment) => comment,
        Err(reason) => {
            // The client learns only that its proof failed, never which check.
            warn!("Rejected client {remote}: {reason}");
            send.write_all(b"REJECTED Invalid authentication proof\n")
                .await
                .context("writing response")?;
            send.finish().context("finishing response")?;
            return Ok(false);
        }
    };
    info!("Client {remote} authenticated successfully as {comment}");
    // A comment can be any length; the client budgets MAX_STATUS_LINE for the
    // status line and the two newlines, so cut what does not fit.
    let comment = truncated(&comment, MAX_STATUS_LINE - "OK \n\n".len());
    send.write_all(format!("OK {comment}\n{message}\n").as_bytes())
        .await
        .context("writing response")?;
    send.finish().context("finishing response")?;
    Ok(true)
}

/// Check `<public-key> <signature>` against this connection's session
/// binding and the authorized clients. `Ok` is the key's comment; `Err` says why
/// it was refused, naming the key by its fingerprint.
fn authenticate(
    line: &str,
    conn: &Connection,
    authorized: &AuthorizedClients,
) -> std::result::Result<String, String> {
    let mut fields = line.split_whitespace();
    let (Some(public), Some(signature), None) = (fields.next(), fields.next(), fields.next())
    else {
        return Err("malformed auth line".into());
    };
    let public: PublicKey = public
        .parse()
        .map_err(|e| format!("invalid public key: {e}"))?;
    // The lookup is what admits a client, and comes first: a proof alone
    // only shows that the peer holds the key it presented.
    let Some(comment) = authorized.comment(&public) else {
        return Err(format!("key {} is not authorized", public.fingerprint()));
    };
    if !verify_client_session_signature(&public, AUTH_CONTEXT, conn, signature) {
        return Err(format!("invalid signature for {}", public.fingerprint()));
    }
    Ok(comment.to_string())
}

// ---------------------------------------------------------------------------
// client
// ---------------------------------------------------------------------------

async fn run_client(args: ClientArgs) -> Result<ExitCode> {
    if args.message.contains(['\n', '\r']) {
        bail!("--message must be a single line");
    }
    if args.message.len() > MAX_MESSAGE {
        bail!(
            "--message is {} bytes; the server echoes at most {MAX_MESSAGE}",
            args.message.len()
        );
    }
    let key: ClientKey = flexaccess_keys::load_private_key(&args.private_key_file)
        .map_err(anyhow::Error::from)?
        .into();
    let relay_config = args.relay.resolve()?;
    let builder = endpoint_builder(&relay_config, args.relay.options(&relay_config, false));
    // The process ends with this one exchange, and its runtime with it: the
    // closes the endpoint's creation stopped waiting for are seen through
    // first, whether it succeeded or not.
    let closes = PendingCloses::new();
    let outcome = async {
        // A client runs no failover: a relay left out at startup stays out
        // of this endpoint for the (short-lived) process.
        let started = Instant::now();
        let CreatedEndpoint { endpoint, relays } =
            create_endpoint(&relay_config, builder, &closes).await?;
        info!("Endpoint online after {} ms", started.elapsed().as_millis());
        if let Some(wait) = args.qad_wait_secs {
            report_quic_addr_discovery("Endpoint", &endpoint, Duration::from_secs(wait)).await;
        }
        let outcome = exchange(&endpoint, &args, &relay_config, &key).await;
        // The probe reports the relays that did not come online as it settles;
        // the endpoint's close would stop it short.
        relays.settled().await;
        endpoint.close().await;
        outcome
    }
    .await;
    closes.finished().await;
    outcome
}

async fn exchange(
    endpoint: &Endpoint,
    args: &ClientArgs,
    relay_config: &RelayConfig,
    key: &ClientKey,
) -> Result<ExitCode> {
    // With custom relays discovery is off, so the relay hints are how the
    // server is reached at all: iroh sends the handshake through every one of
    // them and it succeeds via whichever relay the server is homed on.
    let hints = if args.by_id {
        &[]
    } else {
        relay_config.custom_urls()
    };
    let mut addr = EndpointAddr::new(args.server_id);
    for url in hints {
        addr = addr.with_relay_url(url.clone());
    }
    let timeout = Duration::from_secs(args.connect_timeout);
    info!(
        "Connecting to {} with {} relay hint(s) (timeout {}s)...",
        args.server_id,
        hints.len(),
        timeout.as_secs()
    );
    let conn = tokio::time::timeout(timeout, endpoint.connect(addr, ALPN))
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "connection to {} timed out after {}s",
                args.server_id,
                timeout.as_secs()
            )
        })?
        .context("connecting to the server")?;
    info!(
        "Connected to {} via {}",
        args.server_id,
        describe_paths(&conn)
    );

    // The server's proof first: nothing, not even this client's proof, goes
    // to a server that cannot show it holds the pinned key.
    if let Err(reason) = authenticate_server(&conn, &args.server_fingerprint, timeout).await {
        error!("Server authentication failed: {reason:#}");
        conn.close(0u32.into(), b"server unverified");
        // Every stream frame this client ever built, counted by QUIC itself so
        // a script can check it is none. Read after `close`: it takes the lock
        // packets are built under, and afterwards no stream data is sent, so
        // nothing written before it, queued or not, can escape the count.
        info!(
            "Sent the unverified server {} stream frames",
            conn.stats().frame_tx.stream
        );
        return Ok(ExitCode::from(EXIT_SERVER_UNVERIFIED));
    }
    info!("Server authenticated as {}", args.server_fingerprint);

    let signature = key.sign_session(AUTH_CONTEXT, &conn)?;
    let request = format!("{} {signature}\n{}\n", key.public_str(), args.message);
    let (mut send, mut recv) = conn.open_bi().await.context("opening stream")?;
    send.write_all(request.as_bytes())
        .await
        .context("sending request")?;
    send.finish().context("finishing request")?;
    let response = recv
        .read_to_end(MAX_STATUS_LINE + MAX_MESSAGE)
        .await
        .context("reading response")?;
    let response = String::from_utf8(response).context("response is not UTF-8")?;

    let mut lines = response.lines();
    let status = lines.next().context("empty response")?;
    if let Some(reason) = status.strip_prefix("REJECTED ") {
        error!("Authentication rejected: {reason}");
        conn.close(0u32.into(), b"done");
        return Ok(ExitCode::from(EXIT_AUTH_REJECTED));
    }
    let comment = status
        .strip_prefix("OK ")
        .with_context(|| format!("unexpected response status: {status:?}"))?;
    info!("Authenticated as {comment}");
    let echoed = lines.next().unwrap_or_default();
    if echoed != args.message {
        bail!("echo mismatch: sent {:?}, got {echoed:?}", args.message);
    }
    info!("Echo OK ({} bytes)", args.message.len());
    if let Some(hold) = args.hold_secs {
        hold_open(&conn, args, Duration::from_secs(hold)).await?;
    }
    conn.close(0u32.into(), b"done");
    Ok(ExitCode::SUCCESS)
}

/// Wait up to `wait` for `endpoint`'s net report to show UDP working, which
/// with custom relays means one of them answered QUIC address discovery, and
/// log whether it did.
async fn report_quic_addr_discovery(label: &str, endpoint: &Endpoint, wait: Duration) {
    let mut reports = endpoint.net_report();
    let answered = tokio::time::timeout(wait, async {
        loop {
            if let Some(report) = reports.get().filter(|report| report.has_udp()) {
                return report;
            }
            if reports.updated().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    })
    .await;
    match answered {
        Ok(report) => info!(
            "{label}: QUIC address discovery answered (public address {})",
            report
                .global_v4
                .map_or_else(|| "none".to_string(), |addr| addr.to_string())
        ),
        Err(_) => info!(
            "{label}: QUIC address discovery did not answer within {}s",
            wait.as_secs()
        ),
    }
}

/// Keep the authenticated connection open for `hold`, echoing the message
/// on a fresh stream every `--echo-interval-secs` and logging the path each
/// echo ran over (`Echo #n OK via Direct …`). A script watches these lines
/// to see a live connection ride out a relay outage. The first failed echo
/// is an error.
async fn hold_open(conn: &Connection, args: &ClientArgs, hold: Duration) -> Result<()> {
    let interval = Duration::from_secs(args.echo_interval_secs);
    let deadline = tokio::time::Instant::now() + hold;
    info!(
        "Holding the connection open for {}s, echoing every {}s",
        hold.as_secs(),
        interval.as_secs()
    );
    let mut echoes = 0u64;
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(interval).await;
        echoes += 1;
        echo_once(conn, &args.message)
            .await
            .with_context(|| format!("echo #{echoes} failed (paths: {})", describe_paths(conn)))?;
        info!("Echo #{echoes} OK via {}", describe_paths(conn));
    }
    info!(
        "Held the connection open for {}s ({echoes} further echoes)",
        hold.as_secs()
    );
    Ok(())
}

/// `text` cut to at most `max` bytes, on a character boundary.
fn truncated(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// One echo on a fresh stream of an authenticated connection.
async fn echo_once(conn: &Connection, message: &str) -> Result<()> {
    let (mut send, mut recv) = conn.open_bi().await.context("opening stream")?;
    send.write_all(message.as_bytes())
        .await
        .context("sending message")?;
    send.finish().context("finishing message")?;
    let echoed = recv
        .read_to_end(MAX_MESSAGE)
        .await
        .context("reading echo")?;
    if echoed != message.as_bytes() {
        bail!(
            "echo mismatch: sent {message:?}, got {:?}",
            String::from_utf8_lossy(&echoed)
        );
    }
    Ok(())
}

/// The paths of a connection: the selected one(s) first, as `via Relay
/// http://127.0.0.1:3340/` or `via Direct 127.0.0.1:41234`, then every path
/// iroh holds for it (selected or not) with its RTT, e.g. `[paths: Direct
/// 127.0.0.1:41234 (selected, rtt 1ms), Relay http://127.0.0.1:3340/ (rtt
/// 2ms)]`. A relay path names the peer's home relay as this side knows it,
/// so the full list shows a re-home even while a direct path carries the
/// traffic.
fn describe_paths(conn: &Connection) -> String {
    let paths = conn.paths();
    let selected: Vec<String> = paths
        .iter()
        .filter(|path| path.is_selected())
        .map(|path| describe_addr(path.remote_addr()))
        .collect();
    let all: Vec<String> = paths
        .iter()
        .map(|path| {
            let rtt = path.rtt();
            let addr = describe_addr(path.remote_addr());
            if path.is_selected() {
                format!("{addr} (selected, rtt {rtt:.0?})")
            } else {
                format!("{addr} (rtt {rtt:.0?})")
            }
        })
        .collect();
    let selected = if selected.is_empty() {
        "no selected path yet".to_string()
    } else {
        selected.join(", ")
    };
    format!("{selected} [paths: {}]", all.join(", "))
}

fn describe_addr(addr: &TransportAddr) -> String {
    match addr {
        TransportAddr::Relay(url) => format!("Relay {url}"),
        TransportAddr::Ip(addr) => format!("Direct {addr}"),
        other => format!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------
// fixtures
// ---------------------------------------------------------------------------

/// Read the server's `<public-key> <proof>` line from the first stream it
/// opens and check it against `pinned`.
async fn authenticate_server(
    conn: &Connection,
    pinned: &Fingerprint,
    timeout: Duration,
) -> Result<()> {
    // One deadline for the whole proof, so a server that opens the stream and
    // then stalls cannot hold the client.
    let line = tokio::time::timeout(timeout, async {
        let mut stream = conn
            .accept_uni()
            .await
            .context("accepting the proof stream")?;
        stream
            .read_to_end(MAX_AUTH_LINE)
            .await
            .context("reading the proof")
    })
    .await
    .context("no complete proof from the server in time")??;
    let line = String::from_utf8(line).context("proof is not UTF-8")?;
    let mut fields = line.split_whitespace();
    let (Some(public), Some(proof), None) = (fields.next(), fields.next(), fields.next()) else {
        bail!("malformed proof line");
    };
    let public: PublicKey = public.parse().map_err(anyhow::Error::from)?;
    if !verify_server_session_signature(pinned, &public, AUTH_CONTEXT, conn, proof) {
        bail!(
            "key {} is not {pinned}, or its proof is invalid, or the session is not ML-KEM-1024",
            public.fingerprint()
        );
    }
    Ok(())
}

fn keygen(args: KeygenArgs) -> Result<()> {
    let key = PrivateKey::generate().map_err(anyhow::Error::from)?;
    // The key file holds no comment; it names the client in its
    // authorized-clients entry, built first so an invalid comment leaves no key file behind.
    let entry =
        AuthorizedClient::new(key.public_key().id(), &args.comment).map_err(anyhow::Error::from)?;
    // The key's name in its role: a server's fingerprint, which its clients
    // pin, or a client's public key ID, which a server lists.
    let name = if args.fingerprint {
        key.public_key().fingerprint().to_string()
    } else {
        entry.id().to_string()
    };
    // The key file holds that name on a line above the private token, and is
    // never written over one that exists.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    {
        use std::io::Write;
        let path = &args.private_key_file;
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        let mut file = options
            .open(path)
            .with_context(|| format!("creating {}", path.display()))?;
        write!(file, "{name}\n{}\n", key.to_token())
            .with_context(|| format!("writing {}", path.display()))?;
    }
    if let Some(path) = &args.authorized_clients {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("opening {}", path.display()))?;
        use std::io::Write;
        writeln!(file, "{entry}")?;
    }
    println!("{name}");
    Ok(())
}

async fn fake_relay(port: u16) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .with_context(|| format!("binding 127.0.0.1:{port}"))?;
    println!("READY fake relay on 127.0.0.1:{port}");
    loop {
        let (stream, _) = listener.accept().await?;
        tokio::spawn(async move {
            let _ = serve_fake_relay(stream).await;
        });
    }
}

/// Minimal HTTP/1.1: `GET /ping` gets a 200, anything else (in particular
/// the `/relay` WebSocket upgrade) a 404. Keep-alive, no request bodies.
async fn serve_fake_relay(mut stream: TcpStream) -> Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head: Vec<u8> = buf.drain(..end + 4).collect();
            let request_line = head.split(|&b| b == b'\r').next().unwrap_or_default();
            let response: &[u8] = if request_line.starts_with(b"GET /ping ") {
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\npong"
            } else {
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
            };
            stream.write_all(response).await?;
        }
    }
}

async fn delay_proxy(listen: u16, upstream: u16, delay: Duration) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", listen))
        .await
        .with_context(|| format!("binding 127.0.0.1:{listen}"))?;
    println!(
        "READY delay proxy 127.0.0.1:{listen} -> 127.0.0.1:{upstream} (+{}ms)",
        delay.as_millis()
    );
    loop {
        let (mut client, _) = listener.accept().await?;
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            // Established connections are forwarded byte for byte: the relay
            // behind the proxy works normally, it is just never the fastest.
            if let Ok(mut server) = TcpStream::connect(("127.0.0.1", upstream)).await {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            }
        });
    }
}

/// Hold every port bound until all are chosen so they are distinct.
fn pick_ports(count: usize) -> Result<()> {
    let listeners: Vec<std::net::TcpListener> = (0..count)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0"))
        .collect::<std::io::Result<_>>()
        .context("binding an ephemeral port")?;
    for listener in &listeners {
        println!("{}", listener.local_addr()?.port());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// relay-tls
// ---------------------------------------------------------------------------

/// How long one relay gets for a TCP connection to each of its addresses in
/// turn, and for each read and write of its TLS handshake.
const RELAY_TLS_TIMEOUT: Duration = Duration::from_secs(10);

/// Handshake with every relay and print what each settled on; a failure of
/// one does not keep the others from being checked.
fn relay_tls(urls: &[RelayUrl]) -> Result<ExitCode> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    // What iroh builds for an endpoint's relay connections: this crate's
    // provider and the embedded Mozilla roots.
    let config = Arc::new(
        rustls::ClientConfig::builder_with_provider(flexaccess_iroh::crypto::crypto_provider())
            .with_safe_default_protocol_versions()
            .context("the crate's provider supports TLS 1.3")?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let mut all_reached = true;
    for url in urls {
        match relay_tls_handshake(&config, url) {
            Ok(settled) => println!("{url} {settled}"),
            Err(e) => {
                all_reached = false;
                println!("{url} FAILED: {e:#}");
            }
        }
    }
    Ok(if all_reached {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// One TLS handshake with the relay at `url`: its key exchange group and
/// cipher suite.
fn relay_tls_handshake(config: &Arc<rustls::ClientConfig>, url: &RelayUrl) -> Result<String> {
    use std::net::ToSocketAddrs;

    if !matches!(url.scheme(), "https" | "wss") {
        bail!("not an https:// or wss:// URL, so iroh dials it without TLS");
    }
    let host = url.host_str().context("the URL has no host")?;
    // iroh 1.7 hands the host to TLS as the URL has it, and an IPv6 literal
    // stands in brackets there, which is no TLS server name: an endpoint does
    // not reach an HTTPS relay at one, whatever its TLS offers.
    if host.starts_with('[') {
        bail!(
            "an IPv6 address: iroh reaches no HTTPS relay at one (the bracketed \
             host is no TLS server name); use a hostname"
        );
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("resolving {host}"))?
        .collect();
    let mut tcp = connect_any(host, &addrs)?;
    tcp.set_read_timeout(Some(RELAY_TLS_TIMEOUT))?;
    tcp.set_write_timeout(Some(RELAY_TLS_TIMEOUT))?;
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .with_context(|| format!("{host} is not a TLS server name"))?;
    let mut tls = rustls::ClientConnection::new(config.clone(), name)?;
    while tls.is_handshaking() {
        tls.complete_io(&mut tcp).context("TLS handshake")?;
    }
    let group = tls
        .negotiated_key_exchange_group()
        .context("the handshake reports no key exchange group")?
        .name();
    let suite = tls
        .negotiated_cipher_suite()
        .context("the handshake reports no cipher suite")?
        .suite();
    Ok(format!("{group:?} {suite:?}"))
}

/// Connect to the first of `addrs` that answers, since iroh reaches a relay
/// over any of its addresses (one reachable over IPv4 only, say). One after
/// the other, each with [`RELAY_TLS_TIMEOUT`] to itself: slower than iroh's
/// concurrent attempts when an address never answers, and never short of time
/// for one that does.
fn connect_any(host: &str, addrs: &[std::net::SocketAddr]) -> Result<std::net::TcpStream> {
    let mut failures = Vec::new();
    for addr in addrs {
        match std::net::TcpStream::connect_timeout(addr, RELAY_TLS_TIMEOUT) {
            Ok(tcp) => return Ok(tcp),
            Err(e) => failures.push(format!("{addr}: {e}")),
        }
    }
    if failures.is_empty() {
        bail!("{host} has no address");
    }
    bail!("connecting to {host}: {}", failures.join("; "))
}
