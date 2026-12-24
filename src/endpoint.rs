//! Endpoint construction shared by every FlexAccess program: the common
//! builder and the bind-and-come-online policy.
//!
//! Identity is the application's: it reads and decodes its own secret-key
//! file (or generates an ephemeral key) and binds the resulting
//! [`iroh::SecretKey`] on the builder itself.
//!
//! Applications layer their own ALPNs, hooks, identity, and QUIC transport
//! tuning onto the [`iroh::endpoint::Builder`] returned by
//! [`endpoint_builder`], then hand it to [`create_endpoint`].

use crate::relay::{
    EndpointSlot, RelayConfig, RelayFailure, RelayProbes, online_timeout, qad_wait,
    wait_online_beside,
};
use futures::FutureExt;
use futures::future::{BoxFuture, Shared, join_all};
use iroh::{
    Endpoint,
    address_lookup::{DnsAddressLookup, PkarrPublisher},
    endpoint::{Builder as EndpointBuilder, QuicTransportConfig, presets},
};
use log::{info, warn};
use std::future::Future;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::task::{AbortHandle, JoinHandle};

/// Why [`create_endpoint`] made no endpoint.
///
/// `Display` gives the whole message, the cause included, and
/// [`source`](std::error::Error::source) is always `None`, so a caller that
/// prints an error's chain prints nothing twice. `#[non_exhaustive]`: a later
/// release may add a variant.
#[derive(Debug)]
#[non_exhaustive]
pub enum EndpointError {
    /// iroh could not bind the endpoint.
    Bind(Box<iroh::endpoint::BindError>),
    /// Every custom relay failed its startup probe: each with how and why.
    #[non_exhaustive]
    RelaysFailed { failures: Vec<RelayFailure> },
    /// The endpoint was still offline when its wait ended. `window` is the
    /// last window it was given, which starts over when the probe takes a
    /// relay out of the relay map, so the whole wait may have been longer.
    #[non_exhaustive]
    Offline { window: Duration },
}

impl std::fmt::Display for EndpointError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bind(error) => write!(
                f,
                "Failed to create iroh endpoint: {}",
                crate::error_chain(error)
            ),
            Self::RelaysFailed { failures } => {
                match failures.len() {
                    1 => f.write_str(
                        "the single custom relay failed to come online (no other relay is \
                         configured):",
                    )?,
                    n => write!(f, "all {n} custom relays failed to come online:")?,
                }
                failures
                    .iter()
                    .try_for_each(|failure| write!(f, "\n  {}: {failure}", failure.url()))
            }
            Self::Offline { window } => write!(
                f,
                "Endpoint failed to come online after {}s - check relay server connectivity",
                window.as_secs()
            ),
        }
    }
}

impl std::error::Error for EndpointError {}

/// Bound wait on the graceful close of an endpoint being given up on: one
/// that never came online, a relay probe's, or a consumer's on an error exit
/// (see [`close_endpoint`]). iroh's close has no deadline of its own, and
/// these are closed exactly when the network is not answering — a start must
/// fail with its reason, a probe report its relay, and a process exit with
/// its status, not sit behind a teardown. The close runs as its own task and
/// is never cancelled by this wait; one that outlives it is kept in the
/// caller's [`PendingCloses`].
pub const ENDPOINT_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// The endpoint closes this crate stopped waiting for (after 5 s) and left
/// running on the runtime, and the startup relay probes still running beside
/// a created endpoint (see [`RelayProbes`]), whose probe endpoints must be
/// closed the same way.
///
/// Every caller of [`create_endpoint`] hands one in, and so decides what
/// becomes of them. A runtime that goes away takes the closes still running
/// on it along, so a caller whose runtime ends with its request waits for
/// [`PendingCloses::finished`] before letting it go; one that cannot wait
/// without a limit gives the runtime to [`tear_down_runtime`], which bounds
/// the wait and not the closes. A process whose runtime
/// lasts has nothing to do with them — they finish by themselves — and can
/// drop the set, which leaves them running. Clones share one set.
#[derive(Debug, Clone, Default)]
pub struct PendingCloses(Arc<Mutex<Vec<KeptClose>>>);

/// A close left running, as every waiter can wait for it: it stays in the set
/// until it is over, whoever is waiting and whether they keep waiting. The
/// task's abort handle (never used to abort) tells whether it is over without
/// polling it.
type KeptClose = (AbortHandle, Shared<BoxFuture<'static, ()>>);

impl PendingCloses {
    pub fn new() -> Self {
        Self::default()
    }

    /// How many closes are kept, those over but not yet forgotten included.
    #[cfg(test)]
    pub(crate) fn kept_count(&self) -> usize {
        self.0.lock().expect("pending closes lock").len()
    }

    pub(crate) fn keep(&self, close: JoinHandle<()>) {
        drop(self.kept(close));
    }

    /// Keep `close`, and return a future for it that the caller can wait on
    /// as every other waiter does.
    fn kept(&self, close: JoinHandle<()>) -> Shared<BoxFuture<'static, ()>> {
        let over = close.abort_handle();
        // A close that panicked or was aborted is over all the same.
        let close = async move { drop(close.await) }.boxed().shared();
        let mut kept = self.0.lock().expect("pending closes lock");
        // Forget those already over, so that a set kept for the life of the
        // process does not grow with every endpoint created.
        kept.retain(|(over, _)| !over.is_finished());
        kept.push((over, close.clone()));
        close
    }

    /// Wait until every close kept here has finished, those added meanwhile
    /// included. Returns at once when there are none.
    ///
    /// Any number of callers can wait at once, and a wait that is dropped
    /// loses nothing: a close leaves the set only once it is over, so the
    /// next wait still finds it.
    pub async fn finished(&self) {
        loop {
            let closes = {
                let mut kept = self.0.lock().expect("pending closes lock");
                kept.retain(|(over, _)| !over.is_finished());
                kept.iter()
                    .map(|(_, close)| close.clone())
                    .collect::<Vec<_>>()
            };
            if closes.is_empty() {
                return;
            }
            join_all(closes).await;
        }
    }
}

/// Close `endpoint` gracefully, waiting at most [`ENDPOINT_CLOSE_TIMEOUT`]
/// for it. A slower close is left to finish in the background. The close is
/// kept in `closes` from the moment it starts, for whoever needs to wait for
/// it, so a caller cancelled during the wait leaves nothing untracked.
///
/// Either way the close has begun by the time this returns, which is what a
/// bound endpoint needs before it is dropped: iroh aborts one that is dropped
/// without `close()` having been called (logging an error, and tearing it
/// down without telling its peers), and leaves alone one that is already
/// closing.
///
/// For a consumer closing an endpoint on an error path, where the network
/// may be what failed and the caller has to report the error promptly. A
/// process that exits right after can drop `closes`: that only stops
/// tracking a close still running, which the exit (or the runtime shutting
/// down) then cuts short.
///
/// # Panics
///
/// Panics if polled outside a Tokio runtime, or on one built without the
/// time driver enabled.
pub async fn close_endpoint(endpoint: Endpoint, closes: &PendingCloses) {
    let id = endpoint.id();
    let closed = closed_within(
        ENDPOINT_CLOSE_TIMEOUT,
        async move { endpoint.close().await },
        closes,
    );
    if !closed.await {
        warn!("Endpoint {id} is slow to close; leaving it to finish in the background");
    }
}

/// Run `close` on a task of its own, kept in `closes` as it starts, and wait
/// up to `limit` for it. Whether it finished in time; a close that did not
/// keeps running, and stays in `closes` until it is over.
async fn closed_within(
    limit: Duration,
    close: impl Future<Output = ()> + Send + 'static,
    closes: &PendingCloses,
) -> bool {
    let close = closes.kept(tokio::spawn(close));
    tokio::time::timeout(limit, close).await.is_ok()
}

/// Run `teardown` on `runtime` to its end and then shut the runtime down, on
/// a thread of their own, and wait for that thread at most `limit`. Whether
/// it was over in time.
///
/// For a caller that owns the runtime its endpoints live on and is done with
/// both: a session being stopped, a one-off request. What it owes those
/// endpoints is `teardown` (closing them, and then
/// [`PendingCloses::finished`]), and all of it has to be over before the
/// runtime goes, since a runtime that goes away takes what is still running
/// on it along: an endpoint mid-close, one still being built, a relay probe.
/// But such a caller cannot wait without a limit either. iroh's close has no
/// deadline, and a teardown can sit behind an endpoint that is still coming
/// online.
///
/// So only the wait is bounded. The runtime is handed to a thread named
/// `thread_name`, which runs `teardown` on it as a task, keeps the runtime
/// until that is over, however long it takes, and shuts it down then. The
/// caller waits for that thread up to `limit`: `true` when the runtime was
/// shut down by then, `false` when the teardown is still running, which it
/// goes on doing. The wait is the calling thread's own and not a timer on
/// `runtime`, so nothing on the runtime can make it longer than `limit`: not
/// a task that blocks a worker, which on a current-thread runtime would hold
/// up every timer along with the teardown.
///
/// The shutdown waits for nothing that is still on the runtime
/// ([`Runtime::shutdown_background`]), so `teardown` is everything that must
/// finish. The other tasks there are dropped with the runtime, though not
/// at once: one that a worker thread is in the middle of polling runs on
/// until that poll yields or completes, and is dropped then. Blocking work
/// that is already running (`spawn_blocking`) is neither dropped nor waited
/// for: it goes on, on its own thread, until it returns. Either can still be
/// running after this function has returned.
///
/// `limit` bounds the wait for that thread, and that wait is all the caller
/// does when the thread starts. Should it fail to start, the caller shuts
/// the runtime down itself, with the teardown not run, as a caller without
/// this function would have done, and this returns `false`. That shutdown
/// is not under `limit`: it does not wait for blocking work either, but a
/// current-thread runtime drops its tasks on the thread that shuts it down,
/// so a task that is slow to drop holds the caller up for as long.
///
/// Either way this blocks the calling thread, so it is not for a thread
/// that runs a runtime's tasks.
///
/// A `thread_name` with a NUL byte in it, which no thread can be named,
/// leaves the thread unnamed.
pub fn tear_down_runtime(
    runtime: Runtime,
    teardown: impl Future<Output = ()> + Send + 'static,
    limit: Duration,
    thread_name: &str,
) -> bool {
    let mut thread = std::thread::Builder::new();
    // Starting a thread with such a name panics, with the runtime dropped
    // here on the way out.
    if !thread_name.contains('\0') {
        thread = thread.name(thread_name.to_string());
    }
    tear_down_runtime_on(runtime, teardown, limit, |run| thread.spawn(run).map(drop))
}

/// [`tear_down_runtime`], on the thread that `spawn` starts for it.
fn tear_down_runtime_on(
    runtime: Runtime,
    teardown: impl Future<Output = ()> + Send + 'static,
    limit: Duration,
    spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
) -> bool {
    // The runtime is handed to the thread once it runs, and not moved into
    // its closure: one that never starts is dropped here, and a runtime
    // dropped with it would wait for whatever blocking work it has.
    let (hand_over, handed) = mpsc::channel::<Runtime>();
    let (over, wait) = mpsc::channel();
    let started = spawn(Box::new(move || {
        let Ok(runtime) = handed.recv() else {
            return;
        };
        // A teardown that panicked is over all the same.
        let teardown = runtime.spawn(teardown);
        drop(runtime.block_on(teardown));
        runtime.shutdown_background();
        // Nobody waits any more past the limit.
        let _ = over.send(());
    }));
    if let Err(e) = started {
        warn!("Could not start a thread for the teardown ({e}); it is skipped");
        runtime.shutdown_background();
        return false;
    }
    if let Err(mpsc::SendError(runtime)) = hand_over.send(runtime) {
        warn!("The thread for the teardown ended before it began; it is skipped");
        runtime.shutdown_background();
        return false;
    }
    match wait.recv_timeout(limit) {
        // Disconnected: the thread ended without getting that far, and the
        // runtime went with it.
        Ok(()) | Err(RecvTimeoutError::Disconnected) => true,
        Err(RecvTimeoutError::Timeout) => {
            warn!(
                "Teardown is still running after {}s; leaving it to finish in the background",
                limit.as_secs()
            );
            false
        }
    }
}

/// How far an endpoint uses one way of finding endpoints by their id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Discovery {
    /// Not at all.
    Off,
    /// Looks peers up, and tells nobody about itself: for a client, which only
    /// dials out.
    Lookup,
    /// Looks peers up and announces itself, so that they can find it by its
    /// id: for a server.
    LookupAndPublish,
}

impl Discovery {
    fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Lookup => "lookup only",
            Self::LookupAndPublish => "on",
        }
    }
}

/// What an application decides about every endpoint it builds. Each setting
/// stands alone, and none follows from the [`RelayConfig`] or from another:
/// every combination builds, and what a program allows is its own policy.
#[derive(Debug, Clone)]
pub struct EndpointOptions {
    /// The application's QUIC transport tuning (idle timeout, keep-alive, MTU,
    /// windows, congestion control), applied to every endpoint. This is
    /// product-specific by design — a VPN's datagram path and a proxy's
    /// stream path want different settings.
    pub transport_config: QuicTransportConfig,
    /// Whether the endpoint has IP transports. Without them it reaches peers,
    /// and is reached, only through relays, whatever the other side allows
    /// and whatever addresses discovery finds.
    pub direct_paths: bool,
    /// iroh *internet* discovery, on n0's public infrastructure: pkarr
    /// publishing and DNS-based lookup of `_iroh.<endpoint-id>.dns.iroh.link`
    /// (see <https://docs.iroh.computer/concepts/address-lookup>). What is
    /// published is the endpoint's id and home relay, not its IP addresses.
    ///
    /// Without it a dialer needs the peer's relay from elsewhere: relay hints
    /// attached to the peer's `EndpointAddr`. iroh sends QUIC Initials to
    /// every one, so with custom relays, which both sides know, the handshake
    /// succeeds via whichever relay the peer is homed on. On the default
    /// relays there is usually nothing to hint with.
    pub internet_discovery: Discovery,
    /// mDNS discovery on the local network. Only with the `mdns` feature and
    /// not on iOS, where it is compiled out; otherwise it is off whatever is
    /// set here.
    ///
    /// An announcement carries the endpoint id, its direct addresses and its
    /// home relay URL, unauthenticated and to everyone on the local network.
    /// An endpoint without [`direct_paths`](Self::direct_paths) has no
    /// addresses to announce, and the mDNS library then takes it for a peer
    /// that has gone, so nobody finds it; it can still look others up, and
    /// reaches them through their relay.
    ///
    /// While an endpoint with mDNS is open, `local_network` checks whether
    /// this process can send on the local network and reports a change in the
    /// log and to `local_network::local_network_status`.
    pub mdns: Discovery,
}

/// Create a base endpoint builder: the relays of `relay_config`, this crate's
/// TLS provider, and what `options` says.
pub fn endpoint_builder(relay_config: &RelayConfig, options: EndpointOptions) -> EndpointBuilder {
    let mdns = if cfg!(all(feature = "mdns", not(target_os = "ios"))) {
        options.mdns
    } else {
        Discovery::Off
    };
    info!(
        "Direct paths: {}; internet discovery: {}; mDNS: {}",
        if options.direct_paths { "on" } else { "off" },
        options.internet_discovery.as_str(),
        mdns.as_str()
    );

    // iroh 1.x requires the crypto provider to be set explicitly on the
    // builder when starting from the `Empty` preset; this crate's requires
    // ML-KEM-1024 on every connection the endpoint accepts.
    let mut builder = Endpoint::builder(presets::Empty)
        .relay_mode(relay_config.relay_mode())
        .transport_config(options.transport_config)
        .crypto_provider(crate::crypto::crypto_provider());

    if !options.direct_paths {
        builder = builder.clear_ip_transports();
    }
    if options.internet_discovery == Discovery::LookupAndPublish {
        builder = builder.address_lookup(PkarrPublisher::n0_dns());
    }
    if options.internet_discovery != Discovery::Off {
        builder = builder.address_lookup(DnsAddressLookup::n0_dns());
    }
    #[cfg(all(feature = "mdns", not(target_os = "ios")))]
    if mdns != Discovery::Off {
        builder = builder.address_lookup(crate::local_network::MonitoredMdns(
            iroh_mdns_address_lookup::MdnsAddressLookup::builder()
                .advertise(mdns == Discovery::LookupAndPublish),
        ));
    }

    builder
}

/// What [`create_endpoint`] hands back: the bound, online endpoint and the
/// startup probe of its custom relays.
#[derive(Debug)]
pub struct CreatedEndpoint {
    pub endpoint: Endpoint,
    /// The startup probe of the custom relays, which may still be running when
    /// the endpoint is handed back (see [`create_endpoint`]); it settles
    /// within [`crate::relay::RELAY_CONNECT_TIMEOUT`] plus a bounded close.
    /// Hand it to
    /// [`crate::relay_failover::fail_over_home_relay`], which waits for it and
    /// puts each relay it took out back into the relay map once it is
    /// connectable again; a process that does not run the failover keeps them
    /// out for its lifetime. Settled at once with the default relays.
    ///
    /// Until it settles the probe holds a handle to the endpoint, which keeps
    /// its UDP sockets bound; it lets go as soon as the endpoint's close
    /// begins.
    pub relays: RelayProbes,
}

/// Create an endpoint: log the relay setup, bind with every configured relay,
/// probe each custom relay beside it, and require the endpoint to come
/// online. Returns as soon as it is: the probe goes on in the background and
/// fixes the live relay map up as its results land (see [`RelayProbes`]), so
/// on healthy relays it costs the start nothing.
///
/// A relay whose probe fails is taken out of the relay map, which is what
/// lets the endpoint come online during that relay's outage: iroh picks its
/// home relay by probe latency, so a relay that still answers probes but
/// cannot be connected (the outage [`crate::relay_failover`] exists for) would
/// otherwise be preferred, never connect, and keep [`Endpoint::online`]
/// pending. The wait for the endpoint is the probes' 10 s from the latest
/// such change, plus iroh's QAD probe timeout per net report that can come
/// first when the endpoint runs QUIC address discovery: on the default relays,
/// or on custom relays with it on (see [`crate::relay::QAD_PROBES_TIMEOUT`]), so taking that relay out gives it a
/// full window to re-home; the start fails when every relay fails its probe. The relay
/// comes back through the failover's restore probe; see
/// [`CreatedEndpoint::relays`].
///
/// On failure after binding the endpoint is closed before the error
/// propagates (iroh aborts a bound endpoint dropped without `close()`). The
/// close is waited for up to 5 s, so a slow teardown cannot keep the error
/// back.
///
/// The probe's task, and any close that outlives that wait (this endpoint's,
/// or a probe endpoint's), keep running and are kept in `closes`, whether the
/// endpoint was created or not; see [`PendingCloses`] for what a caller owes
/// them.
///
/// Cancelled (the future dropped before it returns), it lets go of the
/// endpoint at once: the probe task's handle is taken from it then and there,
/// and the endpoint is closed on a task of its own, kept in `closes`, so its
/// UDP port is free again as soon as that close is done. Its close stops the
/// probes too (see [`RelayProbes`]).
pub async fn create_endpoint(
    relay_config: &RelayConfig,
    builder: EndpointBuilder,
    closes: &PendingCloses,
) -> Result<CreatedEndpoint, EndpointError> {
    relay_config.log_status();
    let endpoint = builder
        .bind()
        .await
        .map_err(|error| EndpointError::Bind(Box::new(error)))?;
    let (relays, probing) = RelayProbes::start(&endpoint, relay_config, closes);
    let mut cancelled = CloseIfCancelled::new(&endpoint, closes);
    if let Some((task, slot)) = probing {
        closes.keep(task);
        cancelled.slot = Some(slot);
    }
    let qad_wait = qad_wait(relay_config, &endpoint);
    info!(
        "Waiting for endpoint to come online (timeout: {}s)...",
        online_timeout(relay_config, &endpoint).as_secs()
    );
    let outcome = wait_online_beside(&endpoint, &relays, qad_wait).await;
    // Not cancelled: whatever follows is up to this function's own paths.
    cancelled.disarm(outcome.is_err());
    if let Err(e) = outcome {
        close_endpoint(endpoint, closes).await;
        return Err(e);
    }
    Ok(CreatedEndpoint { endpoint, relays })
}

/// Armed while [`create_endpoint`] waits for the endpoint, beside the probe
/// or not, and over each relay probe's endpoint ([`crate::relay`]'s `probe_relay`): if the wait is
/// dropped unfinished, take the probe task's handle to the endpoint and close
/// the endpoint, so a cancelled start neither keeps the endpoint's port bound
/// for as long as the probes run nor drops it without `close()`. It holds a handle of its own for the whole wait, since the
/// probe task's may be gone already, and the runtime the endpoint was bound
/// on, since it may be dropped outside it.
pub(crate) struct CloseIfCancelled {
    endpoint: Option<Endpoint>,
    runtime: Option<tokio::runtime::Handle>,
    slot: Option<EndpointSlot>,
    closes: PendingCloses,
}

impl CloseIfCancelled {
    pub(crate) fn new(endpoint: &Endpoint, closes: &PendingCloses) -> Self {
        Self {
            endpoint: Some(endpoint.clone()),
            runtime: tokio::runtime::Handle::try_current().ok(),
            slot: None,
            closes: closes.clone(),
        }
    }

    /// The wait finished. A start that failed lets go of the endpoint at once
    /// too, before closing it, since the probes may run on for a while.
    pub(crate) fn disarm(&mut self, failed: bool) {
        self.endpoint = None;
        if let Some(slot) = self.slot.take()
            && failed
        {
            drop(slot.take());
        }
    }
}

impl Drop for CloseIfCancelled {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            drop(slot.take());
        }
        let Some(endpoint) = self.endpoint.take() else {
            return;
        };
        // Closed rather than dropped: iroh aborts an endpoint whose last
        // handle goes without `close()`, with an error logged.
        match &self.runtime {
            Some(runtime) => self
                .closes
                .keep(runtime.spawn(async move { endpoint.close().await })),
            None => drop(endpoint),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::{QAD_PROBES_TIMEOUT, RELAY_CONNECT_TIMEOUT};
    use iroh::{RelayMode, RelayUrl};

    fn relay_only() -> EndpointOptions {
        EndpointOptions {
            transport_config: QuicTransportConfig::default(),
            // No sockets: the relays here are never reached.
            direct_paths: false,
            internet_discovery: Discovery::Off,
            mdns: Discovery::Off,
        }
    }

    /// mDNS announces the endpoint only when asked to publish, and is not
    /// there at all when off. Read from the builder, which is never bound:
    /// binding one that announces would do so on the local network.
    #[cfg(all(feature = "mdns", not(target_os = "ios")))]
    #[test]
    fn mdns_announces_only_when_asked_to_publish() {
        for (mdns, advertise) in [
            (Discovery::Off, None),
            (Discovery::Lookup, Some("advertise: false")),
            (Discovery::LookupAndPublish, Some("advertise: true")),
        ] {
            let options = EndpointOptions {
                mdns,
                ..relay_only()
            };
            let builder = format!("{:?}", endpoint_builder(&RelayConfig::Default, options));
            let found: Vec<_> = ["advertise: false", "advertise: true"]
                .into_iter()
                .filter(|setting| builder.contains(setting))
                .collect();
            assert_eq!(found, Vec::from_iter(advertise), "{mdns:?}: {builder}");
        }
    }

    /// Each setting does its own part and no other's, on the default relays
    /// and on custom ones alike. All but mDNS publishing, which would go out
    /// on the local network: `mdns_announces_only_when_asked_to_publish`.
    #[tokio::test]
    async fn the_settings_do_not_depend_on_each_other() {
        use Discovery::{Lookup, LookupAndPublish, Off};

        let custom = RelayConfig::from_urls(&["https://relay.example./".to_string()]).unwrap();
        // Nothing listens there, so an endpoint has no relay to publish.
        let nowhere: RelayUrl = "http://127.0.0.1:1".parse().unwrap();
        for config in [RelayConfig::Default, custom] {
            for direct_paths in [true, false] {
                // DNS lookup, and pkarr to publish.
                for (internet_discovery, n0) in [(Off, 0), (Lookup, 1), (LookupAndPublish, 2)] {
                    for (mdns, local) in [(Off, 0), (Lookup, 1)] {
                        let options = EndpointOptions {
                            transport_config: QuicTransportConfig::default(),
                            direct_paths,
                            internet_discovery,
                            mdns,
                        };
                        let case = format!("{config:?} {options:?}");
                        let endpoint = endpoint_builder(&config, options)
                            .relay_mode(RelayMode::custom([nowhere.clone()]))
                            .bind()
                            .await
                            .unwrap();
                        let local = if cfg!(all(feature = "mdns", not(target_os = "ios"))) {
                            local
                        } else {
                            0
                        };
                        assert_eq!(!endpoint.bound_sockets().is_empty(), direct_paths, "{case}");
                        let services = endpoint.address_lookup().unwrap().len();
                        assert_eq!(services, n0 + local, "{case}");
                        endpoint.close().await;
                    }
                }
            }
        }
    }

    /// The endpoint binds with the relays' QUIC address discovery as
    /// configured: iroh's own entry with it on, none with it off.
    #[tokio::test]
    async fn an_endpoint_has_quic_addr_discovery_as_configured() {
        let url: RelayUrl = "https://relay.example./".parse().unwrap();
        for enabled in [true, false] {
            let config = RelayConfig::from_urls(&[url.to_string()])
                .unwrap()
                .with_quic_addr_discovery(enabled)
                .unwrap();
            let endpoint = endpoint_builder(&config, relay_only())
                .bind()
                .await
                .unwrap();
            // Taking a relay out hands back the entry the map held for it.
            let entry = endpoint.remove_relay(&url).await.expect("in the relay map");
            assert_eq!(entry.quic.is_some(), enabled);
            endpoint.close().await;
        }
    }

    /// The startup wait covers iroh's QAD probe timeout exactly when the
    /// endpoint probes its relays for QAD: IP transports, and the default
    /// relays or custom ones with QAD on.
    #[tokio::test]
    async fn the_startup_wait_covers_qad_only_when_the_endpoint_runs_it() {
        let urls = ["https://relay.example./".to_string()];
        let on = RelayConfig::from_urls(&urls).unwrap();
        let off = on.clone().with_quic_addr_discovery(false).unwrap();
        let ip = EndpointOptions {
            direct_paths: true,
            ..relay_only()
        };
        let with_ip = endpoint_builder(&on, ip.clone()).bind().await.unwrap();
        let without_ip = endpoint_builder(&on, relay_only()).bind().await.unwrap();
        let default_with_ip = endpoint_builder(&RelayConfig::Default, ip)
            .bind()
            .await
            .unwrap();
        let default_without_ip = endpoint_builder(&RelayConfig::Default, relay_only())
            .bind()
            .await
            .unwrap();
        assert!(!with_ip.bound_sockets().is_empty());
        assert!(without_ip.bound_sockets().is_empty());
        assert!(!default_with_ip.bound_sockets().is_empty());
        assert!(default_without_ip.bound_sockets().is_empty());

        assert_eq!(qad_wait(&on, &with_ip), QAD_PROBES_TIMEOUT);
        assert_eq!(qad_wait(&off, &with_ip), Duration::ZERO);
        assert_eq!(qad_wait(&on, &without_ip), Duration::ZERO);
        // iroh's default relays serve QAD, so their endpoint waits on it too.
        assert_eq!(
            qad_wait(&RelayConfig::Default, &default_with_ip),
            QAD_PROBES_TIMEOUT
        );
        assert_eq!(
            qad_wait(&RelayConfig::Default, &default_without_ip),
            Duration::ZERO
        );
        assert_eq!(
            online_timeout(&on, &with_ip),
            RELAY_CONNECT_TIMEOUT + QAD_PROBES_TIMEOUT
        );
        assert_eq!(online_timeout(&off, &with_ip), RELAY_CONNECT_TIMEOUT);
        assert_eq!(online_timeout(&on, &without_ip), RELAY_CONNECT_TIMEOUT);
        assert_eq!(
            online_timeout(&RelayConfig::Default, &default_with_ip),
            RELAY_CONNECT_TIMEOUT + QAD_PROBES_TIMEOUT
        );
        assert_eq!(
            online_timeout(&RelayConfig::Default, &default_without_ip),
            RELAY_CONNECT_TIMEOUT
        );
        with_ip.close().await;
        without_ip.close().await;
        default_with_ip.close().await;
        default_without_ip.close().await;
    }

    /// How long a teardown test holds something open before giving up on
    /// being released: far longer than any limit it waits under, so that a
    /// wait that outlasts its limit fails the test rather than hanging it.
    const HELD: Duration = Duration::from_secs(30);

    /// A teardown over within its limit: the runtime is shut down with
    /// nothing left on it. One that outlasts the limit is not waited for, and
    /// runs to its end all the same on the runtime, which is kept for it. On
    /// either flavor of runtime.
    #[test]
    fn a_teardown_outlasting_its_wait_keeps_the_runtime() {
        use std::sync::mpsc;
        use tokio::runtime::Builder;

        let runtimes = || {
            [
                Builder::new_current_thread().enable_all().build().unwrap(),
                Builder::new_multi_thread()
                    .worker_threads(1)
                    .enable_all()
                    .build()
                    .unwrap(),
            ]
        };

        for runtime in runtimes() {
            let (done, finished) = mpsc::channel();
            let teardown = async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                done.send(()).unwrap();
            };
            assert!(tear_down_runtime(
                runtime,
                teardown,
                Duration::from_secs(10),
                "test-teardown"
            ));
            finished.try_recv().expect("over when the call returns");
        }

        for runtime in runtimes() {
            let (release, released) = tokio::sync::oneshot::channel::<()>();
            let (done, finished) = mpsc::channel();
            let teardown = async move {
                // Held open until the call is back. Were the call to wait
                // for it, this would give up and let the call report it over.
                let _ = tokio::time::timeout(HELD, released).await;
                // Needs the runtime alive: a timer, and a task on it.
                tokio::spawn(tokio::time::sleep(Duration::from_millis(50)))
                    .await
                    .unwrap();
                done.send(std::thread::current().name().map(str::to_string))
                    .unwrap();
            };
            assert!(!tear_down_runtime(
                runtime,
                teardown,
                Duration::from_millis(50),
                "test-teardown"
            ));
            assert!(finished.try_recv().is_err(), "still tearing down");
            release.send(()).unwrap();
            let thread = finished
                .recv_timeout(Duration::from_secs(10))
                .expect("the teardown ran to its end on the kept runtime");
            // A current-thread runtime runs it on the thread that keeps it.
            if let Some(thread) = thread.filter(|name| !name.starts_with("tokio")) {
                assert_eq!(thread, "test-teardown");
            }
        }
    }

    /// The wait is not the runtime's to hold up: with a task that blocks the
    /// thread a current-thread runtime runs on, no timer of that runtime
    /// fires, and the caller is back at its limit all the same, told that the
    /// teardown is not over. It still runs once the runtime is free.
    #[test]
    fn a_blocked_runtime_does_not_stretch_the_teardown_wait() {
        use std::sync::mpsc;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // Runs first, once the runtime is driven, and blocks it until the
        // call is back. Were the call to wait for the runtime, this would
        // give up and let the teardown run, and the call report it over.
        let (release, released) = mpsc::channel::<()>();
        runtime.spawn(async move {
            let _ = released.recv_timeout(HELD);
        });
        let (done, finished) = mpsc::channel();
        let teardown = async move { done.send(()).unwrap() };
        assert!(!tear_down_runtime(
            runtime,
            teardown,
            Duration::from_millis(20),
            "test-teardown"
        ));
        assert!(finished.try_recv().is_err(), "the runtime is still blocked");
        release.send(()).unwrap();
        finished
            .recv_timeout(Duration::from_secs(10))
            .expect("the teardown ran once the runtime was free");
    }

    /// With no thread to be had, the runtime is shut down without waiting
    /// for the blocking work on it, which dropping it would do, and the
    /// teardown is not run.
    #[test]
    fn a_teardown_without_its_thread_shuts_the_runtime_down_at_once() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        // Blocking work that goes on until the call is back. Were the call
        // to wait for it, it would give up and be over by then.
        let (running, is_running) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let (done, finished) = mpsc::channel();
        runtime.spawn_blocking(move || {
            running.send(()).unwrap();
            let _ = released.recv_timeout(HELD);
            let _ = done.send(());
        });
        is_running.recv().unwrap();
        let ran = Arc::new(AtomicBool::new(false));
        let teardown = {
            let ran = ran.clone();
            async move { ran.store(true, Ordering::SeqCst) }
        };
        let over = tear_down_runtime_on(runtime, teardown, Duration::from_millis(20), |_run| {
            Err(std::io::Error::other("no threads left"))
        });
        assert!(!over);
        assert!(
            finished.try_recv().is_err(),
            "did not wait for the blocking work"
        );
        assert!(!ran.load(Ordering::SeqCst), "the teardown was not run");
        release.send(()).unwrap();
    }

    /// A name no thread can have does not cost the teardown: it runs on a
    /// thread without one.
    #[test]
    fn a_teardown_runs_under_a_thread_name_with_a_nul_byte() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (done, finished) = mpsc::channel();
        let teardown = async move { done.send(()).unwrap() };
        assert!(tear_down_runtime(
            runtime,
            teardown,
            Duration::from_secs(10),
            "test\0teardown"
        ));
        finished.try_recv().expect("over when the call returns");
    }

    /// A close that takes its time is waited for up to the limit and no
    /// longer — and goes on by itself, rather than being cut off.
    #[tokio::test(start_paused = true)]
    async fn a_slow_close_is_waited_for_only_so_long() {
        let closes = PendingCloses::new();
        assert!(closed_within(ENDPOINT_CLOSE_TIMEOUT, async {}, &closes).await);

        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let (done, mut finished) = tokio::sync::oneshot::channel::<()>();
        let started = tokio::time::Instant::now();
        let in_time = closed_within(
            ENDPOINT_CLOSE_TIMEOUT,
            async move {
                let _ = released.await;
                let _ = done.send(());
            },
            &closes,
        )
        .await;
        assert!(!in_time);
        assert_eq!(started.elapsed(), ENDPOINT_CLOSE_TIMEOUT);
        assert!(finished.try_recv().is_err(), "still closing");

        release.send(()).unwrap();
        finished.await.expect("the close ran to its end");
    }

    /// An endpoint handed over for closing is closed: nothing is left for its
    /// drop to abort.
    #[tokio::test]
    async fn an_endpoint_given_up_on_is_closed() {
        let endpoint = Endpoint::builder(presets::Empty)
            .relay_mode(RelayMode::Disabled)
            .crypto_provider(crate::crypto::crypto_provider())
            .bind()
            .await
            .unwrap();
        let handle = endpoint.clone();
        let closes = PendingCloses::new();
        close_endpoint(endpoint, &closes).await;
        assert!(handle.is_closed());
        // It closed within the wait, so there is nothing left to wait for.
        tokio::time::timeout(Duration::from_secs(1), closes.finished())
            .await
            .expect("no close is pending");
    }

    /// A close left running is kept, and waiting for the kept closes lasts
    /// until it is over — which is what a caller whose runtime is about to go
    /// away waits for.
    #[tokio::test(start_paused = true)]
    async fn a_close_left_running_can_be_waited_for() {
        let closes = PendingCloses::new();
        // Nothing kept: nothing to wait for.
        closes.finished().await;

        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let in_time = closed_within(
            ENDPOINT_CLOSE_TIMEOUT,
            async move {
                let _ = released.await;
            },
            &closes,
        )
        .await;
        assert!(!in_time, "left running, and kept");

        let waiting = closes.clone();
        let mut finished = tokio::spawn(async move { waiting.finished().await });
        assert!(
            tokio::time::timeout(Duration::from_secs(60), &mut finished)
                .await
                .is_err(),
            "the close is still running"
        );
        release.send(()).unwrap();
        finished.await.unwrap();
        // And they are forgotten once finished.
        closes.finished().await;
    }

    /// A close is kept as it starts: a caller cancelled while it waits for the
    /// close leaves it for whoever waits on the set, not running untracked.
    #[tokio::test(start_paused = true)]
    async fn a_close_whose_wait_is_cancelled_is_still_kept() {
        let closes = PendingCloses::new();
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let cancelled = tokio::time::timeout(
            ENDPOINT_CLOSE_TIMEOUT / 5,
            closed_within(
                ENDPOINT_CLOSE_TIMEOUT,
                async move {
                    let _ = released.await;
                },
                &closes,
            ),
        )
        .await;
        assert!(cancelled.is_err(), "the wait was cut short");
        let waiting = closes.clone();
        let mut finished = tokio::spawn(async move { waiting.finished().await });
        assert!(
            tokio::time::timeout(Duration::from_secs(60), &mut finished)
                .await
                .is_err(),
            "the close is still running, and still kept"
        );
        release.send(()).unwrap();
        finished.await.unwrap();
    }

    /// A set that is never waited on forgets the closes that are over as new
    /// ones are kept, so it does not grow with every endpoint created.
    #[tokio::test]
    async fn closes_that_are_over_are_forgotten_as_new_ones_are_kept() {
        let closes = PendingCloses::new();
        for _ in 0..3 {
            let close = tokio::spawn(async {});
            while !close.is_finished() {
                tokio::task::yield_now().await;
            }
            closes.keep(close);
        }
        assert_eq!(closes.0.lock().unwrap().len(), 1, "only the latest is kept");

        let (release, released) = tokio::sync::oneshot::channel::<()>();
        closes.keep(tokio::spawn(async move {
            let _ = released.await;
        }));
        let done = tokio::spawn(async {});
        while !done.is_finished() {
            tokio::task::yield_now().await;
        }
        closes.keep(done);
        assert_eq!(closes.0.lock().unwrap().len(), 2, "the running close stays");
        release.send(()).unwrap();
        closes.finished().await;
        assert!(closes.0.lock().unwrap().is_empty());
    }

    /// A close still running is still there for whoever waits next: a second
    /// waiter beside the first, or a wait taken up again after one was given
    /// up on. Neither finds an empty set and reports the closes finished.
    #[tokio::test(start_paused = true)]
    async fn a_close_is_waited_for_by_every_waiter() {
        let slow_close = |closes: &PendingCloses| {
            let (release, released) = tokio::sync::oneshot::channel::<()>();
            closes.keep(tokio::spawn(async move {
                let _ = released.await;
            }));
            release
        };
        async fn still_waiting(finished: &mut JoinHandle<()>) -> bool {
            tokio::time::timeout(Duration::from_secs(60), finished)
                .await
                .is_err()
        }

        // Two waiters at once.
        let closes = PendingCloses::new();
        let release = slow_close(&closes);
        let (first, second) = (closes.clone(), closes.clone());
        let mut first = tokio::spawn(async move { first.finished().await });
        let mut second = tokio::spawn(async move { second.finished().await });
        assert!(
            still_waiting(&mut first).await,
            "the close is still running"
        );
        assert!(
            still_waiting(&mut second).await,
            "for the second waiter too"
        );
        release.send(()).unwrap();
        first.await.unwrap();
        second.await.unwrap();

        // A wait given up on, and taken up again.
        let closes = PendingCloses::new();
        let release = slow_close(&closes);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), closes.finished())
                .await
                .is_err(),
            "the close is still running"
        );
        let again = closes.clone();
        let mut again = tokio::spawn(async move { again.finished().await });
        assert!(
            still_waiting(&mut again).await,
            "and still is for the next wait"
        );
        release.send(()).unwrap();
        again.await.unwrap();
    }
}
