//! Whether this process can reach its local network over mDNS, for the logs
//! and the status views (feature `mdns`; compiled out on iOS with the mDNS
//! lookup itself).
//!
//! The mDNS lookup [`crate::endpoint::endpoint_builder`] adds sends on the
//! local network's mDNS group, and the crate underneath it logs every send
//! that fails, which goes on for as long as the endpoint is open. On macOS a
//! process without Local Network access fails every one of them with "No
//! route to host": a warning every few seconds, with nothing saying why. An
//! application quiets those lines with the log directive
//! `swarm_discovery::socket=error` and leaves the reporting to this module.
//!
//! While at least one endpoint with the mDNS lookup is open, one thread of
//! this process checks every [`CHECK_INTERVAL`] whether a packet to the IPv4
//! mDNS group goes out ([`check_local_network`]), keeps the result for
//! [`local_network_status`], and logs only a change: a warning when Local
//! Network access is off, an info line when the network cannot be reached
//! another way or is reachable again. The thread ends when the last such
//! endpoint is gone. IPv4 only: a host without an IPv6 route fails every
//! send to the IPv6 group with the same "No route to host" whatever its
//! Local Network access, which would read as a denial.
//!
//! What the check sends is a DNS message header with no question in it,
//! which a responder reads and has nothing to answer.

use futures::stream::BoxStream;
use iroh::address_lookup::{
    AddressLookup, AddressLookupBuilder, AddressLookupBuilderError, EndpointData, Item,
};
use iroh::{Endpoint, EndpointId};
use iroh_mdns_address_lookup::MdnsAddressLookupBuilder;
use log::{info, warn};
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Duration;

/// How often the check runs while an endpoint with the mDNS lookup is open:
/// how long a status view can take to see Local Network access turned on or
/// off.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(30);

const MDNS_GROUP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353);

/// A DNS message header with no question, answer or record in it.
const EMPTY_MDNS_MESSAGE: [u8; 12] = [0; 12];

/// What the latest check found. `#[non_exhaustive]`: a later release may add
/// a variant.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LocalNetworkStatus {
    /// A packet to the IPv4 mDNS group went out.
    Reachable,
    /// macOS refused it while the machine has a network: Local Network access
    /// is off for this application, which blocks mDNS discovery and every
    /// connection to an address on the local network, direct paths to a peer
    /// on the same network included. Peers stay reachable through the relays
    /// and over direct paths to addresses beyond the local network.
    AccessDenied,
    /// It could not be sent for another reason, such as no network at all:
    /// the error.
    Unreachable(String),
}

impl fmt::Display for LocalNetworkStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reachable => f.write_str("the local network is reachable"),
            Self::AccessDenied => f.write_str(
                "Local Network access is off for this app (a command run in a terminal has the \
                 terminal's), so peers on the local network are neither discovered nor reached \
                 directly; allow it in System Settings > Privacy & Security > Local Network",
            ),
            Self::Unreachable(error) => write!(f, "the local network is unreachable: {error}"),
        }
    }
}

/// Check now whether a packet to the IPv4 mDNS group goes out. Blocks only
/// for a socket's bind and one send.
pub fn check_local_network() -> LocalNetworkStatus {
    match send_to_mdns_group() {
        Ok(()) => LocalNetworkStatus::Reachable,
        Err(error) => classify(&error, has_default_route),
    }
}

/// What the latest check found, or `None` while no endpoint with the mDNS
/// lookup is open in this process or before its first check has run.
pub fn local_network_status() -> Option<LocalNetworkStatus> {
    PROCESS.status()
}

fn send_to_mdns_group() -> io::Result<()> {
    let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
    socket.send_to(&EMPTY_MDNS_MESSAGE, MDNS_GROUP)?;
    Ok(())
}

/// A failed send in words. macOS answers a send its Local Network privacy
/// blocks with `EHOSTUNREACH`; so can a machine with no route at all, which
/// `has_default_route` tells apart. Elsewhere there is no such setting.
fn classify(error: &io::Error, has_default_route: impl FnOnce() -> bool) -> LocalNetworkStatus {
    if cfg!(target_os = "macos")
        && error.kind() == io::ErrorKind::HostUnreachable
        && has_default_route()
    {
        return LocalNetworkStatus::AccessDenied;
    }
    LocalNetworkStatus::Unreachable(error.to_string())
}

/// Whether the routing table has a route to an address beyond the local
/// network. Connecting a UDP socket only looks the route up: nothing is
/// sent.
fn has_default_route() -> bool {
    UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .and_then(|socket| socket.connect(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9)))
        .is_ok()
}

/// The checking thread and what it found: one for the whole process, shared
/// by every endpoint in it ([`PROCESS`]).
struct Monitor {
    state: Mutex<State>,
    wake: Condvar,
}

struct State {
    /// The open mDNS lookups; the thread runs while this is above zero.
    users: usize,
    /// Whether the thread is running, so that a lookup opened while it is
    /// still winding down keeps it instead of starting a second one.
    running: bool,
    status: Option<LocalNetworkStatus>,
}

static PROCESS: Monitor = Monitor::new();

impl Monitor {
    const fn new() -> Self {
        Self {
            state: Mutex::new(State {
                users: 0,
                running: false,
                status: None,
            }),
            wake: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn status(&self) -> Option<LocalNetworkStatus> {
        self.lock().status.clone()
    }

    /// Keep the thread running, starting it if it is not, until the guard
    /// goes. Nothing is logged under the lock, here or on the thread: a
    /// logger may read [`local_network_status`] itself.
    fn acquire(&'static self) -> MonitorGuard {
        let mut state = self.lock();
        state.users += 1;
        if !state.running {
            let spawned = std::thread::Builder::new()
                .name("local-network-check".into())
                .spawn(|| self.run_checks());
            match spawned {
                Ok(_) => state.running = true,
                Err(error) => {
                    drop(state);
                    warn!("Could not start the local network check: {error}");
                }
            }
        }
        MonitorGuard(self)
    }

    fn run_checks(&self) {
        let mut state = self.lock();
        while state.users > 0 {
            drop(state);
            let status = check_local_network();
            state = self.lock();
            if state.users == 0 {
                break;
            }
            // Kept even when the last lookup closed and another opened during
            // the check: the result is then older than that lookup by at most
            // one check, a bind and a send, as current as any.
            let before = state.status.replace(status.clone());
            if before.as_ref() != Some(&status) {
                drop(state);
                log_change(before.as_ref(), &status);
                state = self.lock();
            }
            // Until the interval is over, or the last lookup has gone and
            // cleared the status: then the thread ends, or checks afresh for
            // a lookup opened since.
            state = self
                .wake
                .wait_timeout_while(state, CHECK_INTERVAL, |state| {
                    state.users > 0 && state.status.is_some()
                })
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
        state.status = None;
        state.running = false;
    }
}

/// Keeps a [`Monitor`]'s thread running for as long as it is held.
struct MonitorGuard(&'static Monitor);

impl fmt::Debug for MonitorGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MonitorGuard")
    }
}

impl Drop for MonitorGuard {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.users -= 1;
        if state.users == 0 {
            // No endpoint is open: what was found no longer holds.
            state.status = None;
            self.0.wake.notify_all();
        }
    }
}

fn log_change(before: Option<&LocalNetworkStatus>, now: &LocalNetworkStatus) {
    match now {
        LocalNetworkStatus::AccessDenied => warn!("{now}"),
        LocalNetworkStatus::Unreachable(_) => {
            info!("mDNS local-network discovery is paused: {now}")
        }
        // Silence about a network that worked from the start.
        LocalNetworkStatus::Reachable if before.is_some() => {
            info!("mDNS local-network discovery resumed: {now}")
        }
        LocalNetworkStatus::Reachable => {}
    }
}

/// The mDNS lookup, holding the checking thread for its lifetime: the builder
/// [`crate::endpoint::endpoint_builder`] adds.
#[derive(Debug)]
pub(crate) struct MonitoredMdns(pub(crate) MdnsAddressLookupBuilder);

impl AddressLookupBuilder for MonitoredMdns {
    fn into_address_lookup(
        self,
        endpoint: &Endpoint,
    ) -> Result<impl AddressLookup, AddressLookupBuilderError> {
        let lookup = self.0.into_address_lookup(endpoint)?;
        Ok(Monitored {
            lookup,
            _guard: PROCESS.acquire(),
        })
    }
}

#[derive(Debug)]
struct Monitored<L> {
    lookup: L,
    _guard: MonitorGuard,
}

impl<L: AddressLookup> AddressLookup for Monitored<L> {
    fn publish(&self, data: &EndpointData) {
        self.lookup.publish(data);
    }

    fn resolve(
        &self,
        endpoint_id: EndpointId,
    ) -> Option<BoxStream<'static, Result<Item, iroh::address_lookup::Error>>> {
        self.lookup.resolve(endpoint_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_unreachable_with_a_route_is_a_denial_on_macos_only() {
        let error = io::Error::from(io::ErrorKind::HostUnreachable);
        let status = classify(&error, || true);
        if cfg!(target_os = "macos") {
            assert_eq!(status, LocalNetworkStatus::AccessDenied);
        } else {
            assert_eq!(status, LocalNetworkStatus::Unreachable(error.to_string()));
        }
    }

    #[test]
    fn host_unreachable_without_a_route_is_no_network() {
        let error = io::Error::from(io::ErrorKind::HostUnreachable);
        assert_eq!(
            classify(&error, || false),
            LocalNetworkStatus::Unreachable(error.to_string())
        );
    }

    #[test]
    fn another_error_is_no_network() {
        let error = io::Error::from(io::ErrorKind::PermissionDenied);
        assert_eq!(
            classify(&error, || panic!("only read for EHOSTUNREACH")),
            LocalNetworkStatus::Unreachable(error.to_string())
        );
    }

    /// The thread runs while a guard is held, reports what it finds, and
    /// forgets it when the last guard goes. On a monitor of its own: the
    /// process's is shared with the other tests' endpoints.
    #[test]
    fn the_status_lasts_while_a_lookup_is_open() {
        static MONITOR: Monitor = Monitor::new();
        let wait_for = |done: &dyn Fn() -> bool, what: &str| {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !done() {
                assert!(std::time::Instant::now() < deadline, "{what}");
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        assert_eq!(MONITOR.status(), None);
        let first = MONITOR.acquire();
        let second = MONITOR.acquire();
        wait_for(&|| MONITOR.status().is_some(), "no check ran");
        drop(first);
        assert!(MONITOR.status().is_some(), "one lookup is still open");
        drop(second);
        assert_eq!(MONITOR.status(), None, "no lookup is open");
        // Reopened at once, before the thread has ended or waited out its
        // interval: it checks afresh.
        let third = MONITOR.acquire();
        wait_for(&|| MONITOR.status().is_some(), "no fresh check ran");
        drop(third);
        wait_for(&|| !MONITOR.lock().running, "the thread kept running");
        assert_eq!(MONITOR.status(), None);
    }
}
