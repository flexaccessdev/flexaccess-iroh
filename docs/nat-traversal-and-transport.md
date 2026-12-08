# NAT Traversal and the QUIC Transport

[tunnel-rs], [ezvpn], and [flextunnel] share the same iroh transport stack: hole
punching, relay fallback, and the QUIC/TLS 1.3 encryption stack are iroh's, and
none of the three implements any of it itself — they configure an
`iroh::Endpoint` and hand it an ALPN. Those shared transport primitives are what
this document describes.

They configure that endpoint through one shared builder
([`flexaccess-iroh`](../README.md)), but
what each asks of it differs — ezvpn runs no mDNS at all, tunnel-rs is the only
one with a user-facing relay-only mode, and flextunnel compiles mDNS out on
iOS — and the QUIC transport tuning is each program's own. See
[relays-and-address-lookup.md](relays-and-address-lookup.md) for the per-repo
matrix.

For how relays are *configured* (default vs custom, hints, the startup probe),
see [relays-and-address-lookup.md](relays-and-address-lookup.md). For running
your own relay, see [self-hosting.md](self-hosting.md).

## What `iroh::Endpoint` provides

- **Discovery** — peer lookup by `EndpointId` via pkarr/DNS, plus mDNS on the
  local network. Internet discovery follows the relay mode; see
  [relays-and-address-lookup.md](relays-and-address-lookup.md).
- **NAT traversal** — coordinated hole punching to establish a direct path.
- **Relay** — fallback data transport when hole punching fails, and the
  signaling channel used to coordinate it.
- **QUIC** — the transport itself, with per-connection multiplexed streams.
- **Identity** — Ed25519 endpoint keys; the `EndpointId` *is* the public key.

## Connection establishment

```mermaid
sequenceDiagram
    participant S as Server endpoint
    participant D as Discovery (pkarr/DNS)
    participant C as Client endpoint
    participant R as Relay

    Note over S: Bind endpoint (persistent identity)
    S->>D: Publish EndpointId + home relay (default relays only)
    S->>R: Connect to home relay

    Note over C: Dial by EndpointId
    C->>D: Resolve EndpointId (default relays only)
    D-->>C: Home relay + candidate addresses
    C->>R: Connect to relay

    Note over C,S: Signaling over the relay path
    alt Hole punching succeeds
        C->>S: Direct QUIC connection
        S-->>C: Accept
    else NAT traversal fails
        C->>R: Data over the relay
        R->>S: Forward
        S-->>C: Relayed connection
    end

    Note over S,C: Encrypted QUIC connection established
```

The relay is used for **both** signaling and as a data fallback. iroh sends the
QUIC Initials to *all* known paths at once — every candidate direct address and
every relay hint — so the initially selected path may be either direct or
relayed, depending on which one answers first. On a LAN, or when a direct address
is already known and reachable, a connection can be direct from the very first
packet; where a direct path is not (yet) usable, it starts relayed. Either way an
established connection can switch paths mid-life, so all three programs log the
selected path and re-log on change (the relay → direct upgrade after a successful
hole punch being the common case).

With custom relays there is no discovery step: the dialer supplies the relay
URLs as hints instead. Everything after that is the same.

## NAT traversal capability by NAT type

```mermaid
graph LR
    subgraph "NAT type"
        A[Full Cone]
        B[Restricted Cone]
        C[Port Restricted]
        D[Symmetric]
    end

    subgraph "Typical outcome"
        E1[Direct likely, relay fallback]
        E2[Direct likely, relay fallback]
        E3[Direct likely, relay fallback]
        E4[Direct unlikely, usually relayed]
    end

    A --> E1
    B --> E2
    C --> E3
    D --> E4

    style E1 fill:#C8E6C9
    style E2 fill:#C8E6C9
    style E3 fill:#C8E6C9
    style E4 fill:#FFF9C4
```

Under **any** NAT type a connection can still be carried by a relay — but only
when relay mode is enabled *and* at least one configured relay is actually
reachable from both peers. Neither is automatic: `RelayMode::Disabled` turns
relaying off entirely (all three programs leave relays on for real endpoints, so
this is normally a given), and a relay that is down, blocked by an egress
firewall, or rejecting the auth token is no fallback at all. When there is no
usable relay and hole punching fails, the connection fails. The per-relay startup
probe exists precisely to make that failure loud at startup rather than silent
later; see
[relays-and-address-lookup.md](relays-and-address-lookup.md#custom-relay-validation-the-per-relay-startup-probe).

Given a working relay, what the NAT type actually influences is the likelihood of
upgrading to a *direct* path — and NAT type alone does not decide that either:
the endpoint's port-mapping and filtering behavior, the address family (IPv6
often needs no hole punching at all), and any *additional* upstream NAT (CGNAT, a
second router) all move the outcome. Treat the table as a rule of thumb, not a
guarantee — the only way to know is to look at the path the program logs.

### Symmetric NAT

Symmetric NAT assigns a different external port per destination, so the port a
STUN probe observes is not the port the peer will actually send to. This often
defeats hole punching and leaves those connections on the relay. It is not a
failure mode to fix, but it does mean **relay bandwidth must be sized for the
peers that cannot hole-punch**.

### Kubernetes and container networking

Kubernetes is where this most often comes up, but "pods are behind symmetric NAT"
is not a property of Kubernetes — it is a property of the **CNI plugin and the
path**, and it varies widely:

- Pod egress to the internet is usually **SNAT'd by the node**. Whether that
  mapping is endpoint-independent (cone-like, hole-punchable) or
  endpoint-dependent (symmetric-like, not) depends on the CNI, the kube-proxy
  backend (iptables / IPVS / eBPF), and the node's own conntrack and NAT settings.
- Some setups have **no overlay NAT at all** on the path — CNIs that give pods
  natively routable addresses (AWS VPC CNI, Calico with BGP, many IPv6 and
  dual-stack deployments) can hole-punch from inside a pod.
- The node itself may sit behind a cloud NAT gateway or CGNAT, so removing the
  pod-level NAT does not necessarily remove the *last* one.
- Egress firewalls and `NetworkPolicy` can block the UDP that hole punching needs
  regardless of NAT type.

So do not treat `hostNetwork: true` as the standing fix. **Diagnose first:**
identify the CNI and kube-proxy mode in use, then read the path the program logs
(direct vs. relayed) from inside a normal pod. If pods already go direct, moving
to host networking buys nothing.

If diagnosis does point at pod-level NAT, `hostNetwork` puts the process in the
node's network namespace instead of the pod's, removing the overlay from the
path — whatever direct connectivity the *node* has then applies, which may or may
not restore hole punching for the reasons above. The costs are real: port
conflicts on the node, and **`NetworkPolicy` enforcement for host-network pods is
plugin-dependent and not guaranteed** — several plugins do not apply pod policies
to host-network traffic at all, so verify against your CNI's documentation rather
than assuming either way.

## Encryption stack

All traffic is end-to-end encrypted by QUIC/TLS 1.3 between the two endpoints.
Relay operators forward ciphertext and can see connection *metadata* (which
endpoints talk to each other, when, and how much) but never plaintext.

```mermaid
graph TB
    subgraph "Application"
        A[Tunneled payload]
    end

    subgraph "QUIC"
        B[Stream encryption]
        C[TLS 1.3 handshake]
        D[Per-stream keys]
    end

    subgraph "Transport"
        E[QUIC packets]
        F[Authenticated encryption]
    end

    subgraph "Network"
        G[UDP datagrams<br/>direct or relayed]
    end

    A --> B
    B --> C
    C --> D
    D --> E
    E --> F
    F --> G

    style C fill:#C8E6C9
    style D fill:#C8E6C9
    style F fill:#C8E6C9
```

Endpoint identity is the TLS identity: the `EndpointId` is an Ed25519 public
key, so dialing an ID authenticates the peer as a side effect of the handshake.
That authenticates the *endpoint*, not the user — each program layers its own
application-level authorization on top (ML-DSA-87 authorized clients in
tunnel-rs and flextunnel, the VPN handshake in ezvpn), so transport identity
and access control stay independent. The Ed25519 identity is not post-quantum; the key
exchange is (ML-KEM-1024), and the shared auth transcript authenticates both
sides with ML-DSA-87 over the TLS session rather than the endpoint id, so the
endpoint id only routes; see [cryptography.md](cryptography.md).

Each program defines its own QUIC ALPN, and a peer that offers a different one
does not complete the handshake. ezvpn includes its protocol version in the
ALPN. flextunnel uses a fixed label for each connection mode and checks the
protocol version in its application handshake. The client advertises its ALPN
in the QUIC Initial handshake, whose contents can be read by a relay that
forwards the packets. Application data remains encrypted end to end. See
[RFC 9001, section 7](https://www.rfc-editor.org/rfc/rfc9001.html#section-7).

## Performance characteristics

> Illustrative, environment-dependent ranges — network conditions, NAT type,
> relay availability, and DNS all move these. Rough guidance, not guarantees.

| Phase | Typical |
|---|---|
| Discovery (default relays; skipped with relay hints) | 1–3s |
| Connection establishment | 0.5–2s |
| Total to a usable connection | 1.5–5s |

- **Direct path** — near-native throughput, with encryption overhead.
- **Relay path** — higher latency and potentially lower throughput; every byte
  makes an extra hop through the relay host.
- **Path upgrade** — a connection that starts relayed and later hole-punches
  gets direct-path performance without reconnecting.

### Apple: a UDP send that names a destination costs 25–40 µs

On macOS and iOS, XNU's `udp_output` connects and disconnects the socket's
protocol control block around every `sendmsg`/`sendto` that names a
destination: a route lookup plus two rehashes of the global UDP PCB table
under its lock, per datagram. Measured on an M2 (virtualized, 2026-10):
25–40 µs per 1280-byte datagram, against about 5 µs on a `connect(2)`ed
socket. Batching with the private `sendmsg_x` does not amortize it (25 µs per
datagram at 64 per call; 1.9 µs per datagram connected), and control messages
(TOS, PKTINFO) make no difference. A connected receive also costs about half
of an unconnected one.

A QUIC endpoint sends one datagram per packet from an unconnected socket, so
this caps a data path at roughly 25k packets/s per core — about 250 Mbit/s at
a 1280-byte MTU — and because the connection driver holds the connection lock
across each send, everything feeding it waits too. Upstream iroh pays this on
every Apple client.

The fix pattern, implemented in ezvpn's netwatch fork
([`netwatch/src/udp/peers.rs`](https://github.com/flexaccessdev/net-tools/blob/ezvpn-bufforce-0.19.3/netwatch/src/udp/peers.rs)):
a peer that receives a sustained flow (64 sends within a second) gets its own
socket, bound with `SO_REUSEPORT` to the main socket's address and port and
connected to the peer. The kernel steers that peer's inbound datagrams to it
(an exact four-tuple match beats the wildcard binding; verified, including
that other peers still reach the main socket and that the source address and
`IP_RECVDSTADDR` are still reported), so the receive loop polls the peer
sockets alongside the main one. The peer sees the same port throughout, so
nothing changes on the wire or in hole punching. ezvpn measured upload
136 → 230 Mbit/s and download 550 → 1000 Mbit/s from this alone on that VM;
the rest of its Apple data-path work is in its
[Architecture.md](https://github.com/flexaccessdev/ezvpn/blob/main/docs/Architecture.md)
under "Throughput Design". tunnel-rs and flextunnel build on upstream iroh and
pay the cost until they take the fork or upstream adopts the pattern.

[tunnel-rs]: https://github.com/flexaccessdev/tunnel-rs
[ezvpn]: https://github.com/flexaccessdev/ezvpn
[flextunnel]: https://github.com/flexaccessdev/flextunnel
