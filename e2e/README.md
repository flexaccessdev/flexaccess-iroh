# flexaccess-iroh end-to-end tests

The e2e tests for the shared iroh layer live here, with the crate they test,
so a change to the relay probe, the endpoint builder, the home-relay failover,
or the auth transcript is verified against real relays in the same PR. They
used to run against tunnel-rs; now a product's e2e suite only has to cover
what the product adds.

## The harness

`examples/e2e` is the smallest program that puts every module of this crate
through real relays — deliberately not an application. Built with
`cargo build --example e2e` (the scripts do it), it offers:

| Subcommand | Role |
|---|---|
| `server` | binds an endpoint with the shared builder (`--relay-url`, `--relay-only`, an optional `E2E_SERVER_SECRET` identity), runs `relay_failover::fail_over_home_relay` beside its accept loop, and answers each connection: the mutual ML-DSA-87 auth transcript from `flexaccess_iroh::auth` — its own proof with `--server-key-file` (`E2E_SERVER_KEY_FILE`) first, on a stream of its own, then a check of the client's against `--authorized-clients`, the whole exchange under one 30 s deadline from accepting the connection — then an echo of the client's message, then an echo of every further stream the client opens. Logs `Server key fingerprint: SHA384:…`, `EndpointId: …` and `Waiting for clients to connect` when ready. |
| `client` | builds an ephemeral endpoint the same way, dials `--server-id` through the configured relays (every custom relay as a hint, or none with `--by-id`, so that only discovery can find the server), checks the server's proof against `--server-fingerprint` (`E2E_SERVER_FINGERPRINT`) before sending any data, proves `--private-key-file`, checks the echo. Logs how long the endpoint took to come online (`Endpoint online after N ms`); with `--qad-wait-secs N` it logs whether its net report saw QUIC address discovery answer within N s (`Endpoint: QUIC address discovery answered` / `… did not answer …`). `--no-quic-addr-discovery` (server or client) turns QUIC address discovery off on every custom relay. Exits `0` on `Echo OK`, `3` when the server rejects the key, `4` when the server's proof fails (`Server authentication failed: …`; the client sent it no stream data), `1` otherwise. Logs the selected path it connected over (`via Relay <url>` / `via Direct <addr>`) followed by every path of the connection with its RTT and whether it is selected (`[paths: …]`), the same view flextunnel's connection-path status shows. With `--hold-secs N` it then keeps the connection open, echoing every `--echo-interval-secs` on a fresh stream and logging `Echo #n OK via <path> [paths: …]`, so a script can watch a live connection's paths through a relay outage. |
| `keygen` | writes a key in the shared flexaccess-keys format (ML-DSA-87, mode 0600), appends its `mldsa87-id:` public key ID, named by the comment, to `--authorized-clients` if given, and prints the public key ID, or its `SHA384:` fingerprint with `--fingerprint`. `lib.sh` uses it to create each run's server key and exports `E2E_SERVER_KEY_FILE` and `E2E_SERVER_FINGERPRINT`, so every suite's server and clients use it without passing it |
| `fake-relay` | a relay that answers the net-report probe (`GET /ping`) but refuses relay connections — the outage shape the failover exists for |
| `delay-proxy` | a TCP proxy adding latency to each new connection, so the relay behind it always measures slower |
| `pick-port` | free localhost ports |
| `relay-tls` | not a fixture: makes one TLS handshake with each `https://` or `wss://` relay URL it is given, on this crate's crypto provider and the roots iroh verifies a relay with, and prints the key exchange group and cipher suite it settled on (`https://relay.example.com/ X25519MLKEM768 TLS13_AES_256_GCM_SHA384`). Exits non-zero if any relay cannot be reached that way — one that speaks no post-quantum key exchange, such as an `iroh-relay` before 1.7.0 serving its own TLS |

Everything a product adds — its ALPN, QUIC tuning, config files, forwarding —
is left out, so a failure here is a failure of this crate or of iroh.

The harness leaves mDNS off unless `--mdns lookup` or `--mdns publish` asks for
it, which needs a build with the crate's `mdns` feature: in every suite but
`run_mdns_lan.sh` all processes are on one host, so mDNS would hand a client
the server's address directly and the relays would never be exercised. Without
it, the handshake goes through the relay and a direct path is learned through
it, exactly as off-LAN.

## Suites

| Script | What it checks | Needs |
|---|---|---|
| `run_e2e.sh` | **Auth + connectivity.** A client pinning another server key refuses the server (exit 4) and sends it no stream data, not even its own proof (its QUIC stack counts zero stream frames sent); an unlisted key is rejected (exit 3, explicit rejection, server logs why); an authorized client authenticates and gets its echo; a second client on the *same* key uses a *distinct* ephemeral iroh identity; under `--relay-only`, every connection ran through a relay. | internet for the default relays; or `--local-relays` / `--relay-url` (one or more) for a fully offline run |
| `run_quic_addr_discovery.sh` | **QUIC address discovery, on or off for all custom relays.** Offline against two local `iroh-relay --dev` instances, neither serving QAD, as relays behind a Cloudflare Tunnel: with QAD on, the client's endpoint waits out iroh's 3 s QAD timeout before coming online; with it off, it does not. With `--n0`, the same on/off pair against n0's production relays as custom relays, which all serve QAD: on sees QAD answer, off does not; their online times are noted, not checked. `--n0-only` runs the n0 pair alone, without the local section. Every scenario reaches the server. | local section (skipped by `--n0-only`): `iroh-relay`, `ss`, UDP 7842 free; n0 section (`--n0`, `--n0-only`): the internet |
| `run_relay_failover.sh` | **Relay failover**, fully offline against two local `iroh-relay --dev` instances (relay-only until phase D). Phase A: relays down *before* startup (per-relay probe: startup fails only when none is reachable; a single custom relay runs in reduced-redundancy mode, and fails to start only when it is down). Phase B: a relay dies *after* startup (iroh re-homes on its own; both down fails new clients; both back recovers). Phase C: the home relay answers probes but refuses connections (the in-place failover removes it after 60 s, the server homes on the other relay without restarting, and the restore probe puts it back once it is connectable again). Phase D: the same wedge with direct paths allowed and a client holding a live connection whose paths are relay1 + direct; the failover still moves the server onto the other relay in the background, the held connection keeps echoing over its direct path (ending up direct-only: iroh drops the wedged relay path and does not add a peer's new home relay to an established connection), a new relay-only client's connection path shows the new home relay, and a client that restarts with the same two-relay configuration during the outage comes online, reaches the server through the new home relay, and goes direct again. | `iroh-relay` |
| `run_mdns_lan.sh SERVER_HOST CLIENT_HOST` | **mDNS between two hosts on one local network**, on demand. Clients that dial by EndpointId alone find a server that publishes, and connect directly, or through its relay when they are relay-only; they do not find it with their own mDNS off, nor a server that only looks up, nor a relay-only one. The packets on the wire show the publishing server's announcements, none by the server that only looks up, and none by any client. Builds here, copies the binaries over, and removes them again. | two Linux hosts reached over ssh with multicast between them; on the client host `tcpdump` and `sudo` without a password; `iroh-relay` here |

```sh
cargo install iroh-relay --features server      # one-time

./e2e/run_e2e.sh                                # default relays + n0 discovery (internet)
./e2e/run_e2e.sh --relay-only                   # ... relay paths only
./e2e/run_e2e.sh --local-relays                 # two local relays, offline, direct paths allowed
./e2e/run_e2e.sh --local-relays --relay-only    # ... relay paths only
./e2e/run_e2e.sh --relay-url URL --relay-url URL [--relay-only]   # your own relays

./e2e/run_quic_addr_discovery.sh                # ~1 minute, offline
./e2e/run_quic_addr_discovery.sh --n0           # ... and n0's relays as custom relays (internet)
./e2e/run_quic_addr_discovery.sh --n0-only      # n0's relays alone (internet)
./e2e/run_relay_failover.sh                     # ~8 minutes: two 60 s failover windows + a 90 s restore probe
./e2e/run_mdns_lan.sh SERVER_HOST CLIENT_HOST   # ~half a minute, two hosts on one network
```

Each suite prints a `PASS`/`FAIL` line per scenario and exits non-zero on
any failure. The scenario list and contract are at the top of each script.

### Environment

| Variable | Default | Meaning |
|---|---|---|
| `E2E_BIN` | `target/debug/examples/e2e` (rebuilt by cargo) | The harness binary |
| `IROH_RELAY_BIN` | `iroh-relay` on `PATH` | The relay binary |
| `READY_TIMEOUT` | `60` | Seconds to wait for a process to become ready |
| `KEEP_LOGS` | `0` | `1` keeps the working directory (per-process logs; it holds the generated test keys, nothing else) |
| `RELAY_URL` | unset | `run_e2e.sh` only: whitespace-separated fallback for `--relay-url` |

`RUST_LOG` is honored by the harness (default `info`; the crate's own log
lines are what the scripts assert on).

## CI

The `e2e` job in `.github/workflows/ci.yml` runs the offline suites,
`run_e2e.sh --local-relays`, `run_e2e.sh --local-relays --relay-only`,
`run_quic_addr_discovery.sh` and `run_relay_failover.sh`, then
`run_quic_addr_discovery.sh --n0-only` last, whatever came before: its n0
section, the suite's only check that QAD answers, uses n0's public relays as
custom relays, so its failure never skips an offline suite, and it runs
without local relays, so their setup cannot keep it from running. With it runs
`relay-tls` against n0's four production relays and `dns.iroh.link`: this
crate's provider has no classical key exchange, so the default relays work
only while n0 serves a post-quantum one. The default-relay runs of `run_e2e.sh` need
n0's DNS as well and are left to a developer machine, and so is
`run_mdns_lan.sh`, which needs two hosts on one network.
