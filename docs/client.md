# Overlay client agent

Base: `client/overlayagent/` and `client/overlay/` in the overlay-relay repository.
The snoo-box client glue (tunnel start, route exclusion, Xray routing and connection state) is documented in [snoo-box overlay client](https://github.com/ParkSnoopy/snoo-box/blob/main/docs/app/backend/client/overlay/ARCHITECTURE.md).

## Agent

[agent.go](../client/overlayagent/agent.go) and [flow.go](../client/overlayagent/flow.go) hold the platform-independent agent.
The platform supplies `Dial` (one hub stream through the VPN session), `DialLocal` (where an incoming flow ends) and `OnState`.
`Run` sends `Hello{control}` with the public identity, signs the hub's challenge, and tracks the reply, peer snapshots, incoming requests and pongs.
`Config.Name` optionally advertises this device's name during authenticated registration.
Empty uses the identity-derived default; nonempty names have at most 128 Unicode characters, no control characters and no surrounding whitespace.
The display name does not change the device's identity or address. A capable hub uses it to claim a room-local label and keeps prior claims across renames.
The caller must route each hub connection through an authenticated VPN. The challenge alone does not authenticate the hub or prevent active interception.
It pings every 30 seconds, treats 75 seconds without any frame as a dead hub, and reconnects with capped exponential backoff from 1 to 30 seconds while its context lives.
Every change calls `OnState` with `Available`, `Broadcasting` and `Connected`; a rejected account carries the hub's short reason.
Opt-in public fallback applies only to missing-room or incorrect-password refusals, never unavailable room storage.
Connected fallback state retains the private-room refusal reason and explicitly identifies public membership.
Each control reconnect retries the configured private room before considering public fallback again.

`Ready` delivers the overlay address once at the first registration and `IP` returns the latest address.
`Run` returns after every goroutine it started has stopped.

For each incoming request the agent opens a new stream with `Hello{accept, id}`, requires an OK reply, calls `DialLocal` and splices.
TCP is a bidirectional copy with half-close, and an aborted direction closes both ends.
UDP carries one datagram per record on the hub side and one per Read or Write on the local side, with a two-minute idle timeout per flow.
At most 128 incoming flows run at once, and malformed requests are dropped without a hub round trip.

`Outbound` opens a flow to a peer with `Hello{open}` and returns the stream after an OK reply.
A UDP flow exposes one datagram per Read and Write and keeps partial records across read deadlines.
It refuses addresses outside `overlay.CIDR`, the agent's own address and addresses missing from the last peer snapshot before touching the hub, which stays the authority.
Private keys and payloads never enter logs.

Local peer state separates direct policy (`DirectAllowed`) from the latest real attempt (`DirectStatus`) and established transport (`LastPath`).
Attempt statuses are `connecting`, `succeeded`, `failed`, `unavailable` and `canceled`; no status is emitted before an attempt.
`Reachability` independently reports a live approved direct link/flow, an observed relay path, an exhausted connection failure, or unknown before observation. `LastPath` remains historical even while a better direct path becomes available.
`Activity` reports real flow I/O (`direct`/`relay`) for 1.5 seconds, `waiting` during connection attempts or after 15 seconds of unanswered sends, and `failed` for a recent failure. Any received bytes clear the unanswered timer. Traffic transitions publish immediately, not per packet; the session-owned 250ms timer expires activity, advances unanswered sends and samples throughput. Idle flows do not animate. Payloads are neither retained nor probed. Old-session callbacks cannot overwrite replacement-session observations.
Failed attempts remain visible through encrypted relay fallback and after flow closure, but observations clear on peer departure, identity replacement or disconnection.
These fields are local observations, not hub-supplied reachability guarantees.
`DirectMethod` reports `webrtc` or `ice` only for a live approved link belonging to the current peer identity. It clears when no such link exists; hub-supplied method claims are ignored.
WebRTC enables Pion's automatic ICE renomination. It periodically re-evaluates discovered, reachable candidate pairs using RTT, candidate type and recent responses, and can change the UDP path without replacing the data channel or its flows. It does not periodically recreate links or gather new interfaces. Bare ICE/QUIC is unchanged.
`BytesPerSecond` divides each peer's combined send/receive bytes across up to three recent intervals by their actual total elapsed seconds. The existing activity timer samples intervals of at least one second, including idle intervals with zero bytes. Peer or session replacement clears the window. Hub-supplied rates are ignored.

## Magic DNS

The application attaches [`Router.MagicDNS` or `Agent.MagicDNS`](../client/overlayagent/magicdns.go) to its client DNS path. The adapter answers `device-name.on.snoo` locally; it does not send DNS packets to the hub.

- [`LookupName`](../client/overlayagent/names.go) sends one lowercase ASCII label, without `.on.snoo`, over the active authenticated control stream.
- A client proposes the normalized domain of its display name or sets `Config.Domain` to an explicit `.on.snoo` domain. Its explicit request takes priority over a hub override, subject to room-local collisions. `State.Domain` and `Peer.Domain` contain the hub's assignment, not a local guess. Hubs without name lookup leave these fields empty.
- `PeerIDByDomain` indexes the current roster on demand and returns the stable device ID. Each new roster or disconnect invalidates the index. Use IDs for saved choices and permissions; show names and domains to users.
- The hub is authoritative for [durable ownership and live room membership](server.md#room-local-dns). A missing or offline owner returns a zero address with no error. A disconnected or incapable hub returns an error.
- A successful A answer contains the live IPv4 with zero TTL. An existing name has no AAAA answer. Missing names get NXDOMAIN; lookup failures get SERVFAIL.
- A nil DNS response permits ordinary forwarding. Do not forward protected names, including the retired `device-name.snoo` form, and do not synthesize answers from the roster, local aliases, or cached addresses.

## Checks

- Run `go test -race ./client/...` from the relay root for the wire and agent packages.
- Run `go test -race -count=1 ./...` from `tests/` for the agent with the Go hub. See [legacy interop requirements](LLM_WIKI.md#15-testing-and-verification) for previous-wire Go builds and separate historical Rust fixtures.
- The direct-transfer tests use Pion `vnet` for independent full-cone, address-restricted and port-restricted NATs, symmetric peer-port changes in both directions, packet loss and untraversable dual-symmetric NATs. They exercise WebRTC and ICE alone, ICE fallback after WebRTC fails, and encrypted relay fallback. They verify TCP/UDP file digests and hub byte budgets. The simulator requires neither container runtime nor host network/firewall changes.
- Integration with the real hub and routed traffic on each platform is a separate acceptance step.
