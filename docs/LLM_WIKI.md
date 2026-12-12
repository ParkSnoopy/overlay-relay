# Overlay Relay: Developer Wiki for Building a Client

This document is written so that an agent with no prior knowledge can build a new client application that joins the overlay network. It is the complete contract: identity, addressing, wire format, message semantics, timing, limits, error values, and client behavior. Everything needed to interoperate with the hub is here. Implementation details of the hub are included only where a client must know them.

Where this document and the code disagree, the code in `server/` (hub) and `client/` (Go reference agent) is the reference. The Go agent in `client/overlayagent` is a complete, tested client; a new client in another language should mirror it.

## 1. What the system does

- A **hub** (Go binary `overlay-hub`, source in `server/`) is reachable over TCP on port `6697`.
- Each **peer** holds one stable IPv4 address in the configured range, default `10.77.0.0/16`. A peer is a client key pair that the client generated itself; nobody enrolls it.
- A **client** that "broadcasts" registers a **control stream** with the hub. The hub then tells it which other broadcasting peers exist (`peers`).
- A client opens a **flow** (TCP or UDP) to a peer's overlay address and port. The hub asks the peer to accept, pairs the two streams, and relays bytes between them.
- The hub never inspects payload bytes after the handshake. It forwards them unchanged.
- Agents encrypt flows end to end by default (section 8.6) and may connect directly, bypassing the hub (section 8.7). The hub only forwards the offers.
- Agents may optionally compress flow bytes (section 8.5). The hub is unaware of it.
- Hidden peers (not broadcasting) hold an address but never register a control stream, so they are never listed and cannot be reached.
- A client can serve Magic DNS as `device-name.on.snoo`. The hub owns durable labels and returns current addresses over the authenticated control stream, not DNS.

## 2. Glossary

| Term | Meaning |
|---|---|
| Hub | The server process. Accepts TCP connections, authenticates them, and relays. |
| Peer | One client identity, identified by its public key. Has a derived display name and an overlay address. |
| Private key | Persistent client-side P-384 identity key. Never sent to the hub. |
| Public key | Uncompressed P-384 point the client presents and proves it holds. |
| Verifier | SHA-256 of the 97-byte public key, used internally as the peer identifier. |
| Control stream | Long-lived TCP connection that registers a broadcasting account and receives events. |
| Open stream | TCP connection that requests a flow to a peer. |
| Accept stream | TCP connection the destination peer opens to answer an incoming request. |
| Flow | A relayed TCP or UDP conversation between two accounts. |
| Incoming | Event on a control stream asking the destination to open an accept stream. |

## 3. Repository layout

```
go.mod             shared Go module github.com/ParkSnoopy/overlay-relay
version.go         shared release and wire metadata
server/            current Go hub, binary "overlay-hub"
client/            public Go client packages (import paths retain /client/...)
  overlay/         wire types, frame codec, identity helpers
  overlayagent/    reference agent: registration, peers, outbound and inbound flows, probe
tests/             workspace module for Go hub integration and legacy interop
examples/          workspace module containing a sample client
docs/              this wiki, server and client notes, release gate
Dockerfile         builds the non-root hub image locally
```

## 4. Identity: P-384 key pairs

Generate one P-384 key pair on each client. Persist the private key securely and reuse it across connections. The hub needs no enrollment: the public key in the Hello, together with a valid signature of the challenge, is the identity. The Go helpers provide PKCS#8 PEM encoding and parsing. The hub identifies the peer by SHA-256 of the 97 raw uncompressed public-key bytes. The same key is always the same peer, and a client that loses its key becomes a new peer.

Every hub stream must traverse an authenticated VPN. The challenge authenticates the client to the hub, not the hub to the client. It does not protect a connection from an active intermediary. The caller and deployment must enforce the VPN boundary.

### Identity table (hub state)

The hub keeps every key it has verified in `ips.json` in its data directory: verifier hex mapped to an object with the peer's `ip` and `seen` (Unix seconds of its last authentication or disconnect). No operator writes this file. The hub rewrites it atomically with mode `0600`.

- At most `4096` peers, also bounded by subnet capacity. When either limit is exhausted, a new key takes over the address of the peer with the oldest `seen` that has no control stream and no flow. When every peer is in use, the new key is refused with `unauthorized`.
- An authenticated control Hello may advertise its own name, up to 128 Unicode characters without control characters or surrounding whitespace. `ips.json` retains that name. An operator override from `peers.json` takes precedence for display and the requested DNS label. The default display name is `peer-` followed by the first 8 hex digits of the verifier. Durable name ownership is separate.
- A file written by an older hub (verifier hex mapped to a bare address) loads, and each entry counts as seen at load time. A corrupt file stops the hub rather than renumbering peers.

## 5. Addresses

- Overlay CIDR: canonical IPv4 `/8` through `/30` subnet wholly within RFC 1918 private space (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), default `10.77.0.0/16`. Configure `OVERLAY_CIDR` on the hub and the matching client range. Public ranges and supernets crossing private block boundaries are rejected.
- Reserve the selected network and broadcast addresses. See `overlay.ParseCIDR` and `overlay.AssignableIn`.
- The hub assigns each peer an address when its key first proves possession. Assignments persist in `ips.json` in the data directory (JSON object: verifier hex to `{ip, seen}`).
- A known peer normally keeps its address. A new peer receives the lowest free assignable address in the full usable CIDR, skipping every reservation. The legacy DHCP pool endpoints are not used for allocation. See [peer settings](server.md#peer-settings-and-rollback).
- Binding changes, a CIDR change, an expired idle lease, or capacity eviction can change a peer's address without changing identity or DNS ownership.
- A client learns its own address from the registration reply. Do not compute it.

## 6. Transport and framing

- Transport: TCP through an authenticated VPN to the hub (default `0.0.0.0:6697` on the hub side). The overlay does not enforce the VPN.
- Every stream starts with a **Hello** frame sent by the client.
- **Frame**: 2-byte unsigned big-endian length `N`, then `N` bytes of UTF-8 JSON.
  - `N` must be `1 <= N <= 16384` (16 KiB). `N = 0` or `N > 16384` is a protocol error.
  - The JSON object is one message. Fields absent from a message are omitted or treated as their zero value, as described per message.
- **Datagram record** (UDP flows only): 2-byte unsigned big-endian length `N`, then `N` raw payload bytes. `0 <= N <= 65535`.
- After a flow is opened (section 8), the stream stops being framed JSON for TCP flows. Bytes flow raw in both directions. For UDP flows the stream carries datagram records.

## 7. Messages

All field names are lowercase JSON keys.

### 7.1 Hello (client to hub, first frame of every stream)

| Field | Type | Used by | Meaning |
|---|---|---|---|
| `version` | integer | all | Use `6` by default. The hub also supports `5`. It closes the stream silently for other versions. |
| `room` | string | all | Private room password proof, empty for public membership. Derive it locally from the room ID and password. Never log it. |
| `room_id` | string | all | Private room ID, empty for public membership. Required with `room`. An operator must create the room and set its proof before clients can join. |
| `kind` | string | all | `"control"`, `"open"`, `"signal"` or `"accept"`. Anything else gets reply `invalid request`. |
| `public_key` | string | all | Hex-encoded uncompressed P-384 public key (section 4). |
| `name` | string | control | Optional advertised name for the authenticated device. Empty uses the identity-derived default; invalid names receive `invalid request` without replacing an existing control. |
| `proto` | string | open | `"tcp"` or `"udp"`. |
| `domain` | string | control | Optional normalized requested domain (`desk-pc.on.snoo`, without a final dot). Never a proof of ownership. |
| `peer_pages` | bool | control | Accept a full peer roster across consecutive bounded `peer_page` frames. Omit for legacy behavior. |
| `dst` | string | open | Destination overlay IPv4 text, for example `"10.77.0.2"`. |
| `port` | integer | open | Destination port, `1..65535`. `0` or absent is refused. |
| `id` | string | accept | The `id` from the Incoming event being answered. |
| `fingerprint` | string | open, accept | Offer of end-to-end encryption: the SHA-256 of the sender's flow certificate, 64 hex digits (any case; the hub lowercases it). |
| `endpoint` | string | open, accept | Offer of a direct connection: the sender's public UDP address `ip:port`. Valid only with a `fingerprint`. Port `0`, unspecified and multicast addresses are refused. |

A malformed or inconsistent offer (bad fingerprint, bad endpoint, endpoint without fingerprint) gets `Reply{ok:false, error:"invalid request"}`. A refused `accept` leaves the pending request claimable.

Optional fields that do not apply to a kind may be omitted. The hub ignores unrelated fields.

Private membership proof is the lowercase hex of PBKDF2-HMAC-SHA256(password, `overlay-relay/room/v3:` + room ID, 210000 iterations, 32 bytes). The password stays local; the room ID and proof travel over the authenticated VPN. The hub checks the operator-configured proof. Peer lists, opens, accepts and name answers are room-scoped. All rooms share the hub's address space.

Both devices must explicitly approve the other's ID in `DirectPeers` before direct offers or connections. Empty approvals permit relay only. Revocation closes affected direct flows and negotiations.

After a valid Hello, the hub sends `{"nonce":"<hex>"}` with 32 random bytes. The signed transcript is UTF-8 `overlay-relay/auth/v6:` (or `overlay-relay/auth/v5:` for a v5 Hello), followed by the 32 raw nonce bytes and the UTF-8 room proof without a separator. A private room also appends one `0` byte and the UTF-8 room ID; a public room appends nothing. The client signs using ECDSA P-384 with SHA-384. It sends `{"signature":"<hex>"}` with the ASN.1 DER signature. The hub verifies the proof before issuing the reply; a valid proof of any key is accepted, and a key seen for the first time receives an address. A malformed public key can receive an unauthorized reply without a challenge.

### 7.2 Reply (hub to client)

| Field | Type | Meaning |
|---|---|---|
| `ok` | bool | `true` on success. |
| `error` | string | Present when `ok` is `false`. One of the error values in section 9. |
| `ip` | string | Control only. This account's overlay address. |
| `name` | string | Control only. The advertised display name or its identity-derived default. |
| `name_lookup` | integer | Control only. Value `1` enables room-local label lookups. Omitted when unsupported. |
| `file_service` | bool | Control only. Hub supports file sharing; absent means unsupported. |
| `consent_updates` | bool | Allow `receive_files` on control pings for this registration. |
| `domain` | string | Control only. Hub-assigned unique domain in this room. Absent if unavailable. |
| `secure` | bool | Open and accept only. Both sides offered a fingerprint (section 8.6). |
| `fingerprint` | string | Secure only. The other side's flow certificate fingerprint, lowercase. |
| `direct` | bool | Open and accept only. Both sides also offered an endpoint (section 8.7). |
| `id` | string | Direct only. The flow identifier, equal to the `id` of the Incoming event. |
| `endpoint` | string | Direct only. The other side's public UDP address. |

The hub omits empty string fields and false booleans. A client must treat a missing `ok` as `false`.

File-service support is independent of peer receive consent and roster size.
Agents expose it only for the active registration and clear it on disconnect.
Older readers ignore the optional field; older hubs leave support unadvertised.

### 7.3 Events on a control stream (hub to client, after the registration reply)

Each event is one frame with exactly one of these top-level keys:

```json
{"peers":  [{"ip":"10.77.0.2","name":"Bob","domain":"bob-2.on.snoo"}]}
{"incoming": {"id":"<32 hex digits>","proto":"tcp","src":"10.77.0.1","port":7000}}
{"pong": true}
{"resolved":{"id":1,"ip":"10.77.0.5"}}
```

- `peers`: the full current list of **other** broadcasting accounts, sorted by IP ascending. It is sent once after registration and again on every change. Each change replaces the previous list; it is not a delta.
- `incoming`: a request that the receiving account must answer on a new accept stream (section 8.3). It also carries the requester's `fingerprint` and `endpoint` when the requester made those offers. `signal:true` identifies bounded direct negotiation, never a local payload-service request.
- `pong`: reply to a ping (section 8.1).
- `resolved`: reply to a label query (section 7.5).
- `peer_page`: for opted-in clients only, `{"peers":[...],"more":true}` continues a snapshot. A final page with `more` absent or false completes it. Pages are consecutive. Replace the old roster only after the final page; discard incomplete snapshots on disconnect. Ownership and approvals remain keyed by `id` rather than `domain`.

### 7.4 Ping (client to hub, on a control stream)

```json
{"ping": true}
```

### 7.5 Room-local label lookup (client to hub, on a control stream)

Only send lookups after receiving `name_lookup: 1`. Send one lowercase ASCII label with a nonzero unsigned 32-bit request ID:

```json
{"resolve":{"id":1,"label":"desk-pc"}}
```

The hub echoes the ID in `resolved`. It omits `ip` when there is no live owner in the requester's admitted room, and sets `unavailable: true` if it cannot query the authority. Do not supply a room or a DNS suffix in this request. Frames combining ping and resolve are invalid.

See [durable name registration and live answers](server.md#room-local-dns) and [client-side Magic DNS](client.md#magic-dns). Do not cache the current address or fall back to the roster or upstream DNS.

## 8. Stream lifecycles

### 8.1 Control stream

1. Client dials through the authenticated VPN, sends `Hello{version:6, kind:"control", public_key, room}`, and completes the challenge exchange.
2. Hub replies:
   - Success: `Reply{ok:true, ip, name}`. The account is now registered. The client's address is `ip`.
   - Failure: `Reply{ok:false, error:"unauthorized"}` and the stream closes.
3. After the success reply, the hub sends `peers` events (initial list and on every change) and `incoming` events, and answers pings with `pong`.
4. The client sends `{"ping":true}` for keep-alive. The hub closes the stream after `90` seconds without a valid control request or on an invalid frame.
5. A second control stream for the same account replaces the first. The earlier stream is closed.
6. The reference client sends a ping every `30` seconds and treats the control stream as dead after `75` seconds without any frame from the hub.

Writes from the hub to a control stream have a `10` second write deadline. A stalled reader is disconnected.

### 8.2 Open stream (requester side)

Preconditions the hub enforces: the requester has an active control stream; the destination has an active control stream; the destination is not the requester; each side has fewer than `256` active flows; the destination has fewer than `4` pending requests.

1. Client dials through the authenticated VPN and sends `Hello{version, kind:"open", public_key, room, proto, dst, port}` using its control stream's wire version.
2. The hub validates `proto`, `dst`, `port`. Any invalid value gets `Reply{ok:false, error:"peer unavailable"}`.
3. The hub looks up the destination. If the destination is missing, hidden, not connected, the requester itself, or a precondition fails, the reply is `peer unavailable`. This is intentionally identical for every case, so a requester cannot discover hidden accounts.
4. The hub sends an `incoming` event to the destination's control stream with a fresh random `id` (16 random bytes, 32 hex digits) and waits up to `10` seconds for the destination to answer.
5. On success, the hub sends a success reply on the open stream and one on the destination's accept stream. The replies follow the two offers (sections 8.6 and 8.7). Without a common offer both are plain `Reply{ok:true}`. Both sides then switch to relay mode (section 8.4), unless the flow is direct.
6. On timeout or refusal, the open stream receives `Reply{ok:false, error:"peer unavailable"}`.

### 8.3 Accept stream (destination side)

1. The destination receives an `incoming` event `{id, proto, src, port}` on its control stream. `src` is the requester's overlay address. `port` is the destination port requested.
2. The destination dials through the authenticated VPN and sends `Hello{version, kind:"accept", public_key, room, id}` using its control stream's wire version. The `id` must be the one from the event.
3. The hub pairs the stream with the pending request only if the authenticated identity belongs to the destination account that was asked. Otherwise: `Reply{ok:false, error:"unauthorized"}`.
4. The accept stream waits (up to the `10` second accept timeout measured from the incoming event). When the open side is accepted, the accept stream receives `Reply{ok:true}` and switches to relay mode.
5. If the pending request expired or was refused, the accept stream is closed without a successful reply.
6. The destination then connects to its local service on `port` (for TCP, a stream; for UDP, a datagram socket). `src` is informational; the application chooses the local target. The reference `LocalDialer` dials the device's own address, so the local service sees this device as its peer, and services bound only to loopback are not reachable through it.

### 8.5 Optional flow compression (client-side, not hub)

The hub relays flow bytes unchanged, so compression is an agreement between the two agents of one flow. The reference agent enables it with `Config.Compression` (default off). The setting must match on the requester and on the destination. Otherwise the destination reads garbage.

When enabled, the bytes after the handshake use chunks:

```
kind (1 byte) | body length (uint16, big-endian) | body
kind 0: body is the plain bytes (raw)
kind 1: body is a raw DEFLATE stream that inflates to the plain bytes
```

- A writer splits plain data into chunks of at most `16384` bytes.
- A writer uses kind `1` only for chunks of at least `512` bytes whose compressed form is smaller.
- A reader rejects unknown kinds and rejects inflated output above `16384` bytes.
- The hub never sees the chunk framing. The same bytes relayed in either mode look like any other flow.
- Compression sits inside encryption: the agent compresses first, then encrypts (sections 8.6 and 8.7).

### 8.6 End-to-end encryption (client-side, default on)

The reference agent encrypts every flow unless `Config.DisableEncryption` is set.

1. The agent makes one self-signed ECDSA P-256 certificate per instance. Its fingerprint is the lowercase hex SHA-256 of the DER certificate.
2. The requester puts `fingerprint` in its `open` Hello. The destination reads it from the `incoming` event and puts its own in its `accept` Hello.
3. If both offered, the hub marks both success replies `secure:true` and gives each side the other's fingerprint. If either did not, neither reply is secure.
4. Right after the success reply, the requester runs a TLS 1.3 client handshake and the destination a TLS 1.3 server handshake over the stream. ALPN is `overlay-relay/flow-1` and the server name is `overlay-relay`. Both sides present their certificate and require the peer's (`RequireAnyClientCert`). Each side accepts exactly one certificate: the one whose SHA-256 equals the fingerprint the hub reported. Chain and name checks do not apply.
5. A handshake failure closes the stream. TCP flows carry the application bytes inside TLS. UDP flows carry their datagram records inside TLS.
6. An agent with encryption on treats a success reply without `secure:true` as a failure. It never falls back to plaintext. An agent with encryption off sends no fingerprint, so a flow with an encrypting peer fails on the peer's side.

Trust: the fingerprints reach each agent through the hub. A relaying hub and a network observer see only ciphertext, but a hub that substitutes fingerprints can intercept a flow.

### 8.7 Direct connection (client-side, opt-in)

The reference agent builds a direct link to a peer when `Config.Direct` is set and encryption is on. Negotiation uses authenticated, hub-validated `signal` frames over the mandatory VPN transport; the hub can see negotiation candidates but not direct payloads. Agents send no `endpoint` offer. The hub still accepts and pairs one, but no reference agent uses it.

A link is one authenticated, encrypted, multiplexed path to one peer. Every flow is one stream on it. A flow that opens while no link exists uses the relay from its first byte, so traffic never waits for traversal. Flows that open after the link is up use it. Flows already open stay on the relay.

1. The first outbound flow to a peer starts a negotiation in the background, unless direct is denied for that device or failed less than five minutes ago. The requester opens `kind:"signal"`, TCP port `65535` (`overlay.LinkPort`), with its certificate fingerprint and no endpoint. The destination answers only `incoming.signal`; no local service sees it. The signaling frames are not sealed as payload TLS: the hub validates message types and method-specific fields, rejects unknown fields, limits each direction to 32 frames and 64 KiB, permits each method once, and closes the exchange after 90 seconds. Signaling remains available with relay disabled; ordinary `open` never bypasses relay policy by choosing the reserved port.
2. Each message is one length-prefixed JSON frame. `hello` lists supported methods in preference order. The requester tries the shared methods in its own order: `webrtc` then `ice` by default. Neither supported wire accepts `libp2p` advertisements or offers.
3. The requester sends `offer`. The destination sends `answer` after gathering candidates (at most 3 s) or sends `fail` with `method failed` without closing negotiation. After an answer, `sync` starts a connection attempt bounded by `DirectOptions.Timeout` (default 10 s). The requester sends `done` on success, or `next` on failure and tries the next method. It sends `end` when no methods remain.
4. `webrtc`: a Pion WebRTC peer connection with one detached data channel. The offer and answer are SDP with all candidates, gathered through the STUN servers of `DirectOptions.STUNServers`. DTLS secures the channel and a yamux session multiplexes the flows. SDP authenticity relies on the authenticated VPN and trusted hub, as does the certificate-fingerprint exchange.
5. `ice`: a bare Pion ICE agent. The offer and answer carry the ICE credentials and candidates. Over the nominated pair, QUIC with ALPN `overlay-relay/direct-1` runs between the two flow certificates, pinned as in section 8.6. The requester is the QUIC client.
6. Every stream starts with a three-byte header: protocol (`1` TCP, `2` UDP) and the destination port in big-endian order. After that it carries the flow bytes exactly as a relayed flow would, so UDP flows use datagram records and compression, if enabled, sits on top.
7. A link ends when its multiplexer closes or ICE reports failure, when the peer leaves or changes identity, when the hub connection drops, or when the device is added to the relay-only list. The next relayed flow then starts a new negotiation, unless the device is denied.

All sockets must bypass the VPN (`DirectOptions.ListenPacket`). Only IPv4 UDP is used.
When both NATs use endpoint-dependent mappings with strict filtering, when UDP is blocked, or when hairpinning is missing, every method fails and flows keep the encrypted relay.
Both supported generations use the signaling kind and incoming marker. Room relay policy is enforced on the hub at open and pairing, and active relay streams are revoked after policy-file changes. Direct payload links are unaffected. When relay is blocked, outbound requests made before direct negotiation completes fail rather than use the hub as a payload fallback.

### 8.4 Relay mode

- **TCP**: raw bytes in both directions. A half-close (write shutdown) from one side is forwarded as a write shutdown to the other side. The flow ends when both directions have finished or on any I/O error. There is no hub-side idle timeout for TCP.
- **UDP**: both directions carry datagram records (section 6). The hub forwards bytes unchanged, so record boundaries are preserved by the sender's framing. The hub ends the flow after `120` seconds with no forwarded bytes in either direction. The reference client closes its UDP flow after `120` seconds idle as well.

## 9. Errors

Exact error strings in `Reply.error`:

| Value | When |
|---|---|
| `room does not exist` | The device proved its key, but the operator has not created its private room. No room membership or name is registered. Retry after the room is created. |
| `room password is incorrect` | The room ID is known but the password proof differs from the one stored when the operator created the room. |
| `rooms are unavailable` | Room storage or the selected record cannot be read safely; clients must not treat this as permission for public fallback. |
| `unauthorized` | Public key or proof is malformed or invalid, or the identity table is full of active peers. Accept answers this also when the id is unknown, expired, already used, or addressed to another account. |
| `peer unavailable` | Open request is invalid, destination is missing or hidden, a precondition fails, or the destination did not accept in time. |
| `invalid request` | Authenticated identity, but `kind` is not `control`, `open` or `accept`. |

A client must not show or log private keys or account identifiers.

## 10. Server-side admission (what the client must satisfy)

Before reading any frame, the hub checks the **source address** of every new TCP connection:

- The hub resolves each name in its `OVERLAY_ALLOWED_HOST` list at connection time (lookup timeout `2` seconds per name). The connection is admitted only if its remote IP equals one of the resolved addresses. IPv4-mapped IPv6 addresses compare equal to their IPv4 form.
- Unresolvable names are skipped. If no name matches, the connection is closed without any reply.
- An empty allowed list (`OVERLAY_ALLOWED_HOST` unset) admits every source whose address is loopback, private (`10/8`, `172.16/12`, `192.168/16`), link-local or unique-local, and closes any other source.

The client must reach the hub from an allowed source address over an authenticated VPN. Source-address admission alone does not authenticate the transport.

After admission, the first frame must arrive within `10` seconds. Otherwise the connection is closed silently.

## 11. Limits and timers

| Name | Value | Owner |
|---|---|---|
| Overlay port | `6697` | hub listens |
| Max frame payload (wire) | `16384` bytes | both (readers) |
| Usable frame payload (writers) | `16256` bytes = 16384 − `SAFETY_SPACE` (128) | both (writers) |
| Max datagram payload (wire) | `65535` bytes | both (readers) |
| Usable datagram payload (writers) | `65407` bytes = 65535 − 128 | both (writers) |
| Max peers (identities) | `4096` | hub |
| Max active flows per account | `256` | hub |
| Max pending requests per destination | `4` | hub |
| Handshake deadline (first frame) | `10` s | hub |
| Accept timeout | `10` s | hub |
| Control stream idle (no valid request) | `90` s | hub |
| UDP flow idle | `120` s | hub |
| Frame write deadline | `10` s | hub |
| Admission DNS lookup | `2` s per name | hub |
| Client ping interval | `30` s | reference client |
| Client liveness timeout | `75` s | reference client |
| Client handshake timeout | `10` s | reference client |
| Client reconnect backoff | `1` s doubling to `30` s; reset to `1` s after a successful registration | reference client |
| Client concurrent incoming flows | `128` | reference client |
| Client UDP idle | `120` s | reference client |

## 12. Hub state

- The hub loads `ips.json` at startup. A missing file means no peers yet.
- A peer is created, or its `seen` time refreshed, when a connection proves possession of its key. The file is rewritten when it changes.
- The hub publishes fresh `peers` snapshots when room membership changes.
- The hub persists room-local label ownership in `names.json`. It derives answers from live controls, never from saved IPs.

## 13. Reference client behavior (overlayagent)

A conforming client needs these behaviors. The Go reference implements all of them.

### 13.1 State machine

- `Run` loops forever until its context ends:
  1. Dial the hub. Send the control Hello.
  2. On `ok:false`, record the reason and back off.
  3. On success, read `ip` and `name`. Validate `ip` is assignable. If not, back off.
  4. Mark connected. Start the ping loop. Read events until error or liveness timeout.
  5. On disconnect, clear peers and back off. Reset backoff to `1` s if the registration had succeeded.
- The first successful registration publishes the address once. Other consumers can wait for it.

### 13.2 Published state

Emit a state on every change. The shape is:

```json
{
  "available": true,
  "reason": "optional, present when not connected",
  "broadcasting": true,
  "connected": true,
  "ip": "10.77.0.1",
  "name": "alice",
  "peers": [{"ip": "10.77.0.2", "name": "bob"}]
}
```

- `connected` is true only after a successful control registration.
- `peers` is empty when not connected.
- The callback must not block.

### 13.3 Outbound flow (requester)

Pre-checks before dialing (the hub is the authority; these only save round trips):

- `proto` is `tcp` or `udp`.
- Destination port is nonzero.
- Destination is inside the configured overlay range and assignable.
- Destination is not this client's own address.
- Destination is in the latest `peers` list. Otherwise return `peer unavailable` locally.

Then: dial the hub, send the open Hello, read the reply. On `ok:true` the stream is the flow (TCP) or a datagram adapter over it (UDP). On failure, close and return the hub's reason.

### 13.4 Inbound flow (destination)

- On an `incoming` event, validate: `proto` is `tcp` or `udp`; `port` nonzero; `id` nonempty; `src` assignable. Ignore invalid requests silently (do not log private keys or payloads).
- Enforce the concurrency bound (128). Drop requests over the bound.
- Dial the hub with the accept Hello. Wait for `ok:true`. Then dial the local service at `port` and relay until either side ends. For UDP, relay datagram records to the local datagram socket.

### 13.5 Local service dialing

- `DialLocal(proto, port, src)` is supplied by the application. The reference client does not choose a host.
- A service bound only to loopback is reachable only if the application dials loopback. Choose the target carefully.

### 13.6 Readiness probe

`overlayagent.Probe(ctx, address)` proves that a hub admits this source and parses frames without registering a peer:

1. Dial the hub.
2. Send a current-wire control Hello with a malformed public key (`00`). The hub refuses it before any challenge, so no peer is created. The probe retries with the previous wire only if the first attempt gets a clean EOF.
3. Expect `Reply{ok:false, error:"unauthorized"}`. Route the probe through the authenticated VPN.

Use it as a health check. Any other reply means a misconfigured hub or an unexpected source.

### 13.7 Local path observations

The reference agent projects `DirectAllowed` from this session's global direct setting and per-device deny list, not from reachability probes.
`DirectStatus` describes the latest actual direct attempt: `connecting`, `succeeded`, `failed`, `unavailable` or `canceled`.
`LastPath` records only an established `direct` or `relay` transport; live `DirectFlows` and `RelayFlows` remain separate current-flow counts.
Retain failed-attempt evidence through relay fallback and flow closure, but clear observations on peer departure, identity replacement and control disconnection.
These are local fields, not part of hub peer snapshots or evidence that a remote device permits direct connections.

## 14. Building a client in another language

Implement, in order, and test each step against the current Go hub (section 15):

1. **Identity**: Generate and securely persist a P-384 key pair. Nothing is enrolled.
2. **Authentication**: Sign the fresh challenge as specified in section 7.1 on each hub stream.
3. **Framing**: 2-byte big-endian length plus JSON. Reject `0` and `> 16384`.
4. **Control stream**: Hello, read Reply, store `ip` and `name`. Then loop: read events, send a ping every 30 s, drop the connection after 75 s without frames.
5. **Peers**: replace the list on each `peers` event. Filter your own address out if it appears.
6. **Outbound TCP**: open stream with Hello `kind:"open"`. On `ok:true`, pipe bytes raw. Propagate half-close.
7. **Outbound UDP**: after `ok:true`, send and receive datagram records (2-byte length + payload).
8. **Inbound**: handle `incoming`, open an accept stream with the `id`, wait for `ok:true`, then pipe to the local service.
9. **Reconnect**: exponential backoff from 1 s to 30 s. Reset after a successful registration.
10. **Probe**: implement section 13.6 as a health check.
11. **Magic DNS**: if serving local DNS, use capability-gated label lookups (section 7.5) and serve `device-name.on.snoo` in the client.

Keep these rules in any port:

- Never send or log the private key. Never log peer identifiers.
- Do not rely on any field beyond those listed in section 7.
- Treat unknown events as ignorable, but treat a malformed frame as a dead stream.
- Keep frame writes under a deadline so a stalled hub cannot pin a task.

## 15. Testing and verification

Run from the relay repository root:

```text
(cd server && GOWORK=off go test ./...)
go test -race ./client/...
(cd tests && go test -race -count=1 ./...)
(cd examples && go vet ./...)
```

- The [`tests/` module](../tests) builds and starts the Go hub and exercises registration, discovery, and flows. Set `OVERLAY_TEST_HUB` to use an already-built current binary.
- `TestPreviousReleaseInterop` takes `OVERLAY_TEST_LEGACY_HUB` and `OVERLAY_TEST_LEGACY_CLIENT` built from `./server` and `./examples/client` at `c04dab2` (release `0.5.11`, wire v5).
- `TestMixedWireDirect` takes `OVERLAY_TEST_LEGACY_SOURCE` pointing to an export of that revision. If `OVERLAY_TEST_LEGACY_HUB` is unset, it builds the Go hub from that export.
  It checks a native v5 WebRTC baseline and both v6/v5 initiation orders on both hubs with payload relay disabled.
  TCP and UDP transfers must use the selected method; ICE results do not count as WebRTC evidence.
- For historical v5/v4 coverage, run `TestMixedWireDirect` from the `c04dab2` export's `tests/` directory with `OVERLAY_TEST_LEGACY_SOURCE` pointing to an export of `00a8fd5` (wire v4).
  Unset both hub overrides so that harness builds its own Go and Rust hubs.
- `TestHubStorageUpgradeAndRollback` takes `OVERLAY_TEST_STORAGE_REFERENCE`, the last Rust hub with name lookup. It checks Rust-to-Go upgrade and rollback on the same persisted state.
- Legacy checks skip if the required fixtures are absent. These local checks do not replace the [native release gate](RELEASE_GATE.md).

To build and run the current hub by hand, starting from the relay repository root:

```text
cd server
GOWORK=off go build -o ./overlay-hub .
OVERLAY_DATA_DIR=./data \
OVERLAY_LISTEN_ADDRESS=127.0.0.1:6697 \
./overlay-hub
```

## 16. Hub configuration

| Variable | Meaning | Required |
|---|---|---|
| `OVERLAY_ALLOWED_HOST` | Comma-separated host names whose addresses may connect. Empty entries are dropped. | No; unset admits every private-network source |
| `OVERLAY_DATA_DIR` | Writable directory for identities, peer settings, rooms, and durable label ownership. | No; default `/var/lib/overlay-relay` |
| `OVERLAY_LISTEN_ADDRESS` | Bind address. Default `0.0.0.0:6697`. | No |
| `OVERLAY_CIDR` | Canonical private IPv4 subnet (section 5). | No; default `10.77.0.0/16` |

Every variable is optional: the hub runs with none of them set.

Hub logs exclude private keys, identifiers, payloads and peer names.

## 17. Container

- The root [Dockerfile](../Dockerfile) builds the Go hub locally with `CGO_ENABLED=0`.
- Runtime image: `debian:13-slim`, user `65532`, entrypoint `/usr/local/bin/overlay-hub`.
- Defaults set in the image: `OVERLAY_DATA_DIR=/var/lib/overlay-relay`, `OVERLAY_LISTEN_ADDRESS=0.0.0.0:6697`.
- The data directory must be writable by uid `65532`.
- Make `6697/tcp` reachable through the authenticated VPN, not directly from an untrusted network.

## 18. Security properties

- Authentication verifies a fresh P-384 signature of the presented public key. It proves possession only; whoever reaches the hub through the VPN can join with a new key.
- Admission by source address is a first gate; the signed challenge is the second. An authenticated VPN is required independently.
- The hub returns the same `peer unavailable` for missing, hidden, self, and refused destinations. A requester cannot enumerate peers.
- The hub does not interpret relayed payloads.
- Flows are end-to-end encrypted by default (section 8.6). A relaying hub and a network observer see only ciphertext. Fingerprints travel through the hub, so a hub that substitutes them can intercept a flow; the hub is a trusted party for fingerprints, not for payloads it relays honestly.
- A direct link leaves the VPN. Every method pins the same flow certificates, so it is authenticated and encrypted. It exposes the agent's public UDP address to the peer and the STUN servers.
- Private identity keys are never logged by the reference code.

## 19. Non-goals

- The hub does not encrypt traffic itself and holds no private identity keys. Encryption is the agents' job (section 8.6). Hub-to-agent control frames are not encrypted by the overlay; an authenticated VPN must protect that transport.
- No hub-side tracking of direct links, no TURN relay (the hub relay is the fallback), no certificate authority, and no STUN server in the hub.
- The hub does not route to the internet or to addresses outside the configured overlay range.
- The hub has no accounting or quotas beyond the flow and pending limits in section 11.


## 20. Release and versioning

- The hub and client share release and wire metadata from the relay root's [`version.go`](../version.go). The shared module takes root tags `vX.Y.Z`.
- The current generation is v6 and the previous generation is v5. The release number is independent of the wire generation.
- If a v6 control connection closes before sending any challenge bytes, retry once on a new connection with v5.
- Do not retry with v5 after a partial frame, a malformed challenge, an authentication failure, or a room rejection.
- Use the negotiated wire for subsequent streams. Direct signaling is available on v6 and v5 when allowed by peer policy.
- Use the same identity and room proof on either wire version. The hub enforces its room and relay policy for both versions.
