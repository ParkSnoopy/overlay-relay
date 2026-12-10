# File transfer contract

File transfer uses a distinct portless service discriminator, never a local
service or a fixed listening port. Direct WebRTC and ICE/QUIC links carry
reliable streams over their existing UDP sockets. They are attempted first;
permitted hub relay remains a stream-based fallback.

`overlayagent.FileSink` embeds `io.WriteCloser` and adds `Abort() error`.
`Config.ReceiveFile` receives the authenticated peer ID and validated `FileOffer`.
It may block for approval. A successful `Close` commits a verified staged file;
`Abort` must discard it. The transport calls `Close` only after exact-length and
SHA-256 verification, and calls `Abort` on unsuccessful paths after acceptance.
`Agent.SendFile` succeeds only after the recipient commits and acknowledges.

The hub forwards the receiving capability in its roster and checks it again
when admitting a file relay. Older hubs omit the capability, so file sending
is unavailable until the hub is upgraded. Older peers are never presumed to
support it. Direct links use a distinct file-stream discriminator, rejected by
older clients before they can dial a local service. Other v4/v5 traffic keeps
its existing framing. `Router.SendFile` delegates to the active agent.

File relay has no service port to match against port ranges. Conservatively,
any applicable TCP or both-protocol deny rule blocks it regardless of range;
port-specific allow rules do not grant an exception. Direct links continue to
follow direct-peer policy rather than the relay firewall.

The sender reads exactly the advertised number of bytes, not the remainder of
the source. Callers must close or otherwise unblock a source whose `Read` can
block indefinitely; cancelling the context closes the network stream but cannot
interrupt an arbitrary `io.Reader`. Callbacks must honor their context while
waiting for approval. A lost final acknowledgment can leave a committed file
at the recipient even though the sender reports an error.
