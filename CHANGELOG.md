# Changelog

## Unreleased

- Update Pion WebRTC v5 to v5.0.0-rc.5 and its required interceptor dependency.
- Build the current `overlay-hub` with Go. The local Dockerfile remains available.
- Keep the hub and client in the root Go module without changing public import paths.
- Read the release and wire generation from the shared root `version.go`.
- Serve `device-name.on.snoo` from the client. Replace old `device-name.snoo` names.
- Advertise the hub-assigned domain to the owner and its peers. Number colliding names without changing device IDs or existing DNS ownership.
- Preserve hub-owned name bindings across reconnects, restarts, and address reuse.
- Withdraw name answers when the device is no longer online in the same room.
- Manage known devices with `peers list` and `peers set`.
- Allocate dynamic addresses across the full usable hub CIDR.