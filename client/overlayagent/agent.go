// Package overlayagent is the client side of the private overlay network.
// It registers a connected session with the hub as broadcasting, tracks the
// peer list, answers incoming flows and opens outgoing flows to peers.
// It is platform independent: callers supply how streams reach the hub and
// where incoming flows end up locally.
package overlayagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ParkSnoopy/overlay-relay/client/overlay"
)

const (
	// maxIncoming bounds concurrently handled incoming flows, including their handshakes.
	maxIncoming = 128
	maxPeers    = 4096
	maxReason   = 128
)

var errNoHubChallenge = errors.New("overlay hub closed before sending a challenge")

// Config wires an Agent to its platform.
type Config struct {
	// CIDR optionally pins a range the caller already received from the hub.
	// It is never sent to the hub. When unset, the agent adopts the range from
	// the hub's first accepted reply and reports it through OnRange.
	CIDR netip.Prefix
	// OnRange is called once, without the agent's locks held, when the hub's
	// range becomes known. The caller installs its routes for the range here.
	OnRange func(netip.Prefix)
	// Room is the password proof derived with overlay.RoomToken.
	Room string
	// RoomID names the private room; it is required with Room.
	RoomID string
	// FallbackPublic permits a public-room retry only after explicit private-room rejection.
	FallbackPublic bool
	// Name is this device's advertised name. Empty uses the hub's default.
	Name string
	// Domain overrides the name-derived domain without changing the display name.
	Domain string
	// Identity is the persistent private key enrolled with the hub.
	Identity *ecdsa.PrivateKey
	// Dial opens one stream to the hub through an authenticated VPN session.
	// The caller must enforce this: the handshake does not authenticate the hub
	// or protect the stream against an active intermediary.
	Dial func(ctx context.Context) (net.Conn, error)
	// DialLocal completes an INCOMING flow locally. For UDP it returns a
	// connected net.Conn whose Read and Write each carry one datagram.
	DialLocal func(ctx context.Context, proto string, port uint16, src netip.Addr) (net.Conn, error)
	// ReceiveFile accepts an offer into a staging sink; nil disables receiving.
	ReceiveFile func(context.Context, string, FileOffer) (FileSink, error)
	// FileConsent snapshots live permission and a channel closed on change.
	FileConsent func() (bool, <-chan struct{})
	// OnState receives every state change. It must not block.
	OnState func(overlay.State)
	// Compression DEFLATEs flow bytes in chunks (see overlay.Compressed). Default
	// off. Both peers of a flow must enable it, because the hub relays bytes unchanged.
	Compression bool
	// DisableEncryption turns off end-to-end encryption. By default every flow
	// is encrypted between the two agents with TLS 1.3, and a flow whose peer
	// does not support encryption fails.
	DisableEncryption bool
	// Direct lets flows bypass the hub when both peers enable it. Nil (the
	// default) disables direct transport.
	Direct *DirectOptions
	// RelayOnly lists device IDs that must never use direct transport.
	RelayOnly []string
	// DirectPeers permits direct connections with relay fallback.
	DirectPeers []string
	// DirectOnly permits direct connections but forbids payload relay.
	DirectOnly []string
	// DisableRelay forbids all payload relay without disabling hub signaling.
	DisableRelay bool

	// RelayFirewall denies incoming relayed service flows. Direct links are unaffected.
	RelayFirewall []overlay.FirewallRule
	// LogRelay receives a diagnostic line per payload relay request, possibly concurrently.
	LogRelay func(string)
}

func (a *Agent) requestedDomain() string {
	if a.cfg.Domain != "" {
		return a.cfg.Domain
	}
	return overlay.DeviceDomain(a.cfg.Name)
}

type timing struct {
	ping, liveness, handshake, backoffMin, backoffMax, udpIdle time.Duration
}

var defaultTiming = timing{
	ping:       30 * time.Second,
	liveness:   75 * time.Second,
	handshake:  10 * time.Second,
	backoffMin: time.Second,
	backoffMax: 30 * time.Second,
	udpIdle:    2 * time.Minute,
}

// Agent is one session's overlay participant. Create it with New and run it once.
type Agent struct {
	cfg       Config
	publicKey string
	timing    timing

	emitMu sync.Mutex // serializes snapshot-and-publish so states stay ordered

	mu             sync.Mutex
	ip             netip.Addr
	name           string
	domain         string
	roomName       string
	connected      bool
	fileService    bool
	reason         string
	peers          []overlay.Peer
	peerSet        map[netip.Addr]string
	peerDomains    map[string]string // lazily indexed identities in the current peer snapshot
	ready          chan netip.Addr
	readyOnce      sync.Once
	started        bool
	directRetries  map[netip.Addr]directRetry
	policy         peerPolicy
	pendingRelay   map[*relayAdmission]struct{}
	active         map[*peerFlow]struct{}
	observations   map[netip.Addr]peerObservation
	activityStates map[netip.Addr]overlay.PeerActivity
	sessionEpoch   uint64
	// links holds the live direct link per peer; linking holds negotiations in progress.
	links   map[netip.Addr]*peerLink
	linking map[netip.Addr]*linkAttempt
	runCtx  context.Context

	flows    sync.WaitGroup
	inflight chan struct{}

	rng         atomic.Pointer[netip.Prefix] // hub range; nil until the hub assigns it
	identity    *identity                    // flow certificate; nil when encryption is off or unavailable
	identityErr error
	direct      atomic.Pointer[directState]
	publicRoom  atomic.Bool
	hubWire     atomic.Uint32
	names       *nameQueries // protected by mu; bound to one control stream
}

// New builds an idle agent using its enrolled identity.
func New(cfg Config) *Agent {
	publicKey, identityErr := overlay.PublicIdentity(cfg.Identity)
	a := &Agent{
		cfg:         cfg,
		publicKey:   publicKey,
		identityErr: identityErr,
		timing:      defaultTiming,
		ready:       make(chan netip.Addr, 1),
		inflight:    make(chan struct{}, maxIncoming),
	}
	a.cfg.RelayFirewall = append([]overlay.FirewallRule(nil), cfg.RelayFirewall...)
	a.identityErr = errors.Join(a.identityErr, a.SetPeerPolicy(cfg.RelayOnly, cfg.DirectPeers, cfg.DirectOnly), overlay.ValidateName(cfg.Name), overlay.ValidateFirewall(cfg.RelayFirewall))
	if cfg.CIDR.IsValid() {
		prefix, rangeErr := overlay.ParseCIDR(cfg.CIDR.String())
		a.identityErr = errors.Join(a.identityErr, rangeErr)
		a.rng.Store(&prefix)
	}
	if cfg.Room != "" && (!overlay.ValidPeerID(cfg.Room) || cfg.RoomID == "" || overlay.ValidateName(cfg.RoomID) != nil) || cfg.Room == "" && cfg.RoomID != "" {
		a.identityErr = errors.Join(a.identityErr, errors.New("invalid overlay room"))
	}
	if !cfg.DisableEncryption {
		var err error
		a.identity, err = newIdentity()
		a.identityErr = errors.Join(a.identityErr, err)
	}
	return a
}

// IP returns this account's overlay address, or the zero Addr before the first registration.
func (a *Agent) IP() netip.Addr {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ip
}

// Ready delivers the overlay address once at the first successful registration
// and is then closed. Receive once; afterwards use IP.
func (a *Agent) Ready() <-chan netip.Addr { return a.ready }

// Run keeps the control stream registered with the hub until ctx ends.
// It returns ctx.Err() after every goroutine it started has stopped.
func (a *Agent) Run(ctx context.Context) error {
	if a.cfg.Dial == nil || a.cfg.DialLocal == nil || a.cfg.Identity == nil {
		return errors.New("overlay agent is not configured")
	}
	if a.identityErr != nil {
		return errors.New("overlay identity or flow certificate is invalid")
	}
	a.mu.Lock()
	if a.started {
		a.mu.Unlock()
		return errors.New("overlay agent already ran")
	}
	a.started = true
	runCtx, cancel := context.WithCancel(ctx)
	a.runCtx = runCtx
	a.mu.Unlock()
	activityDone := make(chan struct{})
	defer func() {
		cancel()
		<-activityDone
		a.flows.Wait()
		if d := a.direct.Load(); d != nil {
			d.close()
		}
	}()
	go func() {
		defer close(activityDone)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				a.refreshActivity()
			}
		}
	}()
	a.startDirect()

	a.emit()
	delay := a.timing.backoffMin
	for {
		registered, reason := a.session(runCtx)
		a.disconnected(reason)
		a.publicRoom.Store(false)
		if runCtx.Err() != nil {
			return ctx.Err()
		}
		if registered {
			delay = a.timing.backoffMin
		}
		timer := time.NewTimer(delay)
		select {
		case <-runCtx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		delay = min(delay*2, a.timing.backoffMax)
	}
}

// session runs one control connection and reports whether the hub accepted it
// and, if not, a short nonsecret reason.
func (a *Agent) session(ctx context.Context) (registered bool, reason string) {
	_, consentChanged := a.fileConsent()
	conn, reply, version, err := a.dialControl(ctx)
	if err != nil {
		slog.Debug("Overlay control connection failed")
		return false, "overlay hub is unreachable"
	}
	defer closeConn(conn)
	if !reply.OK {
		if a.cfg.FallbackPublic && a.cfg.Room != "" && !a.publicRoom.Load() && roomRejected(reply.Error) {
			closeConn(conn)
			a.publicRoom.Store(true)
			a.mu.Lock()
			a.reason = boundedReason(reply.Error)
			a.mu.Unlock()
			return a.session(ctx)
		}
		return false, boundedReason(reply.Error)
	}
	ip, err := netip.ParseAddr(reply.IP)
	prefix, rangeErr := overlay.ParseCIDR(reply.CIDR)
	if err != nil || rangeErr != nil || reply.CIDR != prefix.String() || !overlay.AssignableIn(prefix, ip) {
		return false, "overlay hub assigned an invalid address"
	}
	if reply.Domain != "" && overlay.DomainLabel(reply.Domain) == "" {
		return false, "overlay hub assigned an invalid domain"
	}
	if !a.pinRange(prefix) {
		return false, "overlay hub changed its address range"
	}
	a.hubWire.Store(uint32(version))

	sctx, cancel := context.WithCancel(ctx)
	var names *nameQueries
	if reply.NameLookup == 1 {
		names = newNameQueries(sctx)
	}
	a.registered(ip, reply.Name, reply.Domain, reply.RoomName, names, reply.FileService)
	stopClose := context.AfterFunc(sctx, func() { closeConn(conn) })
	var pinger sync.WaitGroup
	pinger.Add(1)
	go func() {
		defer pinger.Done()
		defer cancel()
		a.writeRequests(sctx, conn, names, reply.FileService, reply.ConsentUpdates, consentChanged)
	}()
	a.readEvents(sctx, conn, names)
	cancel()
	stopClose()
	closeConn(conn)
	pinger.Wait()
	return true, "overlay hub connection was lost"
}

func canRetryPreviousWire(ctx context.Context, version int) bool {
	return overlay.PreviousWireVersion != 0 && version == overlay.Version && ctx.Err() == nil
}

func (a *Agent) wireVersion() int {
	if version := a.hubWire.Load(); version != 0 {
		return int(version)
	}
	return overlay.Version
}

func (a *Agent) dialControl(ctx context.Context) (net.Conn, overlay.Reply, int, error) {
	version := overlay.Version
	for {
		conn, err := a.cfg.Dial(ctx)
		if err != nil {
			return nil, overlay.Reply{}, version, err
		}
		receiving, _ := a.fileConsent()
		reply, err := a.handshake(ctx, conn, &overlay.Hello{Version: version, Kind: overlay.KindControl,
			Name: a.cfg.Name, Domain: a.requestedDomain(), DomainExplicit: a.cfg.Domain != "", PeerPages: true, ReceiveFiles: receiving})
		if err == nil {
			return conn, reply, version, nil
		}
		closeConn(conn)
		if !errors.Is(err, errNoHubChallenge) || !canRetryPreviousWire(ctx, version) {
			return nil, reply, version, err
		}
		version = overlay.PreviousWireVersion
	}
}

// handshake sends hello and reads the hub's reply within the handshake bound.
// The deadline is cleared on success so the stream can live on.
func (a *Agent) handshake(ctx context.Context, conn net.Conn, hello *overlay.Hello) (overlay.Reply, error) {
	var reply overlay.Reply
	stop := context.AfterFunc(ctx, func() { closeConn(conn) })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(a.timing.handshake)); err != nil {
		return reply, err
	}
	hello.PublicKey = a.publicKey
	hello.Room, hello.RoomID = a.cfg.Room, a.cfg.RoomID
	if a.publicRoom.Load() {
		hello.Room, hello.RoomID = "", ""
	}
	if err := overlay.WriteFrame(conn, hello); err != nil {
		return reply, err
	}
	var challenge overlay.Challenge
	if err := overlay.ReadFrame(conn, &challenge); err != nil {
		if err == io.EOF {
			return reply, errNoHubChallenge
		}
		return reply, err
	}
	nonce, err := hex.DecodeString(challenge.Nonce)
	if err != nil || len(nonce) != 32 {
		return reply, errors.New("invalid overlay challenge")
	}
	domain := overlay.AuthDomain
	if hello.Version == overlay.PreviousWireVersion {
		domain = overlay.PreviousAuthDomain
	}
	message := append(append([]byte(domain), nonce...), []byte(hello.Room)...)
	if hello.Room != "" {
		message = append(append(message, 0), []byte(hello.RoomID)...)
	}
	digest := sha512.Sum384(message)
	signature, err := ecdsa.SignASN1(rand.Reader, a.cfg.Identity, digest[:])
	if err != nil {
		return reply, err
	}
	if err := overlay.WriteFrame(conn, overlay.Proof{Signature: hex.EncodeToString(signature)}); err != nil {
		return reply, err
	}
	if err := overlay.ReadFrame(conn, &reply); err != nil {
		return reply, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return reply, err
	}
	return reply, ctx.Err()
}

// DiscoverCIDR authenticates through the selected transport and reads the hub's
// assigned range before the application installs its routes. No client range
// is sent. The temporary control connection closes before the session starts.
func DiscoverCIDR(ctx context.Context, cfg Config) (netip.Prefix, error) {
	prefix, _, err := Discover(ctx, cfg)
	return prefix, err
}

// Discover is DiscoverCIDR that also returns the address the hub assigned to
// this identity, so a platform can install it on its tunnel interface before
// the session starts. The hub keeps that address for the identity.
func Discover(ctx context.Context, cfg Config) (netip.Prefix, netip.Addr, error) {
	a := New(cfg)
	if a.identityErr != nil || cfg.Dial == nil || cfg.Identity == nil {
		return netip.Prefix{}, netip.Addr{}, errors.New("overlay discovery is not configured")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, reply, _, err := a.dialControl(ctx)
	if err != nil {
		return netip.Prefix{}, netip.Addr{}, errors.New("overlay discovery failed")
	}
	defer closeConn(conn)
	if !reply.OK {
		if cfg.FallbackPublic && cfg.Room != "" && roomRejected(reply.Error) {
			closeConn(conn)
			cfg.Room, cfg.RoomID = "", ""
			return Discover(ctx, cfg)
		}
		return netip.Prefix{}, netip.Addr{}, errors.New(boundedReason(reply.Error))
	}
	prefix, err := overlay.ParseCIDR(reply.CIDR)
	ip, ipErr := netip.ParseAddr(reply.IP)
	if err != nil || reply.CIDR != prefix.String() || ipErr != nil || !overlay.AssignableIn(prefix, ip) {
		return netip.Prefix{}, netip.Addr{}, errors.New("overlay hub assigned an invalid address")
	}
	return prefix, ip, nil
}

func roomRejected(reason string) bool {
	return reason == "room does not exist" || reason == "room password is incorrect"
}

func (a *Agent) fileConsent() (enabled bool, changed <-chan struct{}) {
	if a.cfg.ReceiveFile == nil || a.cfg.FileConsent == nil {
		return a.cfg.ReceiveFile != nil, nil
	}
	return a.cfg.FileConsent()
}

func (a *Agent) writeRequests(ctx context.Context, conn net.Conn, names *nameQueries, files, updates bool, changed <-chan struct{}) {
	ticker := time.NewTicker(a.timing.ping)
	defer ticker.Stop()
	var queries <-chan overlay.NameQuery
	if names != nil {
		queries = names.outbound
	}
	if !files {
		changed = nil
	}
	for {
		var request overlay.ControlRequest
		select {
		case <-ctx.Done():
			return
		case <-changed:
			// Older file hubs only accept consent in the registration frame.
			if !updates {
				return
			}
			var enabled bool
			enabled, changed = a.fileConsent()
			request.Ping, request.ReceiveFiles = true, &enabled
		case <-ticker.C:
			request.Ping = true
		case query := <-queries:
			request.Resolve = &query
		}
		if err := conn.SetWriteDeadline(time.Now().Add(a.timing.handshake)); err != nil {
			return
		}
		if err := overlay.WriteFrame(conn, request); err != nil {
			return
		}
	}
}

// readEvents consumes hub events until the stream fails. A silent hub is
// detected by the liveness deadline: pings are answered with a Pong.
func (a *Agent) readEvents(ctx context.Context, conn net.Conn, names *nameQueries) {
	var pending []overlay.Peer
	for {
		if err := conn.SetReadDeadline(time.Now().Add(a.timing.liveness)); err != nil {
			return
		}
		var event overlay.Event
		if err := overlay.ReadFrame(conn, &event); err != nil {
			return
		}
		if page := event.PeerPage; page != nil {
			if event.Peers != nil || event.Incoming != nil || event.Resolved != nil || event.Pong ||
				len(page.Peers) == 0 || len(pending)+len(page.Peers) > maxPeers {
				return
			}
			for i := range page.Peers {
				p := &page.Peers[i]
				ip, err := netip.ParseAddr(p.IP)
				if err != nil || !overlay.AssignableIn(a.Range(), ip) || !overlay.ValidPeerID(p.ID) ||
					overlay.ValidateName(p.Name) != nil || (p.Domain != "" && overlay.DomainLabel(p.Domain) == "") {
					return
				}
				pending = append(pending, overlay.Peer{ID: p.ID, IP: p.IP, Name: p.Name, Domain: p.Domain, ReceiveFiles: p.ReceiveFiles})
			}
			if !page.More {
				a.setPeers(pending)
				pending = nil
			}
			continue
		}
		if pending != nil { // interrupted snapshot; never publish partial membership
			return
		}
		switch {
		case event.Peers != nil:
			a.setPeers(*event.Peers)
		case event.Incoming != nil:
			a.accept(ctx, event.Incoming)
		case event.Resolved != nil && names != nil:
			names.respond(*event.Resolved)
		}
	}
}

// Range is the hub's address space, or the zero prefix before the hub has
// assigned one.
func (a *Agent) Range() netip.Prefix {
	if prefix := a.rng.Load(); prefix != nil {
		return *prefix
	}
	return netip.Prefix{}
}

// pinRange fixes the range on first use and reports whether prefix is the
// pinned range. A hub that later answers with another range is refused, because
// the caller's routes were installed for the first one.
func (a *Agent) pinRange(prefix netip.Prefix) bool {
	if a.rng.CompareAndSwap(nil, &prefix) {
		if a.cfg.OnRange != nil {
			a.cfg.OnRange(prefix)
		}
		return true
	}
	return a.Range() == prefix
}

func (a *Agent) registered(ip netip.Addr, name, domain, roomName string, names *nameQueries, fileService bool) {
	a.mu.Lock()
	a.ip, a.name, a.roomName, a.connected = ip, name, roomName, true
	a.fileService = fileService
	a.names = names
	a.domain = domain
	if !a.publicRoom.Load() {
		a.reason = ""
	}
	first := a.ready
	a.mu.Unlock()
	a.readyOnce.Do(func() {
		first <- ip
		close(first)
	})
	a.emit()
}

func (a *Agent) disconnected(reason string) {
	a.mu.Lock()
	a.sessionEpoch++
	a.connected, a.reason = false, reason
	a.fileService = false
	a.names = nil
	a.domain, a.peerDomains = "", nil
	a.peers, a.peerSet = nil, nil
	a.observations, a.directRetries = nil, nil
	closed := a.revokeTransportsLocked(func(netip.Addr, string) bool { return false })
	a.mu.Unlock()
	closed.close()
	a.emit()
}

func (a *Agent) setPeers(peers []overlay.Peer) {
	kept := make([]overlay.Peer, 0, len(peers))
	set := make(map[netip.Addr]string, len(peers))
	for _, peer := range peers {
		ip, err := netip.ParseAddr(peer.IP)
		if err != nil || !overlay.AssignableIn(a.Range(), ip) {
			continue
		}
		if _, duplicate := set[ip]; duplicate || len(kept) == maxPeers {
			continue
		}
		set[ip] = peer.ID
		if overlay.DomainLabel(peer.Domain) == "" || !overlay.ValidPeerID(peer.ID) {
			peer.Domain = ""
		}
		kept = append(kept, peer)
	}
	a.mu.Lock()
	previous := a.peerSet
	a.peers, a.peerSet = kept, set
	a.peerDomains = nil
	for ip, observation := range a.observations {
		if _, exists := set[ip]; !exists || a.peerIDLocked(ip) != observation.id {
			delete(a.observations, ip)
		}
	}
	for ip, retry := range a.directRetries {
		if _, exists := set[ip]; !exists || a.peerIDLocked(ip) != retry.peerID {
			delete(a.directRetries, ip)
		}
	}
	closed := a.revokeTransportsLocked(func(ip netip.Addr, id string) bool {
		if current, listed := set[ip]; listed {
			return current == id
		}
		// A valid incoming request can arrive before its first peer snapshot.
		// Once advertised, removing the address revokes its transports.
		_, wasListed := previous[ip]
		return !wasListed
	})
	a.mu.Unlock()
	closed.close()
	a.emit()
}

// emit publishes the current state. The snapshot is taken under emitMu so
// consumers observe states in the order they were produced.
func (a *Agent) emit() {
	if a.cfg.OnState == nil {
		return
	}
	a.emitMu.Lock()
	defer a.emitMu.Unlock()
	a.mu.Lock()
	state := overlay.State{
		Available:      true,
		Broadcasting:   true,
		Connected:      a.connected,
		FileService:    a.connected && a.fileService,
		PublicFallback: a.connected && a.publicRoom.Load(),
		Reason:         a.reason,
		Name:           a.name,
		Domain:         a.domain,
		RoomName:       a.roomName,
		Peers:          append([]overlay.Peer{}, a.peers...),
	}
	for i := range state.Peers {
		peer := &state.Peers[i]
		peer.DirectFlows, peer.RelayFlows = 0, 0
		peer.DirectAllowed = a.cfg.Direct != nil && overlay.ValidPeerID(peer.ID) && !a.relayOnlyLocked(peer.ID)
		peer.DirectStatus, peer.LastPath = "", ""
		peer.DirectMethod = ""
		peer.Reachability, peer.Activity = overlay.ReachabilityUnknown, overlay.ActivityIdle
		peer.BytesPerSecond = 0
		if ip, err := netip.ParseAddr(peer.IP); err == nil {
			if observation := a.observations[ip]; observation.id == peer.ID {
				peer.DirectStatus, peer.LastPath = observation.status, observation.path
				if observation.failed {
					peer.Reachability = overlay.ReachabilityUnavailable
				} else if observation.path != "" && a.relayAllowedLocked(peer.ID, true) {
					peer.Reachability = overlay.ReachabilityRelay
				}
				peer.Activity = a.peerActivityLocked(ip, time.Now())
				peer.BytesPerSecond = observation.bytesPerSecond
			}
			if pl := a.links[ip]; peer.DirectAllowed && pl != nil && pl.peerID == peer.ID {
				select {
				case <-pl.done():
				default:
					peer.Reachability = overlay.ReachabilityDirect
					peer.DirectMethod = pl.method()
				}
			}
		}
		for flow := range a.active {
			if !flow.revoked.Load() && flow.epoch == a.sessionEpoch && flow.peerID == peer.ID && flow.ip.String() == peer.IP {
				if flow.direct {
					peer.DirectFlows++
					if peer.DirectAllowed {
						peer.Reachability = overlay.ReachabilityDirect
					}
				} else {
					peer.RelayFlows++
					if peer.Reachability != overlay.ReachabilityDirect {
						peer.Reachability = overlay.ReachabilityRelay
					}
				}
			}
		}
	}
	if a.ip.IsValid() {
		state.IP = a.ip.String()
	}
	a.mu.Unlock()
	a.cfg.OnState(state)
}

func boundedReason(text string) string {
	runes := make([]rune, 0, len(text))
	for _, r := range text {
		if r < ' ' || r == 0x7f || len(runes) == maxReason {
			break
		}
		runes = append(runes, r)
	}
	if len(runes) == 0 {
		return "overlay hub rejected this account"
	}
	return string(runes)
}

func closeConn(c net.Conn) {
	// Repeated closes from cancellation, teardown and the normal path are expected.
	_ = c.Close()
}
