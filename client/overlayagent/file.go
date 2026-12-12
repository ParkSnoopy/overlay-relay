package overlayagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ParkSnoopy/overlay-relay/client/overlay"
)

// FileOffer describes a single file, without a local path.
type FileOffer struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// FileSink stages a file. Close commits verified data; Abort discards it.
type FileSink interface {
	io.WriteCloser
	Abort() error
}

// A port-scoped allow cannot grant a portless service; any applicable deny
// conservatively blocks file relay rather than bypassing an existing policy.
func fileFirewallBlocked(rules []overlay.FirewallRule, peerID string) bool {
	for _, rule := range rules {
		if rule.Action == "deny" && (rule.Peer == "" || rule.Peer == peerID) && (rule.Protocol == overlay.ProtoTCP || rule.Protocol == "both") {
			return true
		}
	}
	return false
}

func validFileOffer(offer FileOffer) bool {
	n := offer.Name
	if offer.Size < 0 || n == "" || len(n) > 255 || !utf8.ValidString(n) || n == "." || n == ".." || strings.HasSuffix(n, ".") || strings.HasSuffix(n, " ") || strings.ContainsAny(n, `<>:"/\|?*`) || strings.IndexFunc(n, unicode.IsControl) >= 0 {
		return false
	}
	stem := strings.ToUpper(strings.SplitN(n, ".", 2)[0])
	if stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" || stem == "CONIN$" || stem == "CONOUT$" {
		return false
	}
	if len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && stem[3] >= '1' && stem[3] <= '9' {
		return false
	}
	if strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT") {
		suffix := strings.TrimPrefix(strings.TrimPrefix(stem, "COM"), "LPT")
		if suffix == "¹" || suffix == "²" || suffix == "³" {
			return false
		}
	}
	return true
}

// SendFile offers and streams a file to the current authenticated peer.
// It returns success only after the receiver verifies and commits the file.
func (a *Agent) SendFile(ctx context.Context, peerID string, offer FileOffer, source io.Reader) error {
	if !overlay.ValidPeerID(peerID) || !validFileOffer(offer) || source == nil {
		return errors.New("invalid file offer")
	}
	a.mu.Lock()
	if !a.connected || !a.fileService {
		a.mu.Unlock()
		return errors.New("peer file service unavailable")
	}
	var ip netip.Addr
	for i := range a.peers {
		if a.peers[i].ID == peerID && a.peers[i].ReceiveFiles {
			ip, _ = netip.ParseAddr(a.peers[i].IP)
			break
		}
	}
	a.mu.Unlock()
	if !ip.IsValid() {
		return errors.New("peer file service unavailable")
	}
	conn, err := a.outbound(ctx, overlay.ProtoTCP, netip.AddrPortFrom(ip, 0), peerID)
	if err != nil {
		return err
	}
	defer closeConn(conn)
	stop := context.AfterFunc(ctx, func() { closeConn(conn) })
	defer stop()
	if err := overlay.WriteFrame(conn, offer); err != nil {
		return err
	}
	var response [1]byte
	if _, err = io.ReadFull(conn, response[:]); err != nil {
		return err
	}
	if response[0] != 1 {
		return errors.New("file offer rejected")
	}
	hash := sha256.New()
	if _, err = io.CopyN(io.MultiWriter(conn, hash), source, offer.Size); err != nil {
		return err
	}
	if _, err = conn.Write(hash.Sum(nil)); err != nil {
		return err
	}
	if _, err = io.ReadFull(conn, response[:]); err != nil || response[0] != 2 {
		return errors.New("file transfer not committed")
	}
	return nil
}

func (a *Agent) receiveFile(ctx context.Context, conn net.Conn, peerID string) error {
	defer closeConn(conn)
	stop := context.AfterFunc(ctx, func() { closeConn(conn) })
	defer stop()
	if enabled, _ := a.fileConsent(); !enabled || !overlay.ValidPeerID(peerID) {
		return errors.New("file service unavailable")
	}
	var metadata struct {
		Name *string `json:"name"`
		Size *int64  `json:"size"`
	}
	if err := overlay.ReadFrame(conn, &metadata); err != nil {
		return err
	}
	if metadata.Name == nil || metadata.Size == nil {
		return errors.New("invalid file offer")
	}
	offer := FileOffer{Name: *metadata.Name, Size: *metadata.Size}
	if !validFileOffer(offer) {
		return errors.New("invalid file offer")
	}

	// Watch the stream while approval is pending so peer cancellation also
	// cancels the callback. No compliant sender sends bytes before approval.
	approvalCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type firstByte struct {
		b   [1]byte
		err error
	}
	first := make(chan firstByte, 1)
	// Atomic transitions make the accepted phase visible before the ready ACK.
	// A read completed while approval was pending cancels the callback.
	var phase atomic.Uint32 // 0 pending, 1 approved, 2 premature data
	go func() {
		var r firstByte
		_, r.err = io.ReadFull(conn, r.b[:])
		if r.err != nil || phase.CompareAndSwap(0, 2) {
			cancel()
		}
		first <- r
	}()
	sink, err := a.cfg.ReceiveFile(approvalCtx, peerID, offer)
	if sink != nil {
		defer func() {
			if sink != nil {
				_ = sink.Abort()
			}
		}()
	}
	if err != nil || sink == nil || approvalCtx.Err() != nil {
		// Distinguish refusal from a broken connection without disclosing a reason.
		if approvalCtx.Err() == nil && conn.SetWriteDeadline(time.Now().Add(time.Second)) == nil {
			_, _ = conn.Write([]byte{0})
		}
		return errors.New("file offer rejected")
	}
	if !phase.CompareAndSwap(0, 1) {
		return errors.New("file data before approval")
	}
	if _, err = conn.Write([]byte{1}); err != nil {
		return err
	}
	firstResult := <-first
	if firstResult.err != nil {
		return firstResult.err
	}
	reader := io.MultiReader(bytes.NewReader(firstResult.b[:]), conn)
	hash := sha256.New()
	if _, err = io.CopyN(io.MultiWriter(sink, hash), reader, offer.Size); err != nil {
		return err
	}
	var digest [sha256.Size]byte
	if _, err = io.ReadFull(reader, digest[:]); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(digest[:], hash.Sum(nil)) != 1 {
		return errors.New("file checksum mismatch")
	}
	if approvalCtx.Err() != nil {
		return approvalCtx.Err()
	}
	if err := sink.Close(); err != nil {
		return err
	}
	sink = nil
	_, err = conn.Write([]byte{2})
	return err
}
