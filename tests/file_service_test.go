package tests

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/ParkSnoopy/overlay-relay/client/overlay"
	"github.com/ParkSnoopy/overlay-relay/client/overlayagent"
	"github.com/pion/transport/v5/vnet"
)

type transferSink struct {
	bytes.Buffer
	mu                 sync.Mutex
	committed, aborted bool
	done               chan struct{}
}

func (s *transferSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.committed = true
	close(s.done)
	return nil
}
func (s *transferSink) Abort() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aborted = true
	close(s.done)
	return nil
}

type notifyingReader struct {
	r    io.Reader
	read chan struct{}
	once sync.Once
}

func (r *notifyingReader) Read(p []byte) (int, error) {
	r.once.Do(func() { close(r.read) })
	return r.r.Read(p)
}

func TestFileServiceRelayFirewall(t *testing.T) {
	binary := os.Getenv("OVERLAY_HUB_BIN")
	if binary == "" {
		binary = buildHub(t)
	}
	hub := startHub(t, binary)
	alice, bob := newAccount(t, "file-firewall-a"), newAccount(t, "file-firewall-b")
	bid := interopPeerID(t, bob)
	as, bs := make(chan overlay.State, 64), make(chan overlay.State, 64)
	local := func(uint16) string { return "127.0.0.1:1" }
	called := make(chan struct{}, 1)
	a := newAgent(t, hub.address, alice, as, local)
	b := newAgent(t, hub.address, bob, bs, local, func(c *overlayagent.Config) {
		c.RelayFirewall = []overlay.FirewallRule{{Action: "deny", Protocol: "tcp", Start: 1, End: 65535}}
		c.ReceiveFile = func(context.Context, string, overlayagent.FileOffer) (overlayagent.FileSink, error) {
			called <- struct{}{}
			return nil, errors.New("unexpected callback")
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	go func() { _ = a.Run(ctx) }()
	go func() { _ = b.Run(ctx) }()
	<-a.Ready()
	<-b.Ready()
	waitFor(t, as, func(s overlay.State) bool { return len(s.Peers) == 1 && s.Peers[0].ReceiveFiles })
	if err := a.SendFile(ctx, bid, overlayagent.FileOffer{Name: "blocked", Size: 1}, bytes.NewReader([]byte("x"))); err == nil {
		t.Fatal("firewall allowed file transfer")
	}
	select {
	case <-called:
		t.Fatal("firewall reached receive callback")
	default:
	}
}

func TestFileServiceRealTransport(t *testing.T) {
	binary := os.Getenv("OVERLAY_HUB_BIN")
	if binary == "" {
		binary = buildHub(t)
	}
	for _, mode := range []string{"relay", "webrtc", "ice", "prefer"} {
		t.Run(mode, func(t *testing.T) {
			hub := startHub(t, binary)
			alice, bob := newAccount(t, "file-alice"), newAccount(t, "file-bob")
			aid, bid := interopPeerID(t, alice), interopPeerID(t, bob)
			as, bs := make(chan overlay.State, 128), make(chan overlay.State, 128)
			offers := make(chan overlayagent.FileOffer, 8)
			approval := make(chan bool, 8)
			sinks := make(chan *transferSink, 8)
			setup := func(c *overlayagent.Config) { c.Compression = true }
			var opts [2]*overlayagent.DirectOptions
			if mode != "relay" {
				nat := vnet.NATType{MappingBehavior: vnet.EndpointIndependent, FilteringBehavior: vnet.EndpointAddrPortDependent}
				opts = directNetwork(t, [2]vnet.NATType{nat, nat}, nil)
				if mode != "prefer" {
					for _, option := range opts {
						option.Methods = []string{mode}
					}
				}
			}
			local := func(uint16) string { return "127.0.0.1:1" }
			a := newAgent(t, hub.address, alice, as, local, setup, func(c *overlayagent.Config) {
				if mode != "relay" {
					c.Direct = opts[0]
					if mode == "prefer" {
						c.DirectPeers = []string{bid}
					} else {
						c.DirectOnly = []string{bid}
					}
				}
			})
			b := newAgent(t, hub.address, bob, bs, local, setup, func(c *overlayagent.Config) {
				if mode != "relay" {
					c.Direct = opts[1]
					if mode == "prefer" {
						c.DirectPeers = []string{aid}
					} else {
						c.DirectOnly = []string{aid}
					}
				}
				c.ReceiveFile = func(ctx context.Context, id string, offer overlayagent.FileOffer) (overlayagent.FileSink, error) {
					if id != aid {
						return nil, errors.New("wrong identity")
					}
					offers <- offer
					select {
					case ok := <-approval:
						if !ok {
							return nil, errors.New("rejected")
						}
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					sink := &transferSink{done: make(chan struct{})}
					sinks <- sink
					return sink, nil
				}
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { _ = a.Run(ctx) }()
			go func() { _ = b.Run(ctx) }()
			aip, bip := <-a.Ready(), <-b.Ready()
			_ = aip
			waitFor(t, as, func(s overlay.State) bool {
				return len(s.Peers) == 1 && s.Peers[0].ID == bid && s.Peers[0].ReceiveFiles
			})
			waitFor(t, bs, func(s overlay.State) bool { return len(s.Peers) == 1 && s.Peers[0].ID == aid })
			if _, err := a.Outbound(ctx, overlay.ProtoTCP, netip.AddrPortFrom(bip, 0)); err == nil {
				t.Fatal("portless file service exposed to ordinary flows")
			}
			payload := bytes.Repeat([]byte("file data"), 4096)
			read := &notifyingReader{r: bytes.NewReader(payload), read: make(chan struct{})}
			sendctx, stop := context.WithTimeout(ctx, 15*time.Second)
			defer stop()
			result := make(chan error, 1)
			go func() {
				result <- a.SendFile(sendctx, bid, overlayagent.FileOffer{Name: "hello.txt", Size: int64(len(payload))}, read)
			}()
			select {
			case <-offers:
			case <-sendctx.Done():
				t.Fatal("no offer", sendctx.Err())
			}
			select {
			case <-read.read:
				t.Fatal("payload read before approval")
			default:
			}
			approval <- true
			sink := <-sinks
			if err := <-result; err != nil {
				t.Fatal(err)
			}
			<-sink.done
			if !sink.committed || sink.aborted || !bytes.Equal(sink.Bytes(), payload) {
				t.Fatal("file not committed intact")
			}
			if mode != "relay" {
				state := waitFor(t, as, func(s overlay.State) bool { return len(s.Peers) == 1 && s.Peers[0].LastPath == overlay.PathDirect })
				if state.Peers[0].LastPath != overlay.PathDirect {
					t.Fatal("not direct")
				}
				if mode != "prefer" && state.Peers[0].DirectMethod != mode {
					t.Fatalf("unexpected direct method %q", state.Peers[0].DirectMethod)
				}
			}
			go func() {
				result <- a.SendFile(sendctx, bid, overlayagent.FileOffer{Name: "reject", Size: 1}, bytes.NewReader([]byte("x")))
			}()
			<-offers
			approval <- false
			if err := <-result; err == nil {
				t.Fatal("rejected transfer succeeded")
			}
			cctx, ccancel := context.WithCancel(sendctx)
			go func() {
				result <- a.SendFile(cctx, bid, overlayagent.FileOffer{Name: "cancel", Size: 1}, bytes.NewReader([]byte("x")))
			}()
			<-offers
			ccancel()
			if err := <-result; err == nil {
				t.Fatal("cancelled transfer succeeded")
			}
			go func() {
				result <- a.SendFile(sendctx, bid, overlayagent.FileOffer{Name: "short", Size: 5}, bytes.NewReader([]byte("hi")))
			}()
			<-offers
			approval <- true
			partial := <-sinks
			if err := <-result; err == nil {
				t.Fatal("short source succeeded")
			}
			select {
			case <-partial.done:
			case <-sendctx.Done():
				t.Fatal("partial sink not aborted")
			}
			if !partial.aborted || partial.committed {
				t.Fatal("partial sink committed")
			}
			if err := b.SendFile(sendctx, aid, overlayagent.FileOffer{Name: "unsupported", Size: 0}, bytes.NewReader(nil)); err == nil {
				t.Fatal("unadvertised receiver accepted")
			}
		})
	}
}
