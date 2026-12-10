package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ParkSnoopy/overlay-relay/client/overlay"
)

func TestLegacyRosterOptionalCapabilitiesAtFrameBoundary(t *testing.T) {
	peers := make([]hubPeer, 145)
	for i := range peers {
		peers[i] = hubPeer{ID: fmt.Sprintf("%064x", i+1), IP: fmt.Sprintf("10.77.0.%d", i+1), Name: "peer01", ReceiveFiles: true}
	}
	current, err := encodeHubJSON(hubRoster{peers})
	if err != nil {
		t.Fatal(err)
	}
	old := slices.Clone(peers)
	for i := range old {
		old[i].ReceiveFiles = false
	}
	legacy, err := encodeHubJSON(hubRoster{old})
	if err != nil {
		t.Fatal(err)
	}
	if len(current) <= overlay.UsableFrame || len(legacy) > overlay.UsableFrame {
		t.Fatalf("test does not straddle frame limit: current=%d legacy=%d limit=%d", len(current), len(legacy), overlay.UsableFrame)
	}
	left, right := net.Pipe()
	defer func() { _ = left.Close() }()
	defer func() { _ = right.Close() }()
	_ = left.SetDeadline(time.Now().Add(5 * time.Second))
	_ = right.SetDeadline(time.Now().Add(5 * time.Second))
	written := make(chan bool, 1)
	go func() { written <- writeHubRoster(left, peers, false) }()
	var event overlay.Event
	if err := overlay.ReadFrame(right, &event); err != nil {
		t.Fatal(err)
	}
	if !<-written || event.Peers == nil || len(*event.Peers) != len(old) {
		t.Fatal("legacy full roster was lost")
	}
	for i, p := range *event.Peers {
		if p.ID != old[i].ID || p.IP != old[i].IP || p.Name != old[i].Name || p.ReceiveFiles {
			t.Fatalf("invalid legacy peer %d", i)
		}
	}
	t.Logf("legacy=%d extended=%d limit=%d", len(legacy), len(current), overlay.UsableFrame)
}

func TestFileAdmissionBindsReceivingRegistration(t *testing.T) {
	for _, phase := range []string{"claim", "pair"} {
		for _, change := range []string{"replace-disabled", "replace-capable", "disable"} {
			t.Run(phase+"/"+change, func(t *testing.T) {
				h := newHubRuntime(nil, overlay.CIDR, defaultHubTiming())
				source := &hubControl{id: strings.Repeat("a", 64), ip: netip.MustParseAddr("10.77.0.2"), ctx: context.Background(), events: make(chan any, 1)}
				target := &hubControl{id: strings.Repeat("b", 64), ip: netip.MustParseAddr("10.77.0.3"), ctx: context.Background(), events: make(chan any, 1), receiveFiles: true}
				h.controls[source.id] = source
				h.controls[target.id] = target
				h.byIP[source.ip] = source
				h.byIP[target.ip] = target
				hello := &overlay.Hello{Proto: overlay.ProtoTCP, FileService: true, PeerID: target.id}
				pending := h.admitOpen(source.id, "", hello, hubOpen{destination: target.ip})
				if pending == nil {
					t.Fatal("valid admission refused")
				}
				if phase == "pair" && !h.claimPending(pending.id, target.id, "", hubAccepted{}) {
					t.Fatal("valid claim refused")
				}
				if change == "disable" {
					target.receiveFiles = false
				} else {
					replacement := &hubControl{id: target.id, ip: target.ip, ctx: context.Background(), events: make(chan any, 1), receiveFiles: change == "replace-capable"}
					h.controls[target.id] = replacement
					h.byIP[target.ip] = replacement
				}
				if phase == "claim" {
					if h.claimPending(pending.id, target.id, "", hubAccepted{}) {
						t.Fatal("stale registration claimed")
					}
				} else if h.startFlow(pending) {
					t.Fatal("stale registration paired")
				}
			})
		}
	}
}
