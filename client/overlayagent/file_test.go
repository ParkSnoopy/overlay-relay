package overlayagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ParkSnoopy/overlay-relay/client/overlay"
)

type testFileSink struct {
	bytes.Buffer
	closed, aborted bool
	closeErr        error
}

func (s *testFileSink) Close() error { s.closed = true; return s.closeErr }
func (s *testFileSink) Abort() error { s.aborted = true; return nil }

func TestFileApprovalCancelsPrematurePeerData(t *testing.T) {
	for _, closePeer := range []bool{false, true} {
		t.Run(fmt.Sprintf("disconnect=%t", closePeer), func(t *testing.T) {
			entered, canceled := make(chan struct{}), make(chan struct{})
			a := &Agent{cfg: Config{ReceiveFile: func(ctx context.Context, _ string, _ FileOffer) (FileSink, error) {
				close(entered)
				<-ctx.Done()
				close(canceled)
				return nil, ctx.Err()
			}}}
			left, right := net.Pipe()
			defer func() { _ = left.Close() }()
			done := make(chan error, 1)
			go func() { done <- a.receiveFile(context.Background(), right, strings.Repeat("a", 64)) }()
			if err := overlay.WriteFrame(left, FileOffer{Name: "file", Size: 1}); err != nil {
				t.Fatal(err)
			}
			<-entered
			if _, err := left.Write([]byte{'x'}); err != nil {
				t.Fatal(err)
			}
			if closePeer {
				_ = left.Close()
			}
			select {
			case <-canceled:
			case <-time.After(time.Second):
				t.Fatal("approval context not cancelled")
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("premature data accepted")
				}
			case <-time.After(time.Second):
				t.Fatal("receive stuck")
			}
		})
	}
}

func TestFileApprovalImmediatePayload(t *testing.T) {
	for range 100 {
		sink := &testFileSink{}
		a := &Agent{cfg: Config{ReceiveFile: func(context.Context, string, FileOffer) (FileSink, error) { return sink, nil }}}
		left, right := net.Pipe()
		done := make(chan error, 1)
		go func() { done <- a.receiveFile(context.Background(), right, strings.Repeat("a", 64)) }()
		if err := overlay.WriteFrame(left, FileOffer{Name: "file", Size: 1}); err != nil {
			t.Fatal(err)
		}
		var ack [1]byte
		if _, err := io.ReadFull(left, ack[:]); err != nil || ack[0] != 1 {
			t.Fatal("approval", err)
		}
		hash := sha256.Sum256([]byte("x"))
		if _, err := left.Write(append([]byte("x"), hash[:]...)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(left, ack[:]); err != nil || ack[0] != 2 {
			t.Fatal("commit", err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		_ = left.Close()
		if !sink.closed || sink.aborted || sink.String() != "x" {
			t.Fatal("valid fast transfer failed")
		}
	}
}

func TestFileOfferNames(t *testing.T) {
	for _, name := range []string{"", ".", "..", "../x", `a\b`, "CON.txt", "lpt1", "bad.", "x\x00y", "x:y"} {
		if validFileOffer(FileOffer{Name: name}) {
			t.Errorf("accepted %q", name)
		}
	}
	for _, name := range []string{"x", "hello world.txt", "文書.txt"} {
		if !validFileOffer(FileOffer{Name: name}) {
			t.Errorf("rejected %q", name)
		}
	}
	if validFileOffer(FileOffer{Name: "x", Size: -1}) {
		t.Fatal("negative size accepted")
	}
}

func TestFileReceiveIntegrityAndCommit(t *testing.T) {
	for _, tc := range []struct {
		name, payload, digest string
		closeErr              error
		wantClose, wantAbort  bool
	}{
		{"corrupt", "hello", strings.Repeat("x", 32), nil, false, true},
		{"truncated", "hi", "", nil, false, true},
		{"close-fails", "hello", "correct", errors.New("disk"), true, true},
		{"verified", "hello", "correct", nil, true, false},
		{"empty", "", "correct", nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &testFileSink{closeErr: tc.closeErr}
			a := &Agent{cfg: Config{ReceiveFile: func(context.Context, string, FileOffer) (FileSink, error) { return sink, nil }}}
			left, right := net.Pipe()
			defer func() { _ = left.Close() }()
			done := make(chan error, 1)
			go func() { done <- a.receiveFile(context.Background(), right, strings.Repeat("a", 64)) }()
			size := int64(5)
			if tc.name == "empty" {
				size = 0
			}
			if err := overlay.WriteFrame(left, FileOffer{Name: "test", Size: size}); err != nil {
				t.Fatal(err)
			}
			var ack [1]byte
			if _, err := io.ReadFull(left, ack[:]); err != nil || ack[0] != 1 {
				t.Fatal(ack, err)
			}
			if _, err := io.WriteString(left, tc.payload); err != nil {
				t.Fatal(err)
			}
			switch {
			case tc.digest == "correct":
				h := sha256.Sum256([]byte(tc.payload))
				_, _ = left.Write(h[:])
			case tc.digest != "":
				_, _ = io.WriteString(left, tc.digest)
			default:
				_ = left.Close()
			}
			if tc.name == "verified" || tc.name == "empty" {
				if _, err := io.ReadFull(left, ack[:]); err != nil || ack[0] != 2 {
					t.Fatal(ack, err)
				}
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("receive stuck")
			}
			if sink.closed != tc.wantClose || sink.aborted != tc.wantAbort {
				t.Fatalf("close=%v abort=%v", sink.closed, sink.aborted)
			}
		})
	}
}
