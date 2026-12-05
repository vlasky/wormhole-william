package wormhole

import (
	"bytes"
	"context"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/rendezvous/rendezvousservertest"
)

// libraryGoroutines returns the stacks of the goroutines that are running
// this library's code, leaving out the test servers, the caller, and the
// goroutines named in ignore. The stacks are keyed by their first line,
// which names the goroutine.
func libraryGoroutines(ignore map[string]string) map[string]string {
	buf := make([]byte, 1<<22)
	buf = buf[:runtime.Stack(buf, true)]

	out := make(map[string]string)
	for _, stack := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(stack, "libraryGoroutines") {
			continue
		}
		lines := strings.Split(stack, "\n")
		for i, line := range lines {
			if !strings.HasPrefix(line, "github.com/psanford/wormhole-william/") {
				continue
			}
			// the line after a function is the file it is in
			if strings.Contains(line, "rendezvousservertest") || i+1 >= len(lines) || strings.Contains(lines[i+1], "_test.go") {
				continue
			}
			name, _, _ := strings.Cut(stack, " ")
			name2, _, _ := strings.Cut(strings.TrimPrefix(stack, name+" "), " ")
			id := name + " " + name2
			if _, ok := ignore[id]; !ok {
				out[id] = stack
			}
			break
		}
	}
	return out
}

// A finished transfer must leave nothing running, on either side. An app
// makes many transfers in the life of one process.
func TestTransfersLeaveNoGoroutines(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()
	relayServer := newTestRelayServer()
	defer relayServer.close()
	defer func() { testDisableLocalListener = false }()

	// Earlier tests abandon transfers part way, and those take a while
	// to wind down.
	before := libraryGoroutines(nil)

	payload := bytes.Repeat([]byte("0123456789abcdef"), 2000)

	stopDraining := make(chan struct{})
	defer close(stopDraining)

	// In direct mode the relay on offer pairs nobody, so a transfer that
	// completes did so directly.
	silent := newSilentListener(t)
	go func() {
		// nobody else takes its notifications, and it stops when they
		// are not taken
		for {
			select {
			case <-silent.accepted:
			case <-silent.closed:
			case <-stopDraining:
				return
			}
		}
	}()

	for _, mode := range []string{"direct", "relay"} {
		if mode == "direct" && len(nonLocalhostAddresses()) == 0 {
			// no address to offer the receiver a direct connection on
			continue
		}
		testDisableLocalListener = mode == "relay"
		relayAddr := relayServer.addr
		if mode == "direct" {
			relayAddr = silent.l.Addr().String()
		}
		for _, kind := range []string{"text", "file", "empty"} {
			for i := 0; i < lessUnderRace(5, 1); i++ {
				ctx, cancel := context.WithCancel(context.Background())
				sender := &Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}
				receiver := &Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}

				data := payload
				if kind == "empty" {
					data = nil
				}

				var (
					code     string
					resultCh chan SendResult
					err      error
				)
				if kind == "text" {
					code, resultCh, err = sender.SendText(ctx, string(data))
				} else {
					code, resultCh, err = sender.SendFile(ctx, "file", bytes.NewReader(data))
				}
				if err != nil {
					t.Fatal(err)
				}

				msg, err := receiver.Receive(ctx, code)
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(msg)
				if err != nil {
					t.Fatalf("%s/%s: %s", mode, kind, err)
				}
				if !bytes.Equal(got, data) {
					t.Fatalf("%s/%s: received data differs", mode, kind)
				}
				if result := <-resultCh; !result.OK {
					t.Fatalf("%s/%s: %s", mode, kind, result.Error)
				}
				cancel()
			}
		}
	}

	waitForNoNewGoroutines(t, before, 5*time.Second)
}
