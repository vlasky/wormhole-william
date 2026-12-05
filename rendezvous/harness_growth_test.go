package rendezvous

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/internal/faultnet"
)

// rvFloods are the messages a hostile server sends without being asked, a
// great many of each.
var rvFloods = []struct {
	name  string
	frame string
}{
	{"welcome", `{"type":"welcome","welcome":{"motd":"again"}}`},
	{"ack", `{"type":"ack","id":"ffff"}`},
	{"allocated", `{"type":"allocated","nameplate":"99"}`},
	{"claimed", `{"type":"claimed","mailbox":"other"}`},
	{"released", `{"type":"released"}`},
	{"closed", `{"type":"closed"}`},
	{"nameplates", `{"type":"nameplates","nameplates":[{"id":"1"}]}`},
	{"pong", `{"type":"pong","pong":1}`},
	{"unknown", `{"type":"faultnet-unknown","detail":[1,2,3]}`},
	{"message-other-side", `{"type":"message","side":"side-x","phase":"junk","body":"00"}`},
	{"message-own-side", `{"type":"message","side":"side-a","phase":"junk","body":"00"}`},
	{"error-unknown-command", `{"type":"error","error":"no","orig":{"type":"claim","id":"ffff"}}`},
	{"error-no-orig", `{"type":"error","error":"no"}`},
}

// rvKnownFloods are the floods under which the client is known to grow
// without bound. They are skipped unless WORMHOLE_HARNESS_KNOWN is set.
var rvKnownFloods = map[string]string{}

func init() {
	const kept = "a message from the server that answers no request is kept for ever, and every request that waits looks through all of them each time one more arrives: memory grows with the flood and the wait with its square"
	for _, name := range []string{"welcome", "ack", "allocated", "claimed", "released", "closed", "nameplates", "pong", "unknown"} {
		rvKnownFloods[name] = kept
	}
	const mailbox = "every mailbox message is kept for the life of the client, the client's own and the ones already handed on included: memory grows with the flood"
	rvKnownFloods["message-other-side"] = mailbox
	rvKnownFloods["message-own-side"] = mailbox
}

// The limits a flood must stay within.
const (
	// rvFloodHeap is how much more memory the client may hold after the
	// flood than before it, for each message of the flood, and a
	// megabyte besides.
	rvFloodHeap = 40
	// rvFloodCall is how long a request may take after the flood.
	rvFloodCall = 250 * time.Millisecond
	// rvFloodWait is how long a request may take that is made before the
	// flood and answered after it, for each thousand messages, and five
	// seconds besides. Under the race detector, reading a thousand
	// messages and dropping them takes about 150ms.
	rvFloodWait = 500 * time.Millisecond
)

func rvHeap() int64 {
	runtime.GC()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return int64(ms.HeapAlloc)
}

// TestHarnessUnsolicitedFlood has a server send a great many of each kind
// of message that nobody asked for, in front of the answer to a request:
// 20,000 by default, 100,000 with WORMHOLE_HARNESS_FULL. The
// memory the client holds and the time its calls take must stay bounded:
// what a server sends unasked is not to be kept.
func TestHarnessUnsolicitedFlood(t *testing.T) {
	rvSetup(t)
	count := 20000
	if testingFull() != "" {
		count = 100000
	}
	count = rvEnvInt("WORMHOLE_HARNESS_FLOOD", count)

	for _, flood := range rvFloods {
		t.Run(flood.name, func(t *testing.T) {
			if finding := rvKnownFloods[flood.name]; finding != "" && testingKnown() == "" {
				t.Skipf("known failure: %s", finding)
			}
			m := faultnet.NewMailbox()
			defer m.Close()
			limit := 5*time.Second + time.Duration(count/1000)*rvFloodWait
			ctx, cancel := context.WithTimeout(context.Background(), limit+10*time.Second)
			defer cancel()

			c := NewClient(m.URL("a"), "side-a", "harness-app")
			if _, err := c.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := c.CreateMailbox(ctx); err != nil {
				t.Fatal(err)
			}
			ch := c.MsgChan(ctx)
			drained := make(chan int, 1)
			go func() {
				n := 0
				for range ch {
					n++
				}
				drained <- n
			}()

			began := time.Now()
			if _, err := c.ListNameplates(ctx); err != nil {
				t.Fatal(err)
			}
			callBefore := time.Since(began)
			heapBefore := rvHeap()

			// the flood comes in front of the answer to this request
			frame := []byte(flood.frame)
			m.AddRule(&faultnet.Rule{Tag: "a", Step: "s2c:nameplates", Raw: func(write func([]byte) error) {
				for i := 0; i < count; i++ {
					if write(frame) != nil {
						return
					}
				}
			}})
			began = time.Now()
			_, floodErr := c.ListNameplates(ctx)
			waited := time.Since(began)

			heapAfter := rvHeap()
			began = time.Now()
			_, laterErr := c.ListNameplates(ctx)
			callAfter := time.Since(began)

			began = time.Now()
			closeErr := c.Close(context.Background(), Happy)
			closeTook := time.Since(began)
			cancel()
			delivered := <-drained
			runtime.KeepAlive(c)

			t.Logf("%d x %s: request across the flood %v (%v); heap %+d KiB; request before %v, after %v (%v); Close %v (%v); %d mailbox events delivered",
				count, flood.name, waited.Round(time.Millisecond), floodErr, (heapAfter-heapBefore)>>10,
				callBefore.Round(time.Microsecond), callAfter.Round(time.Microsecond), laterErr, closeTook.Round(time.Millisecond), closeErr, delivered)

			if grew := heapAfter - heapBefore; grew > 1<<20+int64(count)*rvFloodHeap {
				t.Errorf("the client held %d KiB more after %d unsolicited %s messages: %d bytes each", grew>>10, count, flood.name, grew/int64(count))
			}
			if laterErr == nil && callAfter > rvFloodCall {
				t.Errorf("a request took %v after the flood, %v before it", callAfter, callBefore)
			}
			if waited > limit {
				t.Errorf("the request the flood came in front of took %v, more than %v", waited, limit)
			}
			if closeTook > closeTimeout+rvBound {
				t.Errorf("Close took %v after the flood", closeTook)
			}
		})
	}
}
