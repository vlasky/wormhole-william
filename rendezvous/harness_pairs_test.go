//go:build harness

package rendezvous

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/internal/faultnet"
)

// rvOps are the calls of the Client's public API. Each is made with a
// client and the context its calls are made under.
var rvOps = []struct {
	name string
	call func(ctx context.Context, c *Client)
}{
	{"Connect", func(ctx context.Context, c *Client) { c.Connect(ctx) }},
	{"CreateMailbox", func(ctx context.Context, c *Client) { c.CreateMailbox(ctx) }},
	{"AttachMailbox", func(ctx context.Context, c *Client) { c.AttachMailbox(ctx, "7") }},
	{"ListNameplates", func(ctx context.Context, c *Client) { c.ListNameplates(ctx) }},
	{"AddMessage", func(ctx context.Context, c *Client) { c.AddMessage(ctx, "p", "00") }},
	{"MsgChan", func(ctx context.Context, c *Client) {
		for range c.MsgChan(ctx) {
		}
	}},
	{"Close", func(ctx context.Context, c *Client) { c.Close(ctx, Happy) }},
}

// rvKnownPairs are the pairs of calls that are known to break an invariant
// when made at the same time. They are skipped unless WORMHOLE_HARNESS_KNOWN
// is set.
var rvKnownPairs = map[string]string{}

// TestHarnessPairs makes every pair of the Client's calls at the same time,
// many times over. It is for the race detector, and it checks that every
// call returns, that Close then does, and that nothing is left behind.
//
// The client is connected first unless one of the pair is Connect, and has
// a mailbox open unless one of the pair is Connect or opens one. In the
// mailbox there is a message from another side, so that MsgChan has
// something to deliver.
func TestHarnessPairs(t *testing.T) {
	rvSetup(t)
	iterations := rvEnvInt("WORMHOLE_HARNESS_PAIR_ITERATIONS", 15)
	if testing.Short() {
		iterations = 5
	}
	if testingFull() != "" {
		iterations = rvEnvInt("WORMHOLE_HARNESS_PAIR_ITERATIONS", 300)
	}

	for i, a := range rvOps {
		for _, b := range rvOps[i:] {
			name := a.name + "+" + b.name
			t.Run(name, func(t *testing.T) {
				if finding := rvKnownPairs[name]; finding != "" && testingKnown() == "" {
					t.Skipf("known failure: %s", finding)
				}
				m := faultnet.NewMailbox()
				defer m.Close()
				before := faultnet.LibraryGoroutines(nil)

				fresh := a.name == "Connect" || b.name == "Connect"
				opens := func(op string) bool { return op == "CreateMailbox" || op == "AttachMailbox" }

				for n := 0; n < iterations; n++ {
					ctx, cancel := context.WithTimeout(context.Background(), rvDeadline)
					c := NewClient(m.URL("a"), "side-a", "harness-app")
					var other *Client
					if !fresh {
						if _, err := c.Connect(ctx); err != nil {
							t.Fatal(err)
						}
						if !opens(a.name) && !opens(b.name) {
							other = NewClient(m.URL("b"), "side-b", "harness-app")
							if _, err := other.Connect(ctx); err != nil {
								t.Fatal(err)
							}
							nameplate, err := other.CreateMailbox(ctx)
							if err != nil {
								t.Fatal(err)
							}
							if err := other.AddMessage(ctx, "q", "11"); err != nil {
								t.Fatal(err)
							}
							if err := c.AttachMailbox(ctx, nameplate); err != nil {
								t.Fatal(err)
							}
						}
					}

					start := make(chan struct{})
					done := make(chan struct{}, 2)
					for _, op := range []func(context.Context, *Client){a.call, b.call} {
						go func() {
							<-start
							op(ctx, c)
							done <- struct{}{}
						}()
					}
					close(start)

					// MsgChan ends when the context does or the client is
					// closed; give the pair a moment together first.
					timer := time.NewTimer(rvDeadline + rvBound + closeTimeout)
					returned := 0
					closeSoon := func() {
						time.Sleep(2 * time.Millisecond)
						c.Close(context.Background(), Happy)
						cancel()
					}
					together := time.AfterFunc(20*time.Millisecond, closeSoon)
					for returned < 2 {
						select {
						case <-done:
							returned++
							if returned == 1 && together.Stop() {
								go closeSoon()
							}
						case <-timer.C:
							t.Fatalf("iteration %d: %d of the two calls had not returned %v after the context ended:\n%s",
								n, 2-returned, rvBound+closeTimeout, rvStacks(faultnet.LibraryGoroutines(before), 4))
						}
					}
					timer.Stop()
					together.Stop()
					cancel()
					closeDone := make(chan struct{})
					go func() {
						c.Close(context.Background(), Happy)
						close(closeDone)
					}()
					select {
					case <-closeDone:
					case <-time.After(closeTimeout + rvBound):
						t.Fatalf("iteration %d: Close had not returned after %v", n, closeTimeout+rvBound)
					}
					if other != nil {
						other.Close(context.Background(), Happy)
					}
				}

				settled := time.Now().Add(rvSettle)
				left := faultnet.LibraryGoroutines(before)
				for (len(left) > 0 || m.Live() > 0) && time.Now().Before(settled) {
					time.Sleep(10 * time.Millisecond)
					left = faultnet.LibraryGoroutines(before)
				}
				if len(left) > 0 {
					t.Errorf("%d goroutines were still running %v after every client was closed:\n%s", len(left), rvSettle, rvStacks(left, 3))
				}
				if live := m.Live(); live > 0 {
					t.Errorf("%d connections were still open %v after every client was closed", live, rvSettle)
				}
			})
		}
	}
}

func testingFull() string  { return os.Getenv("WORMHOLE_HARNESS_FULL") }
func testingKnown() string { return os.Getenv("WORMHOLE_HARNESS_KNOWN") }
