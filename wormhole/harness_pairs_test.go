//go:build harness

package wormhole

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/internal/faultnet"
)

// hOps are the things a caller can do to an offer it has received.
var hOps = []string{"Read", "Reject", "AckOnEOF", "cancel"}

// hKnownPairs are the pairs that are known to break an invariant when made
// at the same time. They are skipped unless WORMHOLE_HARNESS_KNOWN is set.
var hKnownPairs = map[string]string{
	"AckOnEOF+AckOnEOF": "data race: AckOnEOF writes a field without a lock, so two calls at once race (its documentation asks only that it come before the first Read)",
}

// errPairSetup marks an iteration that did not get as far as an offer: on a
// machine that is busy with other things, the offer can take longer than
// its deadline. A few of those are let pass.
var errPairSetup = errors.New("no offer to work on")

type hPairCall struct {
	op   string
	data []byte
	err  error
}

// hPairOnce receives one real offer of a file, does a and b to it at the
// same time, reads whatever is left, and checks the outcome. It returns
// what is wrong with it, if anything.
func hPairOnce(mb *faultnet.Mailbox, relay *faultnet.Relay, a, b string, payload []byte) error {
	sctx, scancel := context.WithTimeout(context.Background(), hDeadline)
	rctx, rcancel := context.WithTimeout(context.Background(), hDeadline)
	defer scancel()
	defer rcancel()

	sender := hClient(&Client{RendezvousURL: mb.URL("s"), TransitRelayAddress: relay.Addr()}, hShort)
	receiver := hClient(&Client{RendezvousURL: mb.URL("r"), TransitRelayAddress: relay.Addr()}, hShort)

	code, resultCh, err := sender.SendFile(sctx, "pair.bin", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("%w: SendFile: %v", errPairSetup, err)
	}
	msg, err := receiver.Receive(rctx, code)
	if err != nil {
		return fmt.Errorf("%w: Receive: %v", errPairSetup, err)
	}

	calls := []*hPairCall{{op: a}, {op: b}}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, call := range calls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			switch call.op {
			case "Read":
				buf := make([]byte, 4096)
				n, err := msg.Read(buf)
				call.data, call.err = buf[:n], err
			case "Reject":
				call.err = msg.Reject()
			case "AckOnEOF":
				msg.AckOnEOF()
			case "cancel":
				rcancel()
			}
		}()
	}
	close(start)

	type rest struct {
		data []byte
		err  error
	}
	restCh := make(chan rest, 1)
	go func() {
		wg.Wait()
		var r rest
		buf := make([]byte, 4096)
		for {
			n, err := msg.Read(buf)
			r.data = append(r.data, buf[:n]...)
			if err != nil {
				r.err = err
				break
			}
		}
		restCh <- r
	}()

	var r rest
	select {
	case r = <-restCh:
	case <-time.After(hDeadline + hBound + hShort):
		return fmt.Errorf("the calls and the reads after them had not returned %v after the context ended:\n%s",
			hBound+hShort, hStacks(faultnet.LibraryGoroutines(nil), 4))
	}
	received := r.err == io.EOF
	if !received {
		rcancel()
	}

	var result SendResult
	select {
	case result = <-resultCh:
	case <-time.After(hLinger):
		scancel()
		select {
		case result = <-resultCh:
		case <-time.After(hBound):
			return errors.New("the sender had no result 1s after it was cancelled")
		}
	}

	cancelled := a == "cancel" || b == "cancel"
	rejected := false
	var chunks [][]byte
	for _, call := range calls {
		switch call.op {
		case "Reject":
			if call.err == nil {
				rejected = true
			} else if call.err.Error() != "cannot Reject after calls to Read" && !errors.Is(call.err, context.Canceled) && call.err.Error() != "the transfer was rejected" {
				return fmt.Errorf("Reject returned %v", call.err)
			}
		case "Read":
			if call.err != nil && len(call.data) > 0 {
				return fmt.Errorf("Read returned %d bytes and %v", len(call.data), call.err)
			}
			chunks = append(chunks, call.data)
		}
	}

	if received {
		// two Reads at once take their data in either order
		ok := false
		for _, order := range [][]int{{0, 1}, {1, 0}} {
			var all []byte
			for _, i := range order {
				if i < len(chunks) {
					all = append(all, chunks[i]...)
				}
			}
			ok = ok || bytes.Equal(append(all, r.data...), payload)
		}
		if !ok {
			return fmt.Errorf("the reads ended cleanly with other data than was sent (%d bytes of %d)", len(r.data), len(payload))
		}
	}
	switch {
	case result.OK && !received:
		return fmt.Errorf("the sender reported success; the receiver's reads ended with %v", r.err)
	case rejected && (received || result.OK):
		return fmt.Errorf("Reject returned nil, and the transfer went on (reads ended with %v, sender OK=%v)", r.err, result.OK)
	case rejected && !cancelled && r.err.Error() != "the transfer was rejected":
		return fmt.Errorf("Reject returned nil, and a Read afterwards returned %v", r.err)
	case !rejected && !cancelled && !(received && result.OK):
		return fmt.Errorf("nothing stopped the transfer, and it failed: reads ended with %v, sender %+v (calls: %v %v)", r.err, result, calls[0].err, calls[1].err)
	}
	return nil
}

// TestHarnessPairs does every pair of Read, Reject, AckOnEOF and the
// cancellation of the context to a real offer at the same time, many times
// over. It is for the race detector, and it checks that every call
// returns, that the two sides agree on how the transfer ended, and that
// nothing is left behind.
func TestHarnessPairs(t *testing.T) {
	hSetup(t, "relay")
	iterations := hEnvInt("WORMHOLE_HARNESS_PAIR_ITERATIONS", 12)
	if os.Getenv("WORMHOLE_HARNESS_FULL") != "" {
		iterations = hEnvInt("WORMHOLE_HARNESS_PAIR_ITERATIONS", 300)
	}
	payload := hFileData[:20000]

	for i, a := range hOps {
		for _, b := range hOps[i:] {
			name := a + "+" + b
			t.Run(name, func(t *testing.T) {
				if finding := hKnownPairs[name]; finding != "" && os.Getenv("WORMHOLE_HARNESS_KNOWN") == "" {
					t.Skipf("known failure: %s", finding)
				}
				before := faultnet.LibraryGoroutines(nil)
				mb := faultnet.NewMailbox()
				relay := faultnet.NewRelay()

				// several at a time, to vary how the two calls fall
				const workers = 4
				problems := make(chan error, iterations)
				var wg sync.WaitGroup
				for w := 0; w < workers; w++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						for n := w; n < iterations; n += workers {
							if err := hPairOnce(mb, relay, a, b, payload); err != nil {
								problems <- fmt.Errorf("iteration %d: %v", n, err)
							}
						}
					}()
				}
				wg.Wait()
				close(problems)
				count, setups := 0, 0
				for err := range problems {
					if errors.Is(err, errPairSetup) {
						if setups++; setups <= iterations/4 {
							t.Log(err)
							continue
						}
					}
					if count++; count <= 3 {
						t.Error(err)
					}
				}
				if count > 0 {
					t.Errorf("%d of %d iterations failed", count, iterations)
				}

				settled := time.Now().Add(hSettle)
				left := faultnet.LibraryGoroutines(before)
				for (len(left) > 0 || mb.Live() > 0 || relay.Live() > 0) && time.Now().Before(settled) {
					time.Sleep(10 * time.Millisecond)
					left = faultnet.LibraryGoroutines(before)
				}
				if len(left) > 0 {
					t.Errorf("%d goroutines were still running %v after every transfer had ended:\n%s", len(left), hSettle, hStacks(left, 3))
				}
				if mb.Live() > 0 || relay.Live() > 0 {
					t.Errorf("%d mailbox and %d relay connections were still open %v after every transfer had ended", mb.Live(), relay.Live(), hSettle)
				}
				mb.Close()
				relay.Close()
			})
		}
	}
}
