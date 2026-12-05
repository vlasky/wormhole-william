package wormhole

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/rendezvous/rendezvousservertest"
)

const (
	rejectedText    = "the transfer was rejected"
	rejectTooLateIs = "cannot Reject after calls to Read"
)

// hookedOffer returns the IncomingMessage of a file offer that is not
// connected to anything. initialize and reject stand in for accepting and
// rejecting the offer.
func hookedOffer(ctx context.Context, initialize, reject func() error) *IncomingMessage {
	return &IncomingMessage{
		Type:               TransferFile,
		Name:               "file.txt",
		TransferBytes64:    1024,
		ctx:                ctx,
		initializeTransfer: initialize,
		rejectTransfer:     reject,
	}
}

func isRejected(err error) bool {
	return err != nil && err.Error() == rejectedText
}

// within fails the test if the calls do not all return in time.
func within(t *testing.T, d time.Duration, what string, calls ...func()) {
	t.Helper()
	var wg sync.WaitGroup
	for _, call := range calls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			call()
		}()
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s: still waiting after %v", what, d)
	}
}

// together runs the calls at the same time, as nearly as can be arranged:
// each is in its own goroutine and has reported that it is ready before any
// of them is let go. It fails the test if they do not all return in time.
func together(t *testing.T, d time.Duration, what string, calls ...func()) {
	t.Helper()
	var ready sync.WaitGroup
	start := make(chan struct{})
	held := make([]func(), len(calls))
	for i, call := range calls {
		ready.Add(1)
		held[i] = func() {
			ready.Done()
			<-start
			call()
		}
	}
	go func() {
		ready.Wait()
		close(start)
	}()
	within(t, d, what, held...)
}

// waitBlockedIn waits until n goroutines are blocked, on a channel or on
// the network, inside the function whose name ends with fn. It is how a test
// knows that a call made in another goroutine is waiting, and where, without
// waiting a while and hoping.
//
// It reads this from a dump of the goroutines, which depends on how the
// runtime words their states and means that these tests cannot run in
// parallel with others. The alternative is a hook in Read at each place
// where it waits, in the code that is shipped, for the tests alone.
func waitBlockedIn(t *testing.T, fn string, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	buf := make([]byte, 1<<20)
	for {
		// all of it: a dump that is cut short may leave out the
		// goroutines looked for
		size := runtime.Stack(buf, true)
		for size == len(buf) {
			buf = make([]byte, 2*len(buf))
			size = runtime.Stack(buf, true)
		}
		found := 0
		for _, stack := range strings.Split(string(buf[:size]), "\n\n") {
			state, _, _ := strings.Cut(stack, "\n")
			blocked := false
			for _, waiting := range []string{"[select", "[chan send", "[chan receive", "[IO wait"} {
				blocked = blocked || strings.Contains(state, waiting)
			}
			if blocked && strings.Contains(stack, fn+"(") {
				found++
			}
		}
		if found == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines are blocked in %s, want %d", found, fn, n)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

const (
	inBeginRead = "(*IncomingMessage).beginRead"
	inReadCrypt = "(*IncomingMessage).readCrypt"
)

// Reads and Rejects made at the same time leave exactly one winner: the
// transfer is set up once or rejected once, never both, and every call
// reports the same outcome. A Read used to be able to find the transfer
// marked as started by a Reject that had not yet recorded the rejection,
// and went on to read from a connection that was never made.
//
// Nothing can force the calls to interleave in that way, so run without the
// race detector this may pass on code that has the fault. With it, the
// unguarded fields are reported.
func TestReadsAndRejectsTogetherHaveOneWinner(t *testing.T) {
	setupErr := errors.New("failed to establish connection")

	for i := 0; i < lessUnderRace(500, 200); i++ {
		var initializes, rejects int32
		msg := hookedOffer(context.Background(),
			func() error {
				atomic.AddInt32(&initializes, 1)
				return setupErr
			},
			func() error {
				atomic.AddInt32(&rejects, 1)
				return nil
			},
		)

		var (
			readErrs   [2]error
			rejectErrs [2]error
			calls      []func()
		)
		for j := range readErrs {
			calls = append(calls, func() {
				_, readErrs[j] = msg.Read(make([]byte, 16))
			})
		}
		for j := range rejectErrs {
			calls = append(calls, func() {
				rejectErrs[j] = msg.Reject()
			})
		}
		together(t, 10*time.Second, "Reads and Rejects together", calls...)

		gotInit := atomic.LoadInt32(&initializes)
		gotReject := atomic.LoadInt32(&rejects)
		if gotInit+gotReject != 1 {
			t.Fatalf("iteration %d: transfer was set up %d times and rejected %d times", i, gotInit, gotReject)
		}

		if gotReject == 1 {
			// One Reject told the sender; the other was told so.
			if !(rejectErrs[0] == nil && isRejected(rejectErrs[1])) && !(rejectErrs[1] == nil && isRejected(rejectErrs[0])) {
				t.Fatalf("iteration %d: Rejects returned %v and %v", i, rejectErrs[0], rejectErrs[1])
			}
			for _, err := range readErrs {
				if !isRejected(err) {
					t.Fatalf("iteration %d: Read of a rejected transfer returned %v", i, err)
				}
			}
			continue
		}

		for _, err := range readErrs {
			if err != setupErr {
				t.Fatalf("iteration %d: Read returned %v, want %v", i, err, setupErr)
			}
		}
		for _, err := range rejectErrs {
			// too late, either while the transfer was being set up or
			// after that failed
			if err != setupErr && (err == nil || err.Error() != rejectTooLateIs) {
				t.Fatalf("iteration %d: Reject after a Read returned %v", i, err)
			}
		}
	}
}

// A Read made while Reject is still telling the sender is refused there and
// then: it neither waits for the Reject nor sets the transfer up.
//
// This is a guard. It passes on the code from before Read and Reject were
// made safe together, which recorded the rejection before telling the
// sender as well; it fails if the rejection is recorded only afterwards.
func TestReadWhileRejectIsUnderWay(t *testing.T) {
	rejecting := make(chan struct{})
	finishReject := make(chan struct{})
	rejectFailed := errors.New("could not tell the sender")

	msg := hookedOffer(context.Background(),
		func() error {
			t.Error("Read set up the transfer while it was being rejected")
			return errors.New("unexpected")
		},
		func() error {
			close(rejecting)
			<-finishReject
			return rejectFailed
		},
	)

	rejectErr := make(chan error, 1)
	go func() { rejectErr <- msg.Reject() }()
	select {
	case <-rejecting:
	case <-time.After(5 * time.Second):
		t.Fatal("Reject did not get as far as telling the sender")
	}
	defer close(finishReject)

	// The Reject is held up for as long as this takes: none of these may
	// wait for it.
	within(t, 5*time.Second, "Read and Reject during a Reject", func() {
		for i := 0; i < 2; i++ {
			if n, err := msg.Read(make([]byte, 16)); n != 0 || !isRejected(err) {
				t.Errorf("Read during Reject returned n=%d err=%v", n, err)
			}
		}
		if err := msg.Reject(); !isRejected(err) {
			t.Errorf("second Reject returned %v", err)
		}
	})

	finishReject <- struct{}{}
	select {
	case err := <-rejectErr:
		if err != rejectFailed {
			t.Fatalf("Reject returned %v, want what telling the sender returned", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Reject did not return")
	}
}

// A Reject made while the first Read is setting the transfer up is too
// late, and says so without waiting for the Read. A second Read waits for
// the first and gets what it got.
func TestRejectWhileReadIsSettingUp(t *testing.T) {
	setupErr := errors.New("failed to establish connection")
	initializing := make(chan struct{})
	finishInitialize := make(chan struct{})
	var initializes int32

	msg := hookedOffer(context.Background(),
		func() error {
			atomic.AddInt32(&initializes, 1)
			close(initializing)
			<-finishInitialize
			return setupErr
		},
		func() error {
			t.Error("the offer was rejected after a Read")
			return nil
		},
	)

	readErr := make(chan error, 2)
	read := func() {
		_, err := msg.Read(make([]byte, 16))
		readErr <- err
	}
	go read()
	select {
	case <-initializing:
	case <-time.After(5 * time.Second):
		t.Fatal("the first Read did not get as far as setting the transfer up")
	}
	defer func() {
		select {
		case <-finishInitialize:
		default:
			close(finishInitialize)
		}
	}()

	within(t, 5*time.Second, "Reject during the first Read", func() {
		if err := msg.Reject(); err == nil || err.Error() != rejectTooLateIs {
			t.Errorf("Reject during the first Read returned %v", err)
		}
	})

	// The second Read waits for its turn. Without turns it would find a
	// transfer that was started and had not failed, and read from a
	// connection that is not there yet.
	go read()
	waitBlockedIn(t, inBeginRead, 1)
	select {
	case err := <-readErr:
		t.Fatalf("a Read returned %v before the transfer was set up", err)
	default:
	}

	close(finishInitialize)
	for i := 0; i < 2; i++ {
		select {
		case err := <-readErr:
			if err != setupErr {
				t.Fatalf("Read returned %v, want %v", err, setupErr)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a Read did not return after the transfer was set up")
		}
	}
	if got := atomic.LoadInt32(&initializes); got != 1 {
		t.Fatalf("the transfer was set up %d times", got)
	}
	if err := msg.Reject(); err != setupErr {
		t.Fatalf("Reject after the failed Read returned %v, want %v", err, setupErr)
	}
}

// What Read and Reject return, one call after another, with the context
// cancelled at some point.
//
// This is a guard: none of it is new, and it passes on the code from before
// Read and Reject were made safe together. It is here so that what they
// return, and in which order of preference, stays as it was.
func TestReadRejectAndCancelInTurn(t *testing.T) {
	setupErr := errors.New("failed to establish connection")

	// J is Reject, R is Read, C cancels the context and A stands for the
	// offer having been given up because of that, which Receive arranges.
	for _, tc := range []struct {
		steps string
		want  []string
	}{
		{"J J R R", []string{"<nil>", rejectedText, rejectedText, rejectedText}},
		{"R R J", []string{setupErr.Error(), setupErr.Error(), setupErr.Error()}},
		{"C R J R", []string{"context canceled", "context canceled", "context canceled"}},
		{"C A J R J", []string{"<nil>", rejectedText, rejectedText}},
		{"C A R J", []string{"context canceled", "context canceled"}},
		{"J C R J", []string{"<nil>", rejectedText, rejectedText}},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		var initializes, rejects int
		msg := hookedOffer(ctx,
			func() error { initializes++; return setupErr },
			func() error { rejects++; return nil },
		)

		var got []string
		for _, step := range strings.Fields(tc.steps) {
			var err error
			switch step {
			case "J":
				err = msg.Reject()
			case "R":
				var n int
				n, err = msg.Read(make([]byte, 16))
				if n != 0 {
					t.Errorf("%s: Read returned %d bytes", tc.steps, n)
				}
			case "C":
				cancel()
				continue
			case "A":
				msg.claimed.Store(true)
				continue
			}
			if err == nil {
				got = append(got, "<nil>")
			} else {
				got = append(got, err.Error())
			}
		}
		cancel()

		if strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Errorf("%s: got %q, want %q", tc.steps, got, tc.want)
		}
		if initializes+rejects > 1 {
			t.Errorf("%s: the transfer was set up %d times and rejected %d times", tc.steps, initializes, rejects)
		}
		if strings.Contains(tc.steps, "A") && initializes+rejects != 0 {
			t.Errorf("%s: an offer that was given up was set up %d times and rejected %d times", tc.steps, initializes, rejects)
		}
	}
}

// stalledRead returns a transfer whose sender has stopped part of the way
// into a record, and the result of a Read that is waiting for the rest.
// Nothing but a Read watches the context of this transfer: Receive adds a
// watcher of its own, see TestCancelEndsEveryReadOfAStalledTransfer.
func stalledRead(t *testing.T, ctx context.Context) (*IncomingMessage, <-chan error) {
	t.Helper()
	msg, _, peerConn := pipeTransfer(1024)
	msg.ctx = ctx
	t.Cleanup(func() { peerConn.Close() })

	firstErr := make(chan error, 1)
	go func() {
		_, err := msg.Read(make([]byte, 16))
		firstErr <- err
	}()

	// A write to a pipe returns once it has been read: the Read is now
	// inside the record, waiting for more.
	peerConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := peerConn.Write([]byte{0}); err != nil {
		t.Fatalf("the first Read did not get as far as reading from the sender: %v", err)
	}
	return msg, firstErr
}

func wantCanceled(t *testing.T, what string, errCh <-chan error) {
	t.Helper()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("%s returned %v, want context.Canceled", what, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%s still blocked 5s after the context was cancelled", what)
	}
}

// A Read made after the context is cancelled returns at once, although
// another Read is waiting on a stalled sender, and releases that one.
//
// This is a guard. It passes on the code from before Reads took turns,
// where a second Read waited for nothing. It fails if the turn is something
// that cannot be given up, a mutex for one: the second Read then waits
// behind the stalled one for ever.
func TestReadAfterCancelDoesNotWaitForAStalledRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	msg, firstErr := stalledRead(t, ctx)

	cancel()

	secondErr := make(chan error, 1)
	go func() {
		_, err := msg.Read(make([]byte, 16))
		secondErr <- err
	}()
	wantCanceled(t, "the Read made after the cancellation", secondErr)
	wantCanceled(t, "the stalled Read", firstErr)

	if _, err := msg.Read(make([]byte, 16)); !errors.Is(err, context.Canceled) {
		t.Fatalf("a later Read returned %v, want context.Canceled", err)
	}
}

// A Read that is waiting for another Read to finish returns when the
// context is cancelled, and releases the one it was waiting for.
func TestReadWaitingForItsTurnReturnsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	msg, firstErr := stalledRead(t, ctx)

	secondErr := make(chan error, 1)
	go func() {
		_, err := msg.Read(make([]byte, 16))
		secondErr <- err
	}()
	// The first Read has the turn and is waiting on the sender; the second
	// is waiting for the turn.
	waitBlockedIn(t, inReadCrypt, 1)
	waitBlockedIn(t, inBeginRead, 1)
	select {
	case err := <-secondErr:
		t.Fatalf("the second Read returned %v while the first was still reading", err)
	default:
	}

	cancel()
	wantCanceled(t, "the Read that was waiting for its turn", secondErr)
	wantCanceled(t, "the stalled Read", firstErr)
}

// Cancelling the context ends every Read of a transfer whose sender has
// stalled, with no further call needed, and later Reads and Rejects report
// the cancellation.
func TestCancelEndsEveryReadOfAStalledTransfer(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()
	relayServer := newTestRelayServer()
	defer relayServer.close()

	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}
	receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}

	// The sender delivers the first part of the file and then stops.
	pr, pw := io.Pipe()
	defer pw.Close()
	first := bytes.Repeat([]byte("x"), 64*1024)

	sendCtx, sendCancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer sendCancel()
	code, _, err := sender.SendFile(sendCtx, "file.txt", &sizedReader{r: pr, size: 10 * 1024 * 1024})
	if err != nil {
		t.Fatal(err)
	}
	go pw.Write(first)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	msg, err := receiver.Receive(ctx, code)
	if err != nil {
		t.Fatal(err)
	}

	// Everything the sender has sent arrives.
	if _, err := io.ReadFull(msg, make([]byte, len(first))); err != nil {
		t.Fatal(err)
	}

	readErr := make(chan error, 3)
	for i := 0; i < 3; i++ {
		go func() {
			_, err := msg.Read(make([]byte, 16))
			readErr <- err
		}()
	}
	// One of them is waiting on the sender, the others for their turn.
	waitBlockedIn(t, inReadCrypt, 1)
	waitBlockedIn(t, inBeginRead, 2)
	select {
	case err := <-readErr:
		t.Fatalf("a Read returned %v with nothing to read", err)
	default:
	}

	cancel()
	for i := 0; i < 3; i++ {
		wantCanceled(t, "a Read of the stalled transfer", readErr)
	}

	if _, err := msg.Read(make([]byte, 16)); !errors.Is(err, context.Canceled) {
		t.Fatalf("a later Read returned %v, want context.Canceled", err)
	}
	if err := msg.Reject(); !errors.Is(err, context.Canceled) {
		t.Fatalf("a later Reject returned %v, want context.Canceled", err)
	}
}

// Reads of one text message from several goroutines share it out: every
// part of it is handed to exactly one of them, whole. Run with the race
// detector, this also shows the reader being used by one Read at a time.
func TestTextMessageReadFromSeveralGoroutines(t *testing.T) {
	// numbered pieces, each the size of the buffer the readers use
	const pieces, size = 5000, 7
	var text strings.Builder
	for i := 0; i < pieces; i++ {
		fmt.Fprintf(&text, "%0*d", size, i)
	}
	msg := &IncomingMessage{Type: TransferText, textReader: strings.NewReader(text.String())}

	if err := msg.Reject(); err == nil {
		t.Fatal("Reject of a text message returned nil")
	}

	const readers = 8
	got := make([][]string, readers)
	var calls []func()
	for i := 0; i < readers; i++ {
		calls = append(calls, func() {
			buf := make([]byte, size)
			for {
				n, err := msg.Read(buf)
				if n > 0 {
					got[i] = append(got[i], string(buf[:n]))
				}
				if err != nil {
					if err != io.EOF {
						t.Errorf("Read returned %v", err)
					}
					return
				}
			}
		})
	}
	together(t, 10*time.Second, "reading a text message", calls...)

	var all []string
	for _, part := range got {
		all = append(all, part...)
	}
	sort.Strings(all)
	if len(all) != pieces {
		t.Fatalf("the Reads returned %d pieces of a message of %d", len(all), pieces)
	}
	for i, piece := range all {
		if want := fmt.Sprintf("%0*d", size, i); piece != want {
			t.Fatalf("piece %d of what was read is %q, want %q: a part was lost, repeated or split", i, piece, want)
		}
	}
}

// Read, Reject and the cancellation of the context, made together on real
// file and directory offers, in any combination: nothing crashes or is left
// waiting, and Read and Reject agree on which of them got the transfer.
func TestReadRejectAndCancelTogetherOnRealOffers(t *testing.T) {
	testDisableLocalListener = true
	defer func() { testDisableLocalListener = false }()

	content := bytes.Repeat([]byte("x"), 50000)

	for i := 0; i < 24; i++ {
		if raceEnabled && (i < 16 && i%8 != 3 && i%8 != 4 || i >= 16 && i%2 == 1) {
			// With the race detector, which makes each transfer
			// several times as slow, a few of the combinations: two
			// without a cancellation and four with one. All 24 are
			// run without it.
			continue
		}
		kind := []string{"file", "directory"}[i%2]
		readers := 1 + (i/2)%2
		rejecters := 1 + (i/4)%2
		withCancel := (i/8)%3 == 2

		func() {
			rs := rendezvousservertest.NewServer()
			defer rs.Close()
			relayServer := newTestRelayServer()
			defer relayServer.close()

			sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}
			receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}

			sendCtx, sendCancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer sendCancel()

			var (
				code     string
				resultCh chan SendResult
				err      error
			)
			if kind == "file" {
				code, resultCh, err = sender.SendFile(sendCtx, "file.txt", bytes.NewReader(content))
			} else {
				code, resultCh, err = sender.SendDirectory(sendCtx, "dir", []DirectoryEntry{{
					Path: "dir/file.txt",
					Reader: func() (io.ReadCloser, error) {
						return io.NopCloser(bytes.NewReader(content)), nil
					},
				}})
			}
			if err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			msg, err := receiver.Receive(ctx, code)
			if err != nil {
				t.Fatal(err)
			}

			var (
				readNs     = make([]int, readers)
				readErrs   = make([]error, readers)
				rejectErrs = make([]error, rejecters)
				calls      []func()
			)
			for j := range readErrs {
				calls = append(calls, func() {
					readNs[j], readErrs[j] = msg.Read(make([]byte, 16))
				})
			}
			for j := range rejectErrs {
				calls = append(calls, func() {
					rejectErrs[j] = msg.Reject()
				})
			}
			if withCancel {
				calls = append(calls, cancel)
			}
			together(t, 20*time.Second, "Read, Reject and cancel together", calls...)

			// At most one Reject is told that it rejected the offer,
			// and then no Read was given any data, with or without a
			// cancellation among the calls.
			rejected := 0
			for _, err := range rejectErrs {
				switch {
				case err == nil:
					rejected++
				case isRejected(err), err.Error() == rejectTooLateIs:
				case withCancel && errors.Is(err, context.Canceled):
				default:
					t.Fatalf("iteration %d: Reject returned %v", i, err)
				}
			}
			if rejected > 1 {
				t.Fatalf("iteration %d: %d Rejects returned nil", i, rejected)
			}
			for j, err := range readErrs {
				switch {
				case err == nil && readNs[j] == 16 && rejected == 0:
				case isRejected(err) && readNs[j] == 0 && rejected == 1:
				case withCancel && errors.Is(err, context.Canceled) && readNs[j] == 0:
				default:
					t.Fatalf("iteration %d: with %d Rejects told that they rejected the offer, a Read returned %d, %v", i, rejected, readNs[j], err)
				}
			}

			// Whatever happened, the calls after it return, and the
			// sender is not left waiting.
			cancel()
			within(t, 20*time.Second, "Read and Reject after the cancellation",
				func() {
					if n, err := msg.Read(make([]byte, 16)); err == nil || n != 0 {
						t.Errorf("iteration %d: Read after the cancellation returned %d, %v", i, n, err)
					}
				},
				func() { msg.Reject() },
			)
			select {
			case result, ok := <-resultCh:
				if !ok {
					t.Fatalf("iteration %d: the sender's result channel was closed without a result", i)
				}
				if result.OK || result.Error == nil {
					t.Fatalf("iteration %d: the sender reported %+v, want a failure", i, result)
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("iteration %d: the sender reported nothing", i)
			}
		}()
	}
}

// callbackContext is a context whose Err calls back into the code that
// asked, once. A context is an interface, and its methods are the caller's.
type callbackContext struct {
	context.Context
	once  sync.Once
	onErr func()
}

func (c *callbackContext) Err() error {
	c.once.Do(c.onErr)
	return c.Context.Err()
}

// The context given to Receive is the caller's, and its Err may do anything,
// call Reject for one. Read used to call it while holding the lock that
// Reject takes, and neither then returned.
func TestContextThatCallsRejectDoesNotDeadlockRead(t *testing.T) {
	var rejects int32
	var rejectErr error
	ctx := &callbackContext{Context: context.Background()}
	msg := hookedOffer(ctx,
		func() error {
			t.Error("Read set up a transfer that had been rejected")
			return errors.New("unexpected")
		},
		func() error {
			atomic.AddInt32(&rejects, 1)
			return nil
		},
	)
	ctx.onErr = func() { rejectErr = msg.Reject() }

	within(t, 5*time.Second, "a Read whose context calls Reject", func() {
		if n, err := msg.Read(make([]byte, 16)); n != 0 || !isRejected(err) {
			t.Errorf("Read returned %d, %v, want the rejection", n, err)
		}
	})
	if rejectErr != nil || atomic.LoadInt32(&rejects) != 1 {
		t.Fatalf("the Reject made from the context returned %v and told the sender %d times", rejectErr, rejects)
	}
}

// gatedHash is a hash one of whose Writes waits to be let through: the
// first, or the one after skip others. Read hashes what it is about to
// return, so this holds a Read where it has its data and has not yet looked
// at whether the transfer is over.
type gatedHash struct {
	hash.Hash
	skip    int32
	entered chan struct{}
	release chan struct{}
}

func (g *gatedHash) Write(p []byte) (int, error) {
	if atomic.AddInt32(&g.skip, -1) == -1 {
		close(g.entered)
		<-g.release
	}
	return g.Hash.Write(p)
}

// The error that ended a transfer is set once. A Read that had the last of
// the data in hand while another Read found the context cancelled used to
// replace the cancellation, which that Read had returned, with io.EOF.
func TestFirstErrorThatEndsATransferStands(t *testing.T) {
	const size = 8
	msg, peer, peerConn := pipeTransfer(size)
	defer peerConn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	msg.ctx = ctx
	gate := &gatedHash{Hash: sha256.New(), entered: make(chan struct{}), release: make(chan struct{})}
	msg.sha256 = gate

	go peer.writeRecord(bytes.Repeat([]byte("x"), size))

	type readResult struct {
		n   int
		err error
	}
	last := make(chan readResult, 1)
	go func() {
		n, err := msg.Read(make([]byte, size))
		last <- readResult{n, err}
	}()
	// That Read has all the data and has not yet recorded the end.
	select {
	case <-gate.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the Read did not get the data")
	}

	cancel()
	within(t, 5*time.Second, "a Read after the cancellation", func() {
		if n, err := msg.Read(make([]byte, size)); n != 0 || !errors.Is(err, context.Canceled) {
			t.Errorf("the Read after the cancellation returned %d, %v, want context.Canceled", n, err)
		}
	})

	close(gate.release)
	select {
	case got := <-last:
		if got.n != size || got.err != nil {
			t.Fatalf("the Read that had the data returned %d, %v, want the %d bytes", got.n, got.err, size)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the Read that had the data did not return")
	}

	// What a Read has returned as the end of the transfer stays that.
	for i := 0; i < 2; i++ {
		if n, err := msg.Read(make([]byte, size)); n != 0 || !errors.Is(err, context.Canceled) {
			t.Fatalf("a later Read returned %d, %v, want context.Canceled", n, err)
		}
	}
	if err := msg.Reject(); !errors.Is(err, context.Canceled) {
		t.Fatalf("a later Reject returned %v, want context.Canceled", err)
	}
}

// A Read that has the last of the data in hand when the transfer is ended by
// a cancellation does not go on to tell the sender that all is well: the
// sender must not hear "ok" for a transfer that the receiver reports as
// cancelled. Between a cancellation being put on record and the connection
// being closed there is a moment in which the acknowledgement would still go
// out, and it used to.
func TestCancelledTransferIsNotAcknowledged(t *testing.T) {
	for _, ackOnEOF := range []bool{false, true} {
		const size = 8
		msg, peer, peerConn := pipeTransfer(size)
		if ackOnEOF {
			msg.AckOnEOF()
		}
		gate := &gatedHash{Hash: sha256.New(), entered: make(chan struct{}), release: make(chan struct{})}
		if ackOnEOF {
			// The Read that is held is the one after the data, which
			// reports the end and acknowledges.
			gate.skip = 1
		}
		msg.sha256 = gate

		go peer.writeRecord(bytes.Repeat([]byte("x"), size))

		// what the sender hears next: the acknowledgement, or the end
		// of the connection
		heard := make(chan error, 1)
		go func() {
			<-gate.entered
			_, err := peer.readRecord()
			heard <- err
		}()

		type readResult struct {
			n   int
			err error
		}
		last := make(chan readResult, 1)
		go func() {
			buf := make([]byte, size)
			n, err := msg.Read(buf)
			if ackOnEOF && err == nil {
				// the Read that would report the end, and acknowledge
				_, err = msg.Read(buf)
			}
			last <- readResult{n, err}
		}()
		select {
		case <-gate.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("the Read did not get the data")
		}

		// The cancellation is on record, and the connection is still
		// open: where a Read that found the context cancelled is between
		// its two steps.
		if err := msg.setReadErr(context.Canceled); err != context.Canceled {
			t.Fatalf("the transfer had already ended with %v", err)
		}
		close(gate.release)

		select {
		case got := <-last:
			if ackOnEOF && got.err != context.Canceled {
				t.Fatalf("AckOnEOF %v: the Read that reports the end returned %v, want context.Canceled", ackOnEOF, got.err)
			}
			if !ackOnEOF && (got.n != size || got.err != nil) {
				t.Fatalf("AckOnEOF %v: the Read that had the data returned %d, %v", ackOnEOF, got.n, got.err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("AckOnEOF %v: the Read is still trying to acknowledge a cancelled transfer", ackOnEOF)
		}
		select {
		case err := <-heard:
			if err == nil {
				t.Fatalf("AckOnEOF %v: the sender was sent an acknowledgement of a cancelled transfer", ackOnEOF)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("AckOnEOF %v: the connection was left open", ackOnEOF)
		}
		peerConn.Close()
	}
}
