package wormhole

import (
	"bytes"
	"context"
	"errors"
	"io"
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

// Reads and Rejects made at the same time leave exactly one winner: the
// transfer is set up once or rejected once, never both, and every call
// reports the same outcome. A Read used to be able to find the transfer
// marked as started by a Reject that had not yet recorded the rejection,
// and went on to read from a connection that was never made.
func TestReadsAndRejectsTogetherHaveOneWinner(t *testing.T) {
	setupErr := errors.New("failed to establish connection")

	for i := 0; i < 2000; i++ {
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
			start      = make(chan struct{})
			readErrs   [2]error
			rejectErrs [2]error
			calls      []func()
		)
		for j := range readErrs {
			calls = append(calls, func() {
				<-start
				_, readErrs[j] = msg.Read(make([]byte, 16))
			})
		}
		for j := range rejectErrs {
			calls = append(calls, func() {
				<-start
				rejectErrs[j] = msg.Reject()
			})
		}
		go close(start)
		within(t, 10*time.Second, "Reads and Rejects together", calls...)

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
	<-rejecting

	for i := 0; i < 2; i++ {
		if n, err := msg.Read(make([]byte, 16)); n != 0 || !isRejected(err) {
			t.Fatalf("Read during Reject returned n=%d err=%v", n, err)
		}
	}
	if err := msg.Reject(); !isRejected(err) {
		t.Fatalf("second Reject returned %v", err)
	}

	close(finishReject)
	if err := <-rejectErr; err != rejectFailed {
		t.Fatalf("Reject returned %v, want what telling the sender returned", err)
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
	<-initializing

	if err := msg.Reject(); err == nil || err.Error() != rejectTooLateIs {
		t.Fatalf("Reject during the first Read returned %v", err)
	}

	go read()
	select {
	case err := <-readErr:
		t.Fatalf("a Read returned %v before the transfer was set up", err)
	case <-time.After(20 * time.Millisecond):
	}

	close(finishInitialize)
	for i := 0; i < 2; i++ {
		if err := <-readErr; err != setupErr {
			t.Fatalf("Read returned %v, want %v", err, setupErr)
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
// cancelled at some point. None of this is new.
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
	if _, err := peerConn.Write([]byte{0}); err != nil {
		t.Fatal(err)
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
	select {
	case err := <-secondErr:
		t.Fatalf("the second Read returned %v while the first was still reading", err)
	case <-time.After(50 * time.Millisecond):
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

	sendCtx, sendCancel := context.WithCancel(context.Background())
	defer sendCancel()
	code, _, err := sender.SendFile(sendCtx, "file.txt", &sizedReader{r: pr, size: 10 * 1024 * 1024})
	if err != nil {
		t.Fatal(err)
	}
	go pw.Write(first)

	ctx, cancel := context.WithCancel(context.Background())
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
	select {
	case err := <-readErr:
		t.Fatalf("a Read returned %v with nothing to read", err)
	case <-time.After(100 * time.Millisecond):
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
// byte is handed to exactly one of them.
func TestTextMessageReadFromSeveralGoroutines(t *testing.T) {
	text := strings.Repeat("0123456789", 5000)
	msg := &IncomingMessage{Type: TransferText, textReader: strings.NewReader(text)}

	if err := msg.Reject(); err == nil {
		t.Fatal("Reject of a text message returned nil")
	}

	var total int64
	var calls []func()
	for i := 0; i < 8; i++ {
		calls = append(calls, func() {
			buf := make([]byte, 7)
			for {
				n, err := msg.Read(buf)
				atomic.AddInt64(&total, int64(n))
				if strings.Trim(string(buf[:n]), "0123456789") != "" {
					t.Errorf("Read returned %q", buf[:n])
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
	within(t, 10*time.Second, "reading a text message", calls...)

	if got := atomic.LoadInt64(&total); got != int64(len(text)) {
		t.Fatalf("read %d bytes of a %d byte message", got, len(text))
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

			sendCtx, sendCancel := context.WithCancel(context.Background())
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

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			msg, err := receiver.Receive(ctx, code)
			if err != nil {
				t.Fatal(err)
			}

			var (
				start      = make(chan struct{})
				readNs     = make([]int, readers)
				readErrs   = make([]error, readers)
				rejectErrs = make([]error, rejecters)
				calls      []func()
			)
			for j := range readErrs {
				calls = append(calls, func() {
					<-start
					readNs[j], readErrs[j] = msg.Read(make([]byte, 16))
				})
			}
			for j := range rejectErrs {
				calls = append(calls, func() {
					<-start
					rejectErrs[j] = msg.Reject()
				})
			}
			if withCancel {
				calls = append(calls, func() {
					<-start
					cancel()
				})
			}
			go close(start)
			within(t, 20*time.Second, "Read, Reject and cancel together", calls...)

			if !withCancel {
				rejected := 0
				for _, err := range rejectErrs {
					if err == nil {
						rejected++
					} else if !isRejected(err) && err.Error() != rejectTooLateIs {
						t.Fatalf("iteration %d: Reject returned %v", i, err)
					}
				}
				if rejected > 1 {
					t.Fatalf("iteration %d: %d Rejects returned nil", i, rejected)
				}
				for j, err := range readErrs {
					if rejected == 1 && !isRejected(err) {
						t.Fatalf("iteration %d: Read of a rejected transfer returned %d, %v", i, readNs[j], err)
					}
					if rejected == 0 && (err != nil || readNs[j] != 16) {
						t.Fatalf("iteration %d: Read of an accepted transfer returned %d, %v", i, readNs[j], err)
					}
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
			case result := <-resultCh:
				if result.OK {
					t.Fatalf("iteration %d: the sender reported success", i)
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("iteration %d: the sender reported nothing", i)
			}
		}()
	}
}
