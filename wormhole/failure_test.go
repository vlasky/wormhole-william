package wormhole

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/internal/crypto"
	"github.com/psanford/wormhole-william/rendezvous"
	"github.com/psanford/wormhole-william/rendezvous/rendezvousservertest"
	"nhooyr.io/websocket"
)

// wantSendFailure waits for the sender's result and returns its error.
func wantSendFailure(t *testing.T, resultCh <-chan SendResult, within time.Duration) error {
	t.Helper()
	select {
	case result, ok := <-resultCh:
		if !ok {
			t.Fatal("sender's result channel was closed without a result")
		}
		if result.OK {
			t.Fatal("sender reported success")
		}
		if result.Error == nil {
			t.Fatal("sender reported a failure without an error")
		}
		return result.Error
	case <-time.After(within):
		t.Fatalf("sender reported nothing within %s", within)
	}
	return nil
}

// silentRelayTransfer starts a transfer in which both sides can only use a
// relay that accepts connections and never pairs them. It returns once the
// receiver is trying to connect, with the sender waiting for it.
func silentRelayTransfer(t *testing.T, ctx context.Context) (<-chan SendResult, <-chan error) {
	t.Helper()
	testDisableLocalListener = true
	t.Cleanup(func() { testDisableLocalListener = false })

	rs := rendezvousservertest.NewServer()
	t.Cleanup(rs.Close)

	silent := newSilentListener(t)
	relayAddr := silent.l.Addr().String()

	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}
	receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}

	sendCtx, sendCancel := context.WithCancel(context.Background())
	t.Cleanup(sendCancel)
	code, resultCh, err := sender.SendFile(sendCtx, "file.txt", bytes.NewReader([]byte("data")))
	if err != nil {
		t.Fatal(err)
	}

	msg, err := receiver.Receive(ctx, code)
	if err != nil {
		t.Fatal(err)
	}

	readErr := make(chan error, 1)
	go func() {
		_, err := msg.Read(make([]byte, 16))
		readErr <- err
	}()

	// One connection from the sender, one from the receiver.
	silent.waitAccepted(t)
	silent.waitAccepted(t)

	return resultCh, readErr
}

// A receiver that accepted the offer and is then cancelled has to tell the
// sender, which is waiting for a connection that will not come.
func TestSenderIsToldWhenReceiverIsCancelledWhileConnecting(t *testing.T) {
	setTransitTimeouts(t, farOff, farOff)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resultCh, readErr := silentRelayTransfer(t, ctx)

	cancel()

	if err := <-readErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("Read returned %v, want context.Canceled", err)
	}

	err := wantSendFailure(t, resultCh, safetyLimit)
	var fromPeer *peerError
	if !errors.As(err, &fromPeer) || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("sender reported %q, want the receiver's cancellation", err)
	}
}

// A receiver that accepted the offer and cannot reach the sender has to
// tell it so.
func TestSenderIsToldWhenReceiverCannotConnect(t *testing.T) {
	setTransitTimeouts(t, 50*time.Millisecond, 300*time.Millisecond)

	resultCh, readErr := silentRelayTransfer(t, context.Background())

	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("Read succeeded without a connection")
		}
	case <-time.After(safetyLimit):
		t.Fatal("Read still trying")
	}

	err := wantSendFailure(t, resultCh, safetyLimit)
	var fromPeer *peerError
	if !errors.As(err, &fromPeer) || !strings.Contains(err.Error(), "receiver could not complete") {
		t.Fatalf("sender reported %q, want the receiver's failure to connect", err)
	}
}

// With no listener of its own, a sender whose relay connection ends has no
// way left for the receiver to reach it, and must say so.
func TestAcceptReportsLostRelayWhenItIsTheOnlyWayIn(t *testing.T) {
	setTransitTimeouts(t, farOff, farOff)
	testDisableLocalListener = true
	defer func() { testDisableLocalListener = false }()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
		conn.Close()
	}()

	transport := newFileTransport(make([]byte, 32), "test-app", l.Addr().String())
	defer transport.close()
	if err := transport.listen(); err != nil {
		t.Fatal(err)
	}
	if err := transport.listenRelay(context.Background()); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := transport.acceptConnection(context.Background())
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "transit relay") {
			t.Fatalf("acceptConnection returned %v, want a transit relay error", err)
		}
	case <-time.After(safetyLimit):
		t.Fatal("acceptConnection still waiting after the relay hung up")
	}
}

// offerTransfer starts a file transfer whose offer states the given size,
// whatever the amount of data, and returns the receiver's view of it.
func offerTransfer(t *testing.T, data []byte, statedSize int64) (*IncomingMessage, error, <-chan SendResult) {
	t.Helper()
	rs := rendezvousservertest.NewServer()
	t.Cleanup(rs.Close)
	relayServer := newTestRelayServer()
	t.Cleanup(relayServer.close)

	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}
	receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	code, resultCh, err := sender.SendFile(ctx, "file.txt", &sizedReader{r: bytes.NewReader(data), size: statedSize})
	if err != nil {
		t.Fatal(err)
	}

	msg, err := receiver.Receive(ctx, code)
	return msg, err, resultCh
}

// An offer with a negative size is refused, and the sender is told.
func TestNegativeOfferSizeIsRejected(t *testing.T) {
	_, err, resultCh := offerTransfer(t, []byte("data"), -1)
	if err == nil || !strings.Contains(err.Error(), "negative size") {
		t.Fatalf("Receive returned %v, want a negative size error", err)
	}

	sendErr := wantSendFailure(t, resultCh, safetyLimit)
	if !strings.Contains(sendErr.Error(), "negative size") {
		t.Fatalf("sender reported %q, want the receiver's refusal", sendErr)
	}
}

// A sender whose data turns out longer or shorter than its offer says so,
// and neither side is left waiting for the other.
func TestSenderReportsDataThatDoesNotMatchTheOffer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stated int64
		want   string
	}{
		{"longer", 10, "longer than"},
		{"shorter", 200 * 1024, "ended after"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := bytes.Repeat([]byte("x"), 100*1024)
			msg, err, resultCh := offerTransfer(t, data, tc.stated)
			if err != nil {
				t.Fatal(err)
			}

			readErr := make(chan error, 1)
			go func() {
				_, err := io.ReadAll(msg)
				readErr <- err
			}()

			sendErr := wantSendFailure(t, resultCh, safetyLimit)
			if !strings.Contains(sendErr.Error(), tc.want) {
				t.Fatalf("sender reported %q, want it to say the data is %s", sendErr, tc.name)
			}

			select {
			case err := <-readErr:
				if err == nil {
					t.Fatal("receiver reported success")
				}
			case <-time.After(safetyLimit):
				t.Fatal("receiver still waiting after the sender gave up")
			}
		})
	}
}

// pipeTransfer returns an IncomingMessage for a file of the given size that
// reads from one end of a pipe, and the sender's side of the other end.
func pipeTransfer(size int64) (*IncomingMessage, *transportCryptor, net.Conn) {
	key := make([]byte, 32)
	ours, theirs := net.Pipe()

	msg := &IncomingMessage{
		Type:                TransferFile,
		TransferBytes64:     size,
		transferInitialized: true,
		cryptor:             newTransportCryptor(ours, key, "transit_record_sender_key", "transit_record_receiver_key"),
		sha256:              sha256.New(),
		ctx:                 context.Background(),
	}
	peer := newTransportCryptor(theirs, key, "transit_record_receiver_key", "transit_record_sender_key")
	return msg, peer, theirs
}

// The caller is given no more than the offer stated, and a sender that
// sends more does not have its transfer acknowledged.
func TestDataBeyondTheOfferedSizeIsAnError(t *testing.T) {
	msg, peer, peerConn := pipeTransfer(10)
	defer peerConn.Close()

	acked := make(chan struct{})
	go func() {
		peer.writeRecord(bytes.Repeat([]byte("x"), 4096))
		if _, err := peer.readRecord(); err == nil {
			close(acked)
		}
	}()

	got, err := io.ReadAll(msg)
	if err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("reading returned %d bytes and error %v, want an error about the size", len(got), err)
	}
	if len(got) > 10 {
		t.Fatalf("caller was given %d bytes of a 10 byte offer", len(got))
	}
	select {
	case <-acked:
		t.Fatal("the transfer was acknowledged")
	case <-time.After(200 * time.Millisecond):
	}
}

// If the final acknowledgement cannot be sent the sender reports a failure,
// but the receiver has all the data and must be given a clean end, as it
// always was: callers discard what they received on an error.
func TestFailedFinalAckStillEndsCleanly(t *testing.T) {
	for _, ackOnEOF := range []bool{false, true} {
		data := []byte("0123456789")
		msg, peer, peerConn := pipeTransfer(int64(len(data)))
		if ackOnEOF {
			msg.AckOnEOF()
		}

		gone := make(chan struct{})
		go func() {
			peer.writeRecord(data)
			peerConn.Close()
			close(gone)
		}()

		// Part of the data first, so that the sender is known to have
		// gone before the acknowledgement is attempted.
		if _, err := io.ReadFull(msg, make([]byte, 4)); err != nil {
			t.Fatal(err)
		}
		<-gone

		rest, err := io.ReadAll(msg)
		if err != nil || !bytes.Equal(rest, data[4:]) {
			t.Errorf("ackOnEOF=%v: reading returned %q and error %v, want the rest of the data and no error", ackOnEOF, rest, err)
		}
	}
}

// With AckOnEOF, the Read that sends the acknowledgement is the one that
// reports the end of the data, and a Read into an empty buffer is neither.
func TestAckOnEOFReadReportsEOFItself(t *testing.T) {
	data := []byte("0123456789")
	msg, peer, peerConn := pipeTransfer(int64(len(data)))
	defer peerConn.Close()
	msg.AckOnEOF()

	acked := make(chan struct{})
	go func() {
		peer.writeRecord(data)
		if _, err := peer.readRecord(); err == nil {
			close(acked)
		}
	}()

	if _, err := io.ReadFull(msg, make([]byte, len(data))); err != nil {
		t.Fatal(err)
	}
	if n, err := msg.Read(nil); n != 0 || err != nil {
		t.Fatalf("Read(nil) returned %d, %v", n, err)
	}
	select {
	case <-acked:
		t.Fatal("acknowledged before the Read that reports the end")
	case <-time.After(200 * time.Millisecond):
	}

	if n, err := msg.Read(make([]byte, 8)); n != 0 || err != io.EOF {
		t.Fatalf("Read at the end returned %d, %v, want 0, EOF", n, err)
	}
	select {
	case <-acked:
	case <-time.After(safetyLimit):
		t.Fatal("no acknowledgement after the Read that reported the end")
	}
}

// A sender with only a relay, whose relay pairs it with something that
// then fails the handshake, has no way left to be reached.
func TestAcceptReportsFailedHandshakeOnItsOnlyRelayConnection(t *testing.T) {
	setTransitTimeouts(t, farOff, farOff)
	testDisableLocalListener = true
	defer func() { testDisableLocalListener = false }()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		conn.Write([]byte("ok\n"))
		time.Sleep(100 * time.Millisecond)
		conn.Close()
	}()

	transport := newFileTransport(make([]byte, 32), "test-app", l.Addr().String())
	defer transport.close()
	if err := transport.listenRelay(context.Background()); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := transport.acceptConnection(context.Background())
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "transit relay") {
			t.Fatalf("acceptConnection returned %v, want a transit relay error", err)
		}
	case <-time.After(safetyLimit):
		t.Fatal("acceptConnection still waiting after the handshake failed")
	}
}

// waitForNoNewGoroutines fails the test if goroutines of this library that
// were not in before are still running after the given time.
func waitForNoNewGoroutines(t *testing.T, before map[string]string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		left := libraryGoroutines(before)
		if len(left) == 0 {
			return
		}
		if time.Now().After(deadline) {
			for _, stack := range left {
				t.Fatalf("%d goroutines still running after %s, one of them:\n%s", len(left), within, stack)
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A receiver that is cancelled after Receive has returned an offer, and
// that never reads or rejects it, must not keep its rendezvous connection.
func TestAbandonedOfferReleasesTheRendezvousConnection(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()
	relayServer := newTestRelayServer()
	defer relayServer.close()

	for _, readAfterCancel := range []bool{false, true} {
		sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}
		receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}

		before := libraryGoroutines(nil)
		sendCtx, sendCancel := context.WithCancel(context.Background())
		code, resultCh, err := sender.SendFile(sendCtx, "file.txt", bytes.NewReader([]byte("data")))
		if err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		msg, err := receiver.Receive(ctx, code)
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		if readAfterCancel {
			if _, err := msg.Read(make([]byte, 8)); !errors.Is(err, context.Canceled) {
				t.Fatalf("Read after the cancel returned %v, want context.Canceled", err)
			}
		}

		sendCancel()
		<-resultCh

		// Well inside the time a cancelled connection is kept when
		// nobody closes it.
		waitForNoNewGoroutines(t, before, 3*time.Second)
	}
}

// A send that fails while it is being set up must not leave its rendezvous
// connection behind: the caller has nothing to close it with.
func TestFailedSendSetupReleasesTheRendezvousConnection(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()

	// A nameplate that two sides hold already: the server refuses a third.
	holders := make([]*rendezvous.Client, 2)
	var nameplate string
	for i := range holders {
		holders[i] = rendezvous.NewClient(rs.WebSocketURL(), crypto.RandSideID(), WormholeCLIAppID)
		if _, err := holders[i].Connect(context.Background()); err != nil {
			t.Fatal(err)
		}
		var err error
		if i == 0 {
			nameplate, err = holders[i].CreateMailbox(context.Background())
		} else {
			err = holders[i].AttachMailbox(context.Background(), nameplate)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer holders[i].Close(context.Background(), rendezvous.Happy)
	}

	client := Client{RendezvousURL: rs.WebSocketURL()}
	before := libraryGoroutines(nil)

	code := nameplate + "-purple-sausages"
	if _, _, err := client.SendText(context.Background(), "hello", WithCode(code)); err == nil {
		t.Fatal("SendText succeeded on a nameplate that is full")
	}
	if _, _, err := client.SendFile(context.Background(), "file.txt", bytes.NewReader([]byte("data")), WithCode(code)); err == nil {
		t.Fatal("SendFile succeeded on a nameplate that is full")
	}

	waitForNoNewGoroutines(t, before, 3*time.Second)
}

// After AckOnEOF the sender hears nothing until the receiver comes back
// for the end of the data, having dealt with the last of it.
func TestAckOnEOFWaitsForTheReadThatReturnsEOF(t *testing.T) {
	data := bytes.Repeat([]byte("x"), 100*1024)
	msg, err, resultCh := offerTransfer(t, data, int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	msg.AckOnEOF()

	got := make([]byte, len(data))
	if _, err := io.ReadFull(msg, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("received data differs")
	}

	select {
	case result := <-resultCh:
		t.Fatalf("sender got a result (%+v) before the receiver asked for the end of the data", result)
	case <-time.After(300 * time.Millisecond):
	}

	if rest, err := io.ReadAll(msg); err != nil || len(rest) != 0 {
		t.Fatalf("reading the end returned %d bytes and error %v", len(rest), err)
	}

	select {
	case result := <-resultCh:
		if !result.OK {
			t.Fatalf("sender reported %v", result.Error)
		}
	case <-time.After(safetyLimit):
		t.Fatal("sender reported nothing after the acknowledgement")
	}
}

// A receiver that used AckOnEOF and could not store the last of the data
// cancels instead of reading on, and the sender sees the transfer fail.
func TestAckOnEOFLetsTheReceiverFailTheTransferAtTheEnd(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()
	relayServer := newTestRelayServer()
	defer relayServer.close()

	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}
	receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}

	data := bytes.Repeat([]byte("x"), 100*1024)
	sendCtx, sendCancel := context.WithCancel(context.Background())
	defer sendCancel()
	code, resultCh, err := sender.SendFile(sendCtx, "file.txt", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	msg, err := receiver.Receive(ctx, code)
	if err != nil {
		t.Fatal(err)
	}
	msg.AckOnEOF()

	if _, err := io.ReadFull(msg, make([]byte, len(data))); err != nil {
		t.Fatal(err)
	}
	cancel()

	wantSendFailure(t, resultCh, safetyLimit)

	if _, err := msg.Read(make([]byte, 1)); !errors.Is(err, context.Canceled) {
		t.Fatalf("Read after the cancel returned %v, want context.Canceled", err)
	}
}

// Empty files, and callers that read to the end, work the same with
// AckOnEOF as without.
func TestAckOnEOFWithEmptyAndSmallFiles(t *testing.T) {
	for _, size := range []int{0, 1, 16 * 1024, 100 * 1024} {
		data := bytes.Repeat([]byte("y"), size)
		msg, err, resultCh := offerTransfer(t, data, int64(size))
		if err != nil {
			t.Fatal(err)
		}
		msg.AckOnEOF()

		got, err := io.ReadAll(msg)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("size %d: got %d bytes, error %v", size, len(got), err)
		}
		select {
		case result := <-resultCh:
			if !result.OK {
				t.Fatalf("size %d: sender reported %v", size, result.Error)
			}
		case <-time.After(safetyLimit):
			t.Fatalf("size %d: sender reported nothing", size)
		}
	}
}

// A relay whose "ok" is already waiting when the sender starts to accept
// (a receiver that joined the relay first) must not cost the sender the
// connection. The goroutine that closes the relay connection on cancel used
// to be able to outlive the wait it belonged to, and then closed the
// connection that had just won.
func TestAcceptKeepsARelayConnectionThatWasPairedEarly(t *testing.T) {
	testDisableLocalListener = true
	defer func() { testDisableLocalListener = false }()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	for i := 0; i < lessUnderRace(300, 60); i++ {
		transport := newFileTransport(make([]byte, 32), "test-app", l.Addr().String())

		peerDone := make(chan error, 1)
		go func() {
			conn, err := l.Accept()
			if err != nil {
				peerDone <- err
				return
			}
			defer conn.Close()
			// the pairing, then the receiver's side of the handshake
			conn.Write([]byte("ok\n"))
			conn.Write(transport.receiverHandshakeHeader())
			// "please relay ...\n", the sender's header, "go\n", and
			// then the data
			_, err = io.Copy(io.Discard, conn)
			peerDone <- err
		}()

		if err := transport.listenRelay(context.Background()); err != nil {
			t.Fatal(err)
		}
		// Long enough for the "ok" to have arrived.
		time.Sleep(2 * time.Millisecond)

		conn, err := transport.acceptConnection(context.Background())
		if err != nil {
			t.Fatalf("run %d: %s", i, err)
		}
		// Give a stray close the chance to happen.
		runtime.Gosched()
		time.Sleep(time.Millisecond)
		if _, err := conn.Write([]byte("data")); err != nil {
			t.Fatalf("run %d: the accepted connection is unusable: %s", i, err)
		}
		conn.Close()
		<-peerDone
		transport.close()
	}
}

// A sender that is cancelled while the receiver is trying to reach it says
// so, and the receiver stops trying at once.
func TestReceiverIsToldWhenSenderIsCancelledWhileConnecting(t *testing.T) {
	setTransitTimeouts(t, farOff, farOff)
	testDisableLocalListener = true
	defer func() { testDisableLocalListener = false }()

	rs := rendezvousservertest.NewServer()
	defer rs.Close()
	silent := newSilentListener(t)
	relayAddr := silent.l.Addr().String()

	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}
	receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}

	sendCtx, sendCancel := context.WithCancel(context.Background())
	defer sendCancel()
	code, resultCh, err := sender.SendFile(sendCtx, "file.txt", bytes.NewReader([]byte("data")))
	if err != nil {
		t.Fatal(err)
	}

	msg, err := receiver.Receive(context.Background(), code)
	if err != nil {
		t.Fatal(err)
	}
	readErr := make(chan error, 1)
	go func() {
		_, err := msg.Read(make([]byte, 16))
		readErr <- err
	}()

	// One connection from the sender, one from the receiver.
	silent.waitAccepted(t)
	silent.waitAccepted(t)
	sendCancel()

	if err := wantSendFailure(t, resultCh, safetyLimit); !errors.Is(err, context.Canceled) {
		t.Fatalf("sender reported %v, want context.Canceled", err)
	}
	select {
	case err := <-readErr:
		var fromPeer *peerError
		if !errors.As(err, &fromPeer) || !strings.Contains(err.Error(), "sender cancelled") {
			t.Fatalf("Read returned %v, want the sender's cancellation", err)
		}
	case <-time.After(safetyLimit):
		t.Fatal("receiver still trying after the sender was cancelled")
	}
}

// A receiver that is cancelled while it holds an offer, without rejecting
// it, still lets the sender know.
func TestSenderIsToldWhenAnOfferIsAbandoned(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()
	relayServer := newTestRelayServer()
	defer relayServer.close()

	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}
	receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}

	sendCtx, sendCancel := context.WithCancel(context.Background())
	defer sendCancel()
	code, resultCh, err := sender.SendFile(sendCtx, "file.txt", bytes.NewReader([]byte("data")))
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	if _, err := receiver.Receive(ctx, code); err != nil {
		t.Fatal(err)
	}
	cancel()

	err = wantSendFailure(t, resultCh, safetyLimit)
	var fromPeer *peerError
	if !errors.As(err, &fromPeer) || !strings.Contains(err.Error(), "receiver cancelled") {
		t.Fatalf("sender reported %v, want the receiver's cancellation", err)
	}
}

// Read after Reject reports an error. It used to crash on a transfer that
// was never set up.
func TestReadAfterRejectIsAnError(t *testing.T) {
	msg, err, resultCh := offerTransfer(t, []byte("data"), 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := msg.Reject(); err != nil {
		t.Fatal(err)
	}
	if _, err := msg.Read(make([]byte, 4)); err == nil || err == io.EOF {
		t.Fatalf("Read after Reject returned %v, want an error", err)
	}
	wantSendFailure(t, resultCh, safetyLimit)
}

// errAfterData returns its data together with an error, as a Reader may.
type errAfterData struct {
	data []byte
	err  error
	done bool
}

func (r *errAfterData) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	return copy(p, r.data), r.err
}

// An error from reading the data being sent is the error the sender
// reports. It used to be overwritten by the result of sending the bytes
// that came with it, and the transfer could then be reported as a success.
func TestSenderReportsAnErrorFromItsSource(t *testing.T) {
	data := []byte("0123456789")
	diskErr := errors.New("disk read failed")

	rs := rendezvousservertest.NewServer()
	defer rs.Close()
	relayServer := newTestRelayServer()
	defer relayServer.close()

	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}
	receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src := &sizedReader{r: &errAfterData{data: data, err: diskErr}, size: int64(len(data))}
	code, resultCh, err := sender.SendFile(ctx, "file.txt", src)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := receiver.Receive(ctx, code)
	if err != nil {
		t.Fatal(err)
	}
	go io.ReadAll(msg)

	if err := wantSendFailure(t, resultCh, safetyLimit); !errors.Is(err, diskErr) {
		t.Fatalf("sender reported %v, want the error from its source", err)
	}
}

// Reject after the context has been cancelled declines the offer whichever
// of the two the library gets to first, and says so the same way.
func TestRejectAfterCancelAlwaysSucceeds(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()
	relayServer := newTestRelayServer()
	defer relayServer.close()

	for i := 0; i < lessUnderRace(20, 5); i++ {
		sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}
		receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}

		sendCtx, sendCancel := context.WithCancel(context.Background())
		code, resultCh, err := sender.SendFile(sendCtx, "file.txt", bytes.NewReader([]byte("data")))
		if err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		msg, err := receiver.Receive(ctx, code)
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		if i%2 == 1 {
			// let the library notice the cancel first
			time.Sleep(5 * time.Millisecond)
		}
		if err := msg.Reject(); err != nil {
			t.Fatalf("run %d: Reject returned %v", i, err)
		}

		wantSendFailure(t, resultCh, safetyLimit)
		sendCancel()
	}
}

// Nothing is said to the other side when there is nothing it could make of
// it, or nothing new.
func TestTellPeerOfFailureKnowsWhenToSayNothing(t *testing.T) {
	withKey := &clientProtocol{sharedKey: make([]byte, 32), versionSent: true}
	told := &clientProtocol{sharedKey: make([]byte, 32), versionSent: true, errorSent: true}

	for name, tell := range map[string]func(context.Context){
		"no error":           tellPeerOfFailure(withKey, nil, "sender"),
		"the peer's own":     tellPeerOfFailure(withKey, &peerError{msg: "x"}, "sender"),
		"no protocol yet":    tellPeerOfFailure(nil, errors.New("x"), "sender"),
		"version not sent":   tellPeerOfFailure(&clientProtocol{sharedKey: make([]byte, 32)}, errors.New("x"), "sender"),
		"keys do not match":  tellPeerOfFailure(withKey, errDecryptFailed, "sender"),
		"error already sent": tellPeerOfFailure(told, errors.New("x"), "sender"),
	} {
		if tell != nil {
			t.Errorf("%s: a message would be sent", name)
		}
	}
	if tellPeerOfFailure(withKey, context.Canceled, "sender") == nil {
		t.Error("a cancel with a shared key: no message would be sent")
	}
}

// A message that was never sent does not use up its number. The other side
// takes messages in order, and a gap would keep a later one, our goodbye,
// from ever being looked at.
func TestUnsentMessageDoesNotUseUpAPhase(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()

	rc := rendezvous.NewClient(rs.WebSocketURL(), crypto.RandSideID(), WormholeCLIAppID)
	if _, err := rc.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := rc.CreateMailbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer rc.Close(context.Background(), rendezvous.Happy)

	cp := &clientProtocol{rc: rc, sharedKey: make([]byte, 32), sideID: "side"}
	text := "hello"

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := cp.WriteAppData(cancelled, &genericMessage{Error: &text}); !errors.Is(err, context.Canceled) {
		t.Fatalf("write under a cancelled context returned %v", err)
	}
	if cp.phaseCounter != 0 {
		t.Fatalf("the unsent message used up a phase: the next would be %d", cp.phaseCounter)
	}
	if cp.errorSent {
		t.Fatal("an error that was not sent is recorded as sent")
	}

	if err := cp.WriteAppData(context.Background(), &genericMessage{Error: &text}); err != nil {
		t.Fatal(err)
	}
	if cp.phaseCounter != 1 {
		t.Fatalf("after one message sent, the next phase is %d", cp.phaseCounter)
	}
	if !cp.errorSent {
		t.Fatal("an error that was sent is not recorded as sent")
	}
}

// A receiver that is cancelled while it waits for the sender's offer says
// so, and the sender does not go on to wait for an answer.
func TestSenderIsToldWhenReceiverIsCancelledBeforeTheOffer(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()

	// The sender is held up before it can send its offer.
	silent := newSilentListener(t)
	dialling := make(chan struct{})
	release := make(chan struct{})
	orig := dialRelay
	dialRelay = func(ctx context.Context, addr string) (net.Conn, error) {
		close(dialling)
		select {
		case <-release:
			return net.Dial("tcp", silent.l.Addr().String())
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	defer func() { dialRelay = orig }()

	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: "relay.invalid:4001"}
	receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: "relay.invalid:4001"}

	sendCtx, sendCancel := context.WithCancel(context.Background())
	defer sendCancel()
	code, resultCh, err := sender.SendFile(sendCtx, "file.txt", bytes.NewReader([]byte("data")))
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	recvErr := make(chan error, 1)
	go func() {
		_, err := receiver.Receive(ctx, code)
		recvErr <- err
	}()

	// The key exchange is over once the sender gets to its relay.
	select {
	case <-dialling:
	case <-time.After(safetyLimit):
		t.Fatal("the sender never got as far as its relay")
	}
	time.Sleep(200 * time.Millisecond)
	cancel()
	if err := <-recvErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("Receive returned %v, want context.Canceled", err)
	}

	// The sender now gets on with its offer, and finds what the receiver
	// said in place of an answer.
	close(release)
	err = wantSendFailure(t, resultCh, safetyLimit)
	var fromPeer *peerError
	if !errors.As(err, &fromPeer) || !strings.Contains(err.Error(), "receiver cancelled") {
		t.Fatalf("sender reported %v, want the receiver's cancellation", err)
	}
}

// A caller that cancels its context the moment it has the result, as one
// that defers the cancel does, must not cut short what the other side is
// told.
func TestGoodbyeSurvivesACancelRightAfterTheResult(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()

	orig := dialRelay
	dialRelay = func(ctx context.Context, addr string) (net.Conn, error) {
		// long enough for the receiver to be waiting for the offer
		time.Sleep(50 * time.Millisecond)
		return nil, errors.New("no route to relay")
	}
	defer func() { dialRelay = orig }()

	for i := 0; i < lessUnderRace(30, 5); i++ {
		sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: "relay.invalid:4001"}
		receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: "relay.invalid:4001"}

		sendCtx, sendCancel := context.WithCancel(context.Background())
		code, resultCh, err := sender.SendFile(sendCtx, "file.txt", bytes.NewReader([]byte("data")))
		if err != nil {
			t.Fatal(err)
		}

		recvErr := make(chan error, 1)
		go func() {
			_, err := receiver.Receive(context.Background(), code)
			recvErr <- err
		}()

		wantSendFailure(t, resultCh, safetyLimit)
		sendCancel()

		select {
		case err := <-recvErr:
			var fromPeer *peerError
			if !errors.As(err, &fromPeer) || !strings.Contains(err.Error(), "sender could not complete") {
				t.Fatalf("run %d: Receive returned %v, want the sender's failure", i, err)
			}
		case <-time.After(safetyLimit):
			t.Fatalf("run %d: the receiver was not told that the sender had failed", i)
		}
	}
}

// Once a collector has ended, everyone who asks is told why, not only the
// first.
func TestCollectorGivesItsEndingToEveryone(t *testing.T) {
	c := newMsgCollector(make([]byte, 32))
	cause := errors.New("the cause")
	c.closeWithErr(cause)

	for i := 0; i < 3; i++ {
		var answer answerMsg
		if err := c.waitFor(&answer); err != cause {
			t.Fatalf("ask %d: got %v, want the cause", i, err)
		}
	}
}

// closeSwallowingProxy stands between a client and the rendezvous server at
// url. It passes everything on except the client's "close", which it keeps
// to itself, so that the client is left waiting for the server's answer. It
// returns its own address and a channel that is closed when the "close"
// arrives.
func closeSwallowingProxy(t *testing.T, url string) (string, <-chan struct{}) {
	t.Helper()
	closing := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer client.CloseNow()
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		server, _, err := websocket.Dial(ctx, url, nil)
		if err != nil {
			return
		}
		defer server.CloseNow()

		go func() {
			defer cancel()
			for {
				typ, data, err := server.Read(ctx)
				if err != nil || client.Write(ctx, typ, data) != nil {
					return
				}
			}
		}()
		for {
			typ, data, err := client.Read(ctx)
			if err != nil {
				return
			}
			var m struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(data, &m) == nil && m.Type == "close" {
				close(closing)
				continue
			}
			if server.Write(ctx, typ, data) != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http"), closing
}

// A receiver that is cancelled while it is still setting up the transfer of
// an empty file must say so. Cancelling closes the transit connection, so
// the acknowledgement cannot be sent and the sender reports a failure; the
// receiver used to report a clean end all the same, there being no data
// whose read could fail.
func TestCancelWhileSettingUpAnEmptyFileIsNotACleanEnd(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()
	relayServer := newTestRelayServer()
	defer relayServer.close()
	proxyURL, closing := closeSwallowingProxy(t, rs.WebSocketURL())

	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}
	receiver := Client{RendezvousURL: proxyURL, TransitRelayAddress: relayServer.addr}

	sendCtx, sendCancel := context.WithCancel(context.Background())
	defer sendCancel()
	code, resultCh, err := sender.SendFile(sendCtx, "file.txt", bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	msg, err := receiver.Receive(ctx, code)
	if err != nil {
		t.Fatal(err)
	}

	readErr := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(msg)
		readErr <- err
	}()

	// The transit connection is made, and the receiver is saying goodbye
	// to the rendezvous server, which does not answer.
	select {
	case <-closing:
	case <-time.After(safetyLimit):
		t.Fatal("the receiver did not close its rendezvous connection")
	}
	cancel()

	// Short of the ten seconds that the unanswered close is given, which
	// is what a Read that waited for it would take: this is a measure.
	select {
	case err := <-readErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Read returned %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read still blocked 5s after the context was cancelled")
	}
	wantSendFailure(t, resultCh, safetyLimit)
}

// addRefusingProxy stands between a client and the rendezvous server at url
// and answers the client's adds of the phases that refuse picks out as the
// server does a command it will not carry out: with an ack, and then an
// error that quotes the command. Everything else is passed on.
func addRefusingProxy(t *testing.T, url, reason string, refuse func(phase string) bool) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer client.CloseNow()
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		server, _, err := websocket.Dial(ctx, url, nil)
		if err != nil {
			return
		}
		defer server.CloseNow()

		go func() {
			defer cancel()
			for {
				typ, data, err := server.Read(ctx)
				if err != nil || client.Write(ctx, typ, data) != nil {
					return
				}
			}
		}()
		for {
			typ, data, err := client.Read(ctx)
			if err != nil {
				return
			}
			var m map[string]interface{}
			if json.Unmarshal(data, &m) == nil && m["type"] == "add" {
				if phase, _ := m["phase"].(string); refuse(phase) {
					ack, _ := json.Marshal(map[string]interface{}{"type": "ack", "id": m["id"]})
					refusal, _ := json.Marshal(map[string]interface{}{"type": "error", "error": reason, "orig": m})
					if client.Write(ctx, websocket.MessageText, ack) != nil || client.Write(ctx, websocket.MessageText, refusal) != nil {
						return
					}
					continue
				}
			}
			if server.Write(ctx, typ, data) != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http")
}

// whichAdds are the stages of a transfer at which the tests below have the
// server start refusing a side's messages.
var whichAdds = map[string]func(phase string) bool{
	"from the start":         func(string) bool { return true },
	"after the key exchange": func(phase string) bool { return phase != "pake" },
	"after the versions":     func(phase string) bool { return phase != "pake" && phase != "version" },
}

// A sender whose messages the rendezvous server refuses reports the
// transfer as failed, with the server's reason. The server acks a message
// before it refuses it, so the sender used to take each one for delivered
// and wait for an answer that could not come.
func TestSenderReportsTheServerRefusingItsMessages(t *testing.T) {
	const reason = "must open mailbox before adding"
	for name, refuse := range whichAdds {
		t.Run(name, func(t *testing.T) {
			rs := rendezvousservertest.NewServer()
			defer rs.Close()

			sender := Client{RendezvousURL: addRefusingProxy(t, rs.WebSocketURL(), reason, refuse)}
			receiver := Client{RendezvousURL: rs.WebSocketURL()}

			ctx, cancel := context.WithTimeout(context.Background(), safetyLimit)
			defer cancel()
			code, resultCh, err := sender.SendText(ctx, "hello")
			if err != nil {
				t.Fatal(err)
			}

			// The receiver gets nothing it can use and waits until it is
			// cancelled.
			recvCtx, recvCancel := context.WithCancel(ctx)
			recvDone := make(chan struct{})
			go func() {
				defer close(recvDone)
				receiver.Receive(recvCtx, code)
			}()
			defer func() {
				recvCancel()
				<-recvDone
			}()

			err = wantSendFailure(t, resultCh, safetyLimit)
			if want := "rendezvous server error: " + reason; err.Error() != want {
				t.Fatalf("sender reported %v, want %q", err, want)
			}
		})
	}
}

// The same for a receiver: Receive returns the server's reason.
func TestReceiverReportsTheServerRefusingItsMessages(t *testing.T) {
	const reason = "must open mailbox before adding"
	for name, refuse := range whichAdds {
		t.Run(name, func(t *testing.T) {
			rs := rendezvousservertest.NewServer()
			defer rs.Close()

			sender := Client{RendezvousURL: rs.WebSocketURL()}
			receiver := Client{RendezvousURL: addRefusingProxy(t, rs.WebSocketURL(), reason, refuse)}

			// The sender is left waiting, and is cancelled at the end.
			sendCtx, sendCancel := context.WithCancel(context.Background())
			code, resultCh, err := sender.SendFile(sendCtx, "file.txt", bytes.NewReader([]byte("data")))
			if err != nil {
				sendCancel()
				t.Fatal(err)
			}
			defer func() {
				sendCancel()
				<-resultCh
			}()

			var rc *rendezvous.Client
			testHookReceiveRendezvous = func(c *rendezvous.Client) { rc = c }
			defer func() { testHookReceiveRendezvous = nil }()

			ctx, cancel := context.WithTimeout(context.Background(), safetyLimit)
			defer cancel()
			msg, err := receiver.Receive(ctx, code)
			if err == nil {
				// The offer came: the refusal is then met on the way to
				// the data. It is read before the answer could be sent.
				// An answer sent first is refused as well, and the
				// receiver, which goes by the first refusal, then tries
				// to connect until its limits run out.
				waitFailureKnown(ctx, rc)
				_, err = io.ReadAll(msg)
			}
			if want := "rendezvous server error: " + reason; err == nil || err.Error() != want {
				t.Fatalf("receiver reported %v, want %q", err, want)
			}
		})
	}
}
