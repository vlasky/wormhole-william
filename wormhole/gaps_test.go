package wormhole

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/internal/crypto"
	"github.com/psanford/wormhole-william/rendezvous"
	"github.com/psanford/wormhole-william/rendezvous/rendezvousservertest"
	"golang.org/x/crypto/nacl/secretbox"
)

// listenLoopback returns a listener that the test closes.
func listenLoopback(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// A sender tells the connections it did not choose "nevermind". A receiver
// must not take such a connection for the chosen one.
func TestConnectRefusesAConnectionTheSenderDidNotChoose(t *testing.T) {
	setTransitTimeouts(t, 100*time.Millisecond, farOff)
	transport := newFileTransport(make([]byte, 32), "test-app", "")

	l := listenLoopback(t)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.Write(transport.senderHandshakeHeader())
		io.ReadFull(conn, make([]byte, len(transport.receiverHandshakeHeader())))
		conn.Write([]byte("nevermind\n"))
		io.Copy(io.Discard, conn)
	}()

	hint := transitHintsV1{Type: "direct-tcp-v1", Hostname: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port}
	wantNoConn(t, connectResult(context.Background(), transport, hint), safetyLimit)
}

// A relay that answers a request with anything but "ok" is not used.
func TestConnectRefusesARelayThatDoesNotSayOk(t *testing.T) {
	setTransitTimeouts(t, 100*time.Millisecond, farOff)
	transport := newFileTransport(make([]byte, 32), "test-app", "")

	l := listenLoopback(t)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.Write([]byte("no\n"))
		conn.Write(transport.senderHandshakeHeader())
		io.ReadFull(conn, make([]byte, len(transport.receiverHandshakeHeader())))
		conn.Write([]byte("go\n"))
		io.Copy(io.Discard, conn)
	}()

	hint := transitHintsV1{Hostname: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port}
	wantNoConn(t, connectResult(context.Background(), transport, relayOf(hint)), safetyLimit)
}

// The wait for a relay to find the other side has its own, shorter limit:
// a relay that never pairs is given up on long before a handshake would be.
func TestRelayPairingHasItsOwnLimit(t *testing.T) {
	origPair, origHandshake, origDirect := relayPairTimeout, transitHandshakeTimeout, directConnectTimeout
	relayPairTimeout, transitHandshakeTimeout, directConnectTimeout = 100*time.Millisecond, farOff, 50*time.Millisecond
	defer func() {
		relayPairTimeout, transitHandshakeTimeout, directConnectTimeout = origPair, origHandshake, origDirect
	}()

	silent := newSilentListener(t)
	transport := newFileTransport(make([]byte, 32), "test-app", "")
	wantNoConn(t, connectResult(context.Background(), transport, silent.relayHint()), safetyLimit)
}

// Once the relay has paired the two sides, the handshake gets the handshake's
// limit, not what was left of the pairing's.
func TestHandshakeThroughARelayGetsItsOwnLimit(t *testing.T) {
	origPair, origHandshake, origDirect := relayPairTimeout, transitHandshakeTimeout, directConnectTimeout
	relayPairTimeout, transitHandshakeTimeout, directConnectTimeout = time.Second, farOff, 50*time.Millisecond
	defer func() {
		relayPairTimeout, transitHandshakeTimeout, directConnectTimeout = origPair, origHandshake, origDirect
	}()

	transport := newFileTransport(make([]byte, 32), "test-app", "")
	l := listenLoopback(t)
	held := make(chan net.Conn, 1)
	t.Cleanup(func() {
		select {
		case conn := <-held:
			conn.Close()
		default:
		}
	})
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		held <- conn
		buf := make([]byte, 1)
		for {
			if _, err := conn.Read(buf); err != nil || buf[0] == '\n' {
				break
			}
		}
		conn.Write([]byte("ok\n"))
		// longer than the pairing limit, which is long enough for the
		// pairing on loopback however busy the machine
		time.Sleep(2 * time.Second)
		conn.Write(transport.senderHandshakeHeader())
		io.ReadFull(conn, make([]byte, len(transport.receiverHandshakeHeader())))
		conn.Write([]byte("go\n"))
	}()

	hint := transitHintsV1{Hostname: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port}
	wantConn(t, connectResult(context.Background(), transport, relayOf(hint)), safetyLimit)
}

// While a direct hint is answering, the relay is left alone.
func TestConnectLeavesTheRelayAloneWhileDirectWorks(t *testing.T) {
	setTransitTimeouts(t, farOff, farOff)
	transport := newFileTransport(make([]byte, 32), "test-app", "")
	silent := newSilentListener(t)

	direct := handshakePeer(t, transport, 0, 0)
	wantConn(t, connectResult(context.Background(), transport, direct, silent.relayHint()), safetyLimit)

	select {
	case <-silent.accepted:
		t.Fatal("the relay was contacted although the direct connection worked at once")
	case <-time.After(200 * time.Millisecond):
	}
}

// Several hints for one address make one connection attempt.
func TestDirectAddrsDropsDuplicates(t *testing.T) {
	hint := transitHintsV1{Type: "direct-tcp-v1", Hostname: "10.0.0.1", Port: 4000}
	other := transitHintsV1{Type: "direct-tcp-v1", Hostname: "10.0.0.2", Port: 4000}
	got := directAddrs(&transitMsg{HintsV1: []transitHintsV1{hint, other, hint}})
	if len(got) != 2 || got[0] != "10.0.0.1:4000" || got[1] != "10.0.0.2:4000" {
		t.Fatalf("got %v", got)
	}
}

// acceptOnRelay prepares a sender's transport whose relay behaves as given,
// with or without a listener that the receiver was told about.
func acceptOnRelay(t *testing.T, reachable bool, relay func(conn net.Conn)) (*fileTransport, <-chan error, <-chan net.Conn) {
	t.Helper()
	l := listenLoopback(t)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		relay(conn)
	}()

	transport := newFileTransport(make([]byte, 32), "test-app", l.Addr().String())
	t.Cleanup(transport.close)
	if err := transport.listen(); err != nil {
		t.Fatal(err)
	}
	if err := transport.listenRelay(context.Background()); err != nil {
		t.Fatal(err)
	}

	// What the receiver is offered decides what the sender waits on.
	orig := nonLocalhostAddresses
	nonLocalhostAddresses = func() []string {
		if reachable {
			return []string{"127.0.0.1"}
		}
		return nil
	}
	_, err := transport.makeTransitMsg()
	nonLocalhostAddresses = orig
	if err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	connCh := make(chan net.Conn, 1)
	go func() {
		conn, err := transport.acceptConnection(context.Background())
		if err != nil {
			errCh <- err
			return
		}
		connCh <- conn
	}()
	return transport, errCh, connCh
}

// Losing the relay, or a failed handshake on it, does not end a transfer
// whose receiver can still connect directly.
func TestAcceptSurvivesItsRelayWhenItCanBeReachedDirectly(t *testing.T) {
	for name, relay := range map[string]func(net.Conn){
		"relay hangs up": func(conn net.Conn) {
			time.Sleep(50 * time.Millisecond)
			conn.Close()
		},
		"handshake fails": func(conn net.Conn) {
			conn.Write([]byte("ok\n"))
			time.Sleep(50 * time.Millisecond)
			conn.Close()
		},
	} {
		t.Run(name, func(t *testing.T) {
			transport, errCh, connCh := acceptOnRelay(t, true, relay)

			select {
			case err := <-errCh:
				t.Fatalf("acceptConnection gave up: %v", err)
			case <-time.After(400 * time.Millisecond):
			}

			// the receiver arrives directly
			// by the IPv6 loopback address: the listener's own is the
			// wildcard, and another program may hold the same port
			// on a more specific one, or for IPv4 alone, which takes
			// connections to 127.0.0.1: see TestMain
			port := transport.listener.Addr().(*net.TCPAddr).Port
			conn, err := net.Dial("tcp", net.JoinHostPort("::1", strconv.Itoa(port)))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.Write(transport.receiverHandshakeHeader())

			select {
			case accepted := <-connCh:
				accepted.Close()
			case err := <-errCh:
				t.Fatalf("acceptConnection returned %v", err)
			case <-time.After(safetyLimit):
				t.Fatal("the direct connection was not accepted")
			}
		})
	}
}

// With a listener that nobody was given an address for, the relay is the
// only way in, and losing it is reported.
func TestAcceptReportsLostRelayWhenItsListenerWasNotOffered(t *testing.T) {
	_, errCh, connCh := acceptOnRelay(t, false, func(conn net.Conn) {
		time.Sleep(50 * time.Millisecond)
		conn.Close()
	})

	select {
	case err := <-errCh:
		if !strings.Contains(err.Error(), "transit relay") {
			t.Fatalf("acceptConnection returned %v, want a transit relay error", err)
		}
		if errors.Unwrap(err) == nil {
			t.Fatalf("the cause is not kept in %v", err)
		}
	case conn := <-connCh:
		conn.Close()
		t.Fatal("got a connection")
	case <-time.After(safetyLimit):
		t.Fatal("acceptConnection still waiting 5s after the relay hung up")
	}
}

// A connection whose header does not match is not handed over, the same as
// one that closes.
func TestAcceptReportsWrongHandshakeOnItsOnlyRelayConnection(t *testing.T) {
	var transport *fileTransport
	ready := make(chan struct{})
	transport, errCh, connCh := acceptOnRelay(t, false, func(conn net.Conn) {
		<-ready
		conn.Write([]byte("ok\n"))
		conn.Write(bytes.Repeat([]byte("x"), len(transport.receiverHandshakeHeader())))
		io.Copy(io.Discard, conn)
	})
	close(ready)

	select {
	case err := <-errCh:
		if !strings.Contains(err.Error(), "transit relay") {
			t.Fatalf("acceptConnection returned %v, want a transit relay error", err)
		}
	case conn := <-connCh:
		conn.Close()
		t.Fatal("a connection with the wrong handshake was accepted")
	case <-time.After(safetyLimit):
		t.Fatal("acceptConnection still waiting 5s after the wrong handshake")
	}
}

// The limit on a record's length, stated here and not taken from the code.
func TestRecordLengthLimitIs64MiBOfContent(t *testing.T) {
	const content = 64 << 20
	for length, wantRefused := range map[uint32]bool{
		content + 40: false,
		content + 41: true,
	} {
		ours, theirs := net.Pipe()
		cryptor := newTransportCryptor(ours, make([]byte, 32), "transit_record_sender_key", "transit_record_receiver_key")
		go func() {
			// the length, and the nonce of the first record
			prefix := make([]byte, 4+24)
			binary.BigEndian.PutUint32(prefix, length)
			theirs.Write(prefix)
			theirs.Close()
		}()

		_, err := cryptor.readRecord()
		refused := err != nil && strings.Contains(err.Error(), "invalid length")
		if refused != wantRefused {
			t.Errorf("length %d: error %v, refused for its length = %v, want %v", length, err, refused, wantRefused)
		}

		// A stream that has gone wrong stays wrong.
		if wantRefused {
			if _, again := cryptor.readRecord(); again == nil || again.Error() != err.Error() {
				t.Errorf("a second read after a refused length returned %v, want %v again", again, err)
			}
		}
		ours.Close()
	}
}

// After the transfer has ended, well or badly, the receiver has closed the
// transit connection, and a Read gives the same answer as before.
func TestReceiverClosesTheTransitConnectionWhenTheTransferEnds(t *testing.T) {
	peerSeesClose := func(t *testing.T, peerConn net.Conn) {
		t.Helper()
		peerConn.SetReadDeadline(time.Now().Add(safetyLimit))
		if _, err := io.Copy(io.Discard, peerConn); err != nil {
			t.Fatalf("the sender's end did not see the connection closed: %v", err)
		}
	}

	t.Run("complete", func(t *testing.T) {
		data := []byte("0123456789")
		msg, peer, peerConn := pipeTransfer(int64(len(data)))
		defer peerConn.Close()
		go func() {
			peer.writeRecord(data)
			peer.readRecord()
		}()
		if _, err := io.ReadAll(msg); err != nil {
			t.Fatal(err)
		}
		peerSeesClose(t, peerConn)
	})

	t.Run("more than offered", func(t *testing.T) {
		msg, peer, peerConn := pipeTransfer(10)
		defer peerConn.Close()
		go peer.writeRecord(bytes.Repeat([]byte("x"), 4096))

		_, err := io.ReadAll(msg)
		if err == nil {
			t.Fatal("no error")
		}
		if _, again := msg.Read(make([]byte, 8)); again == nil || again.Error() != err.Error() {
			t.Fatalf("a second Read returned %v, want %v again", again, err)
		}
		peerSeesClose(t, peerConn)
	})

	t.Run("sender gone part way", func(t *testing.T) {
		msg, peer, peerConn := pipeTransfer(100)
		go func() {
			peer.writeRecord([]byte("0123456789"))
			peerConn.Close()
		}()
		_, err := io.ReadAll(msg)
		if err == nil {
			t.Fatal("no error")
		}
		if _, again := msg.Read(make([]byte, 8)); again == nil || again.Error() != err.Error() {
			t.Fatalf("a second Read returned %v, want %v again", again, err)
		}
	})
}

// After the connection to the server is lost, a collector tells everyone
// so, whatever they ask for and whenever, and keeps the cause.
func TestCollectorAfterConnectionLoss(t *testing.T) {
	lost := errors.New("connection lost")

	ch := make(chan rendezvous.MailboxEvent, 1)
	ch <- rendezvous.MailboxEvent{Error: lost}
	collector := newMsgCollector(make([]byte, 32))
	defer collector.close()
	go collector.collect(context.Background(), ch)

	for len(ch) > 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)

	for _, want := range []collectable{&offerMsg{}, &answerMsg{}, &transitMsg{}} {
		done := make(chan error, 1)
		go func() { done <- collector.waitFor(want) }()
		select {
		case err := <-done:
			if !errors.Is(err, lost) {
				t.Fatalf("waiting for a %T returned %v, want the loss of the connection", want, err)
			}
		case <-time.After(safetyLimit):
			t.Fatalf("waiting for a %T went on after the connection was lost", want)
		}
	}
}

// An answer that arrived before a message that ends the collector, one that
// makes no sense here, is still handed to whoever asks for it afterwards:
// the transfer has been made. Whoever asks for something that did not come
// is given the error. The answer used to be lost with the collector.
func TestCollectorKeepsAHeldAnswerWhenItEnds(t *testing.T) {
	sharedKey := make([]byte, 32)
	side := "0123456789abcdef"

	ch := make(chan rendezvous.MailboxEvent, 2)
	ch <- rendezvous.MailboxEvent{Side: side, Phase: "0", Body: sealedAnswer(t, sharedKey, side, "0")}
	ch <- rendezvous.MailboxEvent{Side: "nobody", Phase: "junk", Body: "00"}

	collector := newMsgCollector(sharedKey)
	defer collector.close()
	go collector.collect(context.Background(), ch)

	// Both are dealt with once the collector has ended.
	const junk = "got unexpected phase: junk"
	if err := collector.waitForEnd(); err == nil || err.Error() != junk {
		t.Fatalf("the collector ended with %v, want %q", err, junk)
	}

	var answer answerMsg
	if err := collector.waitFor(&answer); err != nil || answer.MessageAck != "ok" {
		t.Fatalf("waiting for the answer that had arrived returned %v, %+v", err, answer)
	}
	for _, want := range []collectable{&answerMsg{}, &offerMsg{}} {
		if err := collector.waitFor(want); err == nil || err.Error() != junk {
			t.Fatalf("waiting for a %T that is not held returned %v, want %q", want, err, junk)
		}
	}
}

// With an answer held and the connection then lost, someone who asks for
// something else is told, and not left waiting behind the held answer.
func TestCollectorWithAHeldMessageStillReportsTheLoss(t *testing.T) {
	sharedKey := make([]byte, 32)
	side := "0123456789abcdef"
	lost := errors.New("connection lost")

	ch := make(chan rendezvous.MailboxEvent, 2)
	ch <- rendezvous.MailboxEvent{Side: side, Phase: "0", Body: sealedAnswer(t, sharedKey, side, "0")}
	ch <- rendezvous.MailboxEvent{Error: lost}

	collector := newMsgCollector(sharedKey)
	defer collector.close()
	go collector.collect(context.Background(), ch)
	for len(ch) > 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)

	done := make(chan error, 1)
	go func() { done <- collector.waitFor(&offerMsg{}) }()
	select {
	case err := <-done:
		if !errors.Is(err, lost) {
			t.Fatalf("waiting for an offer returned %v, want the loss of the connection", err)
		}
	case <-time.After(safetyLimit):
		t.Fatal("waiting for an offer went on after the connection was lost")
	}
}

// A mailbox channel that has been closed ends the wait for a message, with
// the context's error if that is why.
func TestClosedMailboxChannelEndsTheWait(t *testing.T) {
	closed := make(chan rendezvous.MailboxEvent)
	close(closed)

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	for name, tc := range map[string]struct {
		ctx  context.Context
		want func(error) bool
	}{
		"cancelled": {cancelled, func(err error) bool { return errors.Is(err, context.Canceled) }},
		"live":      {context.Background(), func(err error) bool { return err != nil && strings.Contains(err.Error(), "connection closed") }},
	} {
		cp := &clientProtocol{ch: closed, ctx: tc.ctx, sharedKey: make([]byte, 32)}

		var v appVersionsMsg
		if err := cp.openAndUnmarshal("version", &v); !tc.want(err) {
			t.Errorf("%s: reading an encrypted message returned %v", name, err)
		}
		var p pakeMsg
		if err := cp.readPlaintext(context.Background(), "pake", &p); !tc.want(err) {
			t.Errorf("%s: reading a plain message returned %v", name, err)
		}
	}
}

// Reject closes the rendezvous connection.
func TestRejectClosesTheRendezvousConnection(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()
	relayServer := newTestRelayServer()
	defer relayServer.close()

	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}
	receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}

	before := libraryGoroutines(nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	code, resultCh, err := sender.SendFile(ctx, "file.txt", bytes.NewReader([]byte("data")))
	if err != nil {
		t.Fatal(err)
	}
	msg, err := receiver.Receive(ctx, code)
	if err != nil {
		t.Fatal(err)
	}
	if err := msg.Reject(); err != nil {
		t.Fatal(err)
	}
	wantSendFailure(t, resultCh, safetyLimit)

	// neither context has been cancelled: Reject did this
	waitForNoNewGoroutines(t, before, safetyLimit)
}

// A sender that cannot reach its relay says so; it does not go on without.
func TestSenderReportsAnUnreachableRelay(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()

	l := listenLoopback(t)
	refused := l.Addr().String()
	l.Close()

	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: refused}
	receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: refused}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	code, resultCh, err := sender.SendFile(ctx, "file.txt", bytes.NewReader([]byte("data")))
	if err != nil {
		t.Fatal(err)
	}
	go receiver.Receive(ctx, code)

	if err := wantSendFailure(t, resultCh, safetyLimit); !strings.Contains(err.Error(), "connect to transit relay") {
		t.Fatalf("sender reported %v, want its relay", err)
	}
}

// A sender whose offer is rejected lets go of its relay connection.
func TestSenderReleasesItsRelayWhenTheOfferIsRejected(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()
	silent := newSilentListener(t)
	relayAddr := silent.l.Addr().String()

	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}
	receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	code, resultCh, err := sender.SendFile(ctx, "file.txt", bytes.NewReader([]byte("data")))
	if err != nil {
		t.Fatal(err)
	}
	msg, err := receiver.Receive(ctx, code)
	if err != nil {
		t.Fatal(err)
	}
	silent.waitAccepted(t)
	if err := msg.Reject(); err != nil {
		t.Fatal(err)
	}
	wantSendFailure(t, resultCh, safetyLimit)
	silent.waitClosed(t)
}

// What the other side is told says "cancelled" only for a cancel.
func TestTellPeerOfFailureWording(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()

	for err, want := range map[error]string{
		context.Canceled:         "sender cancelled the transfer",
		context.DeadlineExceeded: "sender could not complete the transfer",
		errors.New("disk error"): "sender could not complete the transfer",
	} {
		c0 := rendezvous.NewClient(rs.WebSocketURL(), "side0", WormholeCLIAppID)
		c1 := rendezvous.NewClient(rs.WebSocketURL(), "side1", WormholeCLIAppID)
		bg := context.Background()
		if _, e := c0.Connect(bg); e != nil {
			t.Fatal(e)
		}
		nameplate, e := c0.CreateMailbox(bg)
		if e != nil {
			t.Fatal(e)
		}
		if _, e := c1.Connect(bg); e != nil {
			t.Fatal(e)
		}
		if e := c1.AttachMailbox(bg, nameplate); e != nil {
			t.Fatal(e)
		}

		key := make([]byte, 32)
		cp := &clientProtocol{rc: c0, sharedKey: key, sideID: "side0", versionSent: true}
		tell := tellPeerOfFailure(cp, err, "sender")
		if tell == nil {
			t.Fatalf("%v: nothing would be sent", err)
		}
		tell(bg)
		if !cp.errorSent {
			t.Fatalf("%v: the message is not recorded as sent", err)
		}

		select {
		case event := <-c1.MsgChan(bg):
			var got genericMessage
			if e := openAndUnmarshal(&got, event, key); e != nil {
				t.Fatal(e)
			}
			if got.Error == nil || *got.Error != want {
				t.Fatalf("%v: the other side was told %v, want %q", err, got.Error, want)
			}
		case <-time.After(safetyLimit):
			t.Fatalf("%v: nothing reached the other side", err)
		}
		c0.Close(bg, rendezvous.Happy)
		c1.Close(bg, rendezvous.Happy)
	}
}

// sealedAnswer returns the body of a mailbox message carrying an answer.
func sealedAnswer(t *testing.T, sharedKey []byte, side, phase string) string {
	t.Helper()
	answer, err := json.Marshal(&genericMessage{Answer: &answerMsg{MessageAck: "ok"}})
	if err != nil {
		t.Fatal(err)
	}
	phaseKey := derivePhaseKey(string(sharedKey), side, phase)
	var sealKey [32]byte
	copy(sealKey[:], phaseKey)
	nonce := crypto.RandNonce()
	return hex.EncodeToString(secretbox.Seal(nonce[:], answer, &nonce, &sealKey))
}

// A sender whose relay fails just as it is cancelled leaves nothing running.
// The goroutine that accepts direct connections used to be able to block
// for ever on reporting that its listener had been closed.
func TestAcceptLeavesNothingBehindWhenRelayFailsAsItIsCancelled(t *testing.T) {
	orig := nonLocalhostAddresses
	nonLocalhostAddresses = func() []string { return nil }
	defer func() { nonLocalhostAddresses = orig }()

	before := libraryGoroutines(nil)
	for i := 0; i < lessUnderRace(100, 30); i++ {
		l := listenLoopback(t)
		hangUp := make(chan struct{})
		go func() {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			<-hangUp
			conn.Close()
		}()

		transport := newFileTransport(make([]byte, 32), "test-app", l.Addr().String())
		if err := transport.listen(); err != nil {
			t.Fatal(err)
		}
		if err := transport.listenRelay(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, err := transport.makeTransitMsg(); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			if conn, err := transport.acceptConnection(ctx); err == nil {
				conn.Close()
			}
			close(done)
		}()

		time.Sleep(time.Millisecond)
		// both at once, in either order
		if i%2 == 0 {
			close(hangUp)
			cancel()
		} else {
			cancel()
			close(hangUp)
		}
		<-done
		transport.close()
		l.Close()
	}
	waitForNoNewGoroutines(t, before, safetyLimit)
}
