package wormhole

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/rendezvous/rendezvousservertest"
)

// silentListener accepts connections and then says nothing, like a host
// behind a firewall or proxy that completes every TCP handshake.
type silentListener struct {
	l        net.Listener
	accepted chan struct{} // receives once per connection accepted
	closed   chan struct{} // receives once per connection the client closed
}

func newSilentListener(t *testing.T) *silentListener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &silentListener{l: l, accepted: make(chan struct{}, 8), closed: make(chan struct{}, 8)}
	t.Cleanup(func() { l.Close() })

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			s.accepted <- struct{}{}
			go func() {
				// Returns when the client closes its end.
				io.Copy(io.Discard, conn)
				conn.Close()
				s.closed <- struct{}{}
			}()
		}
	}()
	return s
}

func (s *silentListener) hint() transitHintsV1 {
	addr := s.l.Addr().(*net.TCPAddr)
	return transitHintsV1{
		Type:     "direct-tcp-v1",
		Hostname: "127.0.0.1",
		Port:     addr.Port,
	}
}

func (s *silentListener) waitAccepted(t *testing.T) {
	t.Helper()
	select {
	case <-s.accepted:
	case <-time.After(safetyLimit):
		t.Fatal("no connection reached the silent host")
	}
}

func (s *silentListener) waitClosed(t *testing.T) {
	t.Helper()
	select {
	case <-s.closed:
	case <-time.After(safetyLimit):
		t.Fatal("the connection to the silent host was left open")
	}
}

// setTransitTimeouts changes, for one test, how long the direct hints are
// given before the relay is tried too, and how long a handshake may take.
func setTransitTimeouts(t *testing.T, direct, handshake time.Duration) {
	t.Helper()
	origDirect, origHandshake, origPair := directConnectTimeout, transitHandshakeTimeout, relayPairTimeout
	directConnectTimeout, transitHandshakeTimeout, relayPairTimeout = direct, handshake, handshake
	t.Cleanup(func() {
		directConnectTimeout, transitHandshakeTimeout, relayPairTimeout = origDirect, origHandshake, origPair
	})
}

// handshakePeer accepts one connection and plays the sending side of the
// transit handshake on it, pausing for the given times before it starts and
// before it confirms.
func handshakePeer(t *testing.T, transport *fileTransport, beforeStart, beforeGo time.Duration) transitHintsV1 {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })

	// The peer's end stays open until the test is over.
	accepted := make(chan net.Conn, 1)
	t.Cleanup(func() {
		select {
		case conn := <-accepted:
			conn.Close()
		default:
		}
	})

	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		accepted <- conn
		time.Sleep(beforeStart)
		conn.Write(transport.senderHandshakeHeader())
		io.ReadFull(conn, make([]byte, len(transport.receiverHandshakeHeader())))
		time.Sleep(beforeGo)
		conn.Write([]byte("go\n"))
	}()

	return transitHintsV1{Type: "direct-tcp-v1", Hostname: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port}
}

// relayOf wraps a direct hint as a relay hint for the same address.
func relayOf(hint transitHintsV1) transitHintsV1 {
	return transitHintsV1{
		Type:  "relay-v1",
		Hints: []transitHintsV1Hint{{Type: "direct-tcp-v1", Hostname: hint.Hostname, Port: hint.Port}},
	}
}

func (s *silentListener) relayHint() transitHintsV1 {
	addr := s.l.Addr().(*net.TCPAddr)
	return transitHintsV1{
		Type: "relay-v1",
		Hints: []transitHintsV1Hint{
			{Type: "direct-tcp-v1", Hostname: "127.0.0.1", Port: addr.Port},
		},
	}
}

// connectResult runs transport.connect in the background.
func connectResult(ctx context.Context, transport *fileTransport, hints ...transitHintsV1) <-chan net.Conn {
	done := make(chan net.Conn, 1)
	go func() {
		conn, _ := transport.connect(ctx, &transitMsg{HintsV1: hints})
		done <- conn
	}()
	return done
}

func wantConn(t *testing.T, done <-chan net.Conn, within time.Duration) net.Conn {
	t.Helper()
	select {
	case conn := <-done:
		if conn == nil {
			t.Fatal("no connection was established")
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	case <-time.After(within):
		t.Fatalf("no result within %v", within)
		return nil
	}
}

func wantNoConn(t *testing.T, done <-chan net.Conn, within time.Duration) {
	t.Helper()
	select {
	case conn := <-done:
		if conn != nil {
			conn.Close()
			t.Fatal("got a connection, want none")
		}
	case <-time.After(within):
		t.Fatalf("still trying after %v", within)
	}
}

// A direct hint that accepts the TCP connection and then sends nothing must
// not hold up the transfer for ever. Any host that completes every TCP
// handshake does this: some firewalls and proxies, or an unrelated machine
// at the same private address on the receiver's network.
func TestConnectGivesUpOnSilentPeer(t *testing.T) {
	setTransitTimeouts(t, farOff, 100*time.Millisecond)
	silent := newSilentListener(t)
	transport := newFileTransport(make([]byte, 32), "test-app", "")

	wantNoConn(t, connectResult(context.Background(), transport, silent.hint()), safetyLimit)
	silent.waitClosed(t)
}

// The same for a relay that accepts the connection and never answers.
func TestConnectGivesUpOnSilentRelay(t *testing.T) {
	setTransitTimeouts(t, farOff, 100*time.Millisecond)
	silent := newSilentListener(t)
	transport := newFileTransport(make([]byte, 32), "test-app", "")

	wantNoConn(t, connectResult(context.Background(), transport, silent.relayHint()), safetyLimit)
	silent.waitClosed(t)
}

// relayStandIn is a stand-in for a relay with the sender already waiting on
// it: it reads our request, says "ok", and then plays the sender's side of
// the handshake. It returns the address as a direct hint; wrap it in relayOf.
func relayStandIn(t *testing.T, transport *fileTransport) transitHintsV1 {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })

	accepted := make(chan net.Conn, 1)
	t.Cleanup(func() {
		select {
		case conn := <-accepted:
			conn.Close()
		default:
		}
	})

	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		accepted <- conn
		// "please relay <token> for side <side>\n"
		buf := make([]byte, 1)
		for {
			if _, err := conn.Read(buf); err != nil || buf[0] == '\n' {
				break
			}
		}
		conn.Write([]byte("ok\n"))
		conn.Write(transport.senderHandshakeHeader())
		io.ReadFull(conn, make([]byte, len(transport.receiverHandshakeHeader())))
		conn.Write([]byte("go\n"))
	}()

	return transitHintsV1{Hostname: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port}
}

// With a silent host among the direct hints the relay must still be reached:
// it is tried once the direct hints have had their time, while the silent
// host is still being waited on.
func TestConnectTriesRelayWhileDirectHintIsSilent(t *testing.T) {
	setTransitTimeouts(t, 100*time.Millisecond, farOff)
	silent := newSilentListener(t)
	transport := newFileTransport(make([]byte, 32), "test-app", "")
	relayHint := relayOf(relayStandIn(t, transport))

	wantConn(t, connectResult(context.Background(), transport, silent.hint(), relayHint), safetyLimit)
	silent.waitClosed(t)
}

// A slow peer is not a silent one. A sender only starts the handshake once
// it has heard our answer, which can take longer than the direct hints are
// given before the relay is tried; and it confirms a connection when it
// chooses. Neither delay may cost the transfer a connection that works.
func TestConnectAllowsSlowPeer(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		beforeStart, beforeGo time.Duration
	}{
		{"slow to start", 400 * time.Millisecond, 0},
		{"slow to confirm", 0, 400 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setTransitTimeouts(t, 100*time.Millisecond, farOff)
			transport := newFileTransport(make([]byte, 32), "test-app", "")
			hint := handshakePeer(t, transport, tc.beforeStart, tc.beforeGo)

			wantConn(t, connectResult(context.Background(), transport, hint), safetyLimit)
		})
	}
}

// The handshake's time limit must not stay on the connection: the transfer
// that follows has none, and a sender may pause for longer than that.
//
// The limit is long enough for a handshake on loopback however busy the
// machine, and a deadline left from it would have been set before connect
// returned, so it would pass within the limit of that.
func TestConnectLeavesNoDeadlineOnTheConnection(t *testing.T) {
	const handshakeLimit = time.Second
	setTransitTimeouts(t, farOff, handshakeLimit)
	transport := newFileTransport(make([]byte, 32), "test-app", "")
	hint := handshakePeer(t, transport, 0, 0)

	conn := wantConn(t, connectResult(context.Background(), transport, hint), safetyLimit)

	readDone := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1))
		readDone <- err
	}()
	select {
	case err := <-readDone:
		t.Fatalf("read on the established connection ended: %v", err)
	case <-time.After(handshakeLimit + handshakeLimit/2):
		// still waiting for data, past any deadline the handshake left
	}
}

// When every direct hint has failed there is nothing to wait for: the relay
// is tried at once, not after the time the direct hints were given.
func TestConnectTriesRelayAsSoonAsDirectHintsFail(t *testing.T) {
	setTransitTimeouts(t, farOff, farOff)
	transport := newFileTransport(make([]byte, 32), "test-app", "")

	// A port nothing listens on: the connection is refused.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := transitHintsV1{Type: "direct-tcp-v1", Hostname: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port}
	l.Close()

	relayHint := relayOf(relayStandIn(t, transport))

	wantConn(t, connectResult(context.Background(), transport, refused, relayHint), safetyLimit)
}

// A silent host among the hints must not cost the transfer the good one, or
// keep it waiting once the good one has connected.
func TestConnectPrefersWorkingPeerOverSilentOne(t *testing.T) {
	setTransitTimeouts(t, farOff, farOff)
	silent := newSilentListener(t)
	transport := newFileTransport(make([]byte, 32), "test-app", "")
	good := handshakePeer(t, transport, 0, 0)

	wantConn(t, connectResult(context.Background(), transport, silent.hint(), good), safetyLimit)

	// If the good peer won before the silent host was even reached, that
	// attempt was cancelled while connecting and there is nothing to
	// close. If it was reached, its connection must have been closed.
	select {
	case <-silent.accepted:
		silent.waitClosed(t)
	case <-time.After(200 * time.Millisecond):
	}
}

// Cancelling the caller's context must end the attempts at once, including
// those blocked reading from a silent peer or relay.
func TestConnectStopsWhenCancelled(t *testing.T) {
	for _, viaRelay := range []bool{false, true} {
		name := "direct"
		if viaRelay {
			name = "relay"
		}
		t.Run(name, func(t *testing.T) {
			setTransitTimeouts(t, farOff, farOff)
			silent := newSilentListener(t)
			transport := newFileTransport(make([]byte, 32), "test-app", "")

			hint := silent.hint()
			if viaRelay {
				hint = silent.relayHint()
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := connectResult(ctx, transport, hint)

			silent.waitAccepted(t)
			cancel()

			wantNoConn(t, done, safetyLimit)
			silent.waitClosed(t)
		})
	}
}

// While a sender is connecting to its transit relay, cancelling must stop
// it. The attempt used to run until the operating system gave up, more than
// a minute for an address that drops packets.
func TestSendStopsDialingRelayWhenCancelled(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()

	// A relay that never answers the connection attempt.
	dialling := make(chan struct{})
	orig := dialRelay
	dialRelay = func(ctx context.Context, addr string) (net.Conn, error) {
		close(dialling)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	defer func() { dialRelay = orig }()

	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: "relay.invalid:4001"}
	receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: "relay.invalid:4001"}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	code, resultCh, err := sender.SendFile(ctx, "file.txt", bytes.NewReader([]byte("data")))
	if err != nil {
		t.Fatal(err)
	}

	recvCtx, recvCancel := context.WithTimeout(context.Background(), safetyLimit)
	defer recvCancel()
	go receiver.Receive(recvCtx, code)

	select {
	case <-dialling:
	case <-time.After(safetyLimit):
		t.Fatal("the sender never tried to reach its relay")
	}
	cancel()

	select {
	case result := <-resultCh:
		if !errors.Is(result.Error, context.Canceled) {
			t.Fatalf("send reported %v, want context.Canceled", result.Error)
		}
	case <-time.After(safetyLimit):
		t.Fatal("sender still busy after it was cancelled")
	}
}

// Cancelling a receive while it is trying to reach the sender must end the
// Read, with the context's error. The attempts used to run under a context
// of their own, which nothing could cancel.
func TestReceiveCancelWhileConnecting(t *testing.T) {
	testDisableLocalListener = true
	defer func() { testDisableLocalListener = false }()
	setTransitTimeouts(t, farOff, farOff)

	rs := rendezvousservertest.NewServer()
	defer rs.Close()

	// The sender's relay accepts connections and never pairs them, so the
	// receiver, which has no other hint, waits on it.
	silent := newSilentListener(t)
	relayAddr := silent.l.Addr().String()

	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}
	receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}

	sendCtx, sendCancel := context.WithCancel(context.Background())
	defer sendCancel()
	code, _, err := sender.SendFile(sendCtx, "file.txt", bytes.NewReader([]byte("data")))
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
		_, err := msg.Read(make([]byte, 16))
		readErr <- err
	}()

	// One connection from the sender, one from the receiver.
	silent.waitAccepted(t)
	silent.waitAccepted(t)
	cancel()

	select {
	case err := <-readErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Read returned %v, want context.Canceled", err)
		}
	case <-time.After(safetyLimit):
		t.Fatal("Read still blocked after the context was cancelled")
	}

	// A further Read reports the same thing rather than using a transfer
	// that was never set up.
	if _, err := msg.Read(make([]byte, 16)); !errors.Is(err, context.Canceled) {
		t.Fatalf("second Read returned %v, want context.Canceled", err)
	}
}

// Cancelling a receive that is waiting for data from a stalled sender must
// end the Read, with the context's error.
func TestReceiveCancelWhileSenderIsStalled(t *testing.T) {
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
	if _, err := io.ReadFull(msg, make([]byte, 16*1024)); err != nil {
		t.Fatal(err)
	}

	readErr := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, msg)
		readErr <- err
	}()

	time.Sleep(200 * time.Millisecond)
	cancel()

	select {
	case err := <-readErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Read returned %v, want context.Canceled", err)
		}
	case <-time.After(safetyLimit):
		t.Fatal("Read still blocked after the context was cancelled")
	}
}

// A Read after the transit connection could not be established has to
// report that again. It used to go on with a transfer that was never set up.
func TestReadAgainAfterFailedConnect(t *testing.T) {
	testDisableLocalListener = true
	defer func() { testDisableLocalListener = false }()

	rs := rendezvousservertest.NewServer()
	defer rs.Close()
	// Stands in for the sender's relay; closed below to refuse the receiver.
	relay := newSilentListener(t)
	relayAddr := relay.l.Addr().String()

	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}
	receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}

	ctx, cancel := context.WithTimeout(context.Background(), safetyLimit)
	defer cancel()

	code, _, err := sender.SendFile(ctx, "file.txt", bytes.NewReader([]byte("data")))
	if err != nil {
		t.Fatal(err)
	}
	msg, err := receiver.Receive(ctx, code)
	if err != nil {
		t.Fatal(err)
	}

	// The only hint is the relay, and it is gone: connecting is refused.
	relay.l.Close()

	_, firstErr := msg.Read(make([]byte, 16))
	if firstErr == nil {
		t.Fatal("Read succeeded with no way to reach the sender")
	}
	_, secondErr := msg.Read(make([]byte, 16))
	if secondErr == nil || secondErr.Error() != firstErr.Error() {
		t.Fatalf("second Read returned %v, want the first error again (%v)", secondErr, firstErr)
	}
}

// sizedReader is a file of a stated size whose content comes from r. Seek
// only supports what SendFile uses it for, finding the size.
type sizedReader struct {
	r    io.Reader
	size int64
}

func (s *sizedReader) Read(p []byte) (int, error) { return s.r.Read(p) }

func (s *sizedReader) Seek(offset int64, whence int) (int64, error) {
	if whence == io.SeekEnd {
		return s.size, nil
	}
	return 0, nil
}

// Every connection one transfer makes to a relay names the same side. A
// relay pairs connections that give the same token and different sides, so
// with a side per connection it could pair two of ours with each other.
func TestRelayHandshakeUsesOneSidePerTransfer(t *testing.T) {
	transport := newFileTransport(make([]byte, 32), "test-app", "")
	first, second := transport.relayHandshakeHeader(), transport.relayHandshakeHeader()
	if !bytes.Equal(first, second) {
		t.Errorf("two requests from one transfer differ:\n%s%s", first, second)
	}

	other := newFileTransport(make([]byte, 32), "test-app", "")
	if bytes.Equal(first, other.relayHandshakeHeader()) {
		t.Error("two transfers presented the same side")
	}
}

// close releases what listen and listenRelay opened.
func TestTransportCloseReleasesListenerAndRelayConn(t *testing.T) {
	relay := newSilentListener(t)

	transport := newFileTransport(make([]byte, 32), "test-app", relay.l.Addr().String())
	if err := transport.listen(); err != nil {
		t.Fatal(err)
	}
	if err := transport.listenRelay(context.Background()); err != nil {
		t.Fatal(err)
	}
	relay.waitAccepted(t)
	listener := transport.listener

	transport.close()

	relay.waitClosed(t)
	// Asking the listener itself: another process may have been given the
	// port by now.
	if conn, err := listener.Accept(); err == nil {
		conn.Close()
		t.Fatal("the listener still accepts connections after close")
	}
}
