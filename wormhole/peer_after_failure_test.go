package wormhole

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/rendezvous/rendezvousservertest"
)

// runPeerErrorAfterFailure runs a file or directory transfer up to the point
// where the receiver has said "ok" and neither side can reach the other for
// the data. The rendezvous session of the side named then fails in the way
// how says, without the connection to the server being lost, and the other
// side cancels, which it reports over the mailbox: in that order, or with
// faultFirst false in the other. The side named has to return the other
// side's error, promptly.
func runPeerErrorAfterFailure(t *testing.T, side, kind, how string, faultFirst bool) {
	testDisableLocalListener = true
	defer func() { testDisableLocalListener = false }()
	// far longer than the test: nothing here ends by a time limit
	setTransitTimeouts(t, time.Minute, time.Minute)

	rs := rendezvousservertest.NewServer()
	defer rs.Close()
	relayAddr := newSilentListener(t).l.Addr().String()

	// The receiver's answer is its second numbered message, and the error
	// of either side its third.
	var fault sessionFault
	switch {
	case !faultFirst:
		fault = sessionFault{failAfterPeer: "2"}
	case side == "sender":
		fault = sessionFault{failAfterPeer: "1"}
	default:
		fault = sessionFault{failAfterOwn: addOf("1")}
	}
	fault.how = how
	proxy := newFaultProxy(t, rs.WebSocketURL(), fault)

	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}
	receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}
	want := "TransferError: receiver cancelled the transfer"
	if side == "sender" {
		sender.RendezvousURL = proxy.url
	} else {
		receiver.RendezvousURL = proxy.url
		want = "TransferError: sender cancelled the transfer"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	peerCtx, peerCancel := context.WithCancel(ctx)
	defer peerCancel()
	sendCtx, recvCtx := ctx, peerCtx
	if side == "receiver" {
		sendCtx, recvCtx = peerCtx, ctx
	}

	code, resultCh, err := startSend(sendCtx, &sender, kind)
	if err != nil {
		t.Fatal(err)
	}
	sent := make(chan error, 1)
	received := make(chan error, 1)
	go func() {
		result := <-resultCh
		sent <- result.Error
	}()
	go func() {
		msg, err := receiver.Receive(recvCtx, code)
		if err != nil {
			received <- err
			return
		}
		_, err = io.ReadAll(msg)
		received <- err
	}()
	ours, theirs := sent, received
	if side == "receiver" {
		ours, theirs = received, sent
	}

	if faultFirst {
		// The failure is with the side, on the connection, before
		// anything that the other side sends from here on.
		select {
		case <-proxy.fired:
		case <-time.After(20 * time.Second):
			t.Fatal("the transfer did not get as far as the answer")
		}
	} else if side == "sender" {
		// the sender has been given the answer
		proxy.waitSeen(t, "peer 1")
	} else {
		// the receiver's answer is confirmed
		proxy.waitSeen(t, "ack 1")
	}
	select {
	case err := <-ours:
		t.Fatalf("the %s ended with %v before the other side gave up", side, err)
	case err := <-theirs:
		t.Fatalf("the other side ended with %v before it was cancelled", err)
	case <-time.After(50 * time.Millisecond):
	}

	peerCancel()
	cancelledAt := time.Now()
	select {
	case err := <-ours:
		if err == nil || err.Error() != want {
			t.Fatalf("the %s returned %v, want %q", side, err, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the %s is still waiting 10s after the other side said that it had given up", side)
	}
	if took := time.Since(cancelledAt); took > 5*time.Second {
		t.Errorf("the %s took %v to act on the other side's error", side, took)
	}
	select {
	case <-proxy.fired:
	case <-time.After(5 * time.Second):
		t.Fatal("the transfer ended without the session having been made to fail")
	}
	<-theirs
}

// A rendezvous session that fails once the receiver has said "ok" does not
// stop the transfer, see TestTransferSurvivesTheRendezvousServer, and it must
// not make a side deaf to the other either. The connection to the server is
// still there, and the other side may yet say over it that it has given up:
// a sender that is waiting for the receiver to connect, and a receiver that
// is trying to, then return that error at once, as they did before the
// session could fail. The session fails by an error from the server that
// quotes no command, by something that is not the protocol, and by the late
// refusal of a message that was confirmed long before.
//
// From 42fd6a6 on the collector of mailbox messages stopped at the failure
// and what the other side said afterwards was never read: the sender waited
// until its caller ended it, and the receiver until a time limit.
//
// The cases in which the other side's error comes first are guards: they
// pass on that code too.
func TestPeerErrorIsHeardAfterASessionFailure(t *testing.T) {
	for _, side := range []string{"sender", "receiver"} {
		for _, kind := range []string{"file", "directory"} {
			for _, how := range []string{faultStrayError, faultUndecodable, faultLateRefusal} {
				for _, order := range []string{"failure first", "peer error first"} {
					if raceEnabled && (kind == "directory" || order != "failure first") {
						// With the race detector the cases that show
						// the fault, for a file. Everything is run
						// without it.
						continue
					}
					t.Run(side+"/"+kind+"/"+how+"/"+order, func(t *testing.T) {
						runPeerErrorAfterFailure(t, side, kind, how, order == "failure first")
					})
				}
			}
		}
	}
}

// A server that stops making sense just as a side says goodbye to it holds
// nothing up: the close is answered with something that is not the protocol,
// and the receiver of a text message, the first Read of a file, a Reject and
// the sender's clean-up all finish at once. From 42fd6a6 on each of them
// waited ten seconds for a confirmation that such a server will not send;
// the code before that stopped reading at such a message, and did not wait.
func TestServerThatStopsMakingSenseAtTheCloseHoldsUpNothing(t *testing.T) {
	const limit = 5 * time.Second

	run := func(t *testing.T, garbled, kind string, reject bool) {
		testDisableLocalListener = true
		defer func() { testDisableLocalListener = false }()
		rs := rendezvousservertest.NewServer()
		defer rs.Close()
		relayServer := newTestRelayServer()
		defer relayServer.close()

		proxy := newFaultProxy(t, rs.WebSocketURL(), sessionFault{garble: command("close")})
		sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}
		receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}
		if garbled == "sender" {
			sender.RendezvousURL = proxy.url
		} else {
			receiver.RendezvousURL = proxy.url
		}

		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		code, resultCh, err := startSend(ctx, &sender, kind)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		msg, err := receiver.Receive(ctx, code)
		if err != nil {
			t.Fatalf("Receive returned %v", err)
		}
		if took := time.Since(start); took > limit {
			t.Errorf("Receive took %v", took)
		}

		start = time.Now()
		if reject {
			if err := msg.Reject(); err != nil {
				t.Fatalf("Reject returned %v", err)
			}
		} else {
			got, err := io.ReadAll(msg)
			if err != nil {
				t.Fatalf("Read returned %v", err)
			}
			want := []byte("some data")
			if kind == "text" {
				want = []byte("hello")
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("the receiver got %q, want %q", got, want)
			}
		}
		if took := time.Since(start); took > limit {
			t.Errorf("the receiver took %v over the offer", took)
		}

		select {
		case result := <-resultCh:
			if reject {
				if result.Error == nil || result.Error.Error() != "TransferError: transfer rejected" {
					t.Fatalf("the sender reported %+v, want the rejection", result)
				}
			} else if !result.OK {
				t.Fatalf("the sender reported %+v, want success", result)
			}
		case <-time.After(limit):
			t.Fatal("the sender reported nothing")
		}

		// The side has let go of the server: for a sender, whose result
		// does not wait for the goodbye, this is where a wait shows.
		select {
		case <-proxy.fired:
		case <-time.After(limit):
			t.Fatalf("the %s did not send its close", garbled)
		}
		select {
		case <-proxy.gone:
		case <-time.After(limit):
			t.Fatalf("the %s still has its connection to the server %v after its close was answered with nonsense", garbled, limit)
		}
	}

	t.Run("receiver of a text message", func(t *testing.T) { run(t, "receiver", "text", false) })
	t.Run("first Read of a file", func(t *testing.T) { run(t, "receiver", "file", false) })
	t.Run("Reject", func(t *testing.T) { run(t, "receiver", "file", true) })
	t.Run("sender of a text message", func(t *testing.T) { run(t, "sender", "text", false) })
	t.Run("sender of a file", func(t *testing.T) { run(t, "sender", "file", false) })
	t.Run("sender of a rejected file", func(t *testing.T) { run(t, "sender", "file", true) })
}
