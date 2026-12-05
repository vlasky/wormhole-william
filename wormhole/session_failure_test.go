package wormhole

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/rendezvous/rendezvousservertest"
	"nhooyr.io/websocket"
)

// sessionFault says where the rendezvous session of one side of a transfer
// is made to fail: refuse is set, or one or both of failAfterOwn and
// failAfterPeer. With both, the session fails once both have happened.
type sessionFault struct {
	// refuse picks the command that the server acks and then refuses, as
	// it does a command it will not carry out. The command is not passed
	// on.
	refuse func(cmd map[string]interface{}) bool
	// failAfterOwn picks the command after whose ack the server reports
	// an error that quotes no command.
	failAfterOwn func(cmd map[string]interface{}) bool
	// failAfterPeer is the phase of the message from the other side after
	// which the server reports such an error.
	failAfterPeer string
	// hold picks the messages from the other side that are kept from this
	// side, so that it is still waiting for them when the session fails.
	hold func(phase string) bool
}

// faultProxy stands between one side of a transfer and the rendezvous
// server, and makes that side's session fail as a sessionFault says.
type faultProxy struct {
	url string
	// fired is closed when the session has been made to fail.
	fired chan struct{}
	// after receives the commands the side sends from then on.
	after chan map[string]interface{}
}

const faultReason = "not for you"
const faultError = "rendezvous server error: " + faultReason

func newFaultProxy(t *testing.T, url string, fault sessionFault) *faultProxy {
	t.Helper()
	p := &faultProxy{
		fired: make(chan struct{}),
		after: make(chan map[string]interface{}, 64),
	}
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

		var (
			mu      sync.Mutex
			side    string
			ackID   string
			didFire bool
			// ownAcked and peerSeen record that what failAfterOwn and
			// failAfterPeer name has happened.
			ownAcked, peerSeen bool
		)
		// fire is called with mu held.
		fire := func() {
			if !didFire {
				didFire = true
				close(p.fired)
			}
		}
		strayError, _ := json.Marshal(map[string]interface{}{"type": "error", "error": faultReason})

		go func() {
			defer cancel()
			for {
				typ, data, err := server.Read(ctx)
				if err != nil {
					return
				}
				var m map[string]interface{}
				json.Unmarshal(data, &m)
				phase, _ := m["phase"].(string)

				mu.Lock()
				fromPeer := m["type"] == "message" && m["side"] != side
				if m["type"] == "ack" && ackID != "" && m["id"] == ackID {
					ownAcked = true
				}
				if fromPeer && phase == fault.failAfterPeer {
					peerSeen = true
				}
				failNow := !didFire && fault.refuse == nil &&
					(ownAcked || fault.failAfterOwn == nil) &&
					(peerSeen || fault.failAfterPeer == "")
				if failNow {
					// before the side is given this message: what it
					// sends on seeing it comes after the failure
					fire()
				}
				mu.Unlock()

				if fromPeer && fault.hold != nil && fault.hold(phase) {
					continue
				}
				if client.Write(ctx, typ, data) != nil {
					return
				}
				if failNow {
					if client.Write(ctx, websocket.MessageText, strayError) != nil {
						return
					}
				}
			}
		}()

		for {
			typ, data, err := client.Read(ctx)
			if err != nil {
				return
			}
			var m map[string]interface{}
			json.Unmarshal(data, &m)

			mu.Lock()
			if m["type"] == "bind" {
				side, _ = m["side"].(string)
			}
			refuse := false
			if didFire {
				select {
				case p.after <- m:
				default:
				}
			} else if fault.refuse != nil && fault.refuse(m) {
				refuse = true
				fire()
			} else if fault.failAfterOwn != nil && fault.failAfterOwn(m) {
				ackID, _ = m["id"].(string)
			}
			mu.Unlock()

			if refuse {
				ack, _ := json.Marshal(map[string]interface{}{"type": "ack", "id": m["id"]})
				refusal, _ := json.Marshal(map[string]interface{}{"type": "error", "error": faultReason, "orig": m})
				if client.Write(ctx, websocket.MessageText, ack) != nil || client.Write(ctx, websocket.MessageText, refusal) != nil {
					return
				}
				continue
			}
			if server.Write(ctx, typ, data) != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	p.url = "ws" + strings.TrimPrefix(srv.URL, "http")
	return p
}

// goodbye waits for the side's close, and returns it and whether the side
// sent a message for the other side between the failure and the close.
func (p *faultProxy) goodbye(t *testing.T) (closeCmd map[string]interface{}, notice bool) {
	t.Helper()
	for {
		select {
		case m := <-p.after:
			switch m["type"] {
			case "add":
				notice = true
			case "close":
				return m, notice
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the server was not told goodbye after the session failed")
		}
	}
}

func command(cmdType string) func(map[string]interface{}) bool {
	return func(cmd map[string]interface{}) bool { return cmd["type"] == cmdType }
}

func addOf(phase string) func(map[string]interface{}) bool {
	return func(cmd map[string]interface{}) bool { return cmd["type"] == "add" && cmd["phase"] == phase }
}

func phaseIs(want string) func(string) bool {
	return func(phase string) bool { return phase == want }
}

func numbered(phase string) bool {
	_, err := strconv.Atoi(phase)
	return err == nil
}

// startSend starts a transfer of the given kind: text, file or directory.
func startSend(ctx context.Context, c *Client, kind string) (string, chan SendResult, error) {
	content := []byte("some data")
	switch kind {
	case "text":
		return c.SendText(ctx, "hello")
	case "file":
		return c.SendFile(ctx, "file.txt", bytes.NewReader(content))
	default:
		return c.SendDirectory(ctx, "dir", []DirectoryEntry{{
			Path: "dir/file.txt",
			Reader: func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(content)), nil
			},
		}})
	}
}

// receiveAll receives a transfer and reads it to the end, or, with reject,
// rejects it if it is not a text message. It returns what it read.
func receiveAll(ctx context.Context, c *Client, code string, reject bool) (string, error) {
	msg, err := c.Receive(ctx, code)
	if err != nil {
		return "", err
	}
	if reject && msg.Type != TransferText {
		return "", msg.Reject()
	}
	data, err := io.ReadAll(msg)
	return string(data), err
}

type sessionOutcome struct {
	text string
	err  error
}

// How the other side fares when one side's session fails.
const (
	peerNotTold  = ""      // it hears nothing, and waits
	peerFails    = "fails" // it fails promptly, with one error or another
	peerSucceeds = "ok"    // it has what it needed already
)

type sessionFailureCase struct {
	name  string
	kinds string
	fault func(kind string) sessionFault
	// reject has the receiver reject the offer where it would read it.
	reject bool
	// notice is whether the failing side has a message for the other side
	// to send before it closes.
	notice bool
	// peer is how the other side fares: one of the constants above, or
	// the error it reports.
	peer func(kind string) string
	// succeeds marks the case in which the failing side reports success.
	succeeds bool
	// maySucceed marks the cases in which the failing side's last call
	// is its message to the other side. If that message is delivered
	// before the client has read the server's error, the call has done
	// what it was for and reports success; otherwise it reports the
	// server's reason. The other side is told either way.
	maySucceed bool
}

func always(peer string) func(string) string {
	return func(string) string { return peer }
}

// offerPhase is the phase of the sender's offer: a file or directory offer
// comes after the sender's transit message.
func offerPhase(kind string) string {
	if kind == "text" {
		return "0"
	}
	return "1"
}

// runSessionFailure runs one transfer in which the session of the sender or
// of the receiver fails, and checks that the side reports the server's
// reason promptly, that the server is told goodbye over the connection, and
// what becomes of the other side. Neither side can reach the other for the
// data, so nothing here ends because a transfer got under way, and the
// limits on connecting are far longer than the test.
func runSessionFailure(t *testing.T, failing, kind string, tc sessionFailureCase) {
	testDisableLocalListener = true
	defer func() { testDisableLocalListener = false }()
	setTransitTimeouts(t, time.Minute, time.Minute)

	rs := rendezvousservertest.NewServer()
	defer rs.Close()
	silent := newSilentListener(t)
	relayAddr := silent.l.Addr().String()

	proxy := newFaultProxy(t, rs.WebSocketURL(), tc.fault(kind))
	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}
	receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}
	if failing == "sender" {
		sender.RendezvousURL = proxy.url
	} else {
		receiver.RendezvousURL = proxy.url
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	peerCtx, peerCancel := context.WithCancel(ctx)
	defer peerCancel()

	sent := make(chan sessionOutcome, 1)
	received := make(chan sessionOutcome, 1)

	sendCtx, recvCtx := ctx, peerCtx
	if failing == "receiver" {
		sendCtx, recvCtx = peerCtx, ctx
	}
	code, resultCh, err := startSend(sendCtx, &sender, kind)
	if err != nil {
		// The sender's session failed before it had a code to give.
		sent <- sessionOutcome{err: err}
		received <- sessionOutcome{}
	} else {
		go func() {
			result, ok := <-resultCh
			if !ok {
				t.Error("the sender's result channel was closed without a result")
			}
			sent <- sessionOutcome{err: result.Error}
		}()
		go func() {
			text, err := receiveAll(recvCtx, &receiver, code, tc.reject)
			received <- sessionOutcome{text: text, err: err}
		}()
	}

	ours, theirs := sent, received
	if failing == "receiver" {
		ours, theirs = received, sent
	}

	select {
	case <-proxy.fired:
	case <-time.After(20 * time.Second):
		t.Fatal("the transfer did not get as far as the point where the session fails")
	}
	failedAt := time.Now()

	var outcome sessionOutcome
	select {
	case outcome = <-ours:
	case <-time.After(10 * time.Second):
		t.Fatalf("the %s reported nothing within 10s of its session failing", failing)
	}
	if took := time.Since(failedAt); took > 5*time.Second {
		t.Errorf("the %s took %v to report that its session had failed", failing, took)
	}
	if tc.succeeds {
		if outcome.err != nil || outcome.text != "hello" {
			t.Fatalf("the %s reported %q, %v, want the text and no error", failing, outcome.text, outcome.err)
		}
	} else if tc.maySucceed && outcome.err == nil {
		// see maySucceed
	} else if outcome.err == nil || outcome.err.Error() != faultError {
		t.Fatalf("the %s reported %v, want %q", failing, outcome.err, faultError)
	}

	closeCmd, notice := proxy.goodbye(t)
	wantMood := "errory"
	if tc.succeeds || (tc.maySucceed && outcome.err == nil) {
		wantMood = "happy"
	}
	if closeCmd["mood"] != wantMood {
		t.Errorf("the %s closed with the mood %v, want %s", failing, closeCmd["mood"], wantMood)
	}
	if notice != tc.notice {
		t.Errorf("a message for the other side after the failure: %v, want %v", notice, tc.notice)
	}

	if err != nil {
		return
	}
	switch peer := tc.peer(kind); peer {
	case peerNotTold:
		select {
		case got := <-theirs:
			t.Fatalf("the other side ended with %q, %v, want it still waiting", got.text, got.err)
		default:
		}
		peerCancel()
		<-theirs
	default:
		var got sessionOutcome
		select {
		case got = <-theirs:
		case <-time.After(10 * time.Second):
			t.Fatalf("the other side is still waiting 10s after the %s failed", failing)
		}
		switch peer {
		case peerSucceeds:
			if got.err != nil {
				t.Fatalf("the other side reported %v, want success", got.err)
			}
		case peerFails:
			if got.err == nil {
				t.Fatal("the other side reported success")
			}
		default:
			if got.err == nil || got.err.Error() != peer {
				t.Fatalf("the other side reported %v, want %q", got.err, peer)
			}
		}
	}
}

func kindsOf(tc sessionFailureCase) []string {
	if tc.kinds == "" {
		return []string{"text", "file", "directory"}
	}
	return strings.Fields(tc.kinds)
}

// A sender whose rendezvous session fails reports the server's reason, at
// whatever point of the transfer that happens: when the server refuses one
// of its commands, which it acks first, and when the session fails while the
// sender waits for the receiver. If it has got far enough to be able to, it
// tells the receiver, and it closes the mailbox, over the connection that
// is still up.
func TestSenderReportsASessionFailureInEveryPhase(t *testing.T) {
	const senderGone = "TransferError: sender could not complete the transfer"
	for _, tc := range []sessionFailureCase{
		{
			name:  "bind refused",
			fault: func(string) sessionFault { return sessionFault{refuse: command("bind")} },
			peer:  always(peerNotTold),
		},
		{
			name:  "open refused",
			fault: func(string) sessionFault { return sessionFault{refuse: command("open")} },
			peer:  always(peerNotTold),
		},
		{
			name:  "pake refused",
			fault: func(string) sessionFault { return sessionFault{refuse: addOf("pake")} },
			peer:  always(peerNotTold),
		},
		{
			name: "fails while waiting for the pake",
			fault: func(string) sessionFault {
				return sessionFault{failAfterOwn: addOf("pake"), hold: phaseIs("pake")}
			},
			peer: always(peerNotTold),
		},
		{
			name:   "version refused",
			fault:  func(string) sessionFault { return sessionFault{refuse: addOf("version")} },
			notice: true,
			// It is sent our error where it expects our version.
			peer: always(peerFails),
		},
		{
			name: "fails while waiting for the version",
			fault: func(string) sessionFault {
				return sessionFault{failAfterOwn: addOf("version"), hold: phaseIs("version")}
			},
			notice: true,
			peer:   always(senderGone),
		},
		{
			name:   "transit message refused",
			kinds:  "file directory",
			fault:  func(string) sessionFault { return sessionFault{refuse: addOf("0")} },
			notice: true,
			peer:   always(senderGone),
		},
		{
			name:   "offer refused",
			fault:  func(kind string) sessionFault { return sessionFault{refuse: addOf(offerPhase(kind))} },
			notice: true,
			peer:   always(senderGone),
		},
		{
			name: "fails while waiting for the answer",
			fault: func(kind string) sessionFault {
				return sessionFault{failAfterOwn: addOf(offerPhase(kind)), hold: numbered}
			},
			notice: true,
			peer: func(kind string) string {
				if kind == "text" {
					// The offer is the text, and it was delivered.
					return peerSucceeds
				}
				return senderGone
			},
		},
		{
			// The receiver's answer is its second numbered message.
			name:   "fails while waiting for the receiver to connect",
			kinds:  "file directory",
			fault:  func(string) sessionFault { return sessionFault{failAfterPeer: "1"} },
			notice: true,
			peer:   always(senderGone),
		},
	} {
		for _, kind := range kindsOf(tc) {
			t.Run(tc.name+"/"+kind, func(t *testing.T) {
				runSessionFailure(t, "sender", kind, tc)
			})
		}
	}
}

// The same for a receiver, up to and including the time it spends deciding
// on an offer and the time between its answer and the transit connection.
// One case is different: a receiver of a text message whose answer the
// server refuses has the text, and reports success; the sender then waits.
func TestReceiverReportsASessionFailureInEveryPhase(t *testing.T) {
	const receiverGone = "TransferError: receiver could not complete the transfer"
	for _, tc := range []sessionFailureCase{
		{
			name:  "bind refused",
			fault: func(string) sessionFault { return sessionFault{refuse: command("bind")} },
			peer:  always(peerNotTold),
		},
		{
			name:  "open refused",
			fault: func(string) sessionFault { return sessionFault{refuse: command("open")} },
			peer:  always(peerNotTold),
		},
		{
			name:  "pake refused",
			fault: func(string) sessionFault { return sessionFault{refuse: addOf("pake")} },
			peer:  always(peerNotTold),
		},
		{
			name: "fails while waiting for the pake",
			fault: func(string) sessionFault {
				return sessionFault{failAfterOwn: addOf("pake"), hold: phaseIs("pake")}
			},
			peer: always(peerNotTold),
		},
		{
			name:   "version refused",
			fault:  func(string) sessionFault { return sessionFault{refuse: addOf("version")} },
			notice: true,
			peer:   always(peerFails),
		},
		{
			name: "fails while waiting for the version",
			fault: func(string) sessionFault {
				return sessionFault{failAfterOwn: addOf("version"), hold: phaseIs("version")}
			},
			notice: true,
			peer:   always(receiverGone),
		},
		{
			name: "fails while waiting for the offer",
			fault: func(string) sessionFault {
				return sessionFault{failAfterOwn: addOf("version"), failAfterPeer: "version", hold: numbered}
			},
			notice: true,
			peer:   always(receiverGone),
		},
		{
			name:     "answer to a text message refused",
			kinds:    "text",
			fault:    func(string) sessionFault { return sessionFault{refuse: addOf("0")} },
			succeeds: true,
			peer:     always(peerNotTold),
		},
		{
			// Receive has returned the offer by then, or is about to:
			// the next call is the Read.
			name:   "transit message refused, then Read",
			kinds:  "file directory",
			fault:  func(string) sessionFault { return sessionFault{refuse: addOf("0")} },
			notice: true,
			peer:   always(receiverGone),
		},
		{
			name:   "transit message refused, then Reject",
			kinds:  "file directory",
			fault:  func(string) sessionFault { return sessionFault{refuse: addOf("0")} },
			reject: true,
			// Reject may be under way before the refusal is read.
			maySucceed: true,
			notice:     true,
			peer:       always("TransferError: transfer rejected"),
		},
		{
			name:   "fails while deciding, then Read",
			kinds:  "file directory",
			fault:  func(string) sessionFault { return sessionFault{failAfterOwn: addOf("0")} },
			notice: true,
			peer:   always(receiverGone),
		},
		{
			name:       "fails while deciding, then Reject",
			kinds:      "file directory",
			fault:      func(string) sessionFault { return sessionFault{failAfterOwn: addOf("0")} },
			reject:     true,
			maySucceed: true,
			notice:     true,
			peer:       always("TransferError: transfer rejected"),
		},
		{
			name:   "answer refused",
			kinds:  "file directory",
			fault:  func(string) sessionFault { return sessionFault{refuse: addOf("1")} },
			notice: true,
			peer:   always(receiverGone),
		},
		{
			name:   "fails while connecting to the sender",
			kinds:  "file directory",
			fault:  func(string) sessionFault { return sessionFault{failAfterOwn: addOf("1")} },
			notice: true,
			peer:   always(receiverGone),
		},
	} {
		for _, kind := range kindsOf(tc) {
			t.Run(tc.name+"/"+kind, func(t *testing.T) {
				runSessionFailure(t, "receiver", kind, tc)
			})
		}
	}
}

// An error from the server that comes after a transfer has succeeded and
// been reported does not turn it into a failure, and the server is still
// told goodbye, happily.
func TestServerErrorAfterASuccessDoesNotUndoIt(t *testing.T) {
	for _, failing := range []string{"sender", "receiver"} {
		t.Run(failing, func(t *testing.T) {
			rs := rendezvousservertest.NewServer()
			defer rs.Close()

			// For the sender, right after the receiver's answer has
			// been delivered; for the receiver, right after its answer
			// has been acked.
			fault := sessionFault{failAfterPeer: "0"}
			if failing == "receiver" {
				fault = sessionFault{failAfterOwn: addOf("0")}
			}
			proxy := newFaultProxy(t, rs.WebSocketURL(), fault)
			sender := Client{RendezvousURL: rs.WebSocketURL()}
			receiver := Client{RendezvousURL: rs.WebSocketURL()}
			if failing == "sender" {
				sender.RendezvousURL = proxy.url
			} else {
				receiver.RendezvousURL = proxy.url
			}

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			code, resultCh, err := sender.SendText(ctx, "hello")
			if err != nil {
				t.Fatal(err)
			}
			text, err := receiveAll(ctx, &receiver, code, false)
			if err != nil || text != "hello" {
				t.Fatalf("the receiver got %q, %v", text, err)
			}
			select {
			case result, ok := <-resultCh:
				if !ok || !result.OK || result.Error != nil {
					t.Fatalf("the sender reported %+v (sent %v), want success", result, ok)
				}
			case <-ctx.Done():
				t.Fatal("the sender reported nothing")
			}
			select {
			case result, ok := <-resultCh:
				if ok {
					t.Fatalf("the sender reported a second result: %+v", result)
				}
			case <-ctx.Done():
				t.Fatal("the sender's result channel was left open")
			}

			select {
			case <-proxy.fired:
			case <-ctx.Done():
				t.Fatal("the server's error was never sent")
			}
			if closeCmd, _ := proxy.goodbye(t); closeCmd["mood"] != "happy" {
				t.Fatalf("the %s closed with the mood %v, want happy", failing, closeCmd["mood"])
			}
		})
	}
}
