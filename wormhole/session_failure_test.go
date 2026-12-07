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

	"github.com/psanford/wormhole-william/rendezvous"
	"github.com/psanford/wormhole-william/rendezvous/rendezvousservertest"
	"nhooyr.io/websocket"
)

// lessUnderRace returns n, or with the race detector, under which everything
// here takes several times as long, the smaller number less. It is for
// tests that repeat the same thing: the repeats lose nothing by being fewer
// there, since the full number is run without the detector.
func lessUnderRace(n, less int) int {
	if raceEnabled {
		return less
	}
	return n
}

// safetyLimit is how long a test waits for something that happens unless
// the library is at fault. It is no measure of speed, and is far longer than
// anything takes on a slow machine.
const safetyLimit = 30 * time.Second

// farOff is a time limit of the library that a test is not about, set
// beyond safetyLimit so that the test can never run into it.
const farOff = 10 * time.Minute

// What a faultProxy does to its side when the time comes.
const (
	// the server reports an error that quotes no command
	faultStrayError = "error"
	// the connection to the server is lost
	faultLost = "lost"
	// a message that makes no sense comes over the mailbox
	faultJunkMessage = "junk"
	// the server sends something that is not the protocol at all
	faultUndecodable = "undecodable"
	// the server refuses, late, the first numbered message that the side
	// added, which it confirmed long before
	faultLateRefusal = "late refusal"
	// with ackLost: no ack comes, and nothing else
	faultNoAck = "no ack"
	// with ackLost: the server refuses the command in place of its ack
	faultRefusal = "refusal"
)

// notTheProtocol is a frame that no rendezvous server sends.
const notTheProtocol = "<html><body>It works!</body></html>"

// sessionFault says what goes wrong with the rendezvous session of one side
// of a transfer, and when.
//
// With refuse set, the server acks the command that refuse picks and then
// refuses it. Otherwise how says what happens, and failAfterOwn and
// failAfterPeer say when: once everything that they name has happened. With
// neither set it happens when the test calls failNow.
type sessionFault struct {
	// refuse picks the command that the server acks and then refuses, as
	// it does a command it will not carry out. The command is not passed
	// on.
	refuse func(cmd map[string]interface{}) bool
	// garble picks the command that is answered with something that is
	// not the protocol, and nothing else. The command is not passed on.
	garble func(cmd map[string]interface{}) bool
	// how is one of the fault constants; empty means faultStrayError.
	how string
	// failAfterOwn picks the command of this side whose ack is waited for.
	failAfterOwn func(cmd map[string]interface{}) bool
	// failAfterPeer is the phase of the message from the other side whose
	// delivery is waited for.
	failAfterPeer string
	// hold picks the messages from the other side that are kept from this
	// side, so that it is still waiting for them when the session fails.
	hold func(phase string) bool
	// ackLost picks the command that is passed on to the server, but whose
	// ack the side is not given: in its place, what how says happens.
	ackLost func(cmd map[string]interface{}) bool
}

// faultProxy stands between one side of a transfer and the rendezvous
// server, and makes that side's session fail as a sessionFault says.
type faultProxy struct {
	url string
	// fired is closed when the session has been made to fail.
	fired chan struct{}
	// after receives the adds and the close that the side sends from then
	// on.
	after chan map[string]interface{}
	// seen receives what passes before the failure: "peer " and the phase
	// for each message from the other side that the side is given, and
	// "ack " and the phase for each ack of a message of its own.
	seen chan string
	// gone is closed when the side's connection has ended.
	gone chan struct{}

	mu sync.Mutex
	// failNow makes the fault happen now, if it has not happened. It is
	// set once the side has connected.
	failNowFunc func()
}

const faultReason = "not for you"
const faultError = "rendezvous server error: " + faultReason

func newFaultProxy(t *testing.T, url string, fault sessionFault) *faultProxy {
	t.Helper()
	p := &faultProxy{
		fired: make(chan struct{}),
		after: make(chan map[string]interface{}, 64),
		seen:  make(chan string, 64),
		gone:  make(chan struct{}),
	}
	var goneOnce sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer client.CloseNow()
		defer goneOnce.Do(func() { close(p.gone) })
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
			// ownAdds holds the phase of each message the side added,
			// by the id of the command, and firstAdd the first of
			// them that is numbered.
			ownAdds  = make(map[string]string)
			firstAdd map[string]interface{}
			// ownAcked and peerSeen record that what failAfterOwn and
			// failAfterPeer name has happened.
			ownAcked, peerSeen bool
			// lostAck is the command whose ack ackLost keeps from the
			// side.
			lostAck map[string]interface{}
		)
		// fire is called with mu held, before the side is given the
		// message that sets the fault off: what the side sends on seeing
		// that message comes after the failure.
		fire := func() bool {
			if didFire {
				return false
			}
			didFire = true
			close(p.fired)
			return true
		}
		// happen does to the side what the fault says.
		happen := func() {
			switch fault.how {
			case faultLost:
				client.CloseNow()
				cancel()
			case faultJunkMessage:
				junk, _ := json.Marshal(map[string]interface{}{"type": "message", "side": "nobody", "phase": "junk", "body": "00"})
				client.Write(ctx, websocket.MessageText, junk)
			case faultUndecodable:
				client.Write(ctx, websocket.MessageText, []byte(notTheProtocol))
			case faultNoAck:
			case faultLateRefusal:
				mu.Lock()
				orig := firstAdd
				mu.Unlock()
				if orig == nil {
					t.Error("the side has added no numbered message that could be refused late")
				}
				refusal, _ := json.Marshal(map[string]interface{}{"type": "error", "error": faultReason, "orig": orig})
				client.Write(ctx, websocket.MessageText, refusal)
			default:
				stray, _ := json.Marshal(map[string]interface{}{"type": "error", "error": faultReason})
				client.Write(ctx, websocket.MessageText, stray)
			}
		}
		p.mu.Lock()
		p.failNowFunc = func() {
			mu.Lock()
			fired := fire()
			mu.Unlock()
			if fired {
				happen()
			}
		}
		p.mu.Unlock()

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
				ackLost := m["type"] == "ack" && lostAck != nil && m["id"] == lostAck["id"] && fire()
				saw := ""
				if id, _ := m["id"].(string); m["type"] == "ack" && ownAdds[id] != "" {
					saw = "ack " + ownAdds[id]
				} else if fromPeer {
					saw = "peer " + phase
				}
				failNow := fault.refuse == nil && fault.garble == nil &&
					(fault.failAfterOwn != nil || fault.failAfterPeer != "") &&
					(ownAcked || fault.failAfterOwn == nil) &&
					(peerSeen || fault.failAfterPeer == "") &&
					fire()
				mu.Unlock()

				if ackLost {
					if fault.how == faultRefusal {
						refusal, _ := json.Marshal(map[string]interface{}{"type": "error", "error": faultReason, "orig": lostAck})
						client.Write(ctx, websocket.MessageText, refusal)
					} else {
						happen()
					}
					continue
				}
				if fromPeer && fault.hold != nil && fault.hold(phase) {
					continue
				}
				if client.Write(ctx, typ, data) != nil {
					return
				}
				if saw != "" {
					select {
					case p.seen <- saw:
					default:
					}
				}
				if failNow {
					happen()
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
			if m["type"] == "add" {
				id, _ := m["id"].(string)
				phase, _ := m["phase"].(string)
				ownAdds[id] = phase
				if firstAdd == nil && numbered(phase) {
					firstAdd = m
				}
			}
			refuse, garble := false, false
			if didFire {
				if m["type"] == "add" || m["type"] == "close" {
					select {
					case p.after <- m:
					default:
					}
				}
			} else if fault.refuse != nil && fault.refuse(m) {
				refuse = true
				fire()
			} else if fault.garble != nil && fault.garble(m) {
				garble = true
				fire()
			} else if fault.failAfterOwn != nil && fault.failAfterOwn(m) {
				ackID, _ = m["id"].(string)
			} else if fault.ackLost != nil && fault.ackLost(m) {
				lostAck = m
			}
			mu.Unlock()

			if garble {
				if client.Write(ctx, websocket.MessageText, []byte(notTheProtocol)) != nil {
					return
				}
				continue
			}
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

// failNow makes the fault happen now, if the side has connected and it has
// not happened yet.
func (p *faultProxy) failNow() {
	p.mu.Lock()
	f := p.failNowFunc
	p.mu.Unlock()
	if f != nil {
		f()
	}
}

// waitSeen waits until the proxy has passed on what is named: see seen.
func (p *faultProxy) waitSeen(t *testing.T, what string) {
	t.Helper()
	limit := time.After(safetyLimit)
	for {
		select {
		case saw := <-p.seen:
			if saw == what {
				return
			}
		case <-limit:
			t.Fatalf("the transfer did not get as far as %q", what)
		}
	}
}

// waitFailureKnown returns once the rendezvous client has learnt that its
// session has failed or that its connection is lost, from which moment every
// call on it says so. It listens to the mailbox, whose events the client
// repeats to each listener from the first, the failure in its place among
// them; nothing is sent to the server.
func waitFailureKnown(ctx context.Context, rc *rendezvous.Client) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for ev := range rc.MsgChan(ctx) {
		if ev.Error != nil {
			return
		}
	}
}

// goodbye waits for the side's close, and returns it and how many messages
// the side sent for the other side between the failure and the close.
func (p *faultProxy) goodbye(t *testing.T) (closeCmd map[string]interface{}, notices int) {
	t.Helper()
	for {
		select {
		case m := <-p.after:
			if m["type"] == "close" {
				return m, notices
			}
			notices++
		case <-time.After(safetyLimit):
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
func startSend(ctx context.Context, c *Client, kind string, opts ...SendOption) (string, chan SendResult, error) {
	content := []byte("some data")
	switch kind {
	case "text":
		return c.SendText(ctx, "hello", opts...)
	case "file":
		return c.SendFile(ctx, "file.txt", bytes.NewReader(content), opts...)
	default:
		return c.SendDirectory(ctx, "dir", []DirectoryEntry{{
			Path: "dir/file.txt",
			Reader: func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(content)), nil
			},
		}}, opts...)
	}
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

// What the receiver does with a file offer in a sessionFailureCase.
const (
	// It reads, or rejects, once its rendezvous client knows that the
	// session has failed: it was still deciding when that happened. Until
	// the client knows, a call on it can still succeed.
	thenRead = iota
	thenReject
	// It reads, or rejects, at once: the session fails after that.
	readFirst
	rejectFirst
)

type sessionFailureCase struct {
	name  string
	kinds string
	fault func(kind string) sessionFault
	// then is what the receiver does with a file offer.
	then int
	// notice is whether the failing side has a message for the other side
	// to send before it closes, if it still has a connection.
	notice bool
	// oneMore marks a case in which the failing side may have sent its
	// next ordinary message before it learnt of the failure.
	oneMore bool
	// peer is how the other side fares when the failing side can still
	// send: one of the constants above, or the error it reports.
	peer func(kind string) string
	// peerWhenLost is the same for a failing side that has lost its
	// connection and can send nothing. The default is peerNotTold.
	peerWhenLost func(kind string) string
	// succeeds marks the cases in which the failing side reports success.
	succeeds bool
	// errory marks the cases in which the failing side reports success,
	// but closes with the mood errory: its last message was not confirmed.
	errory bool
	// afterFailure marks the cases in which the receiver takes the offer
	// only once its rendezvous client knows that the session has failed:
	// its VerifierOk waits until then.
	afterFailure bool
	// cancel marks the cases in which the failing side's context is
	// cancelled when the fault happens.
	cancel bool
	// goodbye, if set, is the goodbye limit of the failing side, which it
	// may take to report on top of the usual time.
	goodbye time.Duration
	// underRace marks the cases that are run with the race detector too.
	underRace bool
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
// of the receiver fails, and checks that the side reports why promptly, that
// the server is told goodbye over the connection if there still is one, and
// what becomes of the other side. Neither side can reach the other for the
// data, so nothing here ends because a transfer got under way, and the
// limits on connecting are far longer than the test.
//
// how is faultStrayError for the fault as the case gives it, where the
// server refuses something or reports an error, and faultLost for the same
// case with the connection to the server lost at that point instead.
func runSessionFailure(t *testing.T, failing, kind, how string, tc sessionFailureCase) {
	testDisableLocalListener = true
	defer func() { testDisableLocalListener = false }()
	setTransitTimeouts(t, farOff, farOff)

	rs := rendezvousservertest.NewServer()
	defer rs.Close()
	silent := newSilentListener(t)
	relayAddr := silent.l.Addr().String()

	fault := tc.fault(kind)
	fault.how = how
	lost := how == faultLost
	proxy := newFaultProxy(t, rs.WebSocketURL(), fault)
	sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}
	receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayAddr}
	if failing == "sender" {
		sender.RendezvousURL = proxy.url
		sender.goodbyeTimeout = tc.goodbye
	} else {
		receiver.RendezvousURL = proxy.url
		receiver.goodbyeTimeout = tc.goodbye
	}

	// the receiver's rendezvous client, for a receiver that rejects
	var rc *rendezvous.Client
	testHookReceiveRendezvous = func(c *rendezvous.Client) { rc = c }
	defer func() { testHookReceiveRendezvous = nil }()

	ctx, cancel := context.WithTimeout(context.Background(), 2*safetyLimit)
	defer cancel()
	peerCtx, peerCancel := context.WithCancel(ctx)
	defer peerCancel()

	sent := make(chan sessionOutcome, 1)
	received := make(chan sessionOutcome, 1)

	failCtx, failCancel := context.WithCancel(ctx)
	defer failCancel()
	sendCtx, recvCtx := failCtx, peerCtx
	if failing == "receiver" {
		sendCtx, recvCtx = peerCtx, failCtx
	}
	if tc.afterFailure {
		receiver.VerifierOk = func(string) bool {
			<-proxy.fired
			waitFailureKnown(ctx, rc)
			return true
		}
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
			msg, err := receiver.Receive(recvCtx, code)
			if err != nil {
				received <- sessionOutcome{err: err}
				return
			}
			if failing == "receiver" && msg.Type != TransferText && (tc.then == thenRead || tc.then == thenReject) {
				<-proxy.fired
				waitFailureKnown(recvCtx, rc)
			}
			if msg.Type != TransferText && (tc.then == thenReject || tc.then == rejectFirst) {
				received <- sessionOutcome{err: msg.Reject()}
				return
			}
			data, err := io.ReadAll(msg)
			received <- sessionOutcome{text: string(data), err: err}
		}()
	}

	ours, theirs := sent, received
	if failing == "receiver" {
		ours, theirs = received, sent
	}

	select {
	case <-proxy.fired:
	case <-time.After(safetyLimit):
		t.Fatal("the transfer did not get as far as the point where the session fails")
	}
	failedAt := time.Now()
	if tc.cancel {
		failCancel()
	}

	var outcome sessionOutcome
	select {
	case outcome = <-ours:
	case <-time.After(safetyLimit):
		t.Fatalf("the %s reported nothing after its session failed", failing)
	}
	if took := time.Since(failedAt); took > 5*time.Second+tc.goodbye {
		t.Errorf("the %s took %v to report that its session had failed", failing, took)
	}
	switch {
	case tc.succeeds:
		wantText := ""
		if kind == "text" {
			wantText = "hello"
		}
		if outcome.err != nil || outcome.text != wantText {
			t.Fatalf("the %s reported %q, %v, want success", failing, outcome.text, outcome.err)
		}
	case lost:
		if outcome.err == nil || !strings.HasPrefix(outcome.err.Error(), "WS Read: ") {
			t.Fatalf("the %s reported %v, want the loss of the connection", failing, outcome.err)
		}
	default:
		if outcome.err == nil || outcome.err.Error() != faultError {
			t.Fatalf("the %s reported %v, want %q", failing, outcome.err, faultError)
		}
	}

	peer := tc.peer(kind)
	if lost {
		// Nothing can be said over a connection that is gone.
		peer = peerNotTold
		if tc.peerWhenLost != nil {
			peer = tc.peerWhenLost(kind)
		}
	} else {
		closeCmd, notices := proxy.goodbye(t)
		wantMood := "errory"
		if tc.succeeds && !tc.errory {
			wantMood = "happy"
		}
		if closeCmd["mood"] != wantMood {
			t.Errorf("the %s closed with the mood %v, want %s", failing, closeCmd["mood"], wantMood)
		}
		wantNotices := 0
		if tc.notice {
			wantNotices = 1
		}
		if notices != wantNotices && !(tc.oneMore && notices == wantNotices+1) {
			t.Errorf("the %s sent %d messages for the other side after the failure, want %d", failing, notices, wantNotices)
		}
	}

	if err != nil {
		return
	}
	switch peer {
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
		case <-time.After(safetyLimit):
			t.Fatalf("the other side is still waiting after the %s failed", failing)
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

// runSessionFailures runs each case for each kind of transfer it applies to:
// as it is given and, where the case is the session failing at some point
// and not the server refusing something, also with the connection to the
// server lost at that point.
func runSessionFailures(t *testing.T, failing string, cases []sessionFailureCase) {
	for _, tc := range cases {
		kinds := []string{"text", "file", "directory"}
		if tc.kinds != "" {
			kinds = strings.Fields(tc.kinds)
		}
		hows := []string{faultStrayError}
		if tc.fault("file").refuse == nil {
			hows = append(hows, faultLost)
		}
		if raceEnabled {
			// With the race detector, which makes each transfer
			// several times as slow, only the cases marked for it,
			// which between them go every way through the code that
			// the others go, and those for a file alone. Everything
			// is run without it.
			if !tc.underRace {
				continue
			}
			kinds = []string{"file"}
		}
		for _, kind := range kinds {
			for _, how := range hows {
				name := tc.name + "/" + kind
				if how == faultLost {
					name = "connection lost: " + name
				}
				t.Run(name, func(t *testing.T) {
					runSessionFailure(t, failing, kind, how, tc)
				})
			}
		}
	}
}

// A sender whose rendezvous session fails before the receiver has accepted
// reports why, at whatever point that happens: when the server refuses one
// of its commands, which it acks first; when the server reports an error
// while the sender waits for the receiver; and when the connection to the
// server is lost while it waits. If it has got far enough to be able to,
// and still has a connection, it tells the receiver, once, and closes the
// mailbox.
//
// Once the receiver has accepted, the session no longer matters to the
// transfer: see TestTransferSurvivesTheRendezvousServer.
//
// The cases in which the connection is lost are guards: they pass on the
// code before the session could fail, which reported a lost connection in
// every phase already.
func TestSenderReportsASessionFailureInEveryPhase(t *testing.T) {
	const senderGone = "TransferError: sender could not complete the transfer"
	runSessionFailures(t, "sender", []sessionFailureCase{
		{
			name:  "bind refused",
			fault: func(string) sessionFault { return sessionFault{refuse: command("bind")} },
			peer:  always(peerNotTold),
		},
		{
			// The open is acked before it is refused, and the pake
			// follows the ack at once: it may be on its way before the
			// refusal is read.
			name:    "open refused",
			fault:   func(string) sessionFault { return sessionFault{refuse: command("open")} },
			oneMore: true,
			peer:    always(peerNotTold),
		},
		{
			// The other side's pake is held. Were it to come before
			// the refusal was read, the version could follow, then a
			// notice, and the other side would fail on the version.
			name: "pake refused",
			fault: func(string) sessionFault {
				return sessionFault{refuse: addOf("pake"), hold: phaseIs("pake")}
			},
			peer: always(peerNotTold),
		},
		{
			name: "fails while waiting for the pake",
			fault: func(string) sessionFault {
				return sessionFault{failAfterOwn: addOf("pake"), hold: phaseIs("pake")}
			},
			peer: always(peerNotTold),
		},
		{
			// A text sender's offer follows its version at once, and
			// may be on its way before the refusal is read.
			name:      "version refused",
			fault:     func(string) sessionFault { return sessionFault{refuse: addOf("version")} },
			notice:    true,
			oneMore:   true,
			underRace: true,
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
			// The offer follows the transit message at once, and may
			// be on its way before the refusal is read.
			name:    "transit message refused",
			kinds:   "file directory",
			fault:   func(string) sessionFault { return sessionFault{refuse: addOf("0")} },
			notice:  true,
			oneMore: true,
			peer:    always(senderGone),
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
			underRace: true,
			notice:    true,
			peer: func(kind string) string {
				if kind == "text" {
					// The offer is the text, and it was delivered.
					return peerSucceeds
				}
				return senderGone
			},
			peerWhenLost: func(kind string) string {
				if kind == "text" {
					return peerSucceeds
				}
				// It has accepted, and waits for a sender that has
				// no way left to say that it gave up.
				return peerNotTold
			},
		},
	})
}

// The same for a receiver, up to its answer: while it waits for the sender,
// while it decides on an offer, however long that takes, and when the
// server refuses the answer itself, which it acks first, so that the sender
// never has it. Once the answer is with the sender the session no longer
// matters to the transfer: see TestTransferSurvivesTheRendezvousServer.
//
// Two cases end in success, and are guards that pass on the code before the
// session could fail. A receiver of a text message whose answer the server
// refuses has the text; the sender then waits. And a receiver whose
// rejection of an offer was delivered has done what Reject is for, whatever
// the server says next. The cases in which the connection is lost while the
// receiver waits for the sender are guards in the same way.
func TestReceiverReportsASessionFailureInEveryPhase(t *testing.T) {
	const receiverGone = "TransferError: receiver could not complete the transfer"
	const rejected = "TransferError: transfer rejected"
	runSessionFailures(t, "receiver", []sessionFailureCase{
		{
			name:  "bind refused",
			fault: func(string) sessionFault { return sessionFault{refuse: command("bind")} },
			peer:  always(peerNotTold),
		},
		{
			// The open is acked before it is refused, and the pake
			// follows the ack at once: it may be on its way before the
			// refusal is read.
			name:    "open refused",
			fault:   func(string) sessionFault { return sessionFault{refuse: command("open")} },
			oneMore: true,
			peer:    always(peerNotTold),
		},
		{
			// The other side's pake is held. Were it to come before
			// the refusal was read, the version could follow, then a
			// notice, and the other side would fail on the version.
			name: "pake refused",
			fault: func(string) sessionFault {
				return sessionFault{refuse: addOf("pake"), hold: phaseIs("pake")}
			},
			peer: always(peerNotTold),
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
			underRace: true,
			notice:    true,
			peer:      always(receiverGone),
		},
		{
			name:     "answer to a text message refused",
			kinds:    "text",
			fault:    func(string) sessionFault { return sessionFault{refuse: addOf("0")} },
			succeeds: true,
			peer:     always(peerNotTold),
		},
		{
			name:   "transit message refused, then Read",
			kinds:  "file directory",
			fault:  func(string) sessionFault { return sessionFault{refuse: addOf("0")} },
			notice: true,
			peer:   always(receiverGone),
		},
		{
			name:      "transit message refused, then Reject",
			kinds:     "file directory",
			fault:     func(string) sessionFault { return sessionFault{refuse: addOf("0")} },
			then:      thenReject,
			underRace: true,
			notice:    true,
			peer:      always(rejected),
		},
		{
			name:      "fails while deciding, then Read",
			kinds:     "file directory",
			fault:     func(string) sessionFault { return sessionFault{failAfterOwn: addOf("0")} },
			underRace: true,
			notice:    true,
			peer:      always(receiverGone),
		},
		{
			name:   "fails while deciding, then Reject",
			kinds:  "file directory",
			fault:  func(string) sessionFault { return sessionFault{failAfterOwn: addOf("0")} },
			then:   thenReject,
			notice: true,
			peer:   always(rejected),
		},
		{
			// The rejection is the receiver's second numbered message,
			// and the session fails once the server has confirmed it.
			name:         "fails once the rejection is delivered",
			kinds:        "file directory",
			fault:        func(string) sessionFault { return sessionFault{failAfterOwn: addOf("1")} },
			then:         rejectFirst,
			underRace:    true,
			succeeds:     true,
			peer:         always(rejected),
			peerWhenLost: always(rejected),
		},
		{
			name:      "answer refused",
			kinds:     "file directory",
			fault:     func(string) sessionFault { return sessionFault{refuse: addOf("1")} },
			then:      readFirst,
			underRace: true,
			notice:    true,
			peer:      always(receiverGone),
		},
	})
}

// A receiver of a text message has the text once it has the offer, and
// returns it whatever becomes of its answer: when the connection to the
// server is lost once the answer has been written, when the server never
// acks the answer, refuses it in place of the ack, or sends something that is
// not the protocol in place of the ack, when the answer cannot be sent at
// all, and when the receiver is cancelled while it waits for the ack. It
// tells the sender nothing more, and closes with the mood errory. The sender
// succeeds if the answer reached it, and is otherwise left waiting.
func TestTextReceiverKeepsTheTextWhateverBecomesOfItsAnswer(t *testing.T) {
	answerAckLost := func(string) sessionFault { return sessionFault{ackLost: addOf("0")} }
	for _, tc := range []struct {
		how string
		sessionFailureCase
	}{
		{faultLost, sessionFailureCase{
			name:         "connection lost once the answer is written",
			fault:        answerAckLost,
			peer:         always(peerSucceeds),
			peerWhenLost: always(peerSucceeds),
		}},
		{faultNoAck, sessionFailureCase{
			// The ack is waited for for the goodbye limit, which
			// is shortened here so as not to wait out the real one.
			// It still covers writing the answer and the close
			// over loopback many times over.
			name:    "answer never acked",
			fault:   answerAckLost,
			peer:    always(peerSucceeds),
			goodbye: time.Second,
		}},
		{faultRefusal, sessionFailureCase{
			name:  "answer refused in place of its ack",
			fault: answerAckLost,
			peer:  always(peerSucceeds),
		}},
		{faultUndecodable, sessionFailureCase{
			name:  "not the protocol in place of the ack",
			fault: answerAckLost,
			peer:  always(peerSucceeds),
		}},
		{faultStrayError, sessionFailureCase{
			name: "session failed before the answer",
			fault: func(string) sessionFault {
				return sessionFault{failAfterPeer: "0"}
			},
			afterFailure: true,
			peer:         always(peerNotTold),
		}},
		{faultLost, sessionFailureCase{
			name: "connection lost before the answer",
			fault: func(string) sessionFault {
				return sessionFault{failAfterPeer: "0"}
			},
			afterFailure: true,
			peer:         always(peerNotTold),
		}},
		{faultNoAck, sessionFailureCase{
			name:   "cancelled while waiting for the ack",
			fault:  answerAckLost,
			cancel: true,
			peer:   always(peerSucceeds),
		}},
	} {
		tc.kinds, tc.succeeds, tc.errory = "text", true, true
		t.Run(tc.name, func(t *testing.T) {
			runSessionFailure(t, "receiver", "text", tc.how, tc.sessionFailureCase)
		})
	}
}

// wsServer runs handle for each websocket connection made to it.
func wsServer(t *testing.T, handle func(ctx context.Context, ws *websocket.Conn)) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		handle(r.Context(), ws)
	}))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http")
}

// An error is told to the other side once, also when the rendezvous session
// has failed by then. The message is sent all the same in that case, but the
// call that sends it returns the failure, which used to be taken for the
// message not having gone out: a second one followed.
func TestOtherSideIsToldOfAnErrorOnce(t *testing.T) {
	adds := make(chan map[string]interface{}, 8)
	url := wsServer(t, func(ctx context.Context, ws *websocket.Conn) {
		send := func(v map[string]interface{}) {
			data, _ := json.Marshal(v)
			ws.Write(ctx, websocket.MessageText, data)
		}
		send(map[string]interface{}{"type": "welcome", "welcome": map[string]string{}})
		for {
			_, data, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var m map[string]interface{}
			json.Unmarshal(data, &m)
			send(map[string]interface{}{"type": "ack", "id": m["id"]})
			switch m["type"] {
			case "claim":
				send(map[string]interface{}{"type": "claimed", "mailbox": "mbox"})
			case "open":
				send(map[string]interface{}{"type": "error", "error": faultReason})
			case "add":
				adds <- m
			case "close":
				send(map[string]interface{}{"type": "closed"})
			}
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), safetyLimit)
	defer cancel()
	rc := rendezvous.NewClient(url, "side-a", "app")
	if _, err := rc.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if err := rc.AttachMailbox(ctx, "4"); err != nil {
		t.Fatal(err)
	}
	// a protocol that has exchanged keys and versions
	cp := newClientProtocol(ctx, rc, "side-a", "app")
	cp.sharedKey = make([]byte, 32)
	cp.versionSent = true

	// The session has failed, and the client knows it.
	select {
	case ev := <-cp.ch:
		if ev.Error == nil || ev.Error.Error() != faultError {
			t.Fatalf("the mailbox gave %+v, want the error %q", ev, faultError)
		}
	case <-ctx.Done():
		t.Fatal("the session did not fail")
	}

	// What Receive and the senders do when verification is refused, or an
	// offer is not acceptable: say so, and return an error, on which the
	// deferred goodbye tells the other side unless that has been done.
	refusal := "invalid offer: negative size"
	err := cp.WriteAppData(ctx, &genericMessage{Error: &refusal})
	if err == nil || err.Error() != faultError {
		t.Fatalf("the refusal returned %v, want %q", err, faultError)
	}
	(&Client{}).closeRendezvous(ctx, rc, rendezvous.Errory, tellPeerOfFailure(cp, err, "receiver"))

	select {
	case <-adds:
	case <-ctx.Done():
		t.Fatal("the other side was not told")
	}
	select {
	case second := <-adds:
		t.Fatalf("the other side was told a second time, in phase %v", second["phase"])
	default:
	}
}

// A server that is not a rendezvous server, or stops being one, is reported
// at once: nothing waits out a time limit for an answer that such a server
// will not give. Closing the session used to wait ten seconds for it.
//
// This is a guard against 42fd6a6, where that wait was: it passes on the
// code before the session could fail, which stopped reading at the first
// such message. For a server that stops making sense only at the close see
// TestServerThatStopsMakingSenseAtTheCloseHoldsUpNothing.
func TestServerThatDoesNotSpeakTheProtocolIsReportedPromptly(t *testing.T) {
	junk := []byte(notTheProtocol)
	servers := map[string]func(ctx context.Context, ws *websocket.Conn){
		"from the start": func(ctx context.Context, ws *websocket.Conn) {
			ws.Write(ctx, websocket.MessageText, junk)
			for {
				if _, _, err := ws.Read(ctx); err != nil {
					return
				}
			}
		},
		"after the bind": func(ctx context.Context, ws *websocket.Conn) {
			ws.Write(ctx, websocket.MessageText, []byte(`{"type":"welcome","welcome":{}}`))
			for {
				_, data, err := ws.Read(ctx)
				if err != nil {
					return
				}
				var m map[string]interface{}
				json.Unmarshal(data, &m)
				if m["type"] == "bind" {
					ack, _ := json.Marshal(map[string]interface{}{"type": "ack", "id": m["id"]})
					ws.Write(ctx, websocket.MessageText, ack)
					continue
				}
				ws.Write(ctx, websocket.MessageText, junk)
			}
		},
	}
	calls := map[string]func(ctx context.Context, c *Client) error{
		"SendText": func(ctx context.Context, c *Client) error {
			_, _, err := c.SendText(ctx, "hello")
			return err
		},
		"SendFile": func(ctx context.Context, c *Client) error {
			_, _, err := c.SendFile(ctx, "file.txt", bytes.NewReader([]byte("data")))
			return err
		},
		"Receive": func(ctx context.Context, c *Client) error {
			_, err := c.Receive(ctx, "4-purple-sausages")
			return err
		},
	}
	for when, handle := range servers {
		for name, call := range calls {
			t.Run(when+"/"+name, func(t *testing.T) {
				c := Client{RendezvousURL: wsServer(t, handle)}
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()

				start := time.Now()
				err := call(ctx, &c)
				took := time.Since(start)
				if err == nil || !strings.HasPrefix(err.Error(), "JSON unmarshal: ") {
					t.Fatalf("%s returned %v, want the server's message reported as unreadable", name, err)
				}
				if took > 3*time.Second {
					t.Fatalf("%s took %v to report a server that does not speak the protocol", name, took)
				}
			})
		}
	}
}
