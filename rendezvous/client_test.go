package rendezvous

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/internal/crypto"
	"github.com/psanford/wormhole-william/rendezvous/rendezvousservertest"
	"github.com/psanford/wormhole-william/version"
	"nhooyr.io/websocket"
	"nhooyr.io/websocket/wsjson"
)

func TestBasicClient(t *testing.T) {
	ts := rendezvousservertest.NewServer()
	defer ts.Close()

	side0 := crypto.RandSideID()
	side1 := crypto.RandSideID()
	appID := "superlatively-abbeys"

	c0 := NewClient(ts.WebSocketURL(), side0, appID)

	ctx := context.Background()

	info, err := c0.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if info.MOTD != rendezvousservertest.TestMotd {
		t.Fatalf("MOTD got=%s expected=%s", info.MOTD, rendezvousservertest.TestMotd)
	}

	gotAgents := ts.Agents()
	expectAgents := [][]string{
		{version.AgentString, version.AgentVersion},
	}

	if !reflect.DeepEqual(gotAgents, expectAgents) {
		t.Fatalf("got agents=%v expected=%v", gotAgents, expectAgents)
	}

	nameplate, err := c0.CreateMailbox(ctx)
	if err != nil {
		t.Fatal(err)
	}

	c1 := NewClient(ts.WebSocketURL(), side1, appID)
	_, err = c1.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}

	err = c1.AttachMailbox(ctx, nameplate)
	if err != nil {
		t.Fatal(err)
	}

	phase0 := "seacoasts-demonstrator"
	body0 := "Roquefort-Gilligan"

	err = c0.AddMessage(ctx, phase0, body0)
	if err != nil {
		t.Fatal(err)
	}

	c0Msgs := c0.MsgChan(ctx)
	c1Msgs := c1.MsgChan(ctx)

	msg := <-c1Msgs

	expectMsg := MailboxEvent{
		Side:  side0,
		Phase: phase0,
		Body:  body0,
	}

	if !reflect.DeepEqual(expectMsg, msg) {
		t.Fatalf("Message mismatch got=%+v, expect=%+v", msg, expectMsg)
	}

	select {
	case m := <-c0Msgs:
		t.Fatalf("c0 got message when it wasn't expecting one: %+v", m)
	default:
	}

	phase1 := "fundamentalists-potluck"
	body1 := "sanitarium-seasonings"
	err = c1.AddMessage(ctx, phase1, body1)
	if err != nil {
		t.Fatal(err)
	}

	msg = <-c0Msgs

	expectMsg = MailboxEvent{
		Side:  side1,
		Phase: phase1,
		Body:  body1,
	}

	if !reflect.DeepEqual(expectMsg, msg) {
		t.Fatalf("Message mismatch got=%+v, expect=%+v", msg, expectMsg)
	}

	select {
	case m := <-c1Msgs:
		t.Fatalf("c1 got message when it wasn't expecting one: %+v", m)
	default:
	}
}

func TestCustomUserAgent(t *testing.T) {
	ts := rendezvousservertest.NewServer()
	defer ts.Close()

	side0 := crypto.RandSideID()
	appID := "nightclubs-reasonableness"

	agentString := "deafening-buttermilk"
	agentVersion := "v1.2.3"
	c0 := NewClient(ts.WebSocketURL(), side0, appID, WithVersion(agentString, agentVersion))

	ctx := context.Background()

	_, err := c0.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}

	gotAgents := ts.Agents()
	expectAgents := [][]string{
		{agentString, agentVersion},
	}

	if !reflect.DeepEqual(gotAgents, expectAgents) {
		t.Fatalf("got agents=%v expected=%v", gotAgents, expectAgents)
	}

	c0.Close(ctx, "")
}

func connectedPair(t *testing.T, ts *rendezvousservertest.TestServer) (c0, c1 *Client) {
	t.Helper()
	ctx := context.Background()
	appID := "superlatively-abbeys"

	c0 = NewClient(ts.WebSocketURL(), crypto.RandSideID(), appID)
	if _, err := c0.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	nameplate, err := c0.CreateMailbox(ctx)
	if err != nil {
		t.Fatal(err)
	}

	c1 = NewClient(ts.WebSocketURL(), crypto.RandSideID(), appID)
	if _, err := c1.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c1.AttachMailbox(ctx, nameplate); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, c := range []*Client{c0, c1} {
			if ws := c.conn(); ws != nil {
				ws.CloseNow()
			}
		}
	})
	return c0, c1
}

// A mailbox message is as large as the text or the file name it carries.
// One beyond the websocket library's default read limit of 32 KiB used to
// end the receiving side's connection without anyone being told.
func TestLargeMailboxMessage(t *testing.T) {
	ts := rendezvousservertest.NewServer()
	defer ts.Close()
	c0, c1 := connectedPair(t, ts)

	ctx, cancel := context.WithTimeout(context.Background(), safetyLimit)
	defer cancel()

	body := strings.Repeat("ab", 100_000)
	if err := c0.AddMessage(ctx, "0", body); err != nil {
		t.Fatal(err)
	}

	select {
	case msg := <-c1.MsgChan(ctx):
		if msg.Error != nil {
			t.Fatalf("got error event: %v", msg.Error)
		}
		if msg.Body != body {
			t.Fatalf("got a body of %d bytes, want %d", len(msg.Body), len(body))
		}
	case <-ctx.Done():
		t.Fatal("the message never arrived")
	}
}

// When the connection to the server is lost, whoever is waiting for a
// mailbox message has to be told, not left waiting.
func TestMsgChanReportsLostConnection(t *testing.T) {
	ts := rendezvousservertest.NewServer()
	defer ts.Close()
	_, c1 := connectedPair(t, ts)

	ctx, cancel := context.WithTimeout(context.Background(), safetyLimit)
	defer cancel()

	msgs := c1.MsgChan(ctx)
	// Give the listener time to start waiting, then drop the connection
	// under the client.
	time.Sleep(50 * time.Millisecond)
	c1.conn().CloseNow()

	select {
	case msg, ok := <-msgs:
		if !ok {
			t.Fatal("channel closed without an error event")
		}
		if msg.Error == nil {
			t.Fatalf("got %+v, want an error event", msg)
		}
	case <-ctx.Done():
		t.Fatal("no event after the connection was lost")
	}

	// A listener that starts after the loss is told as well.
	select {
	case msg := <-c1.MsgChan(ctx):
		if msg.Error == nil {
			t.Fatalf("late listener got %+v, want an error event", msg)
		}
	case <-ctx.Done():
		t.Fatal("no event for a listener that started after the loss")
	}
}

// waitAwaiting waits until the client has a command on its books that has
// been acked and is waiting for a reply of the given type, or, with an empty
// type, one that is waiting for its ack. It is how a test knows that a call
// made in another goroutine has got as far as waiting.
func waitAwaiting(t *testing.T, c *Client, replyType string) {
	t.Helper()
	deadline := time.Now().Add(safetyLimit)
	for {
		c.pendingMsgMu.Lock()
		found := false
		for _, w := range c.awaited {
			if replyType == "" {
				found = found || !w.acked
			} else {
				found = found || (w.replyType == replyType && w.acked && !w.replied)
			}
		}
		c.pendingMsgMu.Unlock()
		if found {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no command got as far as waiting (reply type %q)", replyType)
		}
		time.Sleep(time.Millisecond)
	}
}

// onBooks returns how many commands the client has on its books as waited
// on and as given up on.
func onBooks(c *Client) (awaited, abandoned int) {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()
	return len(c.awaited), len(c.abandoned)
}

// ackingServer acks every command and answers none, and runs each through
// seen, if given, after the ack.
func ackingServer(t *testing.T, seen func(ctx context.Context, ws *websocket.Conn, m map[string]interface{})) string {
	t.Helper()
	return rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
		for {
			var m map[string]interface{}
			if err := wsjson.Read(ctx, ws, &m); err != nil {
				return
			}
			wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
			if seen != nil {
				seen(ctx, ws, m)
			}
		}
	})
}

// A request that is waiting for its reply when the connection is lost has
// to fail, not wait, and so has one made afterwards, with the same reason.
func TestRequestFailsWhenConnectionIsLost(t *testing.T) {
	c := NewClient(ackingServer(t, nil), crypto.RandSideID(), "superlatively-abbeys")
	ctx, cancel := context.WithTimeout(context.Background(), safetyLimit)
	defer cancel()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	ws := c.conn()

	errCh := make(chan error, 1)
	go func() {
		// No "nameplates" reply is on its way: this waits for one.
		_, err := c.ListNameplates(ctx)
		errCh <- err
	}()
	waitAwaiting(t, c, "nameplates")
	ws.CloseNow()

	var lost error
	select {
	case lost = <-errCh:
		if lost == nil || ctx.Err() != nil || !strings.HasPrefix(lost.Error(), "WS Read: ") {
			t.Fatalf("the waiting request returned %v, want the reason reading stopped", lost)
		}
	case <-ctx.Done():
		t.Fatal("the request is still waiting after the connection was lost")
	}

	// And one made afterwards fails at once, with the same reason and not
	// with what writing to a closed connection returns.
	for _, call := range []func() error{
		func() error { _, err := c.ListNameplates(ctx); return err },
		func() error { return c.AddMessage(ctx, "0", "x") },
		func() error { return c.AttachMailbox(ctx, "1") },
		func() error { return c.Close(ctx, Happy) },
	} {
		if err := call(); err == nil || err.Error() != lost.Error() {
			t.Fatalf("a call after the loss returned %v, want %v", err, lost)
		}
	}
}

// Close is not a failure: a listener sees its channel close, with no error
// event.
func TestMsgChanAfterClose(t *testing.T) {
	ts := rendezvousservertest.NewServer()
	defer ts.Close()
	_, c1 := connectedPair(t, ts)

	ctx, cancel := context.WithTimeout(context.Background(), safetyLimit)
	defer cancel()

	msgCh := c1.MsgChan(ctx)
	if err := c1.Close(ctx, Happy); err != nil {
		t.Fatal(err)
	}

	select {
	case msg, ok := <-msgCh:
		if ok {
			t.Fatalf("got event %+v after Close, want the channel closed", msg)
		}
	case <-ctx.Done():
		t.Fatal("channel still open after Close")
	}
}

// The server refuses a third side on a nameplate with an "error" message
// where the "claimed" reply would have been. That has to fail the request;
// it used to wait for ever.
func TestServerErrorFailsTheRequest(t *testing.T) {
	ts := rendezvousservertest.NewServer()
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), safetyLimit)
	defer cancel()

	appID := "superlatively-abbeys"
	c0 := NewClient(ts.WebSocketURL(), crypto.RandSideID(), appID)
	if _, err := c0.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	nameplate, err := c0.CreateMailbox(ctx)
	if err != nil {
		t.Fatal(err)
	}

	attach := func() error {
		c := NewClient(ts.WebSocketURL(), crypto.RandSideID(), appID)
		if _, err := c.Connect(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if ws := c.conn(); ws != nil {
				ws.CloseNow()
			}
		})
		return c.AttachMailbox(ctx, nameplate)
	}

	if err := attach(); err != nil {
		t.Fatalf("second side: %v", err)
	}
	err = attach()
	if err == nil {
		t.Fatal("a third side was allowed onto the nameplate")
	}
	if ctx.Err() != nil {
		t.Fatalf("the request waited for its context instead of failing: %v", err)
	}
	if !strings.Contains(err.Error(), "crowded") {
		t.Errorf("error does not carry the server's reason: %v", err)
	}
}

// quietServer speaks just enough of the rendezvous protocol for a client to
// connect and open a mailbox, and never confirms a close.
func quietServer(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		ctx := r.Context()
		wsjson.Write(ctx, ws, map[string]interface{}{"type": "welcome", "welcome": map[string]string{}})
		for {
			var m map[string]interface{}
			if err := wsjson.Read(ctx, ws, &m); err != nil {
				return
			}
			wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
			switch m["type"] {
			case "allocate":
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "allocated", "nameplate": "7"})
			case "claim":
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "claimed", "mailbox": "mbox"})
			}
		}
	}))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http")
}

// Close must not wait for ever on a server that does not confirm it, and
// what was waiting on the client must be released.
func TestCloseDoesNotWaitForEverOnASilentServer(t *testing.T) {
	orig := closeTimeout
	closeTimeout = 200 * time.Millisecond
	defer func() { closeTimeout = orig }()

	c := NewClient(quietServer(t), crypto.RandSideID(), "superlatively-abbeys")
	ctx := context.Background()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateMailbox(ctx); err != nil {
		t.Fatal(err)
	}
	msgCh := c.MsgChan(ctx)

	closed := make(chan error, 1)
	go func() { closed <- c.Close(ctx, Happy) }()

	select {
	case err := <-closed:
		if err == nil {
			t.Error("Close reported success although the server never confirmed")
		}
	case <-time.After(safetyLimit):
		t.Fatal("Close is still waiting for the server")
	}

	select {
	case _, ok := <-msgCh:
		if ok {
			t.Error("got an event after Close, want the channel closed")
		}
	case <-time.After(safetyLimit):
		t.Fatal("the mailbox channel was not closed after Close")
	}
}

// A client whose context has been cancelled can still say goodbye: add a
// last message for the other side and close the mailbox. Cancelling used to
// end the connection on the spot, so the other side was never told.
func TestGoodbyeAfterCancel(t *testing.T) {
	// Out of reach, so that only the cancel can let the listener go.
	defer func(orig time.Duration) { cancelGrace = orig }(cancelGrace)
	cancelGrace = 10 * time.Minute

	ts := rendezvousservertest.NewServer()
	defer ts.Close()

	appID := "superlatively-abbeys"
	c0 := NewClient(ts.WebSocketURL(), crypto.RandSideID(), appID)
	c1 := NewClient(ts.WebSocketURL(), crypto.RandSideID(), appID)

	ctx0, cancel0 := context.WithCancel(context.Background())
	defer cancel0()
	ctx1 := context.Background()

	if _, err := c0.Connect(ctx0); err != nil {
		t.Fatal(err)
	}
	nameplate, err := c0.CreateMailbox(ctx0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c1.Connect(ctx1); err != nil {
		t.Fatal(err)
	}
	if err := c1.AttachMailbox(ctx1, nameplate); err != nil {
		t.Fatal(err)
	}
	defer c1.Close(ctx1, Happy)
	c1Msgs := c1.MsgChan(ctx1)
	c0Msgs := c0.MsgChan(ctx0)

	cancel0()

	// Whoever is waiting on the cancelled client is let go at once.
	select {
	case _, ok := <-c0Msgs:
		if ok {
			// an error event is fine too, and then the channel closes
			if _, ok := <-c0Msgs; ok {
				t.Fatal("mailbox channel still open after the cancel")
			}
		}
	case <-time.After(safetyLimit):
		t.Fatal("mailbox listener still waiting after the cancel")
	}
	if err := c0.AddMessage(ctx0, "0", "late"); !errors.Is(err, context.Canceled) {
		t.Fatalf("request under the cancelled context returned %v, want context.Canceled", err)
	}

	byeCtx, byeCancel := context.WithTimeout(context.Background(), safetyLimit)
	defer byeCancel()
	if err := c0.AddMessage(byeCtx, "1", "goodbye"); err != nil {
		t.Fatalf("goodbye message: %s", err)
	}
	if err := c0.Close(byeCtx, Errory); err != nil {
		t.Fatalf("close: %s", err)
	}

	select {
	case got := <-c1Msgs:
		if got.Body != "goodbye" {
			t.Fatalf("other side got %+v, want the goodbye", got)
		}
	case <-time.After(safetyLimit):
		t.Fatal("the goodbye did not reach the other side")
	}
}

// A cancelled client that is never closed gives its connection up after the
// grace period.
func TestCancelledClientLetsGoOfTheConnection(t *testing.T) {
	orig := cancelGrace
	cancelGrace = 200 * time.Millisecond
	defer func() { cancelGrace = orig }()

	ts := rendezvousservertest.NewServer()
	defer ts.Close()

	c := NewClient(ts.WebSocketURL(), crypto.RandSideID(), "superlatively-abbeys")
	ctx, cancel := context.WithCancel(context.Background())
	if _, err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()

	deadline := time.Now().Add(safetyLimit)
	for {
		err, _ := c.readError()
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("connection ended with %v, want context.Canceled", err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("connection still being read after the cancel")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// A call made now is given the reason on record, and not what a write
	// to the closed connection returns.
	err := c.AddMessage(context.Background(), "0", "x")
	if !errors.Is(err, context.Canceled) || !notSent(err) || !strings.HasPrefix(err.Error(), "WS Read: ") {
		t.Fatalf("a request on the connection that is gone returned %v, want the reason reading stopped", err)
	}
}

// scriptedServer acks every command except those of the types in noAck, and
// answers the commands in replies with the given message, to which the
// command is added as "orig" when it is an error.
func scriptedServer(t *testing.T, noAck map[string]bool, replies map[string]map[string]interface{}) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		ctx := r.Context()
		wsjson.Write(ctx, ws, map[string]interface{}{"type": "welcome", "welcome": map[string]string{}})
		for {
			var m map[string]interface{}
			if err := wsjson.Read(ctx, ws, &m); err != nil {
				return
			}
			msgType, _ := m["type"].(string)
			if !noAck[msgType] {
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
			}
			if reply := replies[msgType]; reply != nil {
				out := map[string]interface{}{}
				for k, v := range reply {
					out[k] = v
				}
				if out["type"] == "error" {
					out["orig"] = m
				}
				wsjson.Write(ctx, ws, out)
			}
		}
	}))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http")
}

// A command that is still waiting for its ack must not keep Close waiting
// beyond its limit.
func TestCloseIsNotHeldUpByACommandWaitingForItsAck(t *testing.T) {
	orig := closeTimeout
	closeTimeout = 200 * time.Millisecond
	defer func() { closeTimeout = orig }()

	url := scriptedServer(t, map[string]bool{"add": true}, nil)

	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	ctx := context.Background()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}

	added := make(chan error, 1)
	go func() { added <- c.AddMessage(ctx, "0", "body") }()
	time.Sleep(100 * time.Millisecond)

	closed := make(chan struct{})
	go func() {
		c.Close(ctx, Happy)
		close(closed)
	}()

	select {
	case <-closed:
	case <-time.After(safetyLimit):
		t.Fatal("Close still waiting behind a command that has had no ack")
	}

	select {
	case err := <-added:
		if err == nil {
			t.Error("the command reported success without an ack")
		}
	case <-time.After(safetyLimit):
		t.Fatal("the command is still waiting after Close")
	}
}

// A mailbox listener whose context is cancelled must go away even when it
// holds a message that nobody takes.
func TestCancelledMailboxListenerWithUndeliveredMessageIsReleased(t *testing.T) {
	ts := rendezvousservertest.NewServer()
	defer ts.Close()
	c0, c1 := connectedPair(t, ts)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c1.MsgChan(ctx)

	if err := c0.AddMessage(context.Background(), "0", "body"); err != nil {
		t.Fatal(err)
	}
	// Long enough for the listener to be holding the message.
	time.Sleep(200 * time.Millisecond)
	cancel()

	// The listener takes itself off the list as it ends.
	deadline := time.Now().Add(safetyLimit)
	for {
		c1.pendingMsgMu.Lock()
		listeners := len(c1.pendingMailboxWaiters)
		c1.pendingMsgMu.Unlock()
		if listeners == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the mailbox listener is still there after the cancel")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A command that is cancelled while it waits for its ack leaves that ack to
// arrive later. The goodbye that follows must not trip over it.
func TestGoodbyeIsNotConfusedByTheAckOfACancelledCommand(t *testing.T) {
	release := make(chan struct{})
	held := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		ctx := r.Context()
		wsjson.Write(ctx, ws, map[string]interface{}{"type": "welcome", "welcome": map[string]string{}})
		for {
			var m map[string]interface{}
			if err := wsjson.Read(ctx, ws, &m); err != nil {
				return
			}
			if m["type"] == "add" && m["phase"] == "held" {
				// acked only once the client has given up on it
				held <- struct{}{}
				select {
				case <-release:
				case <-ctx.Done():
					return
				}
			}
			wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
			if m["type"] == "close" {
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "closed"})
			}
		}
	}))
	defer srv.Close()

	c := NewClient("ws"+strings.TrimPrefix(srv.URL, "http"), crypto.RandSideID(), "superlatively-abbeys")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}

	added := make(chan error, 1)
	go func() { added <- c.AddMessage(ctx, "held", "body") }()
	select {
	case <-held:
	case <-time.After(safetyLimit):
		t.Fatal("the server never got the command")
	}
	cancel()
	if err := <-added; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled command returned %v", err)
	}
	close(release)
	time.Sleep(100 * time.Millisecond)

	byeCtx, byeCancel := context.WithTimeout(context.Background(), safetyLimit)
	defer byeCancel()
	if err := c.AddMessage(byeCtx, "bye", "body"); err != nil {
		t.Fatalf("goodbye message: %s", err)
	}
	if err := c.Close(byeCtx, Errory); err != nil {
		t.Fatalf("close: %s", err)
	}
}

// rawServer runs handle for each connection, after the welcome.
func rawServer(t *testing.T, handle func(ctx context.Context, ws *websocket.Conn)) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		wsjson.Write(r.Context(), ws, map[string]interface{}{"type": "welcome", "welcome": map[string]string{}})
		handle(r.Context(), ws)
	}))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http")
}

// An ack for a command that was never sent is a protocol error, reported at
// once. Only the acks of commands that were given up on are passed over.
func TestAckWithAnUnknownIDIsAnError(t *testing.T) {
	url := rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
		for {
			var m map[string]interface{}
			if err := wsjson.Read(ctx, ws, &m); err != nil {
				return
			}
			wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": "not-it"})
		}
	})

	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	ctx, cancel := context.WithTimeout(context.Background(), safetyLimit)
	defer cancel()
	_, err := c.Connect(ctx)
	if err == nil || !strings.Contains(err.Error(), "ack for different message") {
		t.Fatalf("Connect returned %v, want the ack to be refused", err)
	}
}

// After a request with a reply has been given up on, its reply still comes,
// and replies do not say which request they answer. A later request must
// not be handed it.
func TestReplyToAnAbandonedRequestIsNotGivenToALaterOne(t *testing.T) {
	gotList := make(chan struct{}, 4)
	release := make(chan struct{})
	url := rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
		lists := 0
		for {
			var m map[string]interface{}
			if err := wsjson.Read(ctx, ws, &m); err != nil {
				return
			}
			if m["type"] == "list" {
				lists++
				if lists == 1 {
					gotList <- struct{}{}
					select {
					case <-release:
					case <-ctx.Done():
						return
					}
				}
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "nameplates", "nameplates": []interface{}{
					map[string]string{"id": fmt.Sprint(lists)},
				}})
				continue
			}
			wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
			if m["type"] == "close" {
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "closed"})
			}
		}
	})

	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	if _, err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	listed := make(chan error, 1)
	go func() {
		_, err := c.ListNameplates(ctx)
		listed <- err
	}()
	<-gotList
	cancel()
	if err := <-listed; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled request returned %v", err)
	}
	close(release)

	later, laterCancel := context.WithTimeout(context.Background(), safetyLimit)
	defer laterCancel()
	// The late reply is dropped when it comes; the new request gets its
	// own answer.
	got, err := c.ListNameplates(later)
	if err != nil || len(got) != 1 || got[0] != "2" {
		t.Fatalf("a later request was answered with %v, %v; want its own reply [2]", got, err)
	}
	if err := c.Close(later, Happy); err != nil {
		t.Fatalf("close: %s", err)
	}
}

// Close on a server that has stopped reading altogether returns once its
// limit is up. The websocket closing handshake used to add seconds to that.
func TestCloseDoesNotLingerOnAServerThatHasStoppedReading(t *testing.T) {
	orig := closeTimeout
	closeTimeout = 200 * time.Millisecond
	defer func() { closeTimeout = orig }()

	stop := make(chan struct{})
	defer close(stop)
	url := rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
		// the bind, and then nothing more is read
		var m map[string]interface{}
		if err := wsjson.Read(ctx, ws, &m); err != nil {
			return
		}
		wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
		<-stop
	})

	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	if _, err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	if err := c.Close(context.Background(), Happy); err == nil {
		t.Error("Close reported success although the server never confirmed")
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("Close took %s with a limit of %s", took, closeTimeout)
	}
}

// A request that was given up on does not get in the way of later ones,
// of another kind or of its own: its late reply is dropped when it comes,
// and each later request gets its own.
func TestAbandonedRequestDoesNotDisturbLaterOnes(t *testing.T) {
	gotList := make(chan struct{}, 4)
	release := make(chan struct{})
	lateSent := make(chan struct{})
	url := rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
		lists := 0
		for {
			var m map[string]interface{}
			if err := wsjson.Read(ctx, ws, &m); err != nil {
				return
			}
			wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
			switch m["type"] {
			case "list":
				lists++
				n := lists
				reply := func() {
					wsjson.Write(ctx, ws, map[string]interface{}{"type": "nameplates", "nameplates": []interface{}{
						map[string]string{"id": fmt.Sprint(n)},
					}})
				}
				if n > 1 {
					reply()
					continue
				}
				// the first one's reply comes only when the test says so
				gotList <- struct{}{}
				go func() {
					select {
					case <-release:
						reply()
						close(lateSent)
					case <-ctx.Done():
					}
				}()
			case "allocate":
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "allocated", "nameplate": "7"})
			case "claim":
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "claimed", "mailbox": "mbox"})
			}
		}
	})

	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	bg := context.Background()
	if _, err := c.Connect(bg); err != nil {
		t.Fatal(err)
	}
	defer c.conn().CloseNow()

	ctx, cancel := context.WithCancel(bg)
	listed := make(chan error, 1)
	go func() {
		_, err := c.ListNameplates(ctx)
		listed <- err
	}()
	<-gotList
	cancel()
	if err := <-listed; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled request returned %v", err)
	}

	later, laterCancel := context.WithTimeout(bg, safetyLimit)
	defer laterCancel()

	// The late reply comes, as a server sends it: before it answers
	// anything asked later.
	close(release)
	<-lateSent

	if nameplate, err := c.CreateMailbox(later); err != nil || nameplate != "7" {
		t.Fatalf("a request of another kind returned %q, %v", nameplate, err)
	}
	got, err := c.ListNameplates(later)
	if err != nil || len(got) != 1 || got[0] != "2" {
		t.Fatalf("a later list returned %v, %v; want its own reply [2]", got, err)
	}

	c.pendingMsgMu.Lock()
	owed := len(c.abandoned)
	c.pendingMsgMu.Unlock()
	if owed != 0 {
		t.Fatalf("%d abandoned commands still on the books after their answers came", owed)
	}
}

// A request that is given up on after the server has refused it leaves
// nothing behind: the refusal was its answer.
func TestRefusedThenAbandonedRequestLeavesNothingOwed(t *testing.T) {
	gotClaim := make(chan struct{}, 4)
	url := rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
		for {
			var m map[string]interface{}
			if err := wsjson.Read(ctx, ws, &m); err != nil {
				return
			}
			wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
			switch m["type"] {
			case "claim":
				if m["nameplate"] == "1" {
					wsjson.Write(ctx, ws, map[string]interface{}{"type": "error", "error": "crowded", "orig": m})
					gotClaim <- struct{}{}
					continue
				}
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "claimed", "mailbox": "mbox"})
			}
		}
	})

	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	bg := context.Background()
	if _, err := c.Connect(bg); err != nil {
		t.Fatal(err)
	}
	defer c.conn().CloseNow()

	// Whichever the client sees first, the refusal or the cancel, the
	// next claim has to work.
	for i := 0; i < 20; i++ {
		ctx, cancel := context.WithCancel(bg)
		claimed := make(chan error, 1)
		go func() { claimed <- c.AttachMailbox(ctx, "1") }()
		if i%2 == 0 {
			// the refusal is on its way, or here
			<-gotClaim
		} else {
			// at some point before, during or after the request
			time.Sleep(time.Duration(i) * 100 * time.Microsecond)
		}
		cancel()
		<-claimed
		select {
		case <-gotClaim:
		default:
		}

		later, laterCancel := context.WithTimeout(bg, safetyLimit)
		err := c.AttachMailbox(later, "2")
		laterCancel()
		if err != nil {
			t.Fatalf("run %d: a claim after a refused and abandoned one returned %v", i, err)
		}
	}
}

// Close after a Connect that failed has nothing to close, and says so.
func TestCloseAfterFailedConnect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		wsjson.Write(r.Context(), ws, map[string]interface{}{"type": "welcome", "welcome": map[string]string{"error": "go away"}})
		ws.Read(r.Context())
	}))
	defer srv.Close()

	c := NewClient("ws"+strings.TrimPrefix(srv.URL, "http"), crypto.RandSideID(), "superlatively-abbeys")
	if _, err := c.Connect(context.Background()); err == nil || !strings.Contains(err.Error(), "go away") {
		t.Fatalf("Connect returned %v, want the server's refusal", err)
	}
	if err := c.Close(context.Background(), Happy); err == nil || !strings.Contains(err.Error(), "non-open") {
		t.Fatalf("Close returned %v, want it to find no open connection", err)
	}
}

// A cancel that lands while a command is being written must not cost the
// connection: the caller still has a goodbye to say on it.
func TestCancelDuringACommandLeavesTheConnectionUsable(t *testing.T) {
	url := scriptedServer(t, nil, nil)

	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	bg := context.Background()
	if _, err := c.Connect(bg); err != nil {
		t.Fatal(err)
	}
	defer c.conn().CloseNow()

	body := strings.Repeat("ab", 8_000)
	for i := 0; i < 300; i++ {
		ctx, cancel := context.WithCancel(bg)
		done := make(chan struct{})
		go func() {
			c.AddMessage(ctx, "0", body)
			close(done)
		}()
		// at every point from before the write to after the ack
		time.Sleep(time.Duration(i%60) * 5 * time.Microsecond)
		cancel()
		<-done

		later, laterCancel := context.WithTimeout(bg, safetyLimit)
		err := c.AddMessage(later, "1", "after")
		laterCancel()
		if err != nil {
			t.Fatalf("run %d: the command after a cancelled one returned %v", i, err)
		}
	}
}

// An ack that the server sends twice is not an error.
func TestDuplicateAckIsIgnored(t *testing.T) {
	url := rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
		for {
			var m map[string]interface{}
			if err := wsjson.Read(ctx, ws, &m); err != nil {
				return
			}
			wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
			wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
			if m["type"] == "close" {
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "closed"})
			}
		}
	})

	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	ctx, cancel := context.WithTimeout(context.Background(), safetyLimit)
	defer cancel()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := c.AddMessage(ctx, fmt.Sprint(i), "body"); err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
	}
	if err := c.Close(ctx, Happy); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// A server that refuses a command before acking it, and acks it afterwards,
// does not confuse the commands that follow.
func TestErrorBeforeAckDoesNotDisturbLaterCommands(t *testing.T) {
	url := rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
		for {
			var m map[string]interface{}
			if err := wsjson.Read(ctx, ws, &m); err != nil {
				return
			}
			if m["type"] == "claim" && m["nameplate"] == "1" {
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "error", "error": "crowded", "orig": m})
				time.Sleep(50 * time.Millisecond)
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
				continue
			}
			wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
			if m["type"] == "claim" {
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "claimed", "mailbox": "mbox"})
			}
		}
	})

	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	ctx, cancel := context.WithTimeout(context.Background(), safetyLimit)
	defer cancel()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.conn().CloseNow()

	if err := c.AttachMailbox(ctx, "1"); err == nil || !strings.Contains(err.Error(), "crowded") {
		t.Fatalf("refused claim returned %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := c.AttachMailbox(ctx, "2"); err != nil {
		t.Fatalf("the claim after a refused one returned %v", err)
	}
}

// A mailbox listener started on a client whose Connect failed is let go,
// even when nobody reads its channel.
func TestMsgChanAfterFailedConnectIsClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		wsjson.Write(r.Context(), ws, map[string]interface{}{"type": "welcome", "welcome": map[string]string{"error": "go away"}})
		ws.Read(r.Context())
	}))
	defer srv.Close()

	c := NewClient("ws"+strings.TrimPrefix(srv.URL, "http"), crypto.RandSideID(), "superlatively-abbeys")
	if _, err := c.Connect(context.Background()); err == nil {
		t.Fatal("Connect succeeded")
	}

	// Earlier tests may have left listeners of their own behind.
	listeners := func() int {
		buf := make([]byte, 1<<22)
		buf = buf[:runtime.Stack(buf, true)]
		return strings.Count(string(buf), ").recvMailboxMsgs(")
	}
	before := listeners()

	// Nobody reads the channel; the listener must still go away.
	c.MsgChan(context.Background())
	// long enough for the listener to have started
	time.Sleep(100 * time.Millisecond)
	deadline := time.Now().Add(safetyLimit)
	for {
		if listeners() <= before {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the mailbox listener is still there after the failed Connect")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A command on a client that has been closed fails cleanly, and as one that
// was never sent.
func TestCommandAfterCloseIsRefusedUnsent(t *testing.T) {
	ts := rendezvousservertest.NewServer()
	defer ts.Close()
	c0, _ := connectedPair(t, ts)

	ctx := context.Background()
	if err := c0.Close(ctx, Happy); err != nil {
		t.Fatal(err)
	}
	if c0.conn() != nil {
		t.Fatal("the client still holds its connection after Close")
	}
	err := c0.AddMessage(ctx, "0", "body")
	if err == nil || !notSent(err) {
		t.Fatalf("a command after Close returned %v; want an error marked as not sent", err)
	}
}

// A command that went out and was given up on before its ack is not "not
// sent". It is given up on once it is on the books as waiting for its ack,
// which it is from just before it is written: a time limit could run out
// before that on a busy machine.
func TestUnackedCommandCountsAsSent(t *testing.T) {
	url := scriptedServer(t, map[string]bool{"add": true}, nil)
	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	if _, err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer c.conn().CloseNow()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	added := async(func() error { return c.AddMessage(ctx, "0", "body") })
	waitAwaiting(t, c, "")
	cancel()
	err := result(t, "the add", added)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want the cancellation", err)
	}
	if notSent(err) {
		t.Fatal("a command that was written to the server is reported as not sent")
	}
}

// The server's refusal of a request that was given up on is that request's
// answer, and settles it: later requests of the same kind are not affected.
func TestRefusalOfAnAbandonedRequestSettlesIt(t *testing.T) {
	for _, kind := range []string{"list", "allocate", "claim"} {
		t.Run(kind, func(t *testing.T) {
			got := make(chan struct{}, 4)
			release := make(chan struct{})
			url := rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
				seen := 0
				for {
					var m map[string]interface{}
					if err := wsjson.Read(ctx, ws, &m); err != nil {
						return
					}
					if m["type"] == kind {
						seen++
						if seen == 1 {
							// held, then acked and refused
							got <- struct{}{}
							select {
							case <-release:
							case <-ctx.Done():
								return
							}
							wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
							wsjson.Write(ctx, ws, map[string]interface{}{"type": "error", "error": "refused", "orig": m})
							continue
						}
					}
					wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
					switch m["type"] {
					case "list":
						wsjson.Write(ctx, ws, map[string]interface{}{"type": "nameplates", "nameplates": []interface{}{}})
					case "allocate":
						wsjson.Write(ctx, ws, map[string]interface{}{"type": "allocated", "nameplate": "7"})
					case "claim":
						wsjson.Write(ctx, ws, map[string]interface{}{"type": "claimed", "mailbox": "mbox"})
					}
				}
			})

			c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
			bg := context.Background()
			if _, err := c.Connect(bg); err != nil {
				t.Fatal(err)
			}
			defer c.conn().CloseNow()

			do := func(ctx context.Context) error {
				switch kind {
				case "list":
					_, err := c.ListNameplates(ctx)
					return err
				case "allocate":
					_, err := c.allocateNameplate(ctx)
					return err
				default:
					_, err := c.claimNameplate(ctx, "1")
					return err
				}
			}

			ctx, cancel := context.WithCancel(bg)
			first := make(chan error, 1)
			go func() { first <- do(ctx) }()
			<-got
			cancel()
			if err := <-first; !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled request returned %v", err)
			}
			close(release)

			later, laterCancel := context.WithTimeout(bg, safetyLimit)
			defer laterCancel()
			for i := 0; i < 2; i++ {
				if err := do(later); err != nil {
					t.Fatalf("request %d after the refused, abandoned one returned %v", i, err)
				}
			}

			c.pendingMsgMu.Lock()
			owed := len(c.abandoned)
			c.pendingMsgMu.Unlock()
			if owed != 0 {
				t.Fatalf("%d abandoned commands still on the books", owed)
			}
		})
	}
}

// A Connect that fails, at whatever stage, closes the connection it made.
func TestFailedConnectClosesItsConnection(t *testing.T) {
	for name, welcome := range map[string]bool{"no welcome": false, "bind not acked": true} {
		t.Run(name, func(t *testing.T) {
			// Out of reach: only Connect can close the connection.
			defer func(orig time.Duration) { cancelGrace = orig }(cancelGrace)
			cancelGrace = 10 * time.Minute

			serverSawClose := make(chan struct{})
			// stuck says that the server has the connection and that
			// Connect is now waiting for the welcome or for the ack of
			// its bind, which do not come.
			stuck := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ws, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer ws.CloseNow()
				waitingForBind := welcome
				if welcome {
					wsjson.Write(r.Context(), ws, map[string]interface{}{"type": "welcome", "welcome": map[string]string{}})
				} else {
					close(stuck)
				}
				for {
					if _, _, err := ws.Read(r.Context()); err != nil {
						close(serverSawClose)
						return
					}
					if waitingForBind {
						close(stuck)
						waitingForBind = false
					}
				}
			}))
			defer srv.Close()

			c := NewClient("ws"+strings.TrimPrefix(srv.URL, "http"), crypto.RandSideID(), "superlatively-abbeys")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			connected := async(func() error {
				_, err := c.Connect(ctx)
				return err
			})
			select {
			case <-stuck:
			case <-time.After(safetyLimit):
				t.Fatal("Connect did not get as far as waiting for the server")
			}
			cancel()
			if err := result(t, "Connect", connected); err == nil {
				t.Fatal("Connect succeeded")
			}

			select {
			case <-serverSawClose:
			case <-time.After(safetyLimit):
				t.Fatal("the connection was still open after Connect failed")
			}
			if err := c.Close(context.Background(), Happy); err == nil || !strings.Contains(err.Error(), "non-open") {
				t.Fatalf("Close returned %v, want it to find no open connection", err)
			}
		})
	}
}

// Close lets go of a mailbox listener that holds a message nobody takes.
func TestCloseReleasesAMailboxListenerWithAnUndeliveredMessage(t *testing.T) {
	ts := rendezvousservertest.NewServer()
	defer ts.Close()
	c0, c1 := connectedPair(t, ts)

	bg := context.Background()
	c1.MsgChan(bg)
	if err := c0.AddMessage(bg, "0", "body"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if err := c1.Close(bg, Happy); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(safetyLimit)
	for {
		c1.pendingMsgMu.Lock()
		listeners := len(c1.pendingMailboxWaiters)
		c1.pendingMsgMu.Unlock()
		if listeners == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the mailbox listener is still there after Close")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A message over the size limit ends the connection, and the limit is what
// it is said to be.
func TestMessageOverTheLimitEndsTheConnection(t *testing.T) {
	if maxMessageSize != 16<<20 {
		t.Fatalf("the limit is %d bytes", maxMessageSize)
	}

	url := rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
		var m map[string]interface{}
		if err := wsjson.Read(ctx, ws, &m); err != nil {
			return
		}
		wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
		wsjson.Write(ctx, ws, map[string]interface{}{"type": "message", "side": "other", "phase": "0", "body": strings.Repeat("a", maxMessageSize)})
		ws.Read(ctx)
	})

	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	if _, err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Making and reading 16 MiB takes seconds under the race detector on
	// a busy machine, and the limit is a constant, so this waits for the
	// event and not for a time: the limit below only keeps a hang from
	// lasting for ever.
	select {
	case event, ok := <-c.MsgChan(context.Background()):
		if !ok || event.Error == nil {
			t.Fatalf("got %+v, want an error event", event)
		}
	case <-time.After(safetyLimit):
		t.Fatalf("nothing reported %v after an oversized message", safetyLimit)
	}
}

// safetyLimit is how long a test waits for something that happens unless
// the library is at fault. It is no measure of speed, and is far longer than
// anything takes on a slow machine.
const safetyLimit = 30 * time.Second

// A refusal with no text still reads as a refusal.
func TestServerErrorWithoutText(t *testing.T) {
	url := scriptedServer(t, nil, map[string]map[string]interface{}{
		"list": {"type": "error"},
	})
	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	ctx, cancel := context.WithTimeout(context.Background(), safetyLimit)
	defer cancel()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.conn().CloseNow()

	_, err := c.ListNameplates(ctx)
	if err == nil || err.Error() != "rendezvous server reported an error" {
		t.Fatalf("got %v", err)
	}
}

// A reply that is slow to come holds up only commands of its own kind: a
// mailbox message can still be added and the client closed.
func TestSlowReplyDoesNotHoldUpOtherCommands(t *testing.T) {
	gotList := make(chan struct{}, 1)
	url := rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
		for {
			var m map[string]interface{}
			if err := wsjson.Read(ctx, ws, &m); err != nil {
				return
			}
			wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
			switch m["type"] {
			case "list":
				// acked, and never answered
				gotList <- struct{}{}
			case "close":
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "closed"})
			}
		}
	})

	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	bg := context.Background()
	if _, err := c.Connect(bg); err != nil {
		t.Fatal(err)
	}

	listCtx, listCancel := context.WithCancel(bg)
	defer listCancel()
	go c.ListNameplates(listCtx)
	<-gotList
	time.Sleep(50 * time.Millisecond)

	ctx, cancel := context.WithTimeout(bg, safetyLimit)
	defer cancel()
	if err := c.AddMessage(ctx, "0", "body"); err != nil {
		t.Fatalf("a mailbox message behind an unanswered list returned %v", err)
	}
	if err := c.Close(ctx, Happy); err != nil {
		t.Fatalf("Close behind an unanswered list returned %v", err)
	}
}

// A mailbox listener on a client that could not even reach the server is
// let go.
func TestMsgChanAfterFailedDialIsClosed(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	c := NewClient("ws://"+addr+"/v1", crypto.RandSideID(), "superlatively-abbeys")
	if _, err := c.Connect(context.Background()); err == nil {
		t.Fatal("Connect succeeded with nothing listening")
	}

	ch := c.MsgChan(context.Background())
	deadline := time.After(safetyLimit)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("the mailbox channel is still open after the failed dial")
		}
	}
}

// A reply that never comes costs the command it belonged to, and no other:
// the commands after it get their own replies.
func TestLostReplyDoesNotCostLaterCommandsTheirs(t *testing.T) {
	url := rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
		lists := 0
		for {
			var m map[string]interface{}
			if err := wsjson.Read(ctx, ws, &m); err != nil {
				return
			}
			wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
			if m["type"] == "list" {
				lists++
				if lists == 1 {
					// acked, and the reply is lost
					continue
				}
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "nameplates", "nameplates": []interface{}{
					map[string]string{"id": fmt.Sprint(lists)},
				}})
			}
		}
	})

	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	bg := context.Background()
	if _, err := c.Connect(bg); err != nil {
		t.Fatal(err)
	}
	defer c.conn().CloseNow()

	// given up on once the server has acked it, whatever the speed of the
	// machine
	short, cancel := context.WithCancel(bg)
	listed := async(func() error {
		_, err := c.ListNameplates(short)
		return err
	})
	waitAwaiting(t, c, "nameplates")
	cancel()
	if err := result(t, "the list whose reply was lost", listed); !errors.Is(err, context.Canceled) {
		t.Fatalf("the list whose reply was lost returned %v", err)
	}

	for want := 2; want <= 4; want++ {
		ctx, cancel := context.WithTimeout(bg, safetyLimit)
		got, err := c.ListNameplates(ctx)
		cancel()
		if err != nil || len(got) != 1 || got[0] != fmt.Sprint(want) {
			t.Fatalf("list %d returned %v, %v; want its own reply", want, got, err)
		}
	}

	c.pendingMsgMu.Lock()
	owed := len(c.abandoned)
	c.pendingMsgMu.Unlock()
	if owed != 0 {
		t.Fatalf("%d abandoned commands still on the books", owed)
	}
}

// An ack that the server repeats later, after other commands, is passed
// over like one repeated at once.
func TestLateDuplicateAckIsIgnored(t *testing.T) {
	url := rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
		var seen []interface{}
		for {
			var m map[string]interface{}
			if err := wsjson.Read(ctx, ws, &m); err != nil {
				return
			}
			if len(seen) >= 2 {
				// the ack of the command before the last one, again
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": seen[len(seen)-2]})
			}
			wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
			seen = append(seen, m["id"])
			if m["type"] == "close" {
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "closed"})
			}
		}
	})

	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	ctx, cancel := context.WithTimeout(context.Background(), safetyLimit)
	defer cancel()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if err := c.AddMessage(ctx, fmt.Sprint(i), "body"); err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
	}
	if err := c.Close(ctx, Happy); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// Choosing the id of a command ends, however many ids are spoken for. It
// used to try ids at random until one was free, with the lock on sending
// held and without regard for the caller's context: for ever, once none was.
func TestRequestIDSelectionEnds(t *testing.T) {
	gotList := make(chan string, 1)
	url := rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
		for {
			var m map[string]interface{}
			if err := wsjson.Read(ctx, ws, &m); err != nil {
				return
			}
			wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
			if m["type"] == "list" {
				id, _ := m["id"].(string)
				gotList <- id
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "nameplates", "nameplates": []interface{}{}})
			}
		}
	})

	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	ctx, cancel := context.WithTimeout(context.Background(), 2*safetyLimit)
	defer cancel()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.conn().CloseNow()

	// spokenFor puts every id but the one given on the books as that of
	// a command the server has yet to answer.
	spokenFor := func(free string) {
		c.pendingMsgMu.Lock()
		defer c.pendingMsgMu.Unlock()
		c.abandoned = nil
		for i := 0; i < 1<<16; i++ {
			if id := fmt.Sprintf("%04x", i); id != free {
				c.abandoned = append(c.abandoned, &abandonedCmd{id: id, replyType: "claimed", replyOwed: true})
			}
		}
	}
	list := func() error {
		done := make(chan error, 1)
		go func() {
			_, err := c.ListNameplates(ctx)
			done <- err
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(safetyLimit):
			t.Fatal("the command is still looking for an id")
			return nil
		}
	}

	spokenFor("")
	if err := list(); err == nil || !notSent(err) {
		t.Fatalf("with no id free the command returned %v, want an error for a command that was not sent", err)
	}

	// The ids of the last few commands are spoken for as well: the server
	// may repeat what it said about them. So far that is the bind.
	c.pendingMsgMu.Lock()
	var recent []string
	for _, cmd := range c.recent {
		recent = append(recent, cmd.id)
	}
	c.pendingMsgMu.Unlock()
	if len(recent) != 1 {
		t.Fatalf("the recent ids are %v, want that of the bind alone", recent)
	}
	spokenFor(recent[0])
	if err := list(); err == nil || !notSent(err) {
		t.Fatalf("with only a recent id free the command returned %v, want an error for a command that was not sent", err)
	}

	free := "beef"
	if recent[0] == free {
		free = "cafe"
	}
	spokenFor(free)
	if err := list(); err != nil {
		t.Fatalf("with one id free the command returned %v", err)
	}
	if id := <-gotList; id != free {
		t.Fatalf("the command was sent with the id %q, want the free one, %s", id, free)
	}
}

// A message too large for this client to read back is not sent: the server
// echoes every message to the side that added it, so sending one would end
// the connection. One of the largest size allowed goes out and comes back.
func TestMessageTooLargeToSendIsRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), safetyLimit)
	defer cancel()

	ts := rendezvousservertest.NewServer()
	defer ts.Close()

	c := NewClient(ts.WebSocketURL(), "side0", "appid0")
	if _, err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx, Happy)
	nameplate, err := c.CreateMailbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = nameplate

	tooLarge := strings.Repeat("a", maxAddBodySize+1)
	err = c.AddMessage(ctx, "0", tooLarge)
	if err == nil || !strings.Contains(err.Error(), "too large to send") {
		t.Fatalf("adding a message over the limit returned %v, want a too-large error", err)
	}
	if !notSent(err) {
		t.Fatalf("the error for a message over the limit is not marked as not sent: %v", err)
	}

	// The connection is still good, and the largest message is accepted
	// and read back without ending it.
	if err := c.AddMessage(ctx, "1", tooLarge[:maxAddBodySize]); err != nil {
		t.Fatalf("adding a message of the largest size allowed: %v", err)
	}
	if _, err := c.ListNameplates(ctx); err != nil {
		t.Fatalf("a request after the largest message: %v", err)
	}
}
