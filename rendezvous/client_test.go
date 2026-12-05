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
	"github.com/psanford/wormhole-william/rendezvous/internal/msgs"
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

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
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

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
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

// A request that is waiting for its reply when the connection is lost has
// to fail, not wait.
func TestRequestFailsWhenConnectionIsLost(t *testing.T) {
	ts := rendezvousservertest.NewServer()
	defer ts.Close()
	_, c1 := connectedPair(t, ts)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		// No "claimed" reply is on its way: this waits for one.
		var claimed msgs.ClaimedResp
		errCh <- c1.readMsg(ctx, &claimed, "")
	}()

	time.Sleep(50 * time.Millisecond)
	c1.conn().CloseNow()

	select {
	case err := <-errCh:
		if err == nil || ctx.Err() != nil {
			t.Fatalf("readMsg returned %v", err)
		}
	case <-ctx.Done():
		t.Fatal("readMsg still waiting after the connection was lost")
	}

	// And one made afterwards fails at once.
	var claimed msgs.ClaimedResp
	if err := c1.readMsg(ctx, &claimed, ""); err == nil || ctx.Err() != nil {
		t.Fatalf("readMsg after the loss returned %v", err)
	}
}

// Close is not a failure: a listener sees its channel close, with no error
// event.
func TestMsgChanAfterClose(t *testing.T) {
	ts := rendezvousservertest.NewServer()
	defer ts.Close()
	_, c1 := connectedPair(t, ts)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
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
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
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
	case <-time.After(5 * time.Second):
		t.Fatal("Close is still waiting for the server")
	}

	select {
	case _, ok := <-msgCh:
		if ok {
			t.Error("got an event after Close, want the channel closed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the mailbox channel was not closed after Close")
	}
}

// A client whose context has been cancelled can still say goodbye: add a
// last message for the other side and close the mailbox. Cancelling used to
// end the connection on the spot, so the other side was never told.
func TestGoodbyeAfterCancel(t *testing.T) {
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
	case <-time.After(2 * time.Second):
		t.Fatal("mailbox listener still waiting 2s after the cancel")
	}
	if err := c0.AddMessage(ctx0, "0", "late"); !errors.Is(err, context.Canceled) {
		t.Fatalf("request under the cancelled context returned %v, want context.Canceled", err)
	}

	byeCtx, byeCancel := context.WithTimeout(context.Background(), 5*time.Second)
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
	case <-time.After(5 * time.Second):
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

	deadline := time.Now().Add(5 * time.Second)
	for {
		err, _ := c.readError()
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("connection ended with %v, want context.Canceled", err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("connection still being read 5s after the cancel")
		}
		time.Sleep(20 * time.Millisecond)
	}

	if err := c.AddMessage(context.Background(), "0", "x"); err == nil {
		t.Fatal("request succeeded on a connection that should be gone")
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
	case <-time.After(5 * time.Second):
		t.Fatal("Close still waiting behind a command that has had no ack")
	}

	select {
	case err := <-added:
		if err == nil {
			t.Error("the command reported success without an ack")
		}
	case <-time.After(5 * time.Second):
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
	deadline := time.Now().Add(5 * time.Second)
	for {
		c1.pendingMsgMu.Lock()
		listeners := len(c1.pendingMailboxWaiters)
		c1.pendingMsgMu.Unlock()
		if listeners == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the mailbox listener is still there 5s after the cancel")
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
	case <-time.After(5 * time.Second):
		t.Fatal("the server never got the command")
	}
	cancel()
	if err := <-added; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled command returned %v", err)
	}
	close(release)
	time.Sleep(100 * time.Millisecond)

	byeCtx, byeCancel := context.WithTimeout(context.Background(), 5*time.Second)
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
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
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

	later, laterCancel := context.WithTimeout(context.Background(), 5*time.Second)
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

// When the server sends something that cannot be read, the client gives the
// connection up, after the time it allows for a goodbye, rather than keep it
// open and unread.
func TestUnreadableServerMessageEndsTheConnection(t *testing.T) {
	orig := cancelGrace
	cancelGrace = 200 * time.Millisecond
	defer func() { cancelGrace = orig }()

	serverSawClose := make(chan struct{})
	url := rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
		var m map[string]interface{}
		if err := wsjson.Read(ctx, ws, &m); err != nil {
			return
		}
		wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
		ws.Write(ctx, websocket.MessageText, []byte("{not json"))
		for {
			if _, _, err := ws.Read(ctx); err != nil {
				close(serverSawClose)
				return
			}
		}
	})

	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	if _, err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}

	select {
	case <-serverSawClose:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection was still open 5s after the unreadable message")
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

	later, laterCancel := context.WithTimeout(bg, 5*time.Second)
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

		later, laterCancel := context.WithTimeout(bg, 5*time.Second)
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

		later, laterCancel := context.WithTimeout(bg, 5*time.Second)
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
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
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
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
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
	deadline := time.Now().Add(5 * time.Second)
	for {
		if listeners() <= before {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the mailbox listener is still there 5s after the failed Connect")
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
	if err == nil || !NotSent(err) {
		t.Fatalf("a command after Close returned %v; want an error marked as not sent", err)
	}
}

// A command that went out and was not acked in time is not "not sent".
func TestUnackedCommandCountsAsSent(t *testing.T) {
	url := scriptedServer(t, map[string]bool{"add": true}, nil)
	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	if _, err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer c.conn().CloseNow()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	err := c.AddMessage(ctx, "0", "body")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want the deadline", err)
	}
	if NotSent(err) {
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

			later, laterCancel := context.WithTimeout(bg, 5*time.Second)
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
			serverSawClose := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ws, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer ws.CloseNow()
				if welcome {
					wsjson.Write(r.Context(), ws, map[string]interface{}{"type": "welcome", "welcome": map[string]string{}})
				}
				for {
					if _, _, err := ws.Read(r.Context()); err != nil {
						close(serverSawClose)
						return
					}
				}
			}))
			defer srv.Close()

			c := NewClient("ws"+strings.TrimPrefix(srv.URL, "http"), crypto.RandSideID(), "superlatively-abbeys")
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			if _, err := c.Connect(ctx); err == nil {
				t.Fatal("Connect succeeded")
			}

			// well inside the time a cancelled connection is otherwise kept
			select {
			case <-serverSawClose:
			case <-time.After(3 * time.Second):
				t.Fatal("the connection was still open 3s after Connect failed")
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

	deadline := time.Now().Add(5 * time.Second)
	for {
		c1.pendingMsgMu.Lock()
		listeners := len(c1.pendingMailboxWaiters)
		c1.pendingMsgMu.Unlock()
		if listeners == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the mailbox listener is still there 5s after Close")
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
	select {
	case event, ok := <-c.MsgChan(context.Background()):
		if !ok || event.Error == nil {
			t.Fatalf("got %+v, want an error event", event)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("nothing reported 10s after an oversized message")
	}
}

// A refusal with no text still reads as a refusal.
func TestServerErrorWithoutText(t *testing.T) {
	url := scriptedServer(t, nil, map[string]map[string]interface{}{
		"list": {"type": "error"},
	})
	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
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

	ctx, cancel := context.WithTimeout(bg, 5*time.Second)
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
	deadline := time.After(5 * time.Second)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("the mailbox channel is still open 5s after the failed dial")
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

	short, cancel := context.WithTimeout(bg, 200*time.Millisecond)
	_, err := c.ListNameplates(short)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the list whose reply was lost returned %v", err)
	}

	for want := 2; want <= 4; want++ {
		ctx, cancel := context.WithTimeout(bg, 2*time.Second)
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
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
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

// refusingServer acks every command and answers claim and list. It refuses
// each command of the type refuse, with reason: at once after the ack when
// hold is false, as the reference server does, and otherwise only once it
// has acked the next list, which is then left unanswered. It reports each
// close it is sent on closes.
func refusingServer(t *testing.T, refuse, reason string, hold bool) (url string, closes <-chan struct{}) {
	t.Helper()
	sawClose := make(chan struct{}, 16)
	url = rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
		var held map[string]interface{}
		for {
			var m map[string]interface{}
			if err := wsjson.Read(ctx, ws, &m); err != nil {
				return
			}
			wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
			switch {
			case m["type"] == refuse && hold:
				held = m
			case m["type"] == refuse:
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "error", "error": reason, "orig": m})
			case m["type"] == "list" && held != nil:
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "error", "error": reason, "orig": held})
				held = nil
			case m["type"] == "list":
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "nameplates", "nameplates": []interface{}{}})
			case m["type"] == "claim":
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "claimed", "mailbox": "mbox"})
			case m["type"] == "close":
				sawClose <- struct{}{}
			}
		}
	})
	return url, sawClose
}

// The server acks a command before it refuses it, and for bind, open and
// add the ack is all the caller waits for. Their refusal used to go
// unnoticed: the call, every later call and Close reported success. It ends
// the session: whoever is waiting, and whoever calls afterwards, is given
// the server's reason, and the goodbye is still sent.
func TestRefusedCommandWithoutAReplyEndsTheSession(t *testing.T) {
	for _, refuse := range []string{"bind", "open", "add"} {
		t.Run(refuse, func(t *testing.T) {
			reason := "no " + refuse + " for you"
			want := "rendezvous server error: " + reason
			url, closes := refusingServer(t, refuse, reason, true)

			c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := c.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if ws := c.conn(); ws != nil {
					ws.CloseNow()
				}
			}()
			if refuse != "bind" {
				if err := c.AttachMailbox(ctx, "1"); err != nil {
					t.Fatal(err)
				}
			}
			if refuse == "add" {
				if err := c.AddMessage(ctx, "0", "body"); err != nil {
					t.Fatal(err)
				}
			}
			msgCh := c.MsgChan(ctx)

			// The call that is waiting when the refusal comes.
			if _, err := c.ListNameplates(ctx); err == nil || err.Error() != want {
				t.Fatalf("the call in progress returned %v, want %q", err, want)
			}

			select {
			case event, ok := <-msgCh:
				if !ok || event.Error == nil || event.Error.Error() != want {
					t.Fatalf("mailbox listener got %+v (open %v), want the error %q", event, ok, want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the mailbox listener was not told")
			}
			select {
			case event, ok := <-msgCh:
				if ok {
					t.Fatalf("mailbox listener got %+v after the error, want the channel closed", event)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the mailbox channel was not closed after the error")
			}

			// The calls that come afterwards.
			if _, err := c.ListNameplates(ctx); err == nil || err.Error() != want {
				t.Fatalf("a later list returned %v, want %q", err, want)
			}
			if err := c.AddMessage(ctx, "1", "body"); err == nil || err.Error() != want {
				t.Fatalf("a later add returned %v, want %q", err, want)
			}
			if event, ok := <-c.MsgChan(ctx); !ok || event.Error == nil || event.Error.Error() != want {
				t.Fatalf("a later mailbox listener got %+v (open %v), want the error %q", event, ok, want)
			}

			if err := c.Close(ctx, Errory); err == nil || err.Error() != want {
				t.Fatalf("Close returned %v, want %q", err, want)
			}
			select {
			case <-closes:
			case <-time.After(5 * time.Second):
				t.Fatal("the server was not sent the close")
			}
		})
	}
}

// The refusal of an add ends the session whether or not its caller was
// still waiting for the ack, and whichever of the ack and the refusal the
// server sends first: what a later call is told must not depend on when
// the caller of the add was cancelled.
func TestRefusalOfAnAbandonedAddEndsTheSession(t *testing.T) {
	for _, ackFirst := range []bool{true, false} {
		name := "error then ack"
		if ackFirst {
			name = "ack then error"
		}
		t.Run(name, func(t *testing.T) {
			gotAdd := make(chan struct{})
			answer := make(chan struct{})
			url := rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
				for {
					var m map[string]interface{}
					if err := wsjson.Read(ctx, ws, &m); err != nil {
						return
					}
					ack := map[string]interface{}{"type": "ack", "id": m["id"]}
					switch m["type"] {
					case "add":
						close(gotAdd)
						select {
						case <-answer:
						case <-ctx.Done():
							return
						}
						refusal := map[string]interface{}{"type": "error", "error": "must open mailbox before adding", "orig": m}
						if ackFirst {
							wsjson.Write(ctx, ws, ack)
							wsjson.Write(ctx, ws, refusal)
						} else {
							wsjson.Write(ctx, ws, refusal)
							wsjson.Write(ctx, ws, ack)
						}
					case "list":
						wsjson.Write(ctx, ws, ack)
						wsjson.Write(ctx, ws, map[string]interface{}{"type": "nameplates", "nameplates": []interface{}{}})
					default:
						wsjson.Write(ctx, ws, ack)
					}
				}
			})

			c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := c.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if ws := c.conn(); ws != nil {
					ws.CloseNow()
				}
			}()

			addCtx, addCancel := context.WithCancel(ctx)
			added := make(chan error, 1)
			go func() { added <- c.AddMessage(addCtx, "0", "body") }()
			select {
			case <-gotAdd:
			case <-ctx.Done():
				t.Fatal("the server never got the add")
			}
			addCancel()
			if err := <-added; !errors.Is(err, context.Canceled) {
				t.Fatalf("the cancelled add returned %v", err)
			}
			close(answer)

			want := "rendezvous server error: must open mailbox before adding"
			if _, err := c.ListNameplates(ctx); err == nil || err.Error() != want {
				t.Fatalf("the call after the refused add returned %v, want %q", err, want)
			}
			if err := c.Close(ctx, Errory); err == nil || err.Error() != want {
				t.Fatalf("Close returned %v, want %q", err, want)
			}
		})
	}
}

// queuedErrors returns how many "error" messages from the server the client
// is holding, how many commands it has on its books as given up on, and how
// many as waited on.
func queuedErrors(c *Client) (errs, abandoned, awaited int) {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()
	for _, pending := range c.pendingMsgs {
		if pending.msgType == "error" {
			errs++
		}
	}
	return errs, len(c.abandoned), len(c.awaited)
}

// A server that refuses every add: the session ends at the first refusal,
// and the client goes on answering at once however often it is asked. The
// refusals used to pile up unread, 3000 of them making every later command
// search through them all.
func TestManyRefusedCommandsDoNotPileUp(t *testing.T) {
	const reason = "must open mailbox before adding"
	const want = "rendezvous server error: " + reason
	url, _ := refusingServer(t, "add", reason, false)

	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if ws := c.conn(); ws != nil {
			ws.CloseNow()
		}
	}()

	// An add that was acked before its refusal was read reports success;
	// once one has failed, all do.
	failed := false
	for i := 0; i < 3000; i++ {
		err := c.AddMessage(ctx, "0", "body")
		if err != nil && err.Error() != want {
			t.Fatalf("add %d returned %v, want %q", i, err, want)
		}
		if err == nil && failed {
			t.Fatalf("add %d succeeded after an earlier one was refused", i)
		}
		failed = failed || err != nil
	}
	if !failed {
		t.Fatal("3000 refused adds all reported success")
	}
	if _, err := c.ListNameplates(ctx); err == nil || err.Error() != want {
		t.Fatalf("list returned %v, want %q", err, want)
	}
	if errs, abandoned, awaited := queuedErrors(c); errs != 0 || abandoned != 0 || awaited != 0 {
		t.Fatalf("the client holds %d errors, %d abandoned and %d awaited commands, want none", errs, abandoned, awaited)
	}
	if err := c.Close(ctx, Errory); err == nil || err.Error() != want {
		t.Fatalf("Close returned %v, want %q", err, want)
	}
}

// The refusal of a command with a reply goes to its caller and to nobody
// else, as before. A server that repeats it, or that sends refusals of
// commands nobody is waiting on, does not end the session, and none of
// those are kept.
func TestRepeatedAndStrayRefusalsAreNotKept(t *testing.T) {
	url := rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
		lists := 0
		for {
			var m map[string]interface{}
			if err := wsjson.Read(ctx, ws, &m); err != nil {
				return
			}
			ack := map[string]interface{}{"type": "ack", "id": m["id"]}
			if m["type"] != "list" {
				wsjson.Write(ctx, ws, ack)
				continue
			}
			lists++
			switch lists {
			case 1:
				// refused, 3000 times over
				wsjson.Write(ctx, ws, ack)
				for i := 0; i < 3000; i++ {
					wsjson.Write(ctx, ws, map[string]interface{}{"type": "error", "error": "not today", "orig": m})
				}
			default:
				// answered, after 3000 refusals of lists that were
				// never sent
				for i := 0; i < 3000; i++ {
					stray := map[string]interface{}{"type": "list", "id": fmt.Sprintf("stray-%d", i)}
					wsjson.Write(ctx, ws, map[string]interface{}{"type": "error", "error": "not yours", "orig": stray})
				}
				wsjson.Write(ctx, ws, ack)
				wsjson.Write(ctx, ws, map[string]interface{}{"type": "nameplates", "nameplates": []interface{}{map[string]string{"id": "7"}}})
			}
		}
	})

	c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.conn().CloseNow()

	if _, err := c.ListNameplates(ctx); err == nil || err.Error() != "rendezvous server error: not today" {
		t.Fatalf("the refused list returned %v", err)
	}
	for i := 0; i < 2; i++ {
		nameplates, err := c.ListNameplates(ctx)
		if err != nil || !reflect.DeepEqual(nameplates, []string{"7"}) {
			t.Fatalf("list %d after the refused one returned %v, %v", i, nameplates, err)
		}
	}
	// Everything the server sent before the last reply has been read.
	if errs, abandoned, awaited := queuedErrors(c); errs != 0 || abandoned != 0 || awaited != 0 {
		t.Fatalf("the client holds %d errors, %d abandoned and %d awaited commands, want none", errs, abandoned, awaited)
	}
}

// An error from the server that does not say which command it is about has
// nobody to go to, and ends the session.
func TestServerErrorThatQuotesNoCommandEndsTheSession(t *testing.T) {
	for name, orig := range map[string]interface{}{
		"no orig":       nil,
		"not an object": "list",
		"no type":       map[string]interface{}{"id": "abcd"},
		"no id":         map[string]interface{}{"type": "list"},
		"unknown type":  map[string]interface{}{"type": "frobnicate", "id": "abcd"},
	} {
		t.Run(name, func(t *testing.T) {
			url := rawServer(t, func(ctx context.Context, ws *websocket.Conn) {
				for {
					var m map[string]interface{}
					if err := wsjson.Read(ctx, ws, &m); err != nil {
						return
					}
					wsjson.Write(ctx, ws, map[string]interface{}{"type": "ack", "id": m["id"]})
					if m["type"] == "list" {
						wsjson.Write(ctx, ws, map[string]interface{}{"type": "error", "error": "missing 'type'", "orig": orig})
					}
				}
			})

			c := NewClient(url, crypto.RandSideID(), "superlatively-abbeys")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := c.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			defer c.conn().CloseNow()

			want := "rendezvous server error: missing 'type'"
			for i := 0; i < 2; i++ {
				if _, err := c.ListNameplates(ctx); err == nil || err.Error() != want {
					t.Fatalf("list %d returned %v, want %q", i, err, want)
				}
			}
		})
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
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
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
		case <-time.After(20 * time.Second):
			t.Fatal("the command is still looking for an id")
			return nil
		}
	}

	spokenFor("")
	if err := list(); err == nil || !NotSent(err) {
		t.Fatalf("with no id free the command returned %v, want an error for a command that was not sent", err)
	}

	spokenFor("beef")
	if err := list(); err != nil {
		t.Fatalf("with one id free the command returned %v", err)
	}
	if id := <-gotList; id != "beef" {
		t.Fatalf("the command was sent with the id %q, want the free one, beef", id)
	}
}
