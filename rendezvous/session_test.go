package rendezvous

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/rendezvous/internal/msgs"
	"nhooyr.io/websocket"
	"nhooyr.io/websocket/wsjson"
)

// drivenServer is a rendezvous server that does nothing by itself. The test
// takes each command the client sends and decides what is sent back, and
// when, so that the order of events is the test's and not the scheduler's.
type drivenServer struct {
	t    *testing.T
	url  string
	cmds chan map[string]interface{}
	// ended reports how the client's connection ended, as the server saw
	// it: the status of a closing handshake, or -1 without one.
	ended chan websocket.StatusCode
	conns chan *websocket.Conn
	conn  *websocket.Conn
	// bind is the client's bind command.
	bind  map[string]interface{}
	syncs int
}

// drivenWait is how long a test waits for what the client or the server is
// sure to do. Like safetyLimit it is no measure of speed.
const drivenWait = safetyLimit

func newDrivenServer(t *testing.T) *drivenServer {
	t.Helper()
	d := &drivenServer{
		t:     t,
		cmds:  make(chan map[string]interface{}, 256),
		ended: make(chan websocket.StatusCode, 1),
		conns: make(chan *websocket.Conn, 1),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		d.conns <- ws
		for {
			var m map[string]interface{}
			if err := wsjson.Read(context.Background(), ws, &m); err != nil {
				d.ended <- websocket.CloseStatus(err)
				return
			}
			d.cmds <- m
		}
	}))
	t.Cleanup(func() {
		if d.conn != nil {
			d.conn.CloseNow()
		}
		srv.Close()
	})
	d.url = "ws" + strings.TrimPrefix(srv.URL, "http")
	return d
}

// connect returns a client that is connected and bound.
func (d *drivenServer) connect() *Client {
	d.t.Helper()
	c := NewClient(d.url, "side-a", "superlatively-abbeys")
	// The client keeps its connection only for as long as this context
	// lasts.
	ctx, cancel := context.WithCancel(context.Background())
	d.t.Cleanup(cancel)
	connected := async(func() error {
		_, err := c.Connect(ctx)
		return err
	})
	select {
	case d.conn = <-d.conns:
	case <-time.After(drivenWait):
		d.t.Fatal("the client did not connect")
	}
	d.send(map[string]interface{}{"type": "welcome", "welcome": map[string]string{}})
	d.bind = d.expect("bind")
	d.ack(d.bind)
	if err := <-connected; err != nil {
		d.t.Fatalf("Connect: %v", err)
	}
	d.t.Cleanup(func() {
		if ws := c.conn(); ws != nil {
			ws.CloseNow()
		}
	})
	return c
}

func (d *drivenServer) send(v interface{}) {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
	defer cancel()
	// The library reports a connection that the client closed during the
	// write even when the message went out, as it does when the message
	// is the one that the client was waiting for to close. That is not a
	// failure of the test; if the message did not arrive, what the test
	// expects next will not happen.
	if err := wsjson.Write(ctx, d.conn, v); err != nil && !errors.Is(err, net.ErrClosed) {
		d.t.Fatalf("server write: %v", err)
	}
}

// expect returns the next command from the client, which has to be of the
// given type.
func (d *drivenServer) expect(cmdType string) map[string]interface{} {
	d.t.Helper()
	select {
	case m := <-d.cmds:
		if m["type"] != cmdType {
			d.t.Fatalf("the server got the command %v, want a %s", m, cmdType)
		}
		return m
	case <-time.After(drivenWait):
		d.t.Fatalf("the server got no %s", cmdType)
		return nil
	}
}

func (d *drivenServer) ack(cmd map[string]interface{}) {
	d.t.Helper()
	d.send(map[string]interface{}{"type": "ack", "id": cmd["id"]})
}

func (d *drivenServer) refuse(cmd map[string]interface{}, reason string) {
	d.t.Helper()
	d.send(map[string]interface{}{"type": "error", "error": reason, "orig": cmd})
}

func (d *drivenServer) message(phase, body string) {
	d.t.Helper()
	d.send(map[string]interface{}{"type": "message", "side": "side-b", "phase": phase, "body": body})
}

// processed returns once the client has dealt with everything the server
// has sent so far. It sends a mailbox message as a marker, which listeners
// are given like any other.
func (d *drivenServer) processed(c *Client) {
	d.t.Helper()
	d.syncs++
	phase := fmt.Sprintf("sync-%d", d.syncs)
	d.message(phase, "")
	deadline := time.Now().Add(drivenWait)
	for {
		c.pendingMsgMu.Lock()
		n := len(c.mailboxMsgs)
		found := n > 0 && c.mailboxMsgs[n-1].Phase == phase
		c.pendingMsgMu.Unlock()
		if found {
			return
		}
		if time.Now().After(deadline) {
			d.t.Fatal("the client did not read what the server sent")
		}
		time.Sleep(time.Millisecond)
	}
}

// async runs f in a goroutine and returns a channel for its result.
func async(f func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	return done
}

// result waits for a call started with async.
func result(t *testing.T, what string, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(drivenWait):
		t.Fatalf("%s did not return", what)
		return nil
	}
}

// nextEvent returns the next event of a mailbox channel, which must come.
func nextEvent(t *testing.T, events <-chan MailboxEvent) MailboxEvent {
	t.Helper()
	select {
	case ev, ok := <-events:
		if !ok {
			t.Fatal("the mailbox channel was closed, want an event")
		}
		return ev
	case <-time.After(drivenWait):
		t.Fatal("no mailbox event came")
		return MailboxEvent{}
	}
}

func wantBody(t *testing.T, events <-chan MailboxEvent, body string) {
	t.Helper()
	if ev := nextEvent(t, events); ev.Error != nil || ev.Body != body {
		t.Fatalf("the listener got %+v, want the message %q", ev, body)
	}
}

func wantErrorEvent(t *testing.T, events <-chan MailboxEvent, want string) {
	t.Helper()
	if ev := nextEvent(t, events); ev.Error == nil || ev.Error.Error() != want {
		t.Fatalf("the listener got %+v, want the error %q", ev, want)
	}
}

func wantClosed(t *testing.T, events <-chan MailboxEvent) {
	t.Helper()
	select {
	case ev, ok := <-events:
		if ok {
			t.Fatalf("the listener got %+v, want the channel closed", ev)
		}
	case <-time.After(drivenWait):
		t.Fatal("the mailbox channel was not closed")
	}
}

func wantErr(t *testing.T, what string, err error, want string) {
	t.Helper()
	if err == nil || err.Error() != want {
		t.Fatalf("%s returned %v, want %q", what, err, want)
	}
}

// attach claims the nameplate 4 and opens the mailbox "mbox".
func (d *drivenServer) attach(c *Client) (openCmd map[string]interface{}) {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
	defer cancel()
	attached := async(func() error { return c.AttachMailbox(ctx, "4") })
	claim := d.expect("claim")
	d.ack(claim)
	d.send(map[string]interface{}{"type": "claimed", "mailbox": "mbox"})
	openCmd = d.expect("open")
	d.ack(openCmd)
	if err := result(d.t, "AttachMailbox", attached); err != nil {
		d.t.Fatalf("AttachMailbox: %v", err)
	}
	return openCmd
}

// goodbye has the client Close, checks that Close waits for the server to
// confirm, and returns what it returned once the server has.
func (d *drivenServer) goodbye(c *Client, mood Mood) error {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
	defer cancel()
	closing := async(func() error { return c.Close(ctx, mood) })
	closeCmd := d.expect("close")
	if closeCmd["mood"] != string(mood) {
		d.t.Fatalf("the server got the close %v, want the mood %s", closeCmd, mood)
	}
	d.ack(closeCmd)
	// acked, and still there: it waits for the server's "closed"
	waitAwaiting(d.t, c, "closed")
	d.send(map[string]interface{}{"type": "closed"})
	err := result(d.t, "Close", closing)
	select {
	case status := <-d.ended:
		if status != websocket.StatusNormalClosure {
			d.t.Fatalf("the connection ended with status %d, want a closing handshake", status)
		}
	case <-time.After(drivenWait):
		d.t.Fatal("the connection was not closed")
	}
	return err
}

// When the server refuses a bind, an open or an add, sends an error that
// quotes no command, or sends something that cannot be decoded, the session
// has failed: whoever is waiting and whoever calls afterwards is given the
// reason. The connection is not closed and not left unread. The other side
// can still be told, the nameplate released and the server told goodbye, and
// what the server still delivers is still passed on.
func TestFailedSessionReportsTheReasonAndCanStillSayGoodbye(t *testing.T) {
	for _, how := range []string{"bind refused", "open refused", "add refused", "error that quotes nothing", "undecodable message"} {
		t.Run(how, func(t *testing.T) {
			// The connection must not depend on any timer after the
			// failure: this one used to close it.
			defer func(orig time.Duration) { cancelGrace = orig }(cancelGrace)
			cancelGrace = time.Millisecond

			d := newDrivenServer(t)
			c := d.connect()
			ctx, cancel := context.WithTimeout(context.Background(), 2*drivenWait)
			defer cancel()

			openCmd := d.attach(c)
			added := async(func() error { return c.AddMessage(ctx, "0", "first") })
			addCmd := d.expect("add")
			d.ack(addCmd)
			if err := result(t, "the add", added); err != nil {
				t.Fatal(err)
			}

			events := c.MsgChan(ctx)

			// a call that is waiting when the session fails
			listed := async(func() error {
				_, err := c.ListNameplates(ctx)
				return err
			})
			listCmd := d.expect("list")
			d.ack(listCmd)
			waitAwaiting(t, c, "nameplates")

			want := "rendezvous server error: not for you"
			switch how {
			case "bind refused":
				d.refuse(d.bind, "not for you")
			case "open refused":
				d.refuse(openCmd, "not for you")
			case "add refused":
				d.refuse(addCmd, "not for you")
			case "error that quotes nothing":
				d.send(map[string]interface{}{"type": "error", "error": "not for you"})
			case "undecodable message":
				if err := d.conn.Write(ctx, websocket.MessageText, []byte("{not json")); err != nil {
					t.Fatal(err)
				}
				want = "JSON unmarshal: invalid character 'n' looking for beginning of object key string"
			}

			wantErr(t, "the call in progress", result(t, "the list", listed), want)
			wantErrorEvent(t, events, want)

			// The answer to the list comes too late, and is nobody's.
			d.send(map[string]interface{}{"type": "nameplates", "nameplates": []interface{}{map[string]string{"id": "late"}}})
			// The other side is still heard.
			d.message("0", "from the other side")
			wantBody(t, events, "from the other side")
			if awaited, abandoned := onBooks(c); awaited != 0 || abandoned != 0 {
				t.Fatalf("the client has %d awaited and %d abandoned commands on its books, want none", awaited, abandoned)
			}
			// The listener releases the nameplate at the first message
			// from the other side, as on a healthy session.
			if release := d.expect("release"); release["nameplate"] != "4" {
				t.Fatalf("the server got the release %v, want that of nameplate 4", release)
			}

			// Later calls are given the reason. Those that are of no
			// use for a goodbye are not sent.
			_, err := c.ListNameplates(ctx)
			wantErr(t, "a later list", err, want)
			if !notSent(err) {
				t.Fatal("the later list is not marked as not sent")
			}
			wantErr(t, "a later attach", c.AttachMailbox(ctx, "5"), want)
			_, err = c.CreateMailbox(ctx)
			wantErr(t, "a later create", err, want)

			err = c.AddMessage(ctx, "1", "more")
			wantErr(t, "a later add", err, want)
			if !notSent(err) {
				t.Fatal("the later add is not marked as not sent")
			}

			// A last message for the other side is sent, and the caller
			// is told at once that the session has failed: nothing here
			// acks it.
			err = c.addLastMessage(ctx, "1", "notice")
			wantErr(t, "a last message", err, want)
			if notSent(err) {
				t.Fatal("the last message is marked as not sent")
			}
			// It is the next thing the server gets: the list, the claim,
			// the allocate and the add were not sent.
			if notice := d.expect("add"); notice["phase"] != "1" || notice["body"] != "notice" {
				t.Fatalf("the server got the add %v, want the notice", notice)
			}

			// A listener that starts now is told everything, in order.
			late := c.MsgChan(ctx)
			wantErrorEvent(t, late, want)
			wantBody(t, late, "from the other side")
			if phase, ok := refusedMessage(err); ok != (how == "add refused") || (ok && phase != "0") {
				t.Fatalf("the error is reported as the refusal of a message: %v, phase %q", ok, phase)
			}

			if how == "undecodable message" {
				// A server that does not speak the protocol is told
				// goodbye and not waited for: nothing here answers
				// the close, and the time Close would wait is far
				// longer than this test allows it.
				defer func(orig time.Duration) { closeTimeout = orig }(closeTimeout)
				closeTimeout = 10 * time.Minute
				wantErr(t, "Close", result(t, "Close", async(func() error { return c.Close(ctx, Errory) })), want)
				if closeCmd := d.expect("close"); closeCmd["mood"] != "errory" {
					t.Fatalf("the server got the close %v, want the mood errory", closeCmd)
				}
			} else {
				wantErr(t, "Close", d.goodbye(c, Errory), want)
			}
			wantClosed(t, events)
			wantClosed(t, late)
			if awaited, abandoned := onBooks(c); awaited != 0 || abandoned != 0 {
				t.Fatalf("after Close the client has %d awaited and %d abandoned commands on its books, want none", awaited, abandoned)
			}
		})
	}
}

// What came before the failure is given to a listener before the error, and
// what comes after it, after.
func TestListenerIsToldOfTheFailureInItsPlace(t *testing.T) {
	d := newDrivenServer(t)
	c := d.connect()
	ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
	defer cancel()

	d.message("0", "before")
	d.send(map[string]interface{}{"type": "error", "error": "enough"})
	d.message("1", "after")
	d.processed(c)

	events := c.MsgChan(ctx)
	wantBody(t, events, "before")
	wantErrorEvent(t, events, "rendezvous server error: enough")
	wantBody(t, events, "after")
	wantBody(t, events, "")

	// The connection is lost after that: the listener has had its error,
	// and the channel just closes.
	d.conn.CloseNow()
	wantClosed(t, events)
}

// The refusal of an add fails the session whether or not its caller was
// still waiting for the ack, and whichever of the ack and the refusal the
// server sends first: what a later call is told must not depend on when
// the caller of the add was cancelled. An add made after the failure must
// not take the old ack for its own and report success.
func TestRefusalOfAnAbandonedAddFailsTheSession(t *testing.T) {
	for _, order := range []string{"ack then error", "error then ack", "error alone"} {
		t.Run(order, func(t *testing.T) {
			d := newDrivenServer(t)
			c := d.connect()
			ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
			defer cancel()

			addCtx, addCancel := context.WithCancel(ctx)
			added := async(func() error { return c.AddMessage(addCtx, "0", "body") })
			addCmd := d.expect("add")
			waitAwaiting(t, c, "")
			addCancel()
			if err := result(t, "the add", added); !errors.Is(err, context.Canceled) {
				t.Fatalf("the cancelled add returned %v", err)
			}
			if _, abandoned := onBooks(c); abandoned != 1 {
				t.Fatalf("%d commands are on the books as abandoned, want the add", abandoned)
			}

			switch order {
			case "ack then error":
				d.ack(addCmd)
				d.refuse(addCmd, "must open mailbox before adding")
			case "error then ack":
				d.refuse(addCmd, "must open mailbox before adding")
				d.ack(addCmd)
			default:
				d.refuse(addCmd, "must open mailbox before adding")
			}
			d.processed(c)

			want := "rendezvous server error: must open mailbox before adding"
			_, err := c.ListNameplates(ctx)
			wantErr(t, "the call after the refused add", err, want)
			wantErr(t, "an add after the refused add", c.addLastMessage(ctx, "1", "again"), want)
			d.expect("add")
			if order == "error alone" {
				// the ack that was owed, just as the next add is out
				d.ack(addCmd)
				d.processed(c)
				wantErr(t, "an add after the late ack", c.addLastMessage(ctx, "2", "again"), want)
				d.expect("add")
			}
			wantErr(t, "Close", d.goodbye(c, Errory), want)
		})
	}
}

// A command with a reply that is waiting when the session fails leaves
// nothing behind: its reply, when it comes, is dropped, and is not taken
// for the answer to the close that follows, nor does it stay on the books.
func TestCommandsCaughtByAFailureAreClearedAway(t *testing.T) {
	d := newDrivenServer(t)
	c := d.connect()
	ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
	defer cancel()

	// one waiting for its reply when the failure comes
	claimed := async(func() error { return c.AttachMailbox(ctx, "4") })
	claim := d.expect("claim")
	d.ack(claim)
	waitAwaiting(t, c, "claimed")

	// one cancelled before the failure, with its ack and reply owed
	listCtx, listCancel := context.WithCancel(ctx)
	listed := async(func() error {
		_, err := c.ListNameplates(listCtx)
		return err
	})
	cancelledList := d.expect("list")
	waitAwaiting(t, c, "")
	listCancel()
	if err := result(t, "the list", listed); !errors.Is(err, context.Canceled) {
		t.Fatalf("the cancelled list returned %v", err)
	}

	d.send(map[string]interface{}{"type": "error", "error": "enough"})
	want := "rendezvous server error: enough"
	wantErr(t, "the claim", result(t, "the claim", claimed), want)
	if awaited, abandoned := onBooks(c); awaited != 0 || abandoned != 2 {
		t.Fatalf("the client has %d awaited and %d abandoned commands on its books, want 0 and 2", awaited, abandoned)
	}

	// what the server owed them
	d.send(map[string]interface{}{"type": "claimed", "mailbox": "mbox"})
	d.ack(cancelledList)
	d.send(map[string]interface{}{"type": "nameplates", "nameplates": []interface{}{}})
	d.processed(c)
	if awaited, abandoned := onBooks(c); awaited != 0 || abandoned != 0 {
		t.Fatalf("after their answers came the client has %d awaited and %d abandoned commands on its books, want none", awaited, abandoned)
	}

	wantErr(t, "Close", d.goodbye(c, Errory), want)
}

// An error from the server that comes when nobody is waiting, after the
// last call succeeded or while Close is under way, does not stop the
// goodbye: the server is told and waited for, and Close returns the error.
func TestStrayErrorDoesNotStopTheGoodbye(t *testing.T) {
	for _, when := range []string{"before Close", "between the ack and the closed"} {
		t.Run(when, func(t *testing.T) {
			d := newDrivenServer(t)
			c := d.connect()
			ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
			defer cancel()
			events := c.MsgChan(ctx)
			want := "rendezvous server error: stray"

			if when == "before Close" {
				d.send(map[string]interface{}{"type": "error", "error": "stray"})
				wantErrorEvent(t, events, want)
				wantErr(t, "Close", d.goodbye(c, Happy), want)
				wantClosed(t, events)
				return
			}

			closing := async(func() error { return c.Close(ctx, Happy) })
			closeCmd := d.expect("close")
			d.ack(closeCmd)
			waitAwaiting(t, c, "closed")
			d.send(map[string]interface{}{"type": "error", "error": "stray"})
			// A listener is told, although Close has begun.
			wantErrorEvent(t, events, want)
			select {
			case err := <-closing:
				t.Fatalf("Close returned %v before the server confirmed", err)
			default:
			}
			d.send(map[string]interface{}{"type": "closed"})
			wantErr(t, "Close", result(t, "Close", closing), want)
			if status := <-d.ended; status != websocket.StatusNormalClosure {
				t.Fatalf("the connection ended with status %d, want a closing handshake", status)
			}
			wantClosed(t, events)
		})
	}
}

// A refused close is still the end of the goodbye, on a session that has
// failed as on any other: Close does not go on waiting for a "closed".
//
// The healthy case is a guard: it passes on the code before the session
// could fail. The failed case does not exist there.
func TestRefusedCloseEndsTheGoodbye(t *testing.T) {
	for _, failed := range []bool{false, true} {
		name := "healthy session"
		if failed {
			name = "failed session"
		}
		t.Run(name, func(t *testing.T) {
			d := newDrivenServer(t)
			c := d.connect()
			ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
			defer cancel()

			// far longer than this test lets Close take
			defer func(orig time.Duration) { closeTimeout = orig }(closeTimeout)
			closeTimeout = 10 * time.Minute

			want := "rendezvous server error: no mailbox to close"
			if failed {
				d.send(map[string]interface{}{"type": "error", "error": "enough"})
				d.processed(c)
				// the failure of the session comes before the refusal
				want = "rendezvous server error: enough"
			}

			closing := async(func() error { return c.Close(ctx, Happy) })
			closeCmd := d.expect("close")
			d.ack(closeCmd)
			waitAwaiting(t, c, "closed")
			d.refuse(closeCmd, "no mailbox to close")
			wantErr(t, "Close", result(t, "Close", closing), want)
		})
	}
}

// raw sends the client a frame as it is, which need not be JSON.
func (d *drivenServer) raw(frame string) {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
	defer cancel()
	if err := d.conn.Write(ctx, websocket.MessageText, []byte(frame)); err != nil && !errors.Is(err, net.ErrClosed) {
		d.t.Fatalf("server write: %v", err)
	}
}

// A server that stops making sense while Close is waiting for it is not
// waited on any further, just as one that had stopped making sense before
// Close was called: Close ends the connection and returns the reason, well
// within its time limit. The code before the session could fail stopped
// reading at such a frame, which ended Close at once; 42fd6a6 kept reading,
// and Close then waited out its limit of ten seconds.
func TestUndecodableMessageDuringCloseEndsIt(t *testing.T) {
	for _, when := range []string{"in answer to the close", "between the ack and the closed"} {
		t.Run(when, func(t *testing.T) {
			d := newDrivenServer(t)
			c := d.connect()
			ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
			defer cancel()
			events := c.MsgChan(ctx)

			// far longer than this test lets Close take
			defer func(orig time.Duration) { closeTimeout = orig }(closeTimeout)
			closeTimeout = 10 * time.Minute

			start := time.Now()
			closing := async(func() error { return c.Close(ctx, Happy) })
			closeCmd := d.expect("close")
			if when == "between the ack and the closed" {
				d.ack(closeCmd)
				waitAwaiting(t, c, "closed")
			} else {
				waitAwaiting(t, c, "")
			}
			d.raw("<html>It works!</html>")

			err := result(t, "Close", closing)
			if err == nil || !strings.HasPrefix(err.Error(), "JSON unmarshal: ") {
				t.Fatalf("Close returned %v, want the server's message reported as unreadable", err)
			}
			// well short of the limit
			if took := time.Since(start); took > 30*time.Second {
				t.Fatalf("Close took %v over a server that had stopped making sense", took)
			}
			select {
			case <-d.ended:
			case <-time.After(drivenWait):
				t.Fatal("the connection was not closed")
			}
			// A listener is told of the failure if it was taking events
			// at that moment, and then let go.
			if ev, ok := <-events; ok {
				if ev.Error == nil || !strings.HasPrefix(ev.Error.Error(), "JSON unmarshal: ") {
					t.Fatalf("the listener got %+v, want the failure or the channel closed", ev)
				}
				wantClosed(t, events)
			}
			if awaited, _ := onBooks(c); awaited != 0 {
				t.Fatalf("the client still has %d commands on its books as waited on", awaited)
			}
		})
	}
}

// A second ack for one of the eight commands before the one in flight is a
// repeat, and is passed over, as it was before the session could fail:
// 42fd6a6 forgot the eighth as soon as the next command was sent, and
// failed that command over the repeat. One for the ninth before it names a
// command that is no longer known, and fails the command in flight, as
// before.
func TestSecondAckOfOneOfTheEightCommandsBeforeIsIgnored(t *testing.T) {
	for _, tc := range []struct {
		name    string
		earlier int
		fails   bool
	}{
		{"the eighth before", 8, false},
		{"the ninth before", 9, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newDrivenServer(t)
			c := d.connect()
			ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
			defer cancel()

			// nine commands, each of them answered
			var cmds []map[string]interface{}
			for i := 0; i < 9; i++ {
				done := async(func() error { return c.AddMessage(ctx, "0", "body") })
				cmd := d.expect("add")
				d.ack(cmd)
				if err := result(t, "an add", done); err != nil {
					t.Fatal(err)
				}
				cmds = append(cmds, cmd)
			}

			done := async(func() error { return c.AddMessage(ctx, "0", "body") })
			cmd := d.expect("add")
			waitAwaiting(t, c, "")
			d.ack(cmds[len(cmds)-tc.earlier])
			d.processed(c)
			d.ack(cmd)
			err := result(t, "the add in flight", done)
			if tc.fails {
				if err == nil || !strings.Contains(err.Error(), "ack for different message") {
					t.Fatalf("the add returned %v, want it failed by an ack for a command that is no longer known", err)
				}
			} else if err != nil {
				t.Fatalf("the add returned %v after a second ack for the command %d before it", err, tc.earlier)
			}
		})
	}
}

// The protocol does not say that a command's ack comes before its reply.
// A reply that comes first is the command's all the same; the code before
// this kept everything it was sent and so took it too.
func TestReplyBeforeItsAckIsAccepted(t *testing.T) {
	d := newDrivenServer(t)
	c := d.connect()
	ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
	defer cancel()

	listed := make(chan []string, 1)
	done := async(func() error {
		nameplates, err := c.ListNameplates(ctx)
		listed <- nameplates
		return err
	})
	listCmd := d.expect("list")
	waitAwaiting(t, c, "")
	d.send(map[string]interface{}{"type": "nameplates", "nameplates": []interface{}{map[string]string{"id": "7"}}})
	d.processed(c)
	d.ack(listCmd)
	if err := result(t, "the list", done); err != nil {
		t.Fatalf("the list whose reply came before its ack returned %v", err)
	}
	if got := <-listed; !reflect.DeepEqual(got, []string{"7"}) {
		t.Fatalf("the list returned %v, want [7]", got)
	}

	closing := async(func() error { return c.Close(ctx, Happy) })
	closeCmd := d.expect("close")
	waitAwaiting(t, c, "")
	d.send(map[string]interface{}{"type": "closed"})
	d.ack(closeCmd)
	if err := result(t, "Close", closing); err != nil {
		t.Fatalf("the close whose reply came before its ack returned %v", err)
	}
}

// An ack that names no command of ours, or none at all, while a command is
// waiting for its ack fails that command at once, as it always did, and does
// so whether or not the command's own ack follows: which of the two the
// caller happened to see first must not decide it. The command after it is
// not affected.
//
// But for the look at the client's books at the end this is a guard: what
// the callers are told is the same on the code before the session could
// fail.
func TestWrongAckFailsTheWaitingCommand(t *testing.T) {
	for name, wrong := range map[string]map[string]interface{}{
		"unknown id": {"type": "ack", "id": "zzzz"},
		"empty id":   {"type": "ack", "id": ""},
		"no id":      {"type": "ack"},
	} {
		for _, kind := range []string{"add", "list"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				d := newDrivenServer(t)
				c := d.connect()
				ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
				defer cancel()

				call := func() error {
					if kind == "add" {
						return c.AddMessage(ctx, "0", "body")
					}
					_, err := c.ListNameplates(ctx)
					return err
				}
				answer := func(cmd map[string]interface{}) {
					d.ack(cmd)
					if kind == "list" {
						d.send(map[string]interface{}{"type": "nameplates", "nameplates": []interface{}{}})
					}
				}

				done := async(call)
				cmd := d.expect(kind)
				waitAwaiting(t, c, "")
				// the wrong ack, and the right one and the reply
				// straight behind it
				d.send(wrong)
				answer(cmd)
				err := result(t, "the "+kind, done)
				if err == nil || !strings.Contains(err.Error(), "ack for different message") {
					t.Fatalf("the %s that was sent a wrong ack returned %v", kind, err)
				}
				if ctx.Err() != nil {
					t.Fatal("the command waited for its context")
				}

				d.processed(c)
				done = async(call)
				answer(d.expect(kind))
				if err := result(t, "the next "+kind, done); err != nil {
					t.Fatalf("the %s after it returned %v", kind, err)
				}
				if awaited, abandoned := onBooks(c); awaited != 0 || abandoned != 0 {
					t.Fatalf("the client has %d awaited and %d abandoned commands on its books, want none", awaited, abandoned)
				}
			})
		}
	}
}

// The same with everything already here when the caller looks: the wrong
// ack, the right one and the reply. The outcome is the same.
func TestWrongAckIsNotHiddenByWhatFollows(t *testing.T) {
	c := NewClient("ws://unused", "side-a", "app")
	ctx := context.Background()

	for _, replyType := range []string{"", "nameplates"} {
		w := &awaitedCmd{id: "aaaa", replyType: replyType, wake: make(chan struct{}, 1)}
		c.pendingMsgMu.Lock()
		c.awaited[w.id] = w
		c.ackArrived("bbbb")
		c.ackArrived("aaaa")
		if replyType != "" {
			c.replyArrived(replyType, []byte(`{"type":"nameplates","nameplates":[]}`))
		}
		c.pendingMsgMu.Unlock()

		err := c.await(ctx, w, nil)
		if err == nil || err.Error() != `got ack for different message: got "bbbb", sent aaaa` {
			t.Fatalf("with reply type %q the wait for the ack returned %v", replyType, err)
		}
		c.stopAwaiting(w, 1)
	}
}

// An answer that has arrived is the caller's, whatever happened straight
// after it: the session failing, or the connection being lost. Those are for
// the next call to report.
func TestAnswerThatArrivedIsReturnedWhateverFollowed(t *testing.T) {
	for name, after := range map[string]func(c *Client){
		"session failed":  func(c *Client) { c.failErr = errors.New("failed") },
		"connection lost": func(c *Client) { c.readErr = errors.New("lost") },
		"both":            func(c *Client) { c.failErr = errors.New("failed"); c.readErr = errors.New("lost") },
	} {
		t.Run(name, func(t *testing.T) {
			c := NewClient("ws://unused", "side-a", "app")
			after(c)
			ctx := context.Background()

			acked := &awaitedCmd{id: "aaaa", acked: true, wake: make(chan struct{}, 1)}
			if err := c.await(ctx, acked, nil); err != nil {
				t.Fatalf("a command that was acked returned %v", err)
			}

			replied := &awaitedCmd{
				id: "bbbb", replyType: "nameplates", acked: true, replied: true,
				reply: []byte(`{"type":"nameplates","nameplates":[{"id":"7"}]}`),
				wake:  make(chan struct{}, 1),
			}
			var reply msgs.Nameplates
			if err := c.await(ctx, replied, &reply); err != nil {
				t.Fatalf("a command whose reply had come returned %v", err)
			}
			if len(reply.Nameplates) != 1 || reply.Nameplates[0].ID != "7" {
				t.Fatalf("the reply is %+v, want the nameplate 7", reply)
			}

			// And one that is still owed its answer gets the reason:
			// the failure before the loss.
			waiting := &awaitedCmd{id: "cccc", replyType: "nameplates", acked: true, wake: make(chan struct{}, 1)}
			want := "lost"
			if c.failErr != nil {
				want = "failed"
			}
			wantErr(t, "a command still owed its reply", c.await(ctx, waiting, &reply), want)
		})
	}
}

// The same from outside: the server answers a list and drops the connection
// at once. The list has its answer; the next call reports the loss.
func TestReplyThenLossIsReportedByTheNextCall(t *testing.T) {
	d := newDrivenServer(t)
	c := d.connect()
	ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
	defer cancel()

	listed := make(chan []string, 1)
	failed := async(func() error {
		nameplates, err := c.ListNameplates(ctx)
		listed <- nameplates
		return err
	})
	listCmd := d.expect("list")
	d.ack(listCmd)
	d.send(map[string]interface{}{"type": "nameplates", "nameplates": []interface{}{map[string]string{"id": "7"}}})
	d.conn.CloseNow()

	if err := result(t, "the list", failed); err != nil {
		t.Fatalf("the list whose reply was delivered returned %v", err)
	}
	if got := <-listed; !reflect.DeepEqual(got, []string{"7"}) {
		t.Fatalf("the list returned %v, want [7]", got)
	}
	// the reader notices the loss
	deadline := time.Now().Add(drivenWait)
	for {
		if err, _ := c.readError(); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the loss of the connection went unnoticed")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := c.ListNameplates(ctx); err == nil || !strings.HasPrefix(err.Error(), "WS Read: ") {
		t.Fatalf("the next list returned %v, want the reason reading stopped", err)
	}
}

// Messages from the server that nobody is waiting for are dropped. They used
// to be kept for ever, and a reply among them was handed to the next command
// of its kind as its answer; an ack among them made the next command fail.
//
// What cannot be told apart is a reply that the server sends unasked while a
// command of its kind is on its way: that one is taken for the command's.
func TestMessagesNobodyIsWaitingForAreDropped(t *testing.T) {
	d := newDrivenServer(t)
	c := d.connect()
	ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
	defer cancel()

	stale := []interface{}{map[string]string{"id": "stale"}}
	for _, m := range []map[string]interface{}{
		{"type": "pong", "pong": 1},
		{"type": "something-new"},
		{"type": "welcome", "welcome": map[string]string{"motd": "again"}},
		{"type": "ack", "id": "ffff"},
		{"type": "ack"},
		{"type": "nameplates", "nameplates": stale},
		{"type": "claimed", "mailbox": "stale"},
		{"type": "allocated", "nameplate": "stale"},
		{"type": "released"},
		{"type": "closed"},
		{"type": "error", "error": "stale", "orig": map[string]interface{}{"type": "list", "id": "eeee"}},
	} {
		d.send(m)
	}
	d.processed(c)

	// Each command gets its own answer, although one of its kind came
	// before it was sent, and comes a second time after.
	listed := make(chan []string, 1)
	done := async(func() error {
		nameplates, err := c.ListNameplates(ctx)
		listed <- nameplates
		return err
	})
	listCmd := d.expect("list")
	d.ack(listCmd)
	d.send(map[string]interface{}{"type": "nameplates", "nameplates": []interface{}{map[string]string{"id": "7"}}})
	d.send(map[string]interface{}{"type": "nameplates", "nameplates": stale})
	if err := result(t, "the list", done); err != nil {
		t.Fatalf("the list returned %v", err)
	}
	if got := <-listed; !reflect.DeepEqual(got, []string{"7"}) {
		t.Fatalf("the list returned %v, want [7]", got)
	}

	attached := async(func() error { return c.AttachMailbox(ctx, "4") })
	claim := d.expect("claim")
	d.ack(claim)
	d.send(map[string]interface{}{"type": "claimed", "mailbox": "mbox"})
	if open := d.expect("open"); open["mailbox"] != "mbox" {
		t.Fatalf("the client opened %v, want the mailbox it was given, mbox", open["mailbox"])
	} else {
		d.ack(open)
	}
	if err := result(t, "AttachMailbox", attached); err != nil {
		t.Fatal(err)
	}

	d.processed(c)
	if awaited, abandoned := onBooks(c); awaited != 0 || abandoned != 0 {
		t.Fatalf("the client has %d awaited and %d abandoned commands on its books, want none", awaited, abandoned)
	}
	if err := d.goodbye(c, Happy); err != nil {
		t.Fatalf("Close returned %v", err)
	}
}

// The refusal of a command with a reply goes to its caller and to nobody
// else. A server that repeats it, or that sends refusals of commands nobody
// is waiting on, does not fail the session, and what the next command of the
// kind is told is its own answer. The refusal is known by the id it quotes:
// it need not say what kind of command that was.
//
// But for the looks at the client's books and at the session not having
// failed, this is a guard: what the callers are told is the same on the code
// before the session could fail.
func TestRefusalGoesToItsCommandOnly(t *testing.T) {
	for _, quote := range []string{"whole command", "id alone"} {
		t.Run(quote, func(t *testing.T) {
			d := newDrivenServer(t)
			c := d.connect()
			ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
			defer cancel()

			refuse := func(cmd map[string]interface{}, reason string) {
				if quote == "id alone" {
					cmd = map[string]interface{}{"id": cmd["id"]}
				}
				d.refuse(cmd, reason)
			}

			listed := async(func() error {
				_, err := c.ListNameplates(ctx)
				return err
			})
			first := d.expect("list")
			d.ack(first)
			refuse(first, "not today")
			refuse(first, "not today, I said")
			wantErr(t, "the refused list", result(t, "the list", listed), "rendezvous server error: not today")

			// refusals of lists that were never sent
			for i := 0; i < 3; i++ {
				d.refuse(map[string]interface{}{"type": "list", "id": fmt.Sprintf("s%03d", i)}, "not yours")
			}
			// and the first one's again, in full: it is one of the last
			// few commands, so its id is not in use for another
			d.refuse(first, "not today, once more")
			d.processed(c)

			got := make(chan []string, 1)
			listed = async(func() error {
				nameplates, err := c.ListNameplates(ctx)
				got <- nameplates
				return err
			})
			second := d.expect("list")
			if second["id"] == first["id"] {
				t.Fatalf("the second list was given the id of the first, %v", first["id"])
			}
			d.ack(second)
			d.send(map[string]interface{}{"type": "nameplates", "nameplates": []interface{}{map[string]string{"id": "7"}}})
			if err := result(t, "the second list", listed); err != nil {
				t.Fatalf("the list after the refused one returned %v", err)
			}
			if nameplates := <-got; !reflect.DeepEqual(nameplates, []string{"7"}) {
				t.Fatalf("the list after the refused one returned %v, want [7]", nameplates)
			}
			if awaited, abandoned := onBooks(c); awaited != 0 || abandoned != 0 {
				t.Fatalf("the client has %d awaited and %d abandoned commands on its books, want none", awaited, abandoned)
			}
			if c.failure() != nil {
				t.Fatalf("the session has failed: %v", c.failure())
			}
		})
	}
}

// A server that refuses every add: the session fails at the first refusal,
// and however many last messages follow, which are still sent, each is told
// so at once, none of the refusals is kept, and the acks that come for them
// later are not held against the close.
func TestManyRefusedAddsDoNotPileUp(t *testing.T) {
	const want = "rendezvous server error: must open mailbox before adding"
	url := ackingServer(t, func(ctx context.Context, ws *websocket.Conn, m map[string]interface{}) {
		if m["type"] == "add" {
			wsjson.Write(ctx, ws, map[string]interface{}{"type": "error", "error": "must open mailbox before adding", "orig": m})
		}
		if m["type"] == "close" {
			wsjson.Write(ctx, ws, map[string]interface{}{"type": "closed"})
		}
	})
	c := NewClient(url, "side-a", "superlatively-abbeys")
	ctx, cancel := context.WithTimeout(context.Background(), safetyLimit)
	defer cancel()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}

	// An add that was acked before its refusal was read reports success;
	// once one has failed, all do.
	failed := false
	for i := 0; i < 500; i++ {
		err := c.addLastMessage(ctx, "0", "body")
		if err != nil && err.Error() != want {
			t.Fatalf("add %d returned %v, want %q", i, err, want)
		}
		if err == nil && failed {
			t.Fatalf("add %d succeeded after an earlier one was refused", i)
		}
		failed = failed || err != nil
	}
	if !failed {
		t.Fatal("500 refused adds all reported success")
	}
	wantErr(t, "Close", c.Close(ctx, Errory), want)
	if awaited, abandoned := onBooks(c); awaited != 0 || abandoned != 0 {
		t.Fatalf("the client has %d awaited and %d abandoned commands on its books, want none", awaited, abandoned)
	}
}

// Two listeners that are given the first message from the other side at the
// same time release the nameplate once between them.
//
// Whether two unguarded listeners both release it depends on how they are
// scheduled, so without the race detector this can pass on code that has
// the fault. With it, the unguarded field is reported.
func TestTwoListenersReleaseTheNameplateOnce(t *testing.T) {
	d := newDrivenServer(t)
	c := d.connect()
	ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
	defer cancel()
	d.attach(c)

	one, two := c.MsgChan(ctx), c.MsgChan(ctx)
	d.message("0", "hello")
	wantBody(t, one, "hello")
	wantBody(t, two, "hello")

	release := d.expect("release")
	d.ack(release)
	d.send(map[string]interface{}{"type": "released"})

	// Whatever the listeners were going to send has been sent by the time
	// each has passed on a second message.
	d.message("1", "again")
	wantBody(t, one, "again")
	wantBody(t, two, "again")
	if err := d.goodbye(c, Happy); err != nil {
		t.Fatalf("Close returned %v, after the server got something other than the close", err)
	}
}

// The other side's messages are all kept, for listeners that start later,
// so what a server can have the client keep is limited. Our own messages,
// which the server sends back, are not kept at all.
func TestMailboxMessagesAreLimited(t *testing.T) {
	defer func(orig int) { maxMailboxBytes = orig }(maxMailboxBytes)
	maxMailboxBytes = 1200

	d := newDrivenServer(t)
	c := d.connect()
	ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
	defer cancel()
	events := c.MsgChan(ctx)

	for i := 0; i < 50; i++ {
		d.send(map[string]interface{}{"type": "message", "side": "side-a", "phase": "0", "body": strings.Repeat("x", 100)})
	}
	d.message("0", strings.Repeat("a", 400))
	d.message("1", strings.Repeat("b", 400))
	d.message("2", strings.Repeat("c", 400))
	d.message("3", strings.Repeat("d", 10))

	wantBody(t, events, strings.Repeat("a", 400))
	wantBody(t, events, strings.Repeat("b", 400))
	want := "the rendezvous server sent more mailbox messages than can be kept"
	wantErrorEvent(t, events, want)
	_, err := c.ListNameplates(ctx)
	wantErr(t, "a call after the limit was reached", err, want)

	// the last one is small enough to fit, and is kept
	wantBody(t, events, strings.Repeat("d", 10))

	// Messages with nothing in them count for something each, so they
	// cannot be piled up without end either.
	for i := 0; i < 100; i++ {
		d.send(map[string]interface{}{"type": "message", "side": "", "phase": "", "body": ""})
	}
	d.send(map[string]interface{}{"type": "pong"})
	closing := async(func() error { return c.Close(ctx, Errory) })
	closeCmd := d.expect("close")
	d.ack(closeCmd)
	d.send(map[string]interface{}{"type": "closed"})
	wantErr(t, "Close", result(t, "Close", closing), want)

	c.pendingMsgMu.Lock()
	kept, size := len(c.mailboxMsgs), c.mailboxBytes
	c.pendingMsgMu.Unlock()
	if kept < 3 || kept > maxMailboxBytes/mailboxMsgOverhead || size > maxMailboxBytes {
		t.Fatalf("the client keeps %d messages counted as %d bytes in all, want no more than fit under the limit of %d", kept, size, maxMailboxBytes)
	}
}

// stalledReader is a source of random bytes that stops when told to.
type stalledReader struct {
	mu      sync.Mutex
	stall   chan struct{}
	stalled chan struct{}
}

func (s *stalledReader) Read(p []byte) (int, error) {
	s.mu.Lock()
	stall := s.stall
	s.mu.Unlock()
	if stall != nil {
		select {
		case s.stalled <- struct{}{}:
		default:
		}
		<-stall
	}
	for i := range p {
		p[i] = byte(i)
	}
	return len(p), nil
}

// The id of a command is chosen from random bytes, and the source of those
// is the caller's to replace and may take its time. While it does, the
// client is not held up: messages are still delivered and other calls
// answered.
//
// This is a guard. f12be2d read the random bytes with the lock held that
// all of those need; the code before it did not, and passes this.
func TestSlowRandomSourceHoldsUpNothingElse(t *testing.T) {
	d := newDrivenServer(t)
	c := d.connect()
	ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
	defer cancel()
	events := c.MsgChan(ctx)

	source := &stalledReader{stall: make(chan struct{}), stalled: make(chan struct{}, 1)}
	orig := rand.Reader
	rand.Reader = source
	restored := false
	restore := func() {
		if !restored {
			restored = true
			rand.Reader = orig
			close(source.stall)
		}
	}
	defer restore()

	listed := async(func() error {
		_, err := c.ListNameplates(ctx)
		return err
	})
	select {
	case <-source.stalled:
	case <-time.After(drivenWait):
		t.Fatal("the list did not ask for random bytes")
	}

	// With the list held up over its id:
	d.message("0", "meanwhile")
	wantBody(t, events, "meanwhile")
	free := make(chan struct{})
	go func() {
		c.failure()
		close(free)
	}()
	select {
	case <-free:
	case <-time.After(drivenWait):
		t.Fatal("the client's state is locked while a command waits for random bytes")
	}

	restore()
	listCmd := d.expect("list")
	d.ack(listCmd)
	d.send(map[string]interface{}{"type": "nameplates", "nameplates": []interface{}{}})
	if err := result(t, "the list", listed); err != nil {
		t.Fatal(err)
	}
}

// A second Connect while the first one's session fails: the state it reports
// is read safely. Run with the race detector.
func TestSecondConnectDuringAFailure(t *testing.T) {
	d := newDrivenServer(t)
	c := d.connect()
	ctx, cancel := context.WithTimeout(context.Background(), drivenWait)
	defer cancel()

	again := async(func() error {
		var err error
		for i := 0; i < 200; i++ {
			_, err = c.Connect(ctx)
		}
		return err
	})
	d.send(map[string]interface{}{"type": "error", "error": "enough"})
	d.processed(c)
	err := result(t, "the second Connect", again)
	if err == nil || !strings.Contains(err.Error(), "!= pending, cannot connect") {
		t.Fatalf("the second Connect returned %v", err)
	}
	_, err = c.Connect(ctx)
	wantErr(t, "a Connect after the failure", err, "current client state Error != pending, cannot connect")
}
