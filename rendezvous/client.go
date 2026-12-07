// Package rendezvous provides a client for magic wormhole rendezvous servers.
package rendezvous

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psanford/wormhole-william/internal/crypto"
	"github.com/psanford/wormhole-william/internal/rendezvoushooks"
	"github.com/psanford/wormhole-william/rendezvous/internal/msgs"
	"github.com/psanford/wormhole-william/version"
	"nhooyr.io/websocket"
	"nhooyr.io/websocket/wsjson"
)

// The hooks give package wormhole the functions below that are not part of
// this package's API.
func init() {
	rendezvoushooks.NotSent = notSent
	rendezvoushooks.RefusedMessage = refusedMessage
	rendezvoushooks.AddLastMessage = func(ctx context.Context, c rendezvoushooks.Client, phase, body string) error {
		return c.(*Client).addLastMessage(ctx, phase, body)
	}
}

// NewClient returns a Rendezvous client. URL is the websocket
// url of Rendezvous server. SideID is the id for the client to
// use to distinguish messages in a mailbox from the other client.
// AppID is the application identity string of the client.
//
// Two clients can only communicate if they have the same AppID.
func NewClient(url, sideID, appID string, opts ...ClientOption) *Client {
	c := &Client{
		url:    url,
		sideID: sideID,
		appID:  appID,

		mailboxMsgs:           make([]MailboxEvent, 0),
		pendingMailboxWaiters: make(map[uint32]chan int),

		awaited: make(map[string]*awaitedCmd),
		done:    make(chan struct{}),
		sendCmd: make(chan struct{}, 1),
	}

	for _, opt := range opts {
		opt.setValue(c)
	}

	return c
}

// recentCmd is one of the last few commands sent.
type recentCmd struct {
	id string
	// replyType is the type of the command's reply, or empty for a
	// command that is only acked.
	replyType string
	// isAdd and phase are set for a message added to the mailbox.
	isAdd bool
	phase string
}

// awaitedCmd is a command whose caller is waiting for the server's answer,
// with what has come for it so far. The welcome that Connect waits for is
// kept the same way, under the empty id. All of it is guarded by
// pendingMsgMu, except wake.
type awaitedCmd struct {
	id string
	// replyType is the type of the message the server answers with after
	// the ack, or empty for a command that is only acked.
	replyType string
	// goodbye marks the close command, which is waited on even after the
	// session has failed.
	goodbye bool

	acked   bool
	replied bool
	reply   []byte
	// refusal is the server's "error" message quoting this command.
	refusal *serverError
	// gotWrongAck is set when an ack that names no command of ours, or
	// none at all, came while this command was waiting for its own.
	// wrongAck is the id it carried. The command fails with it, even if
	// its own ack comes straight after.
	gotWrongAck bool
	wrongAck    string

	// wake is sent to, without blocking, whenever something above changes
	// or the session fails or ends. Its one waiter then looks again.
	wake chan struct{}
}

func (w *awaitedCmd) wakeUp() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// A Client is a connection to a rendezvous server.
//
// A Client that has been connected must be closed with Close, also after
// one of its methods or its MsgChan has reported an error: the connection
// and the goroutine reading it are otherwise kept for as long as the
// context given to Connect lasts, which may be for ever. That includes a
// server that has sent something that cannot be decoded: it is still read
// until Close.
//
// An "error" message from the server fails the session, at whatever point
// it comes and whatever it is about, as it does in the reference client;
// none is passed over as harmless. The one exception is the refusal of a
// command that is answered with a reply (those behind CreateMailbox,
// AttachMailbox, ListNameplates and Close), which is returned by that call
// alone. So the session fails when the server refuses the bind, the opening
// of the mailbox or a message added to it, when its error quotes no command,
// and when it quotes only the id of a command that is no longer among the
// last few sent. Something that cannot be decoded fails the session too.
// Every call then returns the reason, and no further command is sent but
// a last message telling the other side that the transfer is over, the
// release of the nameplate and the close: see MsgChan for what a listener
// is given, and for the limit on the other side's messages, beyond which
// the session fails as well.
type Client struct {
	url       string
	appID     string
	sideID    string
	mailboxID string

	// nameplate is the claimed nameplate that has yet to be released,
	// under pendingMsgMu.
	nameplate string

	agentString  string
	agentVersion string

	wsClient *websocket.Conn

	// mailboxMsgs holds, under pendingMsgMu, every message from the other
	// side, in the order they came. All of it is kept, because each call
	// to MsgChan replays it from the start; mailboxBytes is its size,
	// which is limited to maxMailboxBytes.
	mailboxMsgs           []MailboxEvent
	mailboxBytes          int
	pendingMailboxWaiters map[uint32]chan int

	pendingMsgWaiterCntr uint32

	// sendCmd is held from sending a command until its ack has arrived.
	// It is a channel and not a mutex so that waiting for it can be given
	// up: a command whose ack never comes must not hold up Close for ever.
	sendCmd chan struct{}
	// recent holds, under pendingMsgMu, the last command sent and the
	// eight before it. The server may repeat what it said about them:
	// their ids are not used again meanwhile, and a second ack or refusal
	// for one of them is known for what it is.
	recent []recentCmd
	// cmdSeq counts the commands. It is used only by the holder of
	// sendCmd.
	cmdSeq uint64
	// replyLocks holds, under pendingMsgMu, a lock for each kind of
	// reply; see request.
	replyLocks map[string]chan struct{}

	// wsMu guards wsClient, which Close clears while other goroutines,
	// the mailbox listener's nameplate release for one, may be sending.
	wsMu sync.Mutex

	// pendingMsgMu guards what the reader and the callers share. Nothing
	// that can wait is done while it is held, and no code from outside
	// this file is called: not the caller's context, nor the random
	// source.
	pendingMsgMu sync.Mutex

	// awaited holds, under pendingMsgMu, every command whose caller is
	// still waiting for its ack or its reply, by id. There is at most one
	// for each kind of reply, one more waiting for its ack, and the
	// welcome. A message from the server is kept only by being stored in
	// the entry it answers; one that answers nothing here is dropped.
	awaited map[string]*awaitedCmd

	// abandoned lists, under pendingMsgMu and oldest first, the commands
	// whose caller stopped waiting before the server had said everything
	// about them, and what it still owes each. Those messages are dropped
	// when they come, and not taken for the answer to a later command.
	abandoned []*abandonedCmd
	// inFlightID and inFlightSeq name, under pendingMsgMu, the command
	// most recently written to the server.
	inFlightID  string
	inFlightSeq uint64

	// failErr is set, under pendingMsgMu, when the server reports an error
	// that ends the session, or sends something that cannot be decoded. It
	// is set once. From then on every call returns it, but the connection
	// stays up and is still read, until Close. failAt is how many mailbox
	// messages had come by then: listeners are told of the failure at
	// that place in the stream.
	failErr error
	failAt  int
	// failUnintelligible is set with failErr when the session failed
	// because the server sent something that is not the protocol. Such a
	// server is not waited on for the confirmation of a close, whether it
	// failed before the close was sent or while Close was waiting.
	failUnintelligible bool

	// readErr is set, under pendingMsgMu, when readMessages stops. It is
	// set once. From then on no message can arrive, and waiters are told
	// so instead of being left to wait.
	readErr error
	// closing is set, under pendingMsgMu, when Close ends the connection:
	// the reader stopping is then expected and is not reported as an error.
	closing bool

	// done is closed when Close has finished with the connection. It
	// releases the mailbox listeners, which would otherwise wait for ever
	// on a consumer that has stopped reading.
	done     chan struct{}
	doneOnce sync.Once

	clientState clientState
	errMu       sync.Mutex
	err         error
}

type MailboxEvent struct {
	// Error will be non nil if an error occurred
	// while waiting for messages
	Error error
	Side  string
	Phase string
	Body  string
}

type clientState int32

const (
	statePending clientState = iota
	stateOpen
	stateError
	stateClosed
)

func (c clientState) String() string {
	switch c {
	case statePending:
		return "Pending"
	case stateOpen:
		return "Open"
	case stateError:
		return "Error"
	case stateClosed:
		return "Closed"
	default:
		return fmt.Sprintf("Unknown client state: %d", c)
	}
}

// maxMessageSize is the largest message accepted from the rendezvous
// server.
const maxMessageSize = 16 << 20

// maxAddBodySize is the largest body AddMessage will send: what fits in a
// message of maxMessageSize once the server has wrapped it in the fields it
// adds when it passes the message on.
const maxAddBodySize = maxMessageSize - 4096

// maxMailboxBytes is how much the other side's messages may come to in all.
// They are all kept, see mailboxMsgs, so without a limit a server could
// have the client hold any amount. A transfer needs a handful of messages
// of which one, a text message, can be large.
var maxMailboxBytes = 4 * maxMessageSize

// mailboxMsgOverhead is what a kept message counts for besides its text, so
// that messages with no text are limited too. It is about what one costs.
const mailboxMsgOverhead = 64

// stopWaiters records that no further message will be read and wakes
// everything that is waiting for one. Only the first call has any effect.
func (c *Client) stopWaiters(err error) {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()

	if c.readErr != nil {
		return
	}
	c.readErr = err

	for _, w := range c.awaited {
		w.wakeUp()
	}
	for id, waiter := range c.pendingMailboxWaiters {
		close(waiter)
		delete(c.pendingMailboxWaiters, id)
	}
	// The server will say no more about these.
	c.abandoned = nil
}

// failUndecodable fails the session over a message from the server that
// could not be decoded. The connection itself still works, and what the
// caller has left to say on it can still be said, but nothing sensible is
// expected back.
func (c *Client) failUndecodable(err error) {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()
	if c.failErr == nil && c.readErr == nil {
		c.failUnintelligible = true
	}
	c.failLocked(fmt.Errorf("JSON unmarshal: %s", err))
}

// failLocked records that the session has failed and tells everything that
// is waiting on it. The connection is left alone: see failErr. The caller
// holds pendingMsgMu. Only the first failure counts.
func (c *Client) failLocked(err error) {
	if c.failErr != nil || c.readErr != nil {
		return
	}
	c.failErr = err
	c.failAt = len(c.mailboxMsgs)
	atomic.StoreInt32((*int32)(&c.clientState), int32(stateError))

	for _, w := range c.awaited {
		w.wakeUp()
	}
	for _, waiter := range c.pendingMailboxWaiters {
		select {
		case waiter <- c.failAt:
		default:
		}
	}
}

// readError returns why reading stopped, and whether that was because
// Close was called.
func (c *Client) readError() (err error, closing bool) {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()
	return c.readErr, c.closing
}

// failure returns the error that failed the session, if it has failed.
func (c *Client) failure() error {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()
	return c.failErr
}

func (c *Client) closeWithError(err error) {
	atomic.StoreInt32((*int32)(&c.clientState), int32(stateError))
	// several goroutines can get here at once, e.g. the caller and the
	// reader when a context is cancelled
	c.errMu.Lock()
	c.err = err
	c.errMu.Unlock()
}

// closeTimeout is how long Close waits for the server to confirm. Without a
// limit, a server that did not answer kept Close, and with it the end of a
// transfer that had already succeeded, waiting for as long as the caller's
// context allowed, which is often for ever.
var closeTimeout = 10 * time.Second

// writeTimeout is how much longer the writing of a command to the server
// may take once its caller has stopped waiting for it.
var writeTimeout = 10 * time.Second

// cancelGrace is how long the connection is kept after the context given to
// Connect is cancelled, for the caller to say goodbye and call Close.
var cancelGrace = 10 * time.Second

type ConnectInfo struct {
	MOTD              string
	CurrentCLIVersion string
}

// Connect opens a connection and binds to the rendezvous server. It
// returns the Welcome information the server responds with.
func (c *Client) Connect(ctx context.Context) (*ConnectInfo, error) {
	swapped := atomic.CompareAndSwapInt32((*int32)(&c.clientState), int32(statePending), int32(stateOpen))
	if !swapped {
		state := clientState(atomic.LoadInt32((*int32)(&c.clientState)))
		return nil, fmt.Errorf("current client state %s != pending, cannot connect", state)
	}

	var err error
	ws, _, err := websocket.Dial(ctx, c.url, nil)
	if err != nil {
		wrappedErr := fmt.Errorf("dial %s: %s", c.url, err)
		c.closeWithError(wrappedErr)
		// No reader was started to tell them: nothing will ever come.
		c.stopWaiters(wrappedErr)
		c.doneOnce.Do(func() { close(c.done) })
		return nil, wrappedErr
	}

	// The library's default of 32 KiB is less than a mailbox message can
	// be: a text message is sent whole, and an offer carries a file name
	// of any length. A message over the limit ends the connection.
	ws.SetReadLimit(maxMessageSize)
	c.wsMu.Lock()
	c.wsClient = ws
	c.wsMu.Unlock()

	// The welcome is waited for like the reply to a command that has
	// been acked. It is registered before the reader starts, so that it
	// cannot come first and be dropped.
	welcomed := &awaitedCmd{replyType: "welcome", acked: true, wake: make(chan struct{}, 1)}
	c.pendingMsgMu.Lock()
	c.awaited[welcomed.id] = welcomed
	c.pendingMsgMu.Unlock()

	go c.readMessages(ctx, ws, cancelGrace)

	// A connection that did not get as far as being bound is of no use,
	// and nothing else would close it.
	var welcome msgs.Welcome
	err = c.await(ctx, welcomed, &welcome)
	c.pendingMsgMu.Lock()
	delete(c.awaited, welcomed.id)
	c.pendingMsgMu.Unlock()
	if err != nil {
		c.closeWithError(err)
		c.dropConn(ws)
		return nil, err
	}

	if welcome.Welcome.Error != "" {
		err := fmt.Errorf("server error: %s", welcome.Welcome.Error)
		c.closeWithError(err)
		c.dropConn(ws)
		return nil, err
	}

	if err := c.bind(ctx, c.sideID, c.appID); err != nil {
		c.closeWithError(err)
		c.dropConn(ws)
		return nil, err
	}

	info := ConnectInfo{
		MOTD:              welcome.Welcome.MOTD,
		CurrentCLIVersion: welcome.Welcome.CurrentCLIVersion,
	}

	return &info, nil
}

// serverError is an error reported by the server: its refusal of a request,
// or the error that failed the session.
type serverError struct {
	msg string
	// refusedAdd is set, with the message's phase, when the error is the
	// server's refusal of a message that was added to the mailbox.
	refusedAdd bool
	phase      string
}

// refusedMessage reports whether err, returned by one of the Client's
// methods or carried by an event of its MsgChan, is the server's refusal of
// a message that was added to the mailbox, and if so the phase of that
// message. The server confirms a message before it refuses it, so the call
// that added it has returned without an error by then.
func refusedMessage(err error) (phase string, ok bool) {
	var refusal *serverError
	if errors.As(err, &refusal) && refusal.refusedAdd {
		return refusal.phase, true
	}
	return "", false
}

func (e *serverError) Error() string {
	if e.msg == "" {
		return "rendezvous server reported an error"
	}
	return "rendezvous server error: " + e.msg
}

// await waits for the ack of w's command or, when reply is not nil, for its
// reply, which is stored there.
//
// It ends, in this order of preference, when the server acked a command
// that was never sent while this one was waiting for its ack; when what it
// waits for has come; when the server has refused the command; when the
// session has failed, unless w is the goodbye and the server can still be
// expected to answer it, see failUnintelligible; when the reader has stopped,
// since nothing more can come; or when ctx is done. So an answer that arrived
// is returned even if the session failed or the connection was lost straight
// after it: the loss is reported by the next call.
func (c *Client) await(ctx context.Context, w *awaitedCmd, reply interface{}) error {
	for {
		var (
			raw     []byte
			arrived bool
			err     error
			stopped bool
		)
		c.pendingMsgMu.Lock()
		switch {
		case w.gotWrongAck:
			err = fmt.Errorf("got ack for different message: got %q, sent %s", w.wrongAck, w.id)
		case reply == nil && w.acked:
			arrived = true
		case reply != nil && w.replied:
			arrived, raw = true, w.reply
		case w.refusal != nil:
			err = w.refusal
		case c.failErr != nil && (!w.goodbye || c.failUnintelligible):
			err = c.failErr
		case c.readErr != nil:
			err, stopped = c.readErr, true
		}
		c.pendingMsgMu.Unlock()

		if arrived {
			if reply == nil {
				return nil
			}
			if err := json.Unmarshal(raw, reply); err != nil {
				return fmt.Errorf("JSON unmarshal: %s", err)
			}
			return nil
		}
		if stopped {
			// However the connection ended, a caller that had already
			// given up is told that.
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
		}
		if err != nil {
			return err
		}

		select {
		case <-w.wake:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func msgType(msg interface{}) string {
	ptr := reflect.TypeOf(msg)

	if ptr.Kind() != reflect.Ptr {
		panic("msg must be a pointer")
	}

	structType := ptr.Elem()

	for i := 0; i < structType.NumField(); i++ {
		field := structType.Field(i)
		if field.Tag.Get("json") == "type" {
			return field.Tag.Get("rendezvous_value")
		}
	}
	return ""
}

// setNameplate records the nameplate to release once the other side has
// been heard from.
func (c *Client) setNameplate(nameplate string) {
	c.pendingMsgMu.Lock()
	c.nameplate = nameplate
	c.pendingMsgMu.Unlock()
}

// takeNameplate returns the nameplate that is to be released, to the one
// caller that is then to release it, and the empty string to any other.
func (c *Client) takeNameplate() string {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()
	nameplate := c.nameplate
	c.nameplate = ""
	return nameplate
}

// CreateMailbox allocates a nameplate, claims it, and then opens
// the associated mailbox. It returns the nameplate id string.
func (c *Client) CreateMailbox(ctx context.Context) (string, error) {
	nameplateResp, err := c.allocateNameplate(ctx)
	if err != nil {
		c.closeWithError(err)
		return "", err
	}

	claimed, err := c.claimNameplate(ctx, nameplateResp.Nameplate)
	if err != nil {
		c.closeWithError(err)
		return "", err
	}
	c.setNameplate(nameplateResp.Nameplate)

	err = c.openMailbox(ctx, claimed.Mailbox)
	if err != nil {
		c.closeWithError(err)
		return "", err
	}

	return nameplateResp.Nameplate, nil
}

// AttachMailbox opens an existing mailbox and releases the associated
// nameplate.
func (c *Client) AttachMailbox(ctx context.Context, nameplate string) error {
	claimed, err := c.claimNameplate(ctx, nameplate)
	if err != nil {
		c.closeWithError(err)
		return err
	}
	c.setNameplate(nameplate)

	err = c.openMailbox(ctx, claimed.Mailbox)
	if err != nil {
		c.closeWithError(err)
		return err
	}

	return nil
}

// ListNameplates returns a list of active nameplates on the
// rendezvous server.
func (c *Client) ListNameplates(ctx context.Context) ([]string, error) {
	var (
		nameplatesResp msgs.Nameplates
		listReq        msgs.List
	)

	err := c.request(ctx, &listReq, &nameplatesResp, false)
	if err != nil {
		return nil, err
	}

	outNameplates := make([]string, len(nameplatesResp.Nameplates))
	for i, np := range nameplatesResp.Nameplates {
		outNameplates[i] = np.ID
	}

	return outNameplates, nil
}

// AddMessage adds a message to the opened mailbox. This must be called after
// either CreateMailbox or AttachMailbox.
//
// Once the session has failed, see MsgChan, the message is not sent and the
// failure is returned.
func (c *Client) AddMessage(ctx context.Context, phase, body string) error {
	if len(body) > maxAddBodySize {
		// The server sends every message back to the side that added
		// it, so one over our own limit would end our own connection,
		// and the other side, if it is this library, could not read it
		// either. Nothing has been sent.
		return &notSentError{fmt.Errorf("message is too large to send: %d bytes, and the limit is %d", len(body), maxAddBodySize)}
	}

	addReq := msgs.Add{
		Phase: phase,
		Body:  body,
	}

	return c.request(ctx, &addReq, nil, false)
}

// addLastMessage adds a message to the opened mailbox like AddMessage, and
// does so on a session that has failed as well. It is for telling the other
// side that the transfer is over. On a failed session the message is
// written to the server and the failure is then returned at once, without
// waiting for the server to confirm the message.
func (c *Client) addLastMessage(ctx context.Context, phase, body string) error {
	addReq := msgs.Add{
		Phase: phase,
		Body:  body,
	}

	return c.request(ctx, &addReq, nil, true)
}

// MsgChan returns a channel of Mailbox message events.
// Each message from the other side will be published to this channel.
//
// When the server reports an error that fails the session, see Client, or
// sends something that cannot be decoded, the channel carries one event with
// that Error, after the messages that came before it. Every call on the Client
// returns that error from then on. The connection is kept until Close, and
// messages that the server still delivers follow the error event. When the
// connection is lost the channel carries an event with the reason, unless
// one has been sent already, and is closed. It is closed without an error
// when its context ends or Close is called; an event that its consumer had
// not taken by then is not delivered, so what a session ended with is to be
// had from Close.
//
// Every message from the other side is kept for as long as the Client is,
// because each call to MsgChan replays them from the first. They may come
// to 64 MiB in all, counting a small amount for each message; a session in
// which the other side sends more than that fails.
func (c *Client) MsgChan(ctx context.Context) <-chan MailboxEvent {
	resultChan := make(chan MailboxEvent)
	go c.recvMailboxMsgs(ctx, resultChan)
	return resultChan
}

func (c *Client) recvMailboxMsgs(ctx context.Context, outCh chan MailboxEvent) {
	id, notified := c.registerMailboxWaiter()
	defer c.deregisterMailboxWaiter(id)
	defer close(outCh)

	var (
		next        int
		errorSent   bool
		readStopped bool
	)

	// send delivers an event, and reports false if the context ended or
	// Close finished first: nobody is taking it, and nobody will.
	send := func(ev MailboxEvent) bool {
		select {
		case outCh <- ev:
			return true
		case <-ctx.Done():
			return false
		case <-c.done:
			if ev.Error != nil {
				// A consumer that is receiving at this moment made
				// both of these ready, and is not to miss the error
				// by the luck of the draw.
				select {
				case outCh <- ev:
				default:
				}
			}
			return false
		}
	}

	for {
		// the next event that has not been sent to outCh yet
		var ev *MailboxEvent
		c.pendingMsgMu.Lock()
		if c.failErr != nil && !errorSent && next >= c.failAt {
			ev = &MailboxEvent{Error: c.failErr}
		} else if next < len(c.mailboxMsgs) {
			msg := c.mailboxMsgs[next]
			ev = &msg
		}
		c.pendingMsgMu.Unlock()

		if ev != nil {
			if !send(*ev) {
				return
			}
			if ev.Error != nil {
				errorSent = true
				continue
			}
			next++
			// release the nameplate when we get a response from the
			// other side
			if nameplate := c.takeNameplate(); nameplate != "" {
				c.releaseNameplate(ctx, nameplate)
			}
			continue
		}

		if readStopped {
			// The connection is gone. Unless that is because Close was
			// called, or the listener has had an error already, say so,
			// rather than leave it waiting for a message that cannot
			// arrive.
			if err, closing := c.readError(); !closing && !errorSent {
				if ctxErr := ctx.Err(); ctxErr != nil {
					err = ctxErr
				}
				send(MailboxEvent{Error: err})
			}
			return
		}

		// wait for something new
		select {
		case _, ok := <-notified:
			// When it is closed, what came before that is still sent.
			readStopped = !ok
		case <-ctx.Done():
			// The connection may outlive the context for a moment;
			// the listener is told now, by the channel closing.
			return
		}
	}
}

func (c *Client) registerMailboxWaiter() (uint32, <-chan int) {
	nextID := atomic.AddUint32(&c.pendingMsgWaiterCntr, 1)
	ch := make(chan int, 1)

	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()
	if c.readErr != nil {
		close(ch)
		return nextID, ch
	}
	c.pendingMailboxWaiters[nextID] = ch

	return nextID, ch
}

func (c *Client) deregisterMailboxWaiter(id uint32) {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()
	delete(c.pendingMailboxWaiters, id)
}

type Mood string

const (
	Happy  Mood = "happy"
	Lonely Mood = "lonely"
	Scary  Mood = "scary"
	Errory Mood = "errory"
)

// Close sends mood to server and then tears down the connection.
//
// It does so on a session that has failed as well: the server is told, and
// is waited for as usual, unless the session failed because what the server
// sent could not be decoded: such a server is told and not waited for, or
// no longer waited for if that came while Close was waiting. Close
// then returns the error that failed the session, whenever in the session
// that came, and otherwise what went wrong with the goodbye itself.
func (c *Client) Close(ctx context.Context, mood Mood) error {
	if mood == "" {
		mood = Happy
	}

	if c.conn() == nil {
		return errors.New("Close called on non-open rendezvous connection")
	}

	// From here on the connection ending is expected, whichever side ends
	// it. If it has ended already, that was not our doing and stays an
	// error.
	c.pendingMsgMu.Lock()
	if c.readErr == nil {
		c.closing = true
	}
	mailboxID := c.mailboxID
	c.pendingMsgMu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, closeTimeout)
	defer cancel()

	var closedResp msgs.ClosedResp

	closeReq := msgs.Close{
		Mood:    string(mood),
		Mailbox: mailboxID,
	}

	err := c.request(ctx, &closeReq, &closedResp, true)

	c.wsMu.Lock()
	ws := c.wsClient
	c.wsClient = nil
	c.wsMu.Unlock()
	if ws != nil {
		if err != nil {
			// The server is not answering; the closing handshake
			// would wait on it for several seconds more.
			ws.CloseNow()
		} else {
			ws.Close(websocket.StatusNormalClosure, "")
		}
	}
	c.doneOnce.Do(func() { close(c.done) })

	if failed := c.failure(); failed != nil {
		return failed
	}
	return err
}

// dropConn ends a connection that never got as far as being usable, so that
// Close afterwards finds nothing to close.
func (c *Client) dropConn(ws *websocket.Conn) {
	c.wsMu.Lock()
	c.wsClient = nil
	c.wsMu.Unlock()
	ws.CloseNow()
	// Close will find nothing to do, and this is what lets go of a
	// mailbox listener.
	c.doneOnce.Do(func() { close(c.done) })
}

// conn returns the connection, or nil once Close has been called.
func (c *Client) conn() *websocket.Conn {
	c.wsMu.Lock()
	defer c.wsMu.Unlock()
	return c.wsClient
}

// sendAndWait sends a command that the server answers with an ack alone,
// and waits for the ack.
func (c *Client) sendAndWait(ctx context.Context, msg interface{}) (*msgs.Ack, error) {
	err := c.request(ctx, msg, nil, false)
	return nil, err
}

// abandonedCmd is a command that was sent and whose caller has stopped
// waiting, with what the server has yet to send for it.
type abandonedCmd struct {
	// seq is the command's place in the order the commands were sent.
	seq uint64
	id  string
	// replyType is the type of the command's reply, if it has one,
	// whether or not the reply is still owed.
	replyType string
	ackOwed   bool
	replyOwed bool
}

// request sends a command to the rendezvous server and waits for its ack
// and then, if reply is not nil, for the reply, which is stored there.
//
// goodbye marks the commands that are still written to the server once the
// session has failed: the message that tells the other side, the release of
// the nameplate, and the close. Of these only the close is then waited on;
// the caller of the others is given the failure as soon as the command has
// gone out. Any other command is then not written.
func (c *Client) request(ctx context.Context, msg, reply interface{}, goodbye bool) error {
	replyType := ""
	if reply != nil {
		replyType = msgType(reply)

		// One command of a kind at a time, from start to finish. Replies
		// do not say which command they answer, so two of a kind in
		// flight could not be told apart. Commands of other kinds are
		// not held up: a reply that is slow to come must not keep a
		// mailbox message or Close waiting.
		kind := c.replyLock(replyType)
		select {
		case kind <- struct{}{}:
		case <-ctx.Done():
			return &notSentError{ctx.Err()}
		}
		defer func() { <-kind }()
	}

	w, seq, err := c.sendCommand(ctx, msg, replyType, goodbye)
	if err != nil || w == nil {
		return err
	}

	err = c.await(ctx, w, reply)
	c.stopAwaiting(w, seq)
	return err
}

// replyLock returns the lock for commands answered with replyType.
func (c *Client) replyLock(replyType string) chan struct{} {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()
	if c.replyLocks == nil {
		c.replyLocks = make(map[string]chan struct{})
	}
	lock := c.replyLocks[replyType]
	if lock == nil {
		lock = make(chan struct{}, 1)
		c.replyLocks[replyType] = lock
	}
	return lock
}

// sendCommand writes a command to the server and waits for its ack. It
// returns the command's place in the order of commands sent and, when the
// server will answer with a reply of replyType after the ack, the entry
// under which the caller is to wait for it and then pass to stopAwaiting.
// For goodbye see request.
func (c *Client) sendCommand(ctx context.Context, msg interface{}, replyType string, goodbye bool) (*awaitedCmd, uint64, error) {
	select {
	case c.sendCmd <- struct{}{}:
	case <-ctx.Done():
		return nil, 0, &notSentError{ctx.Err()}
	}
	releaseSendCmd := true
	defer func() {
		if releaseSendCmd {
			<-c.sendCmd
		}
	}()

	id, err := c.freeID()
	if err == nil {
		err = c.prepareMsg(msg, id)
	}
	if err != nil {
		return nil, 0, &notSentError{err}
	}

	// A write under a context that is already done can close the
	// connection, which may still be wanted for a goodbye.
	if err := ctx.Err(); err != nil {
		return nil, 0, &notSentError{err}
	}

	ws := c.conn()
	if ws == nil {
		// Close has been called; wsjson.Write would dereference nil
		return nil, 0, &notSentError{errors.New("rendezvous connection is closed")}
	}

	cmdType := msgType(msg)
	c.cmdSeq++
	seq := c.cmdSeq

	// Whether the command goes out, and whether it is waited on, is
	// settled in one look at the state of the session.
	var w *awaitedCmd
	c.pendingMsgMu.Lock()
	failed, stopped := c.failErr, c.readErr
	send := stopped == nil && (failed == nil || goodbye)
	if send {
		c.inFlightID, c.inFlightSeq = id, seq
		sent := recentCmd{id: id, replyType: replyType}
		if add, ok := msg.(*msgs.Add); ok {
			sent.isAdd, sent.phase = true, add.Phase
		}
		// this command and the eight before it: the oldest of those is
		// not forgotten until this one has been answered
		c.recent = append(c.recent, sent)
		if len(c.recent) > 9 {
			c.recent = c.recent[1:]
		}
		// On a failed session only the close is waited on, and that
		// only if the server can be expected to answer it.
		if failed == nil || (cmdType == "close" && !c.failUnintelligible) {
			w = &awaitedCmd{
				id:        id,
				replyType: replyType,
				goodbye:   cmdType == "close",
				wake:      make(chan struct{}, 1),
			}
			c.awaited[id] = w
		}
	}
	c.pendingMsgMu.Unlock()
	if !send {
		// The session has failed, or the connection is gone: the
		// caller is told why, and not handed whatever a write to a
		// dead connection has to say.
		if failed != nil {
			return nil, 0, &notSentError{failed}
		}
		return nil, 0, &notSentError{stopped}
	}

	// The write does not run under ctx. The websocket library closes the
	// connection when the context of a write in progress ends, and a
	// caller that has been cancelled still needs the connection, to tell
	// the other side. While the caller waits, the write may take as long
	// as it needs; once the caller has gone, it is given writeTimeout
	// more.
	writeCtx, stopWrite := context.WithCancel(context.Background())
	written := make(chan error, 1)
	go func() {
		written <- wsjson.Write(writeCtx, ws, msg)
	}()

	select {
	case err = <-written:
		stopWrite()
		if err != nil {
			// The command may have gone out all the same: the library
			// reports a connection that closed during the write even
			// when the write was complete, and the answers may be
			// here already. So this is not the caller's result. The
			// connection cannot be written to again; closing it makes
			// sure the reader stops, which ends the wait below with
			// the reason the reader recorded.
			ws.CloseNow()
		}
	case <-ctx.Done():
		// The command is on its way, or will be in a moment: nobody is
		// waiting for its answers, and the next command has to wait
		// until this one has gone out.
		if w != nil {
			c.stopAwaiting(w, seq)
		}
		releaseSendCmd = false
		limit := time.AfterFunc(writeTimeout, stopWrite)
		go func() {
			<-written
			limit.Stop()
			stopWrite()
			<-c.sendCmd
		}()
		return nil, 0, ctx.Err()
	}

	if w == nil {
		// said on a session that had failed
		return nil, 0, failed
	}

	err = c.await(ctx, w, nil)
	if err != nil || replyType == "" {
		c.stopAwaiting(w, seq)
		return nil, 0, err
	}
	return w, seq, nil
}

// notSentError marks a command that failed before anything was written to
// the server.
type notSentError struct {
	err error
}

func (e *notSentError) Error() string { return e.err.Error() }
func (e *notSentError) Unwrap() error { return e.err }

// notSent reports whether err, returned by one of the Client's methods,
// means that the request was never sent to the server. A caller that numbers
// its messages can then use the number again.
func notSent(err error) bool {
	var e *notSentError
	return errors.As(err, &e)
}

// freeID returns an id for a new command: one under which the server cannot
// still have something to say about an earlier command, which would have
// that taken for, or this command's answer dropped as, the other's. Those
// are the ids of the commands that were given up on and are not yet answered
// in full, of the commands still being waited on, and of the last few
// commands, whose answers the server may repeat.
//
// The ids are two random bytes. The first one tried is random; if it is
// taken the ones after it are tried in turn, so that the search ends, with
// an error when every id is taken.
func (c *Client) freeID() (string, error) {
	// before the lock is taken: the random source is not ours, and may
	// take its time
	first, err := strconv.ParseUint(crypto.RandHex(2), 16, 16)
	if err != nil {
		return "", err
	}

	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()

	inUse := make(map[string]bool, len(c.abandoned)+len(c.awaited)+len(c.recent))
	for _, cmd := range c.abandoned {
		inUse[cmd.id] = true
	}
	for id := range c.awaited {
		inUse[id] = true
	}
	for _, cmd := range c.recent {
		inUse[cmd.id] = true
	}

	for i := uint64(0); i < 1<<16; i++ {
		id := fmt.Sprintf("%04x", uint16(first+i))
		if !inUse[id] {
			return id, nil
		}
	}
	return "", errors.New("no request id is free: too many commands are unanswered")
}

// stopAwaiting records that nobody is waiting on w's command any more. If
// the server has not said everything about it, because its caller was
// cancelled or the session failed first, what is still owed is put down as
// abandoned, so that it is dropped when it comes. This is one step under
// the lock: an answer is either in w by now or is owed.
func (c *Client) stopAwaiting(w *awaitedCmd, seq uint64) {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()

	delete(c.awaited, w.id)
	if c.readErr != nil {
		// Nothing more will be taken from the server, so nothing is
		// owed.
		return
	}
	cmd := &abandonedCmd{
		seq:       seq,
		id:        w.id,
		replyType: w.replyType,
		ackOwed:   !w.acked,
		// The server sends a refusal in place of the reply.
		replyOwed: w.replyType != "" && !w.replied && w.refusal == nil,
	}
	if cmd.ackOwed || cmd.replyOwed {
		c.abandoned = append(c.abandoned, cmd)
	}
}

// quotedCommand returns the reason of an "error" message from the server,
// and the type and id of the command it quotes.
func quotedCommand(raw []byte) (reason, cmdType, id string) {
	var serverErr msgs.Error
	if json.Unmarshal(raw, &serverErr) != nil {
		return "", "", ""
	}
	orig, _ := serverErr.Orig.(map[string]interface{})
	cmdType, _ = orig["type"].(string)
	id, _ = orig["id"].(string)
	return serverErr.Error, cmdType, id
}

// hasReply lists the commands that the server answers with more than an
// ack. Their caller waits for that answer, and gets the server's refusal in
// its place.
var hasReply = map[string]bool{
	"allocate": true,
	"claim":    true,
	"release":  true,
	"list":     true,
	"close":    true,
}

// errorArrived is called by the reader for every "error" message, with
// pendingMsgMu held.
//
// The refusal of a command with a reply goes to the caller that is waiting
// for the reply, once. Which command an error is about is decided by its
// id and what is on record here for that id, so an error that quotes the id
// alone is enough. If the caller has given up or has had its answer, or the
// command is not known and the error says it was one of those with a reply,
// the error is dropped: it can no longer change what any caller is told.
//
// Any other error fails the session. The server acks a command before it
// refuses it. For bind, open and add the ack is all the caller waits for,
// so their refusal has nobody to go to, and what the caller was told had
// been done was not. The same goes for an error that does not say which
// command it is about. Every waiter and every later call is given the
// error, as the reference client does with any error from the server. This
// is so whether or not the caller had given up on the command by then.
func (c *Client) errorArrived(raw []byte) {
	reason, cmdType, id := quotedCommand(raw)
	refusal := &serverError{msg: reason}
	if id == "" {
		c.failLocked(refusal)
		return
	}
	for _, cmd := range c.recent {
		if cmd.id == id && cmd.isAdd {
			refusal.refusedAdd, refusal.phase = true, cmd.phase
		}
	}

	if w := c.awaited[id]; w != nil {
		if w.replyType == "" {
			c.failLocked(refusal)
		} else if w.refusal == nil && !w.replied {
			w.refusal = refusal
			w.wakeUp()
		}
		return
	}

	for i, cmd := range c.abandoned {
		if cmd.id != id {
			continue
		}
		if cmd.replyType == "" {
			c.failLocked(refusal)
			return
		}
		// in place of the reply
		cmd.replyOwed = false
		c.settleAbandoned(i)
		return
	}

	// Nobody is waiting on the command, and nothing is owed to it. If it
	// is one of the last few it is known whether it had a reply, and
	// otherwise the error is taken at its word.
	for _, cmd := range c.recent {
		if cmd.id == id {
			cmdType = ""
			if cmd.replyType != "" {
				return
			}
		}
	}
	if !hasReply[cmdType] {
		c.failLocked(refusal)
	}
}

// ackArrived is called by the reader for every ack, with pendingMsgMu held.
//
// The server answers commands in the order it gets them. Once the command
// now in flight is acked, whatever the server had to say about the ones
// before it has come; what has not come by now never will. Forgetting it
// here is what keeps one lost reply from costing every later command of
// the kind its own reply. It has to happen as the ack is read: the reply
// to the command in flight comes right behind.
//
// The ack then goes to the command it names, if its caller is waiting for
// one. A repeat, or one for a command that was given up on, is dropped. One
// that names no command of ours, or none at all, is a protocol error: the
// command that is waiting for its ack, if there is one, fails with it, even
// if its own ack follows, and otherwise it is dropped too, and does not
// fail the command that comes next. On a session that has failed it is
// always dropped.
func (c *Client) ackArrived(id string) {
	if id == "" {
		c.wrongAckArrived(id)
		return
	}
	if id == c.inFlightID && len(c.abandoned) > 0 {
		kept := c.abandoned[:0:0]
		for _, cmd := range c.abandoned {
			if cmd.seq >= c.inFlightSeq {
				kept = append(kept, cmd)
			}
		}
		c.abandoned = kept
	}

	for i, cmd := range c.abandoned {
		if cmd.ackOwed && cmd.id == id {
			cmd.ackOwed = false
			c.settleAbandoned(i)
			return
		}
	}

	if w := c.awaited[id]; w != nil {
		if !w.acked {
			w.acked = true
			w.wakeUp()
		}
		return
	}
	for _, cmd := range c.recent {
		if cmd.id == id {
			return
		}
	}
	c.wrongAckArrived(id)
}

// wrongAckArrived is called, with pendingMsgMu held, for an ack that names
// no command of ours.
func (c *Client) wrongAckArrived(id string) {
	if c.failErr != nil {
		// On a failed session commands are sent without waiting for
		// their acks, which can then come at any time later.
		return
	}
	// At most one command is waiting for its ack: see sendCmd. The
	// welcome is not a command, and is never waiting for one.
	for _, w := range c.awaited {
		if !w.acked && !w.gotWrongAck {
			w.gotWrongAck, w.wrongAck = true, id
			w.wakeUp()
		}
	}
}

// replyArrived is called by the reader for every message that is not a
// mailbox message, an ack or an error, with pendingMsgMu held.
//
// Replies carry no id. Commands are answered in the order they were sent,
// so the first reply of a type belongs to the oldest command that is owed
// one: an abandoned one, whose reply is dropped, before the one being
// waited on. A reply that nobody is owed is dropped, as is every message
// of a type that no command is answered with.
//
// The reply to a command is accepted from the moment the command is sent,
// before its ack as well as after: the protocol does not say which comes
// first. So a reply that the server sends unasked while a command of its
// kind is on its way is taken for that command's. Nothing in the reply
// could tell them apart.
func (c *Client) replyArrived(msgType string, raw []byte) {
	for i, cmd := range c.abandoned {
		if cmd.replyOwed && cmd.replyType == msgType {
			cmd.replyOwed = false
			c.settleAbandoned(i)
			return
		}
	}

	// at most one command of a kind is waited on: see request
	for _, w := range c.awaited {
		if w.replyType == msgType && !w.replied && w.refusal == nil {
			w.reply = raw
			w.replied = true
			w.wakeUp()
			return
		}
	}
}

// settleAbandoned forgets the abandoned command at index i if the server
// owes it nothing more. The caller holds pendingMsgMu.
func (c *Client) settleAbandoned(i int) {
	if cmd := c.abandoned[i]; !cmd.ackOwed && !cmd.replyOwed {
		c.abandoned = append(c.abandoned[:i:i], c.abandoned[i+1:]...)
	}
}

// prepareMsg populates the ID and Type fields for a message.
func (c *Client) prepareMsg(msg interface{}, id string) error {
	ptr := reflect.TypeOf(msg)

	if ptr.Kind() != reflect.Ptr {
		return errors.New("msg must be a pointer")
	}

	st := ptr.Elem()
	val := reflect.ValueOf(msg).Elem()

	var (
		foundType bool
		foundID   bool
	)

	for i := 0; i < st.NumField(); i++ {
		field := st.Field(i)
		if field.Name == "Type" {
			msgType, _ := field.Tag.Lookup("rendezvous_value")
			if msgType == "" {
				return errors.New("type filed missing rendezvous_value struct tag")
			}
			ff := val.Field(i)
			ff.SetString(msgType)
			foundType = true
		} else if field.Name == "ID" {
			ff := val.Field(i)
			ff.SetString(id)
			foundID = true
		}
	}

	if !foundID || !foundType {
		return errors.New("msg type missing required field(s): Type and/or ID")
	}

	return nil
}

func (c *Client) agentID() (string, string) {
	agent := c.agentString
	if agent == "" {
		agent = version.AgentString
	}
	v := c.agentVersion
	if v == "" {
		v = version.AgentVersion
	}

	return agent, v
}

func (c *Client) bind(ctx context.Context, side, appID string) error {
	agent, version := c.agentID()

	bind := msgs.Bind{
		Side:          side,
		AppID:         appID,
		ClientVersion: []string{agent, version},
	}

	_, err := c.sendAndWait(ctx, &bind)
	return err
}

func (c *Client) allocateNameplate(ctx context.Context) (*msgs.AllocatedResp, error) {
	var (
		allocReq    msgs.Allocate
		allocedResp msgs.AllocatedResp
	)

	err := c.request(ctx, &allocReq, &allocedResp, false)
	if err != nil {
		return nil, err
	}

	return &allocedResp, nil
}

func (c *Client) claimNameplate(ctx context.Context, nameplate string) (*msgs.ClaimedResp, error) {
	var claimResp msgs.ClaimedResp

	claimReq := msgs.Claim{
		Nameplate: nameplate,
	}

	err := c.request(ctx, &claimReq, &claimResp, false)
	if err != nil {
		return nil, err
	}

	return &claimResp, nil
}

func (c *Client) releaseNameplate(ctx context.Context, nameplate string) error {
	var releasedResp msgs.ReleasedResp

	releaseReq := msgs.Release{
		Nameplate: nameplate,
	}

	err := c.request(ctx, &releaseReq, &releasedResp, true)
	if err != nil {
		return err
	}

	return nil
}

func (c *Client) openMailbox(ctx context.Context, mailbox string) error {
	c.pendingMsgMu.Lock()
	c.mailboxID = mailbox
	c.pendingMsgMu.Unlock()

	open := msgs.Open{
		Mailbox: mailbox,
	}

	_, err := c.sendAndWait(ctx, &open)
	return err
}

// readMessages reads off the websocket and hands each message to dispatch.
//
// It is given the connection rather than reading c.wsClient, which Close
// sets to nil: a read started after that would dereference it.
//
// It stops only when the connection can no longer be read: the connection
// was lost, Close closed it, or the server sent a message over the size
// limit, which the library answers by closing the connection. An error
// from the server, or a message that cannot be decoded, fails the session
// but does not stop the reading: see failErr.
//
// Reading does not stop the moment ctx is cancelled. Giving up on a read
// closes the connection, and a caller that has been cancelled still has
// things to say over it: an error for the other side, which may otherwise
// wait for ever, and the mood for the server. The connection is kept for
// grace, or until Close, whichever comes first. Everything that waits
// on the connection watches ctx itself, so the caller is not kept waiting.
func (c *Client) readMessages(ctx context.Context, ws *websocket.Conn, grace time.Duration) {
	readCtx, stopReading := context.WithCancel(context.Background())
	defer stopReading()
	stopWatching := context.AfterFunc(ctx, func() {
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-timer.C:
			stopReading()
		case <-readCtx.Done():
		}
	})
	defer stopWatching()

	for {
		_, msg, err := ws.Read(readCtx)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				// However the connection ended, the caller had
				// already given up on it.
				err = ctxErr
			}
			wrappedErr := fmt.Errorf("WS Read: %w", err)
			c.closeWithError(wrappedErr)
			// The reason is on record before the connection is
			// closed: a command written from now on is refused with
			// it, and not with what a write to a closed connection
			// returns.
			c.stopWaiters(wrappedErr)
			// Nothing will see what the server sends from now on, and
			// the connection must not be left open for good.
			ws.CloseNow()
			return
		}

		c.dispatch(msg)
	}
}

// dispatch takes one message from the server to whoever it is for.
func (c *Client) dispatch(raw []byte) {
	var genericMsg msgs.GenericServerMsg
	if err := json.Unmarshal(raw, &genericMsg); err != nil {
		c.failUndecodable(err)
		return
	}

	if genericMsg.Type == "message" {
		var mm msgs.Message
		if err := json.Unmarshal(raw, &mm); err != nil {
			c.failUndecodable(err)
			return
		}
		if mm.Side == c.sideID {
			// our own message, which the server sends back to us and
			// no listener is given
			return
		}

		c.pendingMsgMu.Lock()
		defer c.pendingMsgMu.Unlock()

		size := mailboxMsgOverhead + len(mm.Side) + len(mm.Phase) + len(mm.Body)
		if size > maxMailboxBytes-c.mailboxBytes {
			c.failLocked(errors.New("the rendezvous server sent more mailbox messages than can be kept"))
			return
		}
		c.mailboxBytes += size
		c.mailboxMsgs = append(c.mailboxMsgs, MailboxEvent{
			Side:  mm.Side,
			Phase: mm.Phase,
			Body:  mm.Body,
		})
		maxOffset := len(c.mailboxMsgs) - 1

		for _, waiter := range c.pendingMailboxWaiters {
			select {
			case waiter <- maxOffset:
			default:
			}
		}
		return
	}

	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()

	switch genericMsg.Type {
	case "ack":
		c.ackArrived(genericMsg.ID)
	case "error":
		c.errorArrived(raw)
	default:
		c.replyArrived(genericMsg.Type, raw)
	}
}
