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
	"github.com/psanford/wormhole-william/rendezvous/internal/msgs"
	"github.com/psanford/wormhole-william/version"
	"nhooyr.io/websocket"
	"nhooyr.io/websocket/wsjson"
)

// NewClient returns a Rendezvous client. URL is the websocket
// url of Rendezvous server. SideID is the id for the client to
// use to distinguish messages in a mailbox from the other client.
// AppID is the application identity string of the client.
//
// Two clients can only communicate if they have the same AppID.
func NewClient(url, sideID, appID string, opts ...ClientOption) *Client {
	c := &Client{
		url:         url,
		sideID:      sideID,
		appID:       appID,
		pendingMsgs: make([]pendingMsg, 0, 2),

		mailboxMsgs:           make([]MailboxEvent, 0),
		pendingMailboxWaiters: make(map[uint32]chan int),

		pendingMsgWaiters: make(map[uint32]chan uint32),
		awaited:           make(map[string]bool),
		done:              make(chan struct{}),
		sendCmd:           make(chan struct{}, 1),
	}

	for _, opt := range opts {
		opt.setValue(c)
	}

	return c
}

type pendingMsg struct {
	// id will be monotonically increasing for each received
	// message so waiters can know if they have seen all the
	// pending messages or not
	id      uint32
	msgType string
	raw     []byte
}

type Client struct {
	url       string
	appID     string
	sideID    string
	mailboxID string

	nameplate string

	agentString  string
	agentVersion string

	wsClient *websocket.Conn

	mailboxMsgs           []MailboxEvent
	pendingMailboxWaiters map[uint32]chan int

	pendingMsgIDCntr     uint32
	pendingMsgWaiterCntr uint32

	// sendCmd is held from sending a command until its ack has arrived.
	// It is a channel and not a mutex so that waiting for it can be given
	// up: a command whose ack never comes must not hold up Close for ever.
	sendCmd chan struct{}
	// recentIDs holds the ids of the last few commands, and cmdSeq counts
	// them. Both are used only by the holder of sendCmd.
	recentIDs []string
	cmdSeq    uint64
	// replyLocks holds, under pendingMsgMu, a lock for each kind of
	// reply; see request.
	replyLocks map[string]chan struct{}

	// wsMu guards wsClient, which Close clears while other goroutines,
	// the mailbox listener's nameplate release for one, may be sending.
	wsMu sync.Mutex

	pendingMsgMu      sync.Mutex
	pendingMsgs       []pendingMsg
	pendingMsgWaiters map[uint32]chan uint32

	// abandoned lists, under pendingMsgMu and oldest first, the commands
	// whose caller stopped waiting because its context ended, and what
	// the server still owes each. Those messages are dropped when they
	// come, and not taken for the answer to a later command.
	abandoned []*abandonedCmd
	// inFlightID and inFlightSeq name, under pendingMsgMu, the command
	// most recently written to the server.
	inFlightID  string
	inFlightSeq uint64
	// awaited holds, under pendingMsgMu, the id of every command whose
	// caller is still waiting for its ack or its reply, and whether a
	// refusal of it is in pendingMsgs. There is at most one such command
	// for each kind of reply and one more waiting for its ack. No other
	// "error" message from the server is kept.
	awaited map[string]bool

	// readErr is set, under pendingMsgMu, when readMessages stops. From
	// then on no message can arrive, and waiters are told so instead of
	// being left to wait.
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

// stopWaiters records that no further message will be read and wakes
// everything that is waiting for one.
func (c *Client) stopWaiters(err error) {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()

	if c.readErr != nil {
		return
	}
	c.readErr = err

	for id, waiter := range c.pendingMsgWaiters {
		close(waiter)
		delete(c.pendingMsgWaiters, id)
	}
	for id, waiter := range c.pendingMailboxWaiters {
		close(waiter)
		delete(c.pendingMailboxWaiters, id)
	}
}

// readError returns why reading stopped, and whether that was because
// Close was called.
func (c *Client) readError() (err error, closing bool) {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()
	return c.readErr, c.closing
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
		return nil, fmt.Errorf("current client state %s != pending, cannot connect", c.clientState)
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

	go c.readMessages(ctx, ws, cancelGrace)

	// A connection that did not get as far as being bound is of no use,
	// and nothing else would close it.
	var welcome msgs.Welcome
	err = c.readMsg(ctx, &welcome, "")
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

func (c *Client) searchPendingMsgs(ctx context.Context, msgType string) *pendingMsg {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()

	for i, pending := range c.pendingMsgs {
		if pending.msgType == msgType {
			copyMsg := pending
			orig := c.pendingMsgs
			c.pendingMsgs = c.pendingMsgs[:i]
			c.pendingMsgs = append(c.pendingMsgs, orig[i+1:]...)

			return &copyMsg
		}
	}

	return nil
}

// serverError is the server's refusal of a request.
type serverError struct {
	msg string
}

func (e *serverError) Error() string {
	if e.msg == "" {
		return "rendezvous server reported an error"
	}
	return "rendezvous server error: " + e.msg
}

// takeErrorFor removes and returns the server's "error" message about the
// request with the given id, if one has arrived.
func (c *Client) takeErrorFor(origID string) *msgs.Error {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()

	for i, pending := range c.pendingMsgs {
		if pending.msgType != "error" {
			continue
		}
		var serverErr msgs.Error
		if err := json.Unmarshal(pending.raw, &serverErr); err != nil {
			continue
		}
		orig, _ := serverErr.Orig.(map[string]interface{})
		if id, _ := orig["id"].(string); id != origID {
			continue
		}
		c.pendingMsgs = append(c.pendingMsgs[:i:i], c.pendingMsgs[i+1:]...)
		return &serverErr
	}

	return nil
}

func (c *Client) registerWaiter() (uint32, <-chan uint32) {
	nextID := atomic.AddUint32(&c.pendingMsgWaiterCntr, 1)
	ch := make(chan uint32, 1)

	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()
	if c.readErr != nil {
		close(ch)
		return nextID, ch
	}
	c.pendingMsgWaiters[nextID] = ch
	if len(c.pendingMsgs) > 0 {
		ch <- c.pendingMsgs[len(c.pendingMsgs)-1].id
	}

	return nextID, ch
}

func (c *Client) deregisterWaiter(id uint32) {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()
	delete(c.pendingMsgWaiters, id)
}

// readMsg waits for a message of m's type from the server.
//
// origID is the id of the request that m answers, if there is one. The
// server answers a request it will not carry out with an "error" message
// that quotes the request, and that then ends the wait. An error quoting
// some other request is left alone: it is not the answer to this one.
func (c *Client) readMsg(ctx context.Context, m interface{}, origID string) error {
	expectMsgType := msgType(m)

	waiterID, ch := c.registerWaiter()
	defer c.deregisterWaiter(waiterID)

	for {
		var stopped bool
		select {
		case _, ok := <-ch:
			stopped = !ok
		case <-ctx.Done():
			return ctx.Err()
		}

		msg := c.searchPendingMsgs(ctx, expectMsgType)
		if msg == nil && origID != "" {
			// For example a nameplate that is already in use by two
			// sides: the "claimed" being waited for never comes. Without
			// this the request waited for ever.
			if serverErr := c.takeErrorFor(origID); serverErr != nil {
				return &serverError{serverErr.Error}
			}
		}
		if msg == nil && stopped {
			// nothing more will be read
			if err := ctx.Err(); err != nil {
				return err
			}
			err, _ := c.readError()
			return err
		}
		if msg != nil {

			err := json.Unmarshal(msg.raw, m)
			if err != nil {
				wrappedErr := fmt.Errorf("JSON unmarshal: %s", err)
				return wrappedErr
			}

			return nil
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
	c.nameplate = nameplateResp.Nameplate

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
	c.nameplate = nameplate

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

	err := c.request(ctx, &listReq, &nameplatesResp)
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
func (c *Client) AddMessage(ctx context.Context, phase, body string) error {
	addReq := msgs.Add{
		Phase: phase,
		Body:  body,
	}

	_, err := c.sendAndWait(ctx, &addReq)
	return err
}

// MsgChan returns a channel of Mailbox message events.
// Each message from the other side will be published to this channel.
func (c *Client) MsgChan(ctx context.Context) <-chan MailboxEvent {
	resultChan := make(chan MailboxEvent)
	go c.recvMailboxMsgs(ctx, resultChan)
	return resultChan
}

func (c *Client) recvMailboxMsgs(ctx context.Context, outCh chan MailboxEvent) {
	id, notified := c.registerMailboxWaiter()
	defer c.deregisterMailboxWaiter(id)

	nextOffset := 0
	var nextMsg *MailboxEvent

OUTER:
	for {

		// loop over all pending messages we haven't sent
		// to outCh yet
		for {
			c.pendingMsgMu.Lock()
			if len(c.mailboxMsgs)-1 >= nextOffset {
				nextMsg = &c.mailboxMsgs[nextOffset]
			}
			c.pendingMsgMu.Unlock()

			if nextMsg == nil {
				break
			}

			nextOffset++

			if nextMsg.Side != c.sideID {
				// Only send messages from the other side
				select {
				case outCh <- *nextMsg:
				case <-ctx.Done():
					// nobody is taking it, and nobody will
					break OUTER
				case <-c.done:
					// Close has been called and nobody took the
					// message: there is nobody left to take it.
					break OUTER
				}

				if c.nameplate != "" {
					// release the nameplate when we get a response from the other side
					c.releaseNameplate(ctx, c.nameplate)
					c.nameplate = ""
				}

			}
			nextMsg = nil
		}

		// wait for any new mailbox messages
		var ok bool
		select {
		case _, ok = <-notified:
		case <-ctx.Done():
			// The connection may outlive the context for a moment;
			// the listener is told now, by the channel closing.
			break OUTER
		}
		if !ok {
			// The connection is gone. Unless that is because Close was
			// called, say so, rather than leave the listener waiting
			// for a message that cannot arrive.
			if err, closing := c.readError(); !closing {
				if ctxErr := ctx.Err(); ctxErr != nil {
					err = ctxErr
				}
				select {
				case outCh <- MailboxEvent{Error: err}:
				case <-ctx.Done():
				case <-c.done:
				}
			}
			break OUTER
		}
	}

	close(outCh)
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
func (c *Client) Close(ctx context.Context, mood Mood) (closeErr error) {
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
	c.pendingMsgMu.Unlock()

	defer func() {
		c.wsMu.Lock()
		ws := c.wsClient
		c.wsClient = nil
		c.wsMu.Unlock()
		if ws != nil {
			if closeErr != nil {
				// The server is not answering; the closing handshake
				// would wait on it for several seconds more.
				ws.CloseNow()
			} else {
				ws.Close(websocket.StatusNormalClosure, "")
			}
		}
		c.doneOnce.Do(func() { close(c.done) })
	}()

	ctx, cancel := context.WithTimeout(ctx, closeTimeout)
	defer cancel()

	var closedResp msgs.ClosedResp

	c.pendingMsgMu.Lock()
	mailboxID := c.mailboxID
	c.pendingMsgMu.Unlock()

	closeReq := msgs.Close{
		Mood:    string(mood),
		Mailbox: mailboxID,
	}

	err := c.request(ctx, &closeReq, &closedResp)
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
	err := c.request(ctx, msg, nil)
	return nil, err
}

// abandonedCmd is a command that was sent and whose caller has stopped
// waiting, with what the server has yet to send for it.
type abandonedCmd struct {
	// seq is the command's place in the order the commands were sent.
	seq       uint64
	id        string
	replyType string
	ackOwed   bool
	replyOwed bool
}

// request sends a command to the rendezvous server and waits for its ack
// and then, if reply is not nil, for the reply, which is stored there.
func (c *Client) request(ctx context.Context, msg, reply interface{}) error {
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

	id, seq, err := c.sendCommand(ctx, msg, replyType)
	if err != nil || reply == nil {
		return err
	}

	err = c.readMsg(ctx, reply, id)
	if err != nil && gaveUp(ctx, err) {
		c.abandon(&abandonedCmd{seq: seq, id: id, replyType: replyType, replyOwed: true})
	}
	// after abandon: see sendCommand
	c.stopAwaiting(id)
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
// returns the command's id and its place in the order of commands sent.
// replyType is what the server will answer with after the ack, if anything.
func (c *Client) sendCommand(ctx context.Context, msg interface{}, replyType string) (string, uint64, error) {
	select {
	case c.sendCmd <- struct{}{}:
	case <-ctx.Done():
		return "", 0, &notSentError{ctx.Err()}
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
		return "", 0, &notSentError{err}
	}

	// A write under a context that is already done can close the
	// connection, which may still be wanted for a goodbye.
	if err := ctx.Err(); err != nil {
		return "", 0, &notSentError{err}
	}

	ws := c.conn()
	if ws == nil {
		// Close has been called; wsjson.Write would dereference nil
		return "", 0, &notSentError{errors.New("rendezvous connection is closed")}
	}

	c.cmdSeq++
	seq := c.cmdSeq
	c.pendingMsgMu.Lock()
	c.inFlightID, c.inFlightSeq = id, seq
	c.awaited[id] = false
	c.pendingMsgMu.Unlock()
	// A command with a reply is waited on until request has that too.
	// This runs after any abandon below, which is what a refusal that
	// comes later is then matched against.
	awaitReply := false
	defer func() {
		if !awaitReply {
			c.stopAwaiting(id)
		}
	}()
	earlier := append([]string(nil), c.recentIDs...)
	c.recentIDs = append(c.recentIDs, id)
	if len(c.recentIDs) > 8 {
		c.recentIDs = c.recentIDs[1:]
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
			return "", 0, err
		}
	case <-ctx.Done():
		// The command is on its way, or will be in a moment: nobody is
		// waiting for its answers, and the next command has to wait
		// until this one has gone out.
		c.abandon(&abandonedCmd{seq: seq, id: id, replyType: replyType, ackOwed: true, replyOwed: replyType != ""})
		releaseSendCmd = false
		limit := time.AfterFunc(writeTimeout, stopWrite)
		go func() {
			<-written
			limit.Stop()
			stopWrite()
			<-c.sendCmd
		}()
		return "", 0, ctx.Err()
	}

	var ack msgs.Ack
	for {
		ack = msgs.Ack{}
		err = c.readMsg(ctx, &ack, id)
		if err != nil {
			var refused *serverError
			if gaveUp(ctx, err) {
				c.abandon(&abandonedCmd{seq: seq, id: id, replyType: replyType, ackOwed: true, replyOwed: replyType != ""})
			} else if errors.As(err, &refused) {
				// refused before it was acked; the ack may yet come
				c.abandon(&abandonedCmd{seq: seq, id: id, ackOwed: true})
			}
			return "", 0, err
		}
		if ack.ID == id {
			break
		}
		again := false
		for _, earlierID := range earlier {
			again = again || (ack.ID != "" && ack.ID == earlierID)
		}
		if again {
			// the ack of a recent command, sent a second time
			continue
		}
		return "", 0, fmt.Errorf("got ack for different message. got %s send: %+v", ack.ID, msg)
	}

	awaitReply = replyType != ""
	return id, seq, nil
}

// gaveUp reports whether err, from readMsg, means that the wait ended
// because ctx did, with the awaited message not taken.
func gaveUp(ctx context.Context, err error) bool {
	ctxErr := ctx.Err()
	return ctxErr != nil && err == ctxErr
}

// notSentError marks a command that failed before anything was written to
// the server.
type notSentError struct {
	err error
}

func (e *notSentError) Error() string { return e.err.Error() }
func (e *notSentError) Unwrap() error { return e.err }

// NotSent reports whether err, returned by one of the Client's methods,
// means that the request was never sent to the server. A caller that numbers
// its messages can then use the number again.
func NotSent(err error) bool {
	var notSent *notSentError
	return errors.As(err, &notSent)
}

// freeID returns an id for a new command: one under which the server cannot
// still have something to say about an earlier command, which would have
// that taken for, or this command's answer dropped as, the other's. Those
// are the ids of the commands that were given up on and are not yet answered
// in full, and of the commands still being waited on.
//
// The ids are two random bytes. The first one tried is random; if it is
// taken the ones after it are tried in turn, so that the search ends, with
// an error when every id is taken.
func (c *Client) freeID() (string, error) {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()

	inUse := make(map[string]bool, len(c.abandoned)+len(c.awaited))
	for _, cmd := range c.abandoned {
		inUse[cmd.id] = true
	}
	for id := range c.awaited {
		inUse[id] = true
	}

	first, err := strconv.ParseUint(crypto.RandHex(2), 16, 16)
	if err != nil {
		return "", err
	}
	for i := uint64(0); i < 1<<16; i++ {
		id := fmt.Sprintf("%04x", uint16(first+i))
		if !inUse[id] {
			return id, nil
		}
	}
	return "", errors.New("no request id is free: too many commands are unanswered")
}

// stopAwaiting records that nobody is waiting on the command with the given
// id any more, and drops a refusal of it that nobody took.
func (c *Client) stopAwaiting(id string) {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()

	refused := c.awaited[id]
	delete(c.awaited, id)
	if !refused {
		return
	}
	kept := c.pendingMsgs[:0:0]
	for _, pending := range c.pendingMsgs {
		if pending.msgType == "error" {
			if _, _, origID := quotedCommand(pending.raw); origID == id {
				continue
			}
		}
		kept = append(kept, pending)
	}
	c.pendingMsgs = kept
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
// pendingMsgMu held. It reports whether the message is to be kept for the
// caller of the command it quotes, or, with fatal, that it ends the session.
// Otherwise the message is dropped.
//
// The server acks a command before it refuses it. For bind, open and add
// the ack is all the caller waits for, so their refusal has nobody to go
// to, and what the caller was told had been done was not. The same goes for
// an error that does not say which command it is about. Nothing that
// follows can be relied on: every waiter and every later call is given the
// error, as the reference client does with any error from the server. This
// is so whether or not the caller had given up on the command by then: it
// does not depend on which of the ack and the caller's cancel came first.
//
// The refusal of a command with a reply is kept only while its caller waits,
// and only once. One for a command that was given up on is dropped, as is
// one for a command that nobody knows: it can no longer change what any
// caller is told. So the refusals that are kept are never more than the
// commands being waited on.
func (c *Client) errorArrived(raw []byte) (keep bool, fatal error) {
	reason, cmdType, id := quotedCommand(raw)
	if !hasReply[cmdType] || id == "" {
		return false, &serverError{reason}
	}
	if c.dropIfAbandoned("error", raw) {
		return false, nil
	}
	if refused, waiting := c.awaited[id]; waiting && !refused {
		c.awaited[id] = true
		return true, nil
	}
	return false, nil
}

// ackArrived is called by the reader for every ack, before anything that
// follows it is looked at. The caller holds pendingMsgMu.
//
// The server answers commands in the order it gets them. Once the command
// now in flight is acked, whatever the server had to say about the ones
// before it has come; what has not come by now never will. Forgetting it
// here is what keeps one lost reply from costing every later command of
// the kind its own reply. It has to happen as the ack is read: the reply
// to the command in flight comes right behind.
func (c *Client) ackArrived(raw []byte) {
	if len(c.abandoned) == 0 {
		return
	}
	var ack msgs.Ack
	if json.Unmarshal(raw, &ack) != nil || ack.ID == "" || ack.ID != c.inFlightID {
		return
	}
	kept := c.abandoned[:0:0]
	for _, cmd := range c.abandoned {
		if cmd.seq >= c.inFlightSeq {
			kept = append(kept, cmd)
		}
	}
	c.abandoned = kept
}

// abandon records a command that nobody is waiting on any more. What the
// server owes it is dropped: at once if it has already come, or when it
// comes.
func (c *Client) abandon(cmd *abandonedCmd) {
	c.pendingMsgMu.Lock()
	defer c.pendingMsgMu.Unlock()

	if c.readErr != nil {
		// Nothing more will be taken from the server, so nothing is
		// owed, and there is nothing left to clear these away.
		return
	}
	c.abandoned = append(c.abandoned, cmd)

	kept := c.pendingMsgs[:0:0]
	for _, pending := range c.pendingMsgs {
		if !c.dropIfAbandoned(pending.msgType, pending.raw) {
			kept = append(kept, pending)
		}
	}
	c.pendingMsgs = kept
}

// dropIfAbandoned reports whether a message from the server answers a
// command that nobody is waiting on any more, and is to be dropped. The
// caller holds pendingMsgMu.
func (c *Client) dropIfAbandoned(msgType string, raw []byte) bool {
	if len(c.abandoned) == 0 {
		return false
	}

	settle := func(i int) {
		if cmd := c.abandoned[i]; !cmd.ackOwed && !cmd.replyOwed {
			c.abandoned = append(c.abandoned[:i:i], c.abandoned[i+1:]...)
		}
	}

	switch msgType {
	case "ack":
		var ack msgs.Ack
		if json.Unmarshal(raw, &ack) != nil {
			return false
		}
		for i, cmd := range c.abandoned {
			if cmd.ackOwed && cmd.id == ack.ID {
				cmd.ackOwed = false
				settle(i)
				return true
			}
		}
	case "error":
		// The server sends this in place of the reply.
		var serverErr msgs.Error
		if json.Unmarshal(raw, &serverErr) != nil {
			return false
		}
		orig, _ := serverErr.Orig.(map[string]interface{})
		id, _ := orig["id"].(string)
		for i, cmd := range c.abandoned {
			if cmd.id == id {
				cmd.replyOwed = false
				settle(i)
				return true
			}
		}
	default:
		// Replies carry no id. Commands are answered in the order they
		// were sent, so the first reply of a type belongs to the oldest
		// command that is owed one.
		for i, cmd := range c.abandoned {
			if cmd.replyOwed && cmd.replyType == msgType {
				cmd.replyOwed = false
				settle(i)
				return true
			}
		}
	}
	return false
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

	err := c.request(ctx, &allocReq, &allocedResp)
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

	err := c.request(ctx, &claimReq, &claimResp)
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

	err := c.request(ctx, &releaseReq, &releasedResp)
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

// readMessages reads off the websocket and dispatches messages
// to either pendingMsg or pendingMailboxMsg.
//
// It is given the connection rather than reading c.wsClient, which Close
// sets to nil: a read started after that would dereference it.
//
// Reading does not stop the moment ctx is cancelled. Giving up on a read
// closes the connection, and a caller that has been cancelled still has
// things to say over it: an error for the other side, which may otherwise
// wait for ever, and the mood for the server. The connection is kept for
// grace, or until Close, whichever comes first. Everything that waits
// on the connection watches ctx itself, so the caller is not kept waiting.
func (c *Client) readMessages(ctx context.Context, ws *websocket.Conn, grace time.Duration) {
	stopErr := errors.New("rendezvous connection closed")
	defer func() {
		c.stopWaiters(stopErr)
	}()

	// However reading ends, nothing will see what the server sends from
	// now on, and the connection must not be left open for good. When it
	// was the server's message that could not be read, the connection
	// itself still works, and the caller may want to say goodbye on it:
	// it is given the same grace as after a cancel.
	unreadable := false
	defer func() {
		if unreadable {
			time.AfterFunc(grace, func() { ws.CloseNow() })
		} else {
			ws.CloseNow()
		}
	}()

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

	// refused is set once the server has refused something that ends the
	// session. The connection itself still works, and the caller may want
	// to say goodbye on it: it is kept for grace, or until Close. What the
	// server sends meanwhile is read and thrown away, so that it does not
	// back up and stop the server from reading the goodbye.
	refused := false

	for {
		_, msg, err := ws.Read(readCtx)
		if err != nil {
			if refused {
				break
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				// However the connection ended, the caller had
				// already given up on it.
				err = ctxErr
			}
			wrappedErr := fmt.Errorf("WS Read: %w", err)
			stopErr = wrappedErr
			c.closeWithError(wrappedErr)
			break
		}
		if refused {
			continue
		}

		var genericMsg msgs.GenericServerMsg
		err = json.Unmarshal(msg, &genericMsg)
		if err != nil {
			wrappedErr := fmt.Errorf("JSON unmarshal: %s", err)
			unreadable = true
			stopErr = wrappedErr
			c.closeWithError(wrappedErr)
			break
		}

		if genericMsg.Type == "message" {
			var mm msgs.Message
			err := json.Unmarshal(msg, &mm)
			if err != nil {
				wrappedErr := fmt.Errorf("JSON unmarshal: %s", err)
				unreadable = true
				stopErr = wrappedErr
				c.closeWithError(wrappedErr)
				break
			}

			mboxMsg := MailboxEvent{
				Side:  mm.Side,
				Phase: mm.Phase,
				Body:  mm.Body,
			}

			c.pendingMsgMu.Lock()
			c.mailboxMsgs = append(c.mailboxMsgs, mboxMsg)
			maxOffset := len(c.mailboxMsgs) - 1

			for _, waiter := range c.pendingMailboxWaiters {
				select {
				case waiter <- maxOffset:
				default:
				}
			}
			c.pendingMsgMu.Unlock()
		} else {
			nextID := atomic.AddUint32(&c.pendingMsgIDCntr, 1)

			c.pendingMsgMu.Lock()
			if genericMsg.Type == "ack" {
				c.ackArrived(msg)
			}
			if genericMsg.Type == "error" {
				keep, fatal := c.errorArrived(msg)
				if !keep {
					c.pendingMsgMu.Unlock()
					if fatal != nil {
						refused = true
						c.closeWithError(fatal)
						c.stopWaiters(fatal)
						defer time.AfterFunc(grace, stopReading).Stop()
					}
					continue
				}
			} else if c.dropIfAbandoned(genericMsg.Type, msg) {
				c.pendingMsgMu.Unlock()
				continue
			}
			c.pendingMsgs = append(c.pendingMsgs, pendingMsg{
				id:      nextID,
				msgType: genericMsg.Type,
				raw:     msg,
			})

			for _, waiter := range c.pendingMsgWaiters {
				select {
				case waiter <- nextID:
				default:
				}
			}
			c.pendingMsgMu.Unlock()
		}

	}
}
