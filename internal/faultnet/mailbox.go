package faultnet

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// Mailbox is a scriptable rendezvous server.
//
// A client is told apart by the path of the URL it connects to, see URL.
// The steps of a client's session are named after the message and its
// direction:
//
//	s2c:welcome
//	c2s:<command>            c2s:bind, c2s:claim, ...
//	c2s:add:<phase>          c2s:add:pake, c2s:add:version, c2s:add:0
//	s2c:ack:<command>        s2c:ack:bind, s2c:ack:add:pake
//	s2c:<reply>              s2c:allocated, s2c:claimed, s2c:released,
//	                         s2c:closed, s2c:nameplates
//	s2c:msg:<phase>          a message from the other side
//	s2c:echo:<phase>         the client's own message, sent back to it
//	s2c:error                a refusal
//
// PhaseName, if set, replaces the phase in these names.
type Mailbox struct {
	recorder

	// PhaseName gives a name to a phase of a message written by the
	// client with the given tag. The default is the phase itself.
	PhaseName func(tag, phase string) string
	// DelayBy is how late Delay is. HoldFor is how long Reorder waits for
	// a message to send first.
	DelayBy time.Duration
	HoldFor time.Duration
	// OversizeBytes is the size of the frame Oversize sends.
	OversizeBytes int

	srv *httptest.Server

	mu            sync.Mutex
	nextNameplate int
	nameplates    map[string]string
	boxes         map[string]*box
	conns         map[*MailboxConn]bool
	ever          int
}

type box struct {
	id    string
	msgs  []boxMsg
	open  map[*MailboxConn]bool
	sides map[string]bool
}

type boxMsg struct {
	tag, side, phase, body, id string
}

// NewMailbox starts a mailbox server on 127.0.0.1.
func NewMailbox() *Mailbox {
	m := &Mailbox{
		DelayBy:       150 * time.Millisecond,
		HoldFor:       150 * time.Millisecond,
		OversizeBytes: 16<<20 + 1024,
		nameplates:    make(map[string]string),
		boxes:         make(map[string]*box),
		conns:         make(map[*MailboxConn]bool),
	}
	// httptest listens on 127.0.0.1
	m.srv = httptest.NewServer(http.HandlerFunc(m.serve))
	return m
}

// URL returns the address for the client that is to be known as tag.
func (m *Mailbox) URL(tag string) string {
	return "ws" + strings.TrimPrefix(m.srv.URL, "http") + "/" + tag
}

// Live returns the number of client connections that are open.
func (m *Mailbox) Live() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.conns)
}

// Ever returns the number of client connections there have been.
func (m *Mailbox) Ever() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ever
}

// Close ends every connection and stops the server.
func (m *Mailbox) Close() {
	m.mu.Lock()
	conns := make([]*MailboxConn, 0, len(m.conns))
	for c := range m.conns {
		conns = append(conns, c)
	}
	m.mu.Unlock()
	for _, c := range conns {
		c.kill()
	}
	m.srv.Close()
}

func (m *Mailbox) phaseName(tag, phase string) string {
	if m.PhaseName != nil {
		return m.PhaseName(tag, phase)
	}
	return phase
}

// MailboxConn is one client's connection to a Mailbox.
type MailboxConn struct {
	m   *Mailbox
	ws  *websocket.Conn
	tag string

	out  chan outItem
	dead chan struct{}
	once sync.Once

	// guarded by m.mu
	side    string
	box     *box
	stalled bool
	lastCmd map[string]interface{}
}

type outItem struct {
	step string
	msg  map[string]interface{}
	// cmd is the command that msg answers, if it answers one.
	cmd map[string]interface{}
}

var upgrader = websocket.Upgrader{ReadBufferSize: 4096, WriteBufferSize: 4096}

func (m *Mailbox) serve(w http.ResponseWriter, r *http.Request) {
	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	ws.SetReadLimit(64 << 20)
	c := &MailboxConn{
		m:    m,
		ws:   ws,
		tag:  strings.Trim(r.URL.Path, "/"),
		out:  make(chan outItem, 1<<14),
		dead: make(chan struct{}),
	}
	m.mu.Lock()
	m.conns[c] = true
	m.ever++
	m.mu.Unlock()

	defer func() {
		c.kill()
		m.mu.Lock()
		delete(m.conns, c)
		if c.box != nil {
			delete(c.box.open, c)
		}
		m.mu.Unlock()
	}()

	go c.writeLoop()
	c.emit("s2c:welcome", map[string]interface{}{
		"type":    "welcome",
		"welcome": map[string]interface{}{"motd": "faultnet"},
	})

	for {
		_, data, err := ws.ReadMessage()
		if err != nil {
			return
		}
		var cmd map[string]interface{}
		if json.Unmarshal(data, &cmd) != nil {
			continue
		}
		if !c.onCommand(cmd) {
			return
		}
	}
}

func (c *MailboxConn) kill() {
	c.once.Do(func() {
		close(c.dead)
		c.ws.UnderlyingConn().Close()
	})
}

func (c *MailboxConn) isStalled() bool {
	c.m.mu.Lock()
	defer c.m.mu.Unlock()
	return c.stalled
}

func (c *MailboxConn) stall() {
	c.m.mu.Lock()
	defer c.m.mu.Unlock()
	c.stalled = true
}

// emit queues a message for the client. It does not block.
func (c *MailboxConn) emit(step string, msg map[string]interface{}) {
	c.answer(step, msg, nil)
}

// answer queues a message that answers cmd.
func (c *MailboxConn) answer(step string, msg, cmd map[string]interface{}) {
	select {
	case c.out <- outItem{step, msg, cmd}:
	case <-c.dead:
	default:
		// the client is not reading and the queue is full
		c.kill()
	}
}

func str(v interface{}) string {
	s, _ := v.(string)
	return s
}

// onCommand handles one command from the client. It returns false when the
// connection is to be given up.
func (c *MailboxConn) onCommand(cmd map[string]interface{}) bool {
	m := c.m
	typ := str(cmd["type"])
	suffix := typ
	if typ == "add" {
		suffix += ":" + m.phaseName(c.tag, str(cmd["phase"]))
	}

	if c.isStalled() {
		return true
	}
	m.mu.Lock()
	c.lastCmd = cmd
	m.mu.Unlock()

	fault := None
	if rule := m.hit(c.tag, "c2s:"+suffix); rule != nil {
		if rule.Hook != nil {
			rule.Hook()
		}
		fault = rule.Fault
	}

	switch fault {
	case Drop:
		return false
	case Stall:
		c.stall()
		return true
	case Delay:
		time.Sleep(m.DelayBy)
	case Refuse, RefuseWrongOrig, RefuseNoOrig:
		// The server acks a command before it refuses it.
		c.answer("s2c:ack:"+suffix, map[string]interface{}{"type": "ack", "id": cmd["id"]}, cmd)
		c.emit("s2c:error", refusal(fault, cmd))
		return true
	case Dup:
		m.process(c, cmd, suffix, false)
	case Reorder:
		m.process(c, cmd, suffix, true)
		return true
	}
	m.process(c, cmd, suffix, false)
	return true
}

func refusal(fault Fault, cmd map[string]interface{}) map[string]interface{} {
	msg := map[string]interface{}{"type": "error", "error": "refused by faultnet"}
	switch fault {
	case Refuse:
		msg["orig"] = cmd
	case RefuseWrongOrig:
		orig := make(map[string]interface{}, len(cmd))
		for k, v := range cmd {
			orig[k] = v
		}
		orig["id"] = "zzzz"
		msg["orig"] = orig
	}
	return msg
}

// process carries out a command. With replyFirst, a command's reply is sent
// before its ack.
func (m *Mailbox) process(c *MailboxConn, cmd map[string]interface{}, suffix string, replyFirst bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	ack := func() {
		c.answer("s2c:ack:"+suffix, map[string]interface{}{"type": "ack", "id": cmd["id"]}, cmd)
	}
	reply := func(msg map[string]interface{}) {
		step := "s2c:" + str(msg["type"])
		if replyFirst {
			c.answer(step, msg, cmd)
			ack()
		} else {
			ack()
			c.answer(step, msg, cmd)
		}
	}
	refuse := func(reason string) {
		reply(map[string]interface{}{"type": "error", "error": reason, "orig": cmd})
	}

	switch str(cmd["type"]) {
	case "bind":
		c.side = str(cmd["side"])
		ack()
	case "allocate":
		m.nextNameplate++
		nameplate := fmt.Sprint(m.nextNameplate)
		m.newBox(nameplate)
		reply(map[string]interface{}{"type": "allocated", "nameplate": nameplate})
	case "claim":
		nameplate := str(cmd["nameplate"])
		id, ok := m.nameplates[nameplate]
		if !ok {
			id = m.newBox(nameplate)
		}
		b := m.boxes[id]
		if !b.sides[c.side] && len(b.sides) >= 2 {
			refuse("crowded")
			return
		}
		b.sides[c.side] = true
		reply(map[string]interface{}{"type": "claimed", "mailbox": id})
	case "open":
		b := m.boxes[str(cmd["mailbox"])]
		if b == nil {
			b = &box{id: str(cmd["mailbox"]), open: make(map[*MailboxConn]bool), sides: make(map[string]bool)}
			m.boxes[b.id] = b
		}
		ack()
		c.box = b
		b.open[c] = true
		for _, msg := range b.msgs {
			m.send(c, msg)
		}
	case "add":
		ack()
		if c.box == nil {
			c.emit("s2c:error", map[string]interface{}{"type": "error", "error": "must open mailbox before adding", "orig": cmd})
			return
		}
		msg := boxMsg{tag: c.tag, side: c.side, phase: str(cmd["phase"]), body: str(cmd["body"]), id: str(cmd["id"])}
		c.box.msgs = append(c.box.msgs, msg)
		for oc := range c.box.open {
			m.send(oc, msg)
		}
	case "release":
		reply(map[string]interface{}{"type": "released"})
	case "close":
		if c.box != nil {
			delete(c.box.open, c)
			c.box = nil
		}
		reply(map[string]interface{}{"type": "closed"})
	case "list":
		list := make([]interface{}, 0, len(m.nameplates))
		for nameplate := range m.nameplates {
			list = append(list, map[string]interface{}{"id": nameplate})
		}
		reply(map[string]interface{}{"type": "nameplates", "nameplates": list})
	default:
		refuse("unknown type")
	}
}

func (m *Mailbox) newBox(nameplate string) string {
	id := fmt.Sprintf("box-%s-%d", nameplate, len(m.boxes))
	m.boxes[id] = &box{id: id, open: make(map[*MailboxConn]bool), sides: make(map[string]bool)}
	m.nameplates[nameplate] = id
	return id
}

// send queues a mailbox message for c. The caller holds m.mu.
func (m *Mailbox) send(c *MailboxConn, msg boxMsg) {
	kind := "msg"
	if msg.side == c.side {
		kind = "echo"
	}
	c.emit("s2c:"+kind+":"+m.phaseName(msg.tag, msg.phase), map[string]interface{}{
		"type": "message", "side": msg.side, "phase": msg.phase, "body": msg.body, "id": msg.id,
	})
}

// Send queues a message of the test's own for the client, under the given
// step name.
func (c *MailboxConn) Send(step string, msg map[string]interface{}) {
	c.emit(step, msg)
}

// Conns returns the open connections of the clients with the given tag.
func (m *Mailbox) Conns(tag string) []*MailboxConn {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*MailboxConn
	for c := range m.conns {
		if c.tag == tag {
			out = append(out, c)
		}
	}
	return out
}

func (c *MailboxConn) writeLoop() {
	var held *outItem
	var holdTimer <-chan time.Time
	for {
		select {
		case <-c.dead:
			return
		case <-holdTimer:
			holdTimer = nil
			if held != nil {
				c.write(held.msg)
				held = nil
			}
		case item := <-c.out:
			if c.isStalled() {
				continue
			}
			if c.deliver(item) {
				if held == nil {
					held = &item
					holdTimer = time.After(c.m.HoldFor)
					continue
				}
				c.write(item.msg)
			}
			if held != nil {
				c.write(held.msg)
				held = nil
				holdTimer = nil
			}
		}
	}
}

func (c *MailboxConn) write(msg map[string]interface{}) {
	data, err := json.Marshal(msg)
	if err != nil {
		panic(err)
	}
	c.writeRaw(data)
}

func (c *MailboxConn) writeRaw(data []byte) error {
	err := c.ws.WriteMessage(websocket.TextMessage, data)
	if err != nil {
		c.kill()
	}
	return err
}

// deliver sends one queued message, with the fault that applies to it. It
// reports true when the message is to be held back and sent after the next.
func (c *MailboxConn) deliver(item outItem) (hold bool) {
	m := c.m
	fault := None
	if rule := m.hit(c.tag, item.step); rule != nil {
		if rule.Hook != nil {
			rule.Hook()
		}
		if rule.Raw != nil {
			rule.Raw(c.writeRaw)
		}
		fault = rule.Fault
	}

	msg := item.msg
	switch fault {
	case Drop:
		c.kill()
	case Stall:
		c.stall()
	case Delay:
		time.Sleep(m.DelayBy)
		c.write(msg)
	case Dup:
		c.write(msg)
		c.write(msg)
	case Reorder:
		return true
	case Corrupt:
		data, _ := json.Marshal(msg)
		c.writeRaw(append(data[:len(data)/2:len(data)/2], "\x01<<not json"...))
	case CorruptBody:
		altered := make(map[string]interface{}, len(msg))
		for k, v := range msg {
			altered[k] = v
		}
		if body := str(msg["body"]); body != "" {
			// still hex, and of the same length
			last := body[len(body)-1]
			flipped := byte('0')
			if last == '0' {
				flipped = '1'
			}
			altered["body"] = body[:len(body)-1] + string(flipped)
		}
		c.write(altered)
	case Truncate:
		data, _ := json.Marshal(msg)
		c.writeTruncated(data)
	case Oversize:
		padded := make(map[string]interface{}, len(msg)+1)
		for k, v := range msg {
			padded[k] = v
		}
		padded["pad"] = strings.Repeat("x", m.OversizeBytes)
		c.write(padded)
	case Unknown:
		c.write(map[string]interface{}{"type": "faultnet-unknown", "id": "0000", "detail": []int{1, 2, 3}})
		c.write(msg)
	case Refuse, RefuseWrongOrig, RefuseNoOrig:
		// in place of an answer, the refusal of the command it answers;
		// in place of anything else, of the last command there was
		quoted := item.cmd
		if quoted == nil {
			m.mu.Lock()
			quoted = c.lastCmd
			m.mu.Unlock()
		}
		c.write(refusal(fault, quoted))
	case WrongAckID:
		altered := make(map[string]interface{}, len(msg))
		for k, v := range msg {
			altered[k] = v
		}
		altered["id"] = "zzzz"
		c.write(altered)
	default:
		c.write(msg)
	}
	return false
}

// writeTruncated starts a websocket text frame that announces all of data,
// sends half of it, and closes the connection.
func (c *MailboxConn) writeTruncated(data []byte) {
	// a frame from a server is not masked
	header := []byte{0x81}
	switch {
	case len(data) < 126:
		header = append(header, byte(len(data)))
	case len(data) < 1<<16:
		header = append(header, 126, 0, 0)
		binary.BigEndian.PutUint16(header[2:], uint16(len(data)))
	default:
		header = append(header, 127, 0, 0, 0, 0, 0, 0, 0, 0)
		binary.BigEndian.PutUint64(header[2:], uint64(len(data)))
	}
	conn := c.ws.UnderlyingConn()
	conn.Write(append(header, data[:len(data)/2]...))
	c.kill()
}
