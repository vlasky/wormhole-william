package faultnet

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Relay is a scriptable transit relay. It pairs the first two connections
// that ask for the same token and passes what each sends to the other, one
// frame of the transit protocol at a time, so that a fault can be put at any
// of them.
//
// The first connection with a token is tagged "s" (a sender is on its relay
// before it makes its offer) and the second "r". The steps are:
//
//	relay-request     tag: who asked            the "please relay" line
//	relay-ok          tag: who is told          the relay's "ok"
//	sender-header     tag "s"                   sender to receiver
//	go                tag "s"                   sender to receiver
//	record:<n>        tag "s"                   sender to receiver, from 0
//	receiver-header   tag "r"                   receiver to sender
//	ack               tag "r"                   the receiver's first record
//	rrecord:<n>       tag "r"                   its later records, from 1
//	raw               either                    bytes that fit none of these
type Relay struct {
	recorder

	DelayBy time.Duration
	HoldFor time.Duration

	l net.Listener

	mu      sync.Mutex
	waiting map[string]*relayConn
	conns   map[net.Conn]bool
	ever    int
	wg      sync.WaitGroup
}

type relayConn struct {
	// seq is the connection's place in the order they were accepted.
	seq     int
	conn    net.Conn
	br      *bufio.Reader
	tag     string
	partner *relayConn
	paired  chan struct{}
	pair    *relayPair
}

type relayPair struct {
	mu      sync.Mutex
	stalled bool
	a, b    net.Conn
}

func (p *relayPair) closeBoth() {
	p.a.Close()
	p.b.Close()
}

func (p *relayPair) stall() {
	p.mu.Lock()
	p.stalled = true
	p.mu.Unlock()
}

func (p *relayPair) isStalled() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stalled
}

// NewRelay starts a relay on 127.0.0.1.
func NewRelay() *Relay {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	r := &Relay{
		DelayBy: 150 * time.Millisecond,
		HoldFor: 150 * time.Millisecond,
		l:       l,
		waiting: make(map[string]*relayConn),
		conns:   make(map[net.Conn]bool),
	}
	go r.run()
	return r
}

// Addr returns the relay's address.
func (r *Relay) Addr() string { return r.l.Addr().String() }

// Live returns the number of connections that are open.
func (r *Relay) Live() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.conns)
}

// Ever returns the number of connections there have been.
func (r *Relay) Ever() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ever
}

// Close ends every connection and stops the relay.
func (r *Relay) Close() {
	r.l.Close()
	r.mu.Lock()
	for conn := range r.conns {
		conn.Close()
	}
	r.mu.Unlock()
	r.wg.Wait()
}

func (r *Relay) run() {
	for {
		conn, err := r.l.Accept()
		if err != nil {
			return
		}
		r.mu.Lock()
		r.conns[conn] = true
		r.ever++
		seq := r.ever
		r.wg.Add(1)
		r.mu.Unlock()
		go func() {
			defer r.wg.Done()
			r.handle(conn, seq)
			conn.Close()
			r.mu.Lock()
			delete(r.conns, conn)
			r.mu.Unlock()
		}()
	}
}

// discard reads from conn until it is closed.
func discard(conn io.Reader) {
	io.Copy(io.Discard, conn)
}

func (r *Relay) handle(conn net.Conn, seq int) {
	br := bufio.NewReader(conn)
	line, err := readUntil(br, "\n", 256)
	if err != nil {
		return
	}
	fields := strings.Fields(string(line))
	if len(fields) != 6 || fields[0] != "please" || fields[1] != "relay" {
		conn.Write([]byte("bad handshake\n"))
		return
	}
	token := fields[2]

	rc := &relayConn{seq: seq, conn: conn, br: br, paired: make(chan struct{})}

	r.mu.Lock()
	first := r.waiting[token]
	if first == nil {
		rc.tag = "s"
		r.waiting[token] = rc
	} else {
		rc.tag = "r"
		if first.seq > seq {
			// This one connected first, and its request was read
			// second: on a busy machine the two can change places.
			rc.tag, first.tag = "s", "r"
		}
		delete(r.waiting, token)
	}
	tag := rc.tag
	r.mu.Unlock()

	fault := None
	if rule := r.hit(tag, "relay-request"); rule != nil {
		if rule.Hook != nil {
			rule.Hook()
		}
		fault = rule.Fault
	}
	forget := func() {
		r.mu.Lock()
		if r.waiting[token] == rc {
			delete(r.waiting, token)
		}
		r.mu.Unlock()
	}
	switch fault {
	case Drop:
		forget()
		if first != nil {
			// it has lost its turn to be paired; leave it waiting
			r.mu.Lock()
			r.waiting[token] = first
			r.mu.Unlock()
		}
		return
	case Stall:
		forget()
		if first != nil {
			r.mu.Lock()
			r.waiting[token] = first
			r.mu.Unlock()
		}
		discard(br)
		return
	case Delay:
		time.Sleep(r.DelayBy)
	}

	if first == nil {
		// Wait to be paired. The sender says nothing more until it has
		// been told "ok", so anything read before that is its hanging up.
		_, err := br.Peek(1)
		r.mu.Lock()
		unpaired := r.waiting[token] == rc
		if unpaired {
			delete(r.waiting, token)
		}
		r.mu.Unlock()
		if unpaired {
			return
		}
		<-rc.paired
		if err != nil {
			if !rc.pair.isStalled() {
				rc.pair.closeBoth()
			}
			return
		}
		r.pump(rc, rc.partner)
		if !rc.pair.isStalled() {
			rc.pair.closeBoth()
		}
		return
	}

	pair := &relayPair{a: first.conn, b: conn}
	rc.pair, first.pair = pair, pair
	rc.partner, first.partner = first, rc

	okFirst := r.sayOK(first, pair)
	okSecond := r.sayOK(rc, pair)
	close(first.paired)
	if !okFirst || !okSecond {
		if pair.isStalled() {
			discard(br)
		}
		pair.closeBoth()
		return
	}

	r.pump(rc, first)
	if !pair.isStalled() {
		pair.closeBoth()
	}
}

// sayOK tells one side that it has been paired. It reports false when the
// pairing is not to go on.
func (r *Relay) sayOK(to *relayConn, pair *relayPair) bool {
	fault := None
	if rule := r.hit(to.tag, "relay-ok"); rule != nil {
		if rule.Hook != nil {
			rule.Hook()
		}
		if rule.Raw != nil {
			rule.Raw(func(b []byte) error { _, err := to.conn.Write(b); return err })
		}
		fault = rule.Fault
	}
	ok := []byte("ok\n")
	switch fault {
	case Drop:
		return false
	case Stall:
		pair.stall()
		return false
	case Delay:
		time.Sleep(r.DelayBy)
	case Dup:
		to.conn.Write(ok)
	case Corrupt:
		ok = []byte("oK\n")
	case Truncate:
		to.conn.Write(ok[:1])
		return false
	case Unknown:
		to.conn.Write([]byte("hello\n"))
	case Refuse:
		to.conn.Write([]byte("bad handshake\n"))
		return false
	}
	to.conn.Write(ok)
	return true
}

type frame struct {
	step string
	data []byte
}

// pump passes what from sends on to to, a frame at a time, until from's
// connection ends.
func (r *Relay) pump(from, to *relayConn) {
	frames := make(chan frame)
	done := make(chan struct{})
	defer close(done)
	go func() {
		defer close(frames)
		r.readFrames(from, func(f frame) bool {
			select {
			case frames <- f:
				return true
			case <-done:
				return false
			}
		})
	}()

	pair := from.pair
	write := func(b []byte) {
		if !pair.isStalled() {
			to.conn.Write(b)
		}
	}

	var held []byte
	var holdTimer <-chan time.Time
	for {
		var f frame
		var ok bool
		select {
		case <-holdTimer:
			holdTimer = nil
			if held != nil {
				write(held)
				held = nil
			}
			continue
		case f, ok = <-frames:
		}
		if !ok {
			if pair.isStalled() {
				// keep the other side's connection as it is: it ends
				// when that side closes it, or with the relay
				return
			}
			if held != nil {
				write(held)
			}
			return
		}

		fault := None
		if rule := r.hit(from.tag, f.step); rule != nil {
			if rule.Hook != nil {
				rule.Hook()
			}
			if rule.Raw != nil {
				rule.Raw(func(b []byte) error { write(b); return nil })
			}
			fault = rule.Fault
		}

		isRecord := strings.HasPrefix(f.step, "record:") || strings.HasPrefix(f.step, "rrecord:") || f.step == "ack"
		hold := false
		switch fault {
		case Drop:
			pair.closeBoth()
			return
		case Stall:
			pair.stall()
		case Delay:
			time.Sleep(r.DelayBy)
			write(f.data)
		case Dup:
			write(f.data)
			write(f.data)
		case Reorder:
			hold = true
		case Corrupt:
			altered := append([]byte(nil), f.data...)
			// not the last byte of a line, which is its newline
			i := len(altered) - 1
			if !isRecord && len(altered) > 4 {
				i = len(altered) - 4
			}
			altered[i] ^= 0x01
			write(altered)
		case Truncate:
			write(f.data[:len(f.data)/2])
			pair.closeBoth()
			return
		case Oversize:
			altered := append([]byte(nil), f.data...)
			if isRecord && len(altered) >= 4 {
				// one more than the largest record that is accepted
				binary.BigEndian.PutUint32(altered, 64<<20+24+16+1)
			}
			write(altered)
		case Unknown:
			if isRecord {
				junk := make([]byte, 4+64)
				binary.BigEndian.PutUint32(junk, 64)
				rand.Read(junk[4:])
				write(junk)
			} else {
				write([]byte("nevermind\n"))
			}
			write(f.data)
		default:
			write(f.data)
		}

		if hold && held == nil {
			held = f.data
			holdTimer = time.After(r.HoldFor)
			continue
		}
		if hold {
			write(f.data)
		}
		if held != nil {
			write(held)
			held = nil
			holdTimer = nil
		}
	}
}

// readFrames splits what a side sends into the frames of the transit
// protocol and gives each to emit, until the connection ends or emit
// returns false.
func (r *Relay) readFrames(from *relayConn, emit func(frame) bool) {
	br := from.br
	raw := func(prefix []byte) {
		if len(prefix) > 0 && !emit(frame{"raw", prefix}) {
			return
		}
		buf := make([]byte, 32<<10)
		for {
			n, err := br.Read(buf)
			if n > 0 && !emit(frame{"raw", append([]byte(nil), buf[:n]...)}) {
				return
			}
			if err != nil {
				return
			}
		}
	}

	header, err := readUntil(br, "\n\n", 512)
	if err != nil {
		raw(header)
		return
	}
	name := "sender-header"
	if from.tag == "r" {
		name = "receiver-header"
	}
	if !emit(frame{name, header}) {
		return
	}

	if from.tag == "s" {
		line, err := readUntil(br, "\n", 64)
		if err != nil {
			raw(line)
			return
		}
		step := "go"
		if !bytes.Equal(line, []byte("go\n")) {
			step = "raw"
		}
		if !emit(frame{step, line}) {
			return
		}
	}

	for n := 0; ; n++ {
		prefix := make([]byte, 4)
		if _, err := io.ReadFull(br, prefix); err != nil {
			return
		}
		l := binary.BigEndian.Uint32(prefix)
		if l > 64<<20+64 {
			raw(prefix)
			return
		}
		data := make([]byte, 4+int(l))
		copy(data, prefix)
		if _, err := io.ReadFull(br, data[4:]); err != nil {
			return
		}
		step := "record:" + strconv.Itoa(n)
		if from.tag == "r" {
			step = "ack"
			if n > 0 {
				step = "rrecord:" + strconv.Itoa(n)
			}
		}
		if !emit(frame{step, data}) {
			return
		}
	}
}

// readUntil reads up to and including end, and at most max bytes. With an
// error it returns what it read.
func readUntil(br *bufio.Reader, end string, max int) ([]byte, error) {
	var out []byte
	for len(out) < max {
		b, err := br.ReadByte()
		if err != nil {
			return out, err
		}
		out = append(out, b)
		if bytes.HasSuffix(out, []byte(end)) {
			return out, nil
		}
	}
	return out, io.ErrShortBuffer
}
