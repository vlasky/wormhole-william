// Package faultnet has a scriptable rendezvous (mailbox) server and a
// scriptable transit relay for tests. Each can, at a chosen step of the
// protocol and for a chosen client, misbehave in one of the ways listed as
// Fault values. Neither is a correct or complete server: they exist to put
// one fault in one place in an otherwise normal transfer.
//
// All listeners bind 127.0.0.1.
package faultnet

import (
	"sync"
	"time"
)

// Fault is one way for a server, relay or network to misbehave at a step.
type Fault int

const (
	// None behaves normally.
	None Fault = iota
	// Drop closes the connection instead of handling or sending the
	// step's message.
	Drop
	// Stall goes silent: the step's message, and everything after it, is
	// neither handled nor sent. The connection stays open.
	Stall
	// Delay handles or sends the message late.
	Delay
	// Dup handles or sends the message twice.
	Dup
	// Reorder sends the message after the one that should follow it. For
	// a command with a reply, the reply is sent before the ack.
	Reorder
	// Corrupt sends bytes that cannot be parsed: broken JSON for the
	// mailbox, a flipped bit for transit.
	Corrupt
	// CorruptBody sends a well-formed mailbox message whose body has
	// been altered.
	CorruptBody
	// Truncate sends the first half of the frame and closes the
	// connection.
	Truncate
	// Oversize sends a frame that is longer than the client accepts.
	Oversize
	// Unknown sends a message of a kind the client does not know, and
	// then the step's own message.
	Unknown
	// Refuse answers with the server's refusal: for the mailbox an
	// "error" that quotes the command, for the relay "bad handshake".
	Refuse
	// RefuseWrongOrig is Refuse quoting a command with another id.
	RefuseWrongOrig
	// RefuseNoOrig is Refuse quoting nothing.
	RefuseNoOrig
	// WrongAckID sends an ack with an id the client did not use.
	WrongAckID
)

var faultNames = map[Fault]string{
	None: "none", Drop: "drop", Stall: "stall", Delay: "delay", Dup: "dup",
	Reorder: "reorder", Corrupt: "corrupt", CorruptBody: "corrupt-body",
	Truncate: "truncate", Oversize: "oversize", Unknown: "unknown",
	Refuse: "refuse", RefuseWrongOrig: "refuse-wrong-orig",
	RefuseNoOrig: "refuse-no-orig", WrongAckID: "wrong-ack-id",
}

func (f Fault) String() string { return faultNames[f] }

// A Rule puts a fault, a hook, or both at one step for one client.
type Rule struct {
	// Tag names the client: for the mailbox the path of the URL it
	// connected to, for the relay "s" for the first connection with a
	// token (the sender) and "r" for the second. For a frame that the
	// relay passes on, it is the side the frame comes from.
	Tag string
	// Step is the step's name, as it appears in the trace.
	Step string
	// Nth is which occurrence of the step to act on; 0 means the first.
	Nth   int
	Fault Fault
	// Hook, if set, is called when the step is reached, before the fault
	// is applied. It must not block.
	Hook func()
	// Raw, if set, is called before the step's message is sent, with a
	// function that writes one frame to the client as it is.
	Raw func(write func([]byte) error)

	seen  int
	fired bool
}

// An Event is one step that was reached.
type Event struct {
	Tag  string
	Step string
	At   time.Time
}

type recorder struct {
	recMu sync.Mutex
	rules []*Rule
	trace []Event
}

// AddRule adds a rule. Each rule acts once.
func (r *recorder) AddRule(rule *Rule) {
	r.recMu.Lock()
	defer r.recMu.Unlock()
	r.rules = append(r.rules, rule)
}

// Trace returns the steps reached so far, in order.
func (r *recorder) Trace() []Event {
	r.recMu.Lock()
	defer r.recMu.Unlock()
	return append([]Event(nil), r.trace...)
}

// Mark adds an event of the caller's own to the trace.
func (r *recorder) Mark(tag, label string) {
	r.recMu.Lock()
	defer r.recMu.Unlock()
	r.trace = append(r.trace, Event{Tag: tag, Step: label, At: time.Now()})
}

// hit records the step and returns the rule to apply to it, if any.
func (r *recorder) hit(tag, step string) *Rule {
	r.recMu.Lock()
	defer r.recMu.Unlock()
	r.trace = append(r.trace, Event{Tag: tag, Step: step, At: time.Now()})
	for _, rule := range r.rules {
		if rule.fired || rule.Tag != tag || rule.Step != step {
			continue
		}
		rule.seen++
		nth := rule.Nth
		if nth == 0 {
			nth = 1
		}
		if rule.seen == nth {
			rule.fired = true
			return rule
		}
	}
	return nil
}

// Reset forgets the rules and the trace.
func (r *recorder) Reset() {
	r.recMu.Lock()
	defer r.recMu.Unlock()
	r.rules, r.trace = nil, nil
}
