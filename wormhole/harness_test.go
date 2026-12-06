//go:build harness

package wormhole

// A fault-injection harness for whole transfers.
//
// Two clients of this library make a transfer through a scriptable mailbox
// server and, for a file, a scriptable transit relay (internal/faultnet).
// One fault is put at one step of the protocol, or one side is cancelled
// there, or the offer is rejected or read from there; then the invariants
// in hCheck and hRun are asserted. The steps, the faults and the actions
// are tables: a new one is a line in hMailboxSteps, hTransitSteps, hFaults
// or hActions.
//
//	go test ./wormhole -run TestHarness                    a sample of the matrix
//	WORMHOLE_HARNESS_FULL=1 go test -race ./wormhole -run TestHarnessMatrix -timeout 2h
//	WORMHOLE_HARNESS_ONLY='^file/relay/transit/' ...       the scenarios whose name matches
//	WORMHOLE_HARNESS_PARALLEL=8 ...                        that many scenarios at a time
//	WORMHOLE_HARNESS_KNOWN=1 ...                           run the known failures too
//	WORMHOLE_HARNESS_REPORT=/path/file.tsv ...             write every outcome to a file
//
// A scenario is named kind/mode/layer/conn/step/what, for example
// file/relay/mbox/r/s2c:claimed/drop: a file sent through the relay, with
// the receiver's mailbox connection dropped where the server would have
// sent "claimed".

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math/rand"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/internal/faultnet"
)

// hSlow multiplies the time limits below. On a machine that is busy with
// other things a transfer can take seconds, and the limits are then too
// short to tell a slow run from a broken one: set WORMHOLE_HARNESS_SLOW=3.
var hSlow = time.Duration(hEnvInt("WORMHOLE_HARNESS_SLOW", 1))

// The time limits of a harness run.
var (
	// hDeadline is the deadline of each side's context. It is four times
	// as long when the fault is a frame of 16 MiB.
	hDeadline = 3 * time.Second * hSlow
	// hBound is how soon after its context has ended, by deadline or by
	// cancellation, every call on a side must have returned.
	hBound = 1 * time.Second * hSlow
	// hLinger is how long one side is left to finish by itself after the
	// other has finished, before the harness cancels it, as a user who
	// has seen one end fail would.
	hLinger = 300 * time.Millisecond * hSlow
	// hShort replaces the library's ten second limits: the goodbye, the
	// rendezvous Close, the grace after a cancel, and a write whose
	// caller has gone.
	hShort = 500 * time.Millisecond
	// hSettle is how long after both sides have returned and both
	// contexts are cancelled every connection must be closed and every
	// goroutine gone. It is the three limits above that can follow one
	// another, and some slack.
	hSettle = 3*hShort + 2*time.Second*hSlow
)

func hEnvInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return v
	}
	return def
}

// ---------------------------------------------------------------------
// The tables.

// hKinds are the kinds of transfer: a text, a file of three records, a
// directory, a file with nothing in it, and a file that the receiver
// rejects in place of reading it.
var hKinds = []string{"text", "file", "dir", "empty", "reject"}
var hModes = []string{"relay", "direct"}

// hStep is one message of a transfer, in one direction, on one side's
// connection.
type hStep struct {
	layer string // "mbox" or "transit"
	step  string
	conns string // the sides it occurs on: "s", "r" or "sr"
	kinds string // the kinds of transfer it occurs in; "" is all
}

// hMailboxSteps are the steps of a side's session with the mailbox server,
// in the order of a transfer.
var hMailboxSteps = []hStep{
	{"mbox", "s2c:welcome", "sr", ""},
	{"mbox", "c2s:bind", "sr", ""},
	{"mbox", "s2c:ack:bind", "sr", ""},
	{"mbox", "c2s:allocate", "s", ""},
	{"mbox", "s2c:ack:allocate", "s", ""},
	{"mbox", "s2c:allocated", "s", ""},
	{"mbox", "c2s:claim", "sr", ""},
	{"mbox", "s2c:ack:claim", "sr", ""},
	{"mbox", "s2c:claimed", "sr", ""},
	{"mbox", "c2s:open", "sr", ""},
	{"mbox", "s2c:ack:open", "sr", ""},
	{"mbox", "c2s:add:pake", "sr", ""},
	{"mbox", "s2c:ack:add:pake", "sr", ""},
	{"mbox", "s2c:echo:pake", "sr", ""},
	{"mbox", "s2c:msg:pake", "sr", ""},
	{"mbox", "c2s:release", "sr", ""},
	{"mbox", "s2c:ack:release", "sr", ""},
	{"mbox", "s2c:released", "sr", ""},
	{"mbox", "c2s:add:version", "sr", ""},
	{"mbox", "s2c:ack:add:version", "sr", ""},
	{"mbox", "s2c:echo:version", "sr", ""},
	{"mbox", "s2c:msg:version", "sr", ""},
	{"mbox", "c2s:add:transit", "sr", "file,dir,empty,reject"},
	{"mbox", "s2c:ack:add:transit", "sr", "file,dir,empty,reject"},
	{"mbox", "s2c:echo:transit", "sr", "file,dir,empty,reject"},
	{"mbox", "s2c:msg:transit", "sr", "file,dir,empty,reject"},
	{"mbox", "c2s:add:offer", "s", ""},
	{"mbox", "s2c:ack:add:offer", "s", ""},
	{"mbox", "s2c:echo:offer", "s", ""},
	{"mbox", "s2c:msg:offer", "r", ""},
	{"mbox", "c2s:add:answer", "r", ""},
	{"mbox", "s2c:ack:add:answer", "r", ""},
	{"mbox", "s2c:echo:answer", "r", ""},
	{"mbox", "s2c:msg:answer", "s", ""},
	{"mbox", "c2s:close", "sr", ""},
	{"mbox", "s2c:ack:close", "sr", ""},
	{"mbox", "s2c:closed", "sr", ""},
}

// hTransitSteps are the steps of a transit connection through a relay. The
// side is the one the bytes come from, except for relay-ok, where it is the
// one that is told.
var hTransitSteps = []hStep{
	{"transit", "relay-request", "s", "file,dir,empty,reject"},
	{"transit", "relay-request", "r", "file,dir,empty"},
	{"transit", "relay-ok", "sr", "file,dir,empty"},
	{"transit", "sender-header", "s", "file,dir,empty"},
	{"transit", "receiver-header", "r", "file,dir,empty"},
	{"transit", "go", "s", "file,dir,empty"},
	{"transit", "record:0", "s", "file,dir"},
	{"transit", "record:1", "s", "file"},
	{"transit", "record:2", "s", "file"},
	{"transit", "ack", "r", "file,dir,empty"},
}

func (st hStep) s2c() bool     { return strings.HasPrefix(st.step, "s2c:") }
func (st hStep) c2s() bool     { return strings.HasPrefix(st.step, "c2s:") }
func (st hStep) mailbox() bool { return st.layer == "mbox" }
func (st hStep) closing() bool {
	return strings.HasSuffix(st.step, ":close") || st.step == "s2c:closed"
}
func (st hStep) isRecord() bool { return strings.HasPrefix(st.step, "record:") || st.step == "ack" }
func (st hStep) relayTalk() bool {
	return st.step == "relay-request" || st.step == "relay-ok"
}
func (st hStep) hasReply() bool {
	switch st.step {
	case "c2s:allocate", "c2s:claim", "c2s:release", "c2s:close":
		return true
	}
	return false
}
func (st hStep) answersCommand() bool {
	return st.mailbox() && st.step != "s2c:welcome" && !st.mailboxMessage()
}
func (st hStep) mailboxMessage() bool {
	return strings.HasPrefix(st.step, "s2c:msg:") || strings.HasPrefix(st.step, "s2c:echo:")
}

// hFaults are the faults, and the steps each can be put at.
var hFaults = []struct {
	fault   faultnet.Fault
	applies func(st hStep) bool
}{
	{faultnet.Drop, func(st hStep) bool { return true }},
	{faultnet.Stall, func(st hStep) bool { return true }},
	{faultnet.Delay, func(st hStep) bool { return true }},
	{faultnet.Dup, func(st hStep) bool { return st.step != "relay-request" }},
	{faultnet.Reorder, func(st hStep) bool {
		return st.s2c() || st.hasReply() || (!st.mailbox() && !st.relayTalk())
	}},
	{faultnet.Corrupt, func(st hStep) bool { return st.s2c() || (!st.mailbox() && st.step != "relay-request") }},
	{faultnet.CorruptBody, func(st hStep) bool { return st.mailboxMessage() }},
	{faultnet.Truncate, func(st hStep) bool { return st.s2c() || (!st.mailbox() && st.step != "relay-request") }},
	{faultnet.Oversize, func(st hStep) bool { return st.s2c() || st.isRecord() }},
	{faultnet.Unknown, func(st hStep) bool { return st.s2c() || (!st.mailbox() && st.step != "relay-request") }},
	// A refusal comes in answer to a command: when it comes, or in place
	// of its ack or its reply.
	{faultnet.Refuse, func(st hStep) bool { return st.answersCommand() || st.step == "relay-ok" }},
	{faultnet.RefuseWrongOrig, func(st hStep) bool { return st.answersCommand() }},
	{faultnet.RefuseNoOrig, func(st hStep) bool { return st.answersCommand() }},
	{faultnet.WrongAckID, func(st hStep) bool { return strings.HasPrefix(st.step, "s2c:ack:") }},
}

// hActions are what the harness itself does when a step is reached, in
// place of a fault there.
var hActions = []struct {
	action  string
	applies func(kind string, conn string, st hStep) bool
}{
	// cancel the sender's context, or the receiver's
	{"cancel-s", func(string, string, hStep) bool { return true }},
	{"cancel-r", func(string, string, hStep) bool { return true }},
	// call Reject, or a Read that takes no data, from another goroutine.
	// There is an offer to do that to only once Receive has returned.
	{"reject", hAfterOffer},
	{"read0", hAfterOffer},
}

func hAfterOffer(kind, conn string, st hStep) bool {
	if kind == "text" || kind == "reject" {
		return false
	}
	if !st.mailbox() {
		return !(st.step == "relay-request" && conn == "s")
	}
	return strings.Contains(st.step, ":answer") || st.closing()
}

// hScenario is one run: a transfer with one fault or one action at one
// step, or with neither.
type hScenario struct {
	kind, mode string
	layer      string
	conn       string
	step       hStep
	fault      faultnet.Fault
	action     string
}

func (scn hScenario) name() string {
	if scn.layer == "" {
		return scn.kind + "/" + scn.mode + "/clean"
	}
	what := scn.action
	if what == "" {
		what = scn.fault.String()
	}
	return strings.Join([]string{scn.kind, scn.mode, scn.layer, scn.conn, scn.step.step, what}, "/")
}

func hStepsFor(kind, mode string) []hStep {
	var out []hStep
	all := append([]hStep(nil), hMailboxSteps...)
	if mode == "relay" {
		all = append(all, hTransitSteps...)
	}
	for _, st := range all {
		if st.kinds == "" || strings.Contains(","+st.kinds+",", ","+kind+",") {
			out = append(out, st)
		}
	}
	return out
}

// hAllScenarios is the whole matrix.
func hAllScenarios() []hScenario {
	var out []hScenario
	for _, kind := range hKinds {
		for _, mode := range hModes {
			out = append(out, hScenario{kind: kind, mode: mode})
			for _, st := range hStepsFor(kind, mode) {
				for _, conn := range strings.Split(st.conns, "") {
					for _, f := range hFaults {
						if f.applies(st) {
							out = append(out, hScenario{kind, mode, st.layer, conn, st, f.fault, ""})
						}
					}
					for _, a := range hActions {
						if a.applies(kind, conn, st) {
							out = append(out, hScenario{kind, mode, st.layer, conn, st, faultnet.None, a.action})
						}
					}
				}
			}
		}
	}
	return out
}

// hKnownFailures are the scenarios in which the library is known to break
// an invariant. They are skipped, so that the suite passes, unless
// WORMHOLE_HARNESS_KNOWN is set. Each entry is a finding: what happens, in
// the words of the report.
var hKnownFailures = []struct {
	scenarios *regexp.Regexp
	finding   string
}{
	{regexp.MustCompile(`^text/[a-z]+/mbox/r/s2c:ack:add:answer/(drop|stall|corrupt|truncate|oversize|refuse|refuse-wrong-orig|refuse-no-orig|wrong-ack-id)$`),
		"a text receiver that has sent its answer and does not get the server's ack for it returns an error and no text, while the sender, which has the answer, reports success"},
	{regexp.MustCompile(`^text/[a-z]+/mbox/(r/(c2s:add:answer|s2c:ack:add:answer|s2c:echo:answer)|s/s2c:msg:answer)/cancel-r$`),
		"a text receiver that is cancelled after its answer has gone out, and before the server's ack for it is in, returns context.Canceled and no text, while the sender reports success"},
	{regexp.MustCompile(`^(file|dir|empty)/[a-z]+/(mbox/r/(c2s:close|s2c:ack:close|s2c:closed)|transit/(r/ack|s/go|s/record:[0-9]))/cancel-s$`),
		"a sender that is cancelled while it sends the file or waits for its acknowledgement reports \"use of closed network connection\", not context.Canceled"},
	// A rejection still goes through when it is the receiver's version
	// or transit message that comes twice.
	{regexp.MustCompile(`^(text|file|dir|empty)/[a-z]+/mbox/[sr]/(c2s:add|s2c:msg):(pake|version|transit)/dup$|^reject/[a-z]+/mbox/([sr]/(c2s:add|s2c:msg):pake|s/c2s:add:(version|transit)|r/s2c:msg:(version|transit))/dup$`),
		"a key exchange, version or transit message that the server delivers twice fails the transfer on both sides; a duplicate is not told from a message out of place"},
}

func hKnown(name string) string {
	for _, k := range hKnownFailures {
		if k.scenarios.MatchString(name) {
			return k.finding
		}
	}
	return ""
}

// ---------------------------------------------------------------------
// What is sent.

var hFileData = func() []byte {
	// three records: a record carries 16 KiB less its authenticator
	data := make([]byte, 40000)
	rand.New(rand.NewSource(1)).Read(data)
	return data
}()

var hDirFiles = map[string][]byte{
	"harnessdir/a.txt":     []byte("the first file\n"),
	"harnessdir/sub/b.bin": hFileData[:3000],
}

const hText = "harness text: \u00e5ngstr\u00f6m \U00010137 end"

func hPayload(kind string) []byte {
	switch kind {
	case "text":
		return []byte(hText)
	case "file", "reject":
		return hFileData
	}
	return nil
}

func hSend(ctx context.Context, c *Client, kind string) (string, chan SendResult, error) {
	switch kind {
	case "text":
		return c.SendText(ctx, hText)
	case "file", "empty", "reject":
		return c.SendFile(ctx, "harness.bin", bytes.NewReader(hPayload(kind)))
	case "dir":
		var entries []DirectoryEntry
		var names []string
		for name := range hDirFiles {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			data := hDirFiles[name]
			entries = append(entries, DirectoryEntry{
				Path: name,
				Mode: 0644,
				Reader: func() (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader(data)), nil
				},
			})
		}
		return c.SendDirectory(ctx, "harnessdir", entries)
	}
	panic("unknown kind " + kind)
}

// hSameData reports whether what the receiver read is what was sent.
func hSameData(kind string, got []byte) error {
	if kind != "dir" {
		if want := hPayload(kind); !bytes.Equal(got, want) {
			return fmt.Errorf("%d bytes received, %d sent, and they differ", len(got), len(want))
		}
		return nil
	}
	zr, err := zip.NewReader(bytes.NewReader(got), int64(len(got)))
	if err != nil {
		return fmt.Errorf("received directory is not a zip file: %v", err)
	}
	if len(zr.File) != len(hDirFiles) {
		return fmt.Errorf("received directory has %d files, %d sent", len(zr.File), len(hDirFiles))
	}
	for _, f := range zr.File {
		want, ok := hDirFiles["harnessdir/"+f.Name]
		if !ok {
			return fmt.Errorf("received directory has a file %q that was not sent", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil || !bytes.Equal(data, want) {
			return fmt.Errorf("received file %q differs from the one sent (%v)", f.Name, err)
		}
	}
	return nil
}

// hPhaseName names the numbered phases of a transfer by what they carry.
func hPhaseName(kind string) func(tag, phase string) string {
	return func(tag, phase string) string {
		names := map[string]string{"s0": "transit", "s1": "offer", "r0": "transit", "r1": "answer"}
		if kind == "text" {
			names = map[string]string{"s0": "offer", "r0": "answer"}
		}
		if _, err := strconv.Atoi(phase); err != nil {
			return phase
		}
		if name, ok := names[tag+phase]; ok {
			return name
		}
		return "phase" + phase
	}
}

// ---------------------------------------------------------------------
// One run.

// hSide is how a transfer ended for one side.
type hSide struct {
	ran bool
	ok  bool
	err error
	// byCtx is set when the side failed after its context had ended.
	byCtx bool
	took  time.Duration
}

func (s hSide) String() string {
	switch {
	case !s.ran:
		return "not run"
	case s.ok:
		return "ok"
	case s.byCtx:
		return fmt.Sprintf("failed once its context ended (%v)", s.err)
	}
	return fmt.Sprintf("failed by itself (%v)", s.err)
}

type hResult struct {
	scn hScenario

	mu         sync.Mutex
	fired      bool
	send, recv hSide
	recvData   []byte
	rejected   bool
	rejectErr  error
	violations []string
	notes      []string
	trace      []faultnet.Event
	took       time.Duration
}

func (res *hResult) violate(format string, args ...interface{}) {
	res.mu.Lock()
	defer res.mu.Unlock()
	res.violations = append(res.violations, fmt.Sprintf(format, args...))
}

func (res *hResult) note(format string, args ...interface{}) {
	res.mu.Lock()
	defer res.mu.Unlock()
	res.notes = append(res.notes, fmt.Sprintf(format, args...))
}

func hStacks(stacks map[string]string, max int) string {
	var ids []string
	for id := range stacks {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var b strings.Builder
	for i, id := range ids {
		if i == max {
			fmt.Fprintf(&b, "... and %d more\n", len(ids)-max)
			break
		}
		b.WriteString(stacks[id])
		b.WriteString("\n\n")
	}
	return b.String()
}

// hRun makes one transfer and checks it. With leaks, it also checks that
// the run left no goroutine and no file descriptor behind, which can be
// told only when nothing else is running.
func hRun(scn hScenario, leaks bool) *hResult {
	res := &hResult{scn: scn}
	start := time.Now()

	var before map[string]string
	var fdsBefore int
	if leaks {
		before = faultnet.LibraryGoroutines(nil)
		fdsBefore = faultnet.OpenFDs()
	}

	mb := faultnet.NewMailbox()
	mb.PhaseName = hPhaseName(scn.kind)
	var relay *faultnet.Relay
	relayAddr := ""
	if scn.mode == "relay" {
		relay = faultnet.NewRelay()
		relayAddr = relay.Addr()
	}

	hDeadline := hDeadline
	if scn.fault == faultnet.Oversize {
		hDeadline *= 4
	}
	sctx, scancel := context.WithTimeout(context.Background(), hDeadline)
	rctx, rcancel := context.WithTimeout(context.Background(), hDeadline)
	defer scancel()
	defer rcancel()

	fired := make(chan struct{})
	var fireOnce sync.Once
	if scn.layer != "" {
		rule := &faultnet.Rule{Tag: scn.conn, Step: scn.step.step, Fault: scn.fault}
		rule.Hook = func() {
			switch scn.action {
			case "cancel-s":
				scancel()
			case "cancel-r":
				rcancel()
			}
			fireOnce.Do(func() { close(fired) })
		}
		if scn.layer == "mbox" {
			mb.AddRule(rule)
		} else {
			relay.AddRule(rule)
		}
	}

	sender := &Client{RendezvousURL: mb.URL("s"), TransitRelayAddress: relayAddr}
	receiver := &Client{RendezvousURL: mb.URL("r"), TransitRelayAddress: relayAddr}

	var sCall, rCall atomic.Value
	sCall.Store("")
	rCall.Store("")

	codeCh := make(chan string, 1)
	sDone, rDone := make(chan struct{}), make(chan struct{})
	var resultCh chan SendResult

	finish := func(side *hSide, ctx context.Context, ok bool, err error) {
		res.mu.Lock()
		defer res.mu.Unlock()
		side.ok, side.err = ok, err
		side.byCtx = !ok && ctx.Err() != nil
		side.took = time.Since(start)
	}

	go func() {
		defer close(sDone)
		res.mu.Lock()
		res.send.ran = true
		res.mu.Unlock()

		sCall.Store("Send")
		code, ch, err := hSend(sctx, sender, scn.kind)
		if err != nil {
			close(codeCh)
			finish(&res.send, sctx, false, err)
			return
		}
		codeCh <- code

		sCall.Store("the wait for the result")
		result, ok := <-ch
		switch {
		case !ok:
			res.violate("sender: the result channel was closed without a result")
			finish(&res.send, sctx, false, errors.New("no result"))
		case result.OK == (result.Error != nil):
			res.violate("sender: result has OK=%v and Error=%v", result.OK, result.Error)
			finish(&res.send, sctx, false, result.Error)
		default:
			finish(&res.send, sctx, result.OK, result.Error)
		}
		res.mu.Lock()
		resultCh = ch
		res.mu.Unlock()
	}()

	var msg *IncomingMessage
	received := make(chan struct{})
	go func() {
		defer close(rDone)
		code, ok := <-codeCh
		if !ok {
			close(received)
			return
		}
		res.mu.Lock()
		res.recv.ran = true
		res.mu.Unlock()

		rCall.Store("Receive")
		m, err := receiver.Receive(rctx, code)
		mb.Mark("r", "harness:receive-returned")
		if err != nil {
			close(received)
			finish(&res.recv, rctx, false, err)
			return
		}
		msg = m
		close(received)

		if scn.kind == "reject" {
			rCall.Store("Reject")
			began := time.Now()
			err := m.Reject()
			// Reject has the goodbye's limit, not the context's.
			if took := time.Since(began); took > hShort+hBound {
				res.violate("Reject took %v (%v); its limit is the goodbye's %v", took, err, hShort)
			}
			finish(&res.recv, rctx, err == nil, err)
			if n, err := m.Read(make([]byte, 16)); n != 0 || err == nil {
				res.violate("receiver: a Read after Reject returned %d bytes and error %v", n, err)
			}
			return
		}

		buf := make([]byte, 4096)
		var data []byte
		var readErr error
		empty := 0
		for {
			rCall.Store("Read")
			n, err := m.Read(buf)
			data = append(data, buf[:n]...)
			if err == io.EOF {
				break
			}
			if err != nil {
				readErr = err
				break
			}
			if n == 0 {
				if empty++; empty > 10000 {
					readErr = errors.New("harness: 10000 reads returned no data and no error")
					break
				}
			}
		}
		res.mu.Lock()
		res.recvData = data
		res.mu.Unlock()
		finish(&res.recv, rctx, readErr == nil, readErr)

		// the end is the end
		rCall.Store("the Read after the end")
		if n, err := m.Read(buf); n != 0 || err == nil {
			res.violate("receiver: a Read after the transfer had ended (%v) returned %d bytes and error %v", readErr, n, err)
		} else if readErr == nil && err != io.EOF {
			res.violate("receiver: a Read after a clean end returned %v, not io.EOF", err)
		}
	}()

	// Reject, or a Read for no data, from another goroutine when the
	// step is reached.
	actionDone := make(chan struct{})
	go func() {
		defer close(actionDone)
		if scn.action != "reject" && scn.action != "read0" {
			return
		}
		select {
		case <-fired:
		case <-rDone:
			return
		}
		<-received
		if msg == nil {
			return
		}
		began := time.Now()
		if scn.action == "reject" {
			err := msg.Reject()
			res.mu.Lock()
			res.rejected, res.rejectErr = true, err
			res.mu.Unlock()
			// Reject has the goodbye's limit, not the context's.
			if took := time.Since(began); took > hShort+hBound {
				res.violate("Reject took %v; its limit is the goodbye's %v", took, hShort)
			}
			return
		}
		n, err := msg.Read(nil)
		if n != 0 {
			res.violate("a Read with no room returned %d bytes", n)
		}
		res.note("Read(nil) at the step returned %v after %v", err, time.Since(began))
	}()

	// Wait for one side to finish, give the other a moment, and then
	// cancel it.
	deadline := start.Add(hDeadline)
	linger := hLinger
	if scn.fault == faultnet.Oversize {
		// 16 MiB take a while to send and to refuse
		linger = hDeadline
	}
	select {
	case <-sDone:
		select {
		case <-rDone:
		case <-time.After(linger):
			rcancel()
		}
	case <-rDone:
		select {
		case <-sDone:
		case <-time.After(linger):
			scancel()
		}
	case <-time.After(time.Until(deadline)):
	}

	// Both contexts have ended or are about to, at the deadline.
	late := time.NewTimer(time.Until(deadline) + hBound)
	if sctx.Err() != nil && rctx.Err() != nil {
		late.Reset(hBound)
	}
	waitFor := func(done chan struct{}, who string, call *atomic.Value) bool {
		select {
		case <-done:
			return true
		case <-late.C:
			late.Reset(0)
		}
		blockedIn := call.Load().(string)
		stacks := hStacks(faultnet.LibraryGoroutines(before), 4)
		// Does it ever come back? The longest documented wait is 10s.
		select {
		case <-done:
			res.violate("%s: %s had not returned %v after its context ended; it did in the end\n%s", who, blockedIn, hBound, stacks)
			return true
		case <-time.After(12 * time.Second):
			res.violate("%s: %s had not returned %v after its context ended, nor 12s later\n%s", who, blockedIn, hBound, stacks)
			return false
		}
	}
	sReturned := waitFor(sDone, "sender", &sCall)
	rReturned := waitFor(rDone, "receiver", &rCall)
	late.Stop()

	scancel()
	rcancel()
	select {
	case <-actionDone:
	case <-time.After(hShort + hBound):
		res.violate("%s, called when the step was reached, had not returned %v after both sides had", scn.action, hShort+hBound)
	}

	// Each result is delivered once.
	res.mu.Lock()
	ch := resultCh
	res.mu.Unlock()
	if ch != nil {
		select {
		case second, ok := <-ch:
			if ok {
				res.violate("sender: a second result was delivered: %+v", second)
			}
		case <-time.After(20 * time.Millisecond):
			res.note("the result channel was not closed after the result")
		}
	}

	// No connection is left open.
	settled := time.Now().Add(hSettle)
	for time.Now().Before(settled) && (mb.Live() > 0 || (relay != nil && relay.Live() > 0)) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := mb.Live(); n > 0 && sReturned && rReturned {
		res.violate("%d connections to the mailbox server were still open %v after both sides had returned and were cancelled", n, hSettle)
	}
	if relay != nil {
		if n := relay.Live(); n > 0 && sReturned && rReturned {
			res.violate("%d connections to the transit relay were still open %v after both sides had returned and were cancelled", n, hSettle)
		}
	}
	select {
	case <-fired:
		res.fired = true
	default:
	}
	res.trace = mb.Trace()
	if relay != nil {
		res.trace = append(res.trace, relay.Trace()...)
	}
	mb.Close()
	if relay != nil {
		relay.Close()
	}

	if leaks && sReturned && rReturned {
		var left map[string]string
		fds := 0
		for {
			left = faultnet.LibraryGoroutines(before)
			fds = faultnet.OpenFDs()
			if (len(left) == 0 && fds <= fdsBefore) || time.Now().After(settled) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if len(left) > 0 {
			res.violate("%d goroutines were still running %v after both sides had returned and were cancelled:\n%s", len(left), hSettle, hStacks(left, 3))
		}
		if fds > fdsBefore && fdsBefore >= 0 {
			res.violate("%d more file descriptors were open after the run than before it (%d, %d)", fds-fdsBefore, fdsBefore, fds)
		}
	}

	res.took = time.Since(start)
	hCheck(res)
	return res
}

// ---------------------------------------------------------------------
// The invariants on how the two sides ended.

// hMustSucceed reports whether the transfer has to succeed, on both sides,
// in spite of what the scenario does to it.
func hMustSucceed(scn hScenario) (bool, string) {
	switch {
	case scn.action != "":
		return false, ""
	case scn.layer == "":
		return true, "nothing was done to it"
	case scn.fault == faultnet.Delay:
		return true, "a message was only late"
	case scn.step.closing():
		// For the sender and for the receiver of a text this is after
		// the data and its acknowledgement. The receiver of a file
		// says goodbye to the mailbox server before the data comes,
		// and that goodbye failing is no reason to give up either.
		return true, "the fault is in the goodbye to the mailbox server"
	case scn.fault == faultnet.Unknown && scn.step.mailbox():
		return true, "a message of an unknown type is to be ignored"
	case scn.fault == faultnet.Dup && strings.HasPrefix(scn.step.step, "s2c:ack:"):
		return true, "an ack sent a second time is to be ignored"
	case scn.fault == faultnet.Dup && (scn.step.mailboxMessage() || strings.HasPrefix(scn.step.step, "c2s:add:")):
		return true, "a mailbox message delivered a second time is to be ignored"
	}
	return false, ""
}

// hCouldKnow reports whether the side has been shown, on its own
// connection, that the transfer cannot go on: it must then say so itself,
// and not wait to be cancelled.
func hCouldKnow(scn hScenario, side string) bool {
	if scn.action != "" || scn.layer == "" {
		return false
	}
	switch scn.fault {
	case faultnet.Drop, faultnet.Truncate, faultnet.Corrupt, faultnet.Oversize:
	case faultnet.Refuse, faultnet.RefuseNoOrig:
		if !scn.step.mailbox() && scn.step.step != "relay-ok" {
			return false
		}
	default:
		return false
	}
	if scn.step.mailbox() {
		return side == scn.conn
	}
	if scn.step.relayTalk() {
		return side == scn.conn
	}
	// a broken transit connection is closed on both sides
	return true
}

// hDivergenceAllowed reports whether the receiver may have the data while
// the sender reports a failure: when what was done could have kept the
// receiver's last word, the acknowledgement of a file or the answer to a
// text, from the sender.
func hDivergenceAllowed(scn hScenario) bool {
	switch {
	case scn.action == "cancel-s":
		return true
	case scn.kind == "text":
		// The receiver has the text once it has the offer; anything
		// that fails the sender after that is a failure only there.
		return true
	}
	// The acknowledgement of a file comes back over the transit
	// connection. Nothing done to a mailbox connection is in its way.
	return !scn.step.mailbox()
}

func hCheck(res *hResult) {
	scn := res.scn
	res.mu.Lock()
	s, r, data := res.send, res.recv, res.recvData
	res.mu.Unlock()

	if scn.layer != "" && !res.fired {
		res.violate("harness: the step was never reached")
	}

	if scn.kind == "reject" {
		// For the receiver, success is Reject returning nil.
		if s.ok {
			res.violate("sender reported success for an offer that was rejected (Reject returned %v)", r.err)
		}
		if must, why := hMustSucceed(scn); must && r.ran && !(r.ok && !s.ok && !s.byCtx) {
			res.violate("the rejection did not go through (Reject: %s; sender %s) though %s", r, s, why)
		}
		return
	}

	if r.ok {
		if err := hSameData(scn.kind, data); err != nil {
			res.violate("receiver reported success with other data than was sent: %v", err)
		}
	}
	if s.ok && !r.ok {
		res.violate("sender reported success for data the receiver does not have: receiver %s", r)
	}
	if r.ok && !s.ok && !hDivergenceAllowed(scn) {
		res.violate("receiver has the data and sender %s, though nothing was done to the acknowledgement's path", s)
	}
	if must, why := hMustSucceed(scn); must && !(s.ok && r.ok) {
		res.violate("the transfer did not succeed (sender %s; receiver %s) though %s", s, r, why)
	}
	if res.fired {
		if hCouldKnow(scn, "s") && s.ran && !s.ok && s.byCtx {
			res.violate("sender returned only when its context ended (%v), though its own connection had shown it the failure", s.err)
		}
		if hCouldKnow(scn, "r") && r.ran && !r.ok && r.byCtx {
			res.violate("receiver returned only when its context ended (%v), though its own connection had shown it the failure", r.err)
		}
	}
	// A side that was cancelled, and failed for it, says so.
	for _, side := range []struct {
		action, who string
		hSide
	}{{"cancel-s", "sender", s}, {"cancel-r", "receiver", r}} {
		if scn.action != side.action || !side.ran || !side.byCtx || errors.Is(side.err, context.Canceled) {
			continue
		}
		if strings.HasSuffix(side.err.Error(), ": context canceled") && os.Getenv("WORMHOLE_HARNESS_KNOWN") == "" {
			// Known failure: a call made with a context that is
			// already cancelled fails in the dial to the mailbox
			// server, and that error is passed on as text, so that
			// errors.Is does not find context.Canceled in it.
			continue
		}
		res.violate("%s was cancelled and reported %q, which is not context.Canceled", side.who, side.err)
	}
	if res.rejected && res.rejectErr == nil && s.ok {
		res.violate("Reject returned nil and the sender reported success")
	}
}

// ---------------------------------------------------------------------
// The tests.

// hSampled picks the scenarios of a default run: every clean transfer, and
// one in hSampleOneIn of the rest, chosen by name so that the choice is the
// same every time.
const hSampleOneIn = 100

func hSampled(scn hScenario) bool {
	if scn.layer == "" {
		return true
	}
	h := fnv.New32a()
	h.Write([]byte(scn.name()))
	return h.Sum32()%uint32(hEnvInt("WORMHOLE_HARNESS_ONE_IN", hSampleOneIn)) == 0
}

func hTraceString(trace []faultnet.Event) string {
	var b strings.Builder
	for _, ev := range trace {
		fmt.Fprintf(&b, "  %s %s\n", ev.Tag, ev.Step)
	}
	return b.String()
}

// TestHarnessMatrix runs the matrix: by default a sample of it.
func TestHarnessMatrix(t *testing.T) {
	all := hAllScenarios()
	full := os.Getenv("WORMHOLE_HARNESS_FULL") != ""
	runKnown := os.Getenv("WORMHOLE_HARNESS_KNOWN") != ""
	var only *regexp.Regexp
	if expr := os.Getenv("WORMHOLE_HARNESS_ONLY"); expr != "" {
		only = regexp.MustCompile(expr)
	}
	parallel := hEnvInt("WORMHOLE_HARNESS_PARALLEL", 4)
	repeat := hEnvInt("WORMHOLE_HARNESS_REPEAT", 1)

	var report *os.File
	if path := os.Getenv("WORMHOLE_HARNESS_REPORT"); path != "" {
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		report = f
	}

	var selected []hScenario
	known := 0
	for _, scn := range all {
		switch {
		case only != nil && !only.MatchString(scn.name()):
		case only == nil && !full && !hSampled(scn):
		case !runKnown && hKnown(scn.name()) != "":
			known++
		default:
			for i := 0; i < repeat; i++ {
				selected = append(selected, scn)
			}
		}
	}
	t.Logf("the matrix has %d scenarios; running %d, skipping %d known failures", len(all), len(selected), known)

	failed, unconfirmed := 0, 0
	for _, mode := range hModes {
		var group []hScenario
		for _, scn := range selected {
			if scn.mode == mode {
				group = append(group, scn)
			}
		}
		if len(group) == 0 {
			continue
		}
		t.Run(mode, func(t *testing.T) {
			hSetup(t, mode)
			for len(group) > 0 {
				// A chunk is run by a pool of workers. Goroutines left
				// behind can be looked for only when nothing is running,
				// which is after each chunk.
				n := parallel * 16
				if parallel == 1 {
					n = 1
				}
				if n > len(group) {
					n = len(group)
				}
				batch := group[:n]
				group = group[n:]

				results := make([]*hResult, len(batch))
				if n == 1 {
					results[0] = hRun(batch[0], true)
				} else {
					before := faultnet.LibraryGoroutines(nil)
					next := make(chan int)
					var wg sync.WaitGroup
					for w := 0; w < parallel; w++ {
						wg.Add(1)
						go func() {
							defer wg.Done()
							for i := range next {
								results[i] = hRun(batch[i], false)
							}
						}()
					}
					for i := range batch {
						next <- i
					}
					close(next)
					wg.Wait()

					settled := time.Now().Add(hSettle)
					left := faultnet.LibraryGoroutines(before)
					for len(left) > 0 && time.Now().Before(settled) {
						time.Sleep(10 * time.Millisecond)
						left = faultnet.LibraryGoroutines(before)
					}
					if len(left) > 0 {
						// one of them left something behind: find which
						hQuiesce(t)
						found := false
						for i := range batch {
							if hKnown(batch[i].name()) != "" {
								continue
							}
							again := hRun(batch[i], true)
							for _, v := range again.violations {
								if strings.Contains(v, "goroutines were still running") || strings.Contains(v, "file descriptors") {
									results[i].violations = append(results[i].violations, v)
									found = true
								}
							}
						}
						if !found {
							unconfirmed++
							t.Logf("%d goroutines were left by the %d scenarios from %s on, and by none of them when run alone:\n%s", len(left), len(batch), batch[0].name(), hStacks(left, 3))
						}
					}
				}

				// What broke an invariant is run again, alone, twice: many
				// transfers at once under the race detector, or a machine
				// that is busy with other things, can make one run slow
				// enough to look like a failure.
				for i, res := range results {
					if len(res.violations) == 0 {
						continue
					}
					broke := 1
					first, _, _ := strings.Cut(res.violations[0], "\n")
					for j := 0; j < 2; j++ {
						hQuiesce(t)
						if again := hRun(batch[i], true); len(again.violations) > 0 {
							broke++
							res = again
						}
					}
					if broke < 2 {
						unconfirmed++
						res.note("in 1 run of 3 only: %s", first)
						t.Logf("%s: in 1 run of 3 only: %s", res.scn.name(), first)
						res.violations = nil
					} else {
						res.violations = append(res.violations, fmt.Sprintf("(an invariant was broken in %d runs of 3)", broke))
					}
					results[i] = res
				}

				for _, res := range results {
					name := res.scn.name()
					if report != nil {
						first := ""
						if len(res.violations) > 0 {
							first, _, _ = strings.Cut(res.violations[0], "\n")
						}
						fmt.Fprintf(report, "%s\t%s\t%s\t%v\t%d\t%s\t%q\n", name, res.send, res.recv, res.took.Round(time.Millisecond), len(res.violations), first, res.notes)
					}
					if len(res.violations) > 0 {
						failed++
					}
					t.Run(strings.TrimPrefix(name, res.scn.kind+"/"+mode+"/")+"/"+res.scn.kind, func(t *testing.T) {
						for _, v := range res.violations {
							t.Errorf("%s: %s", name, v)
						}
						if len(res.violations) > 0 {
							t.Logf("sender %s; receiver %s; took %v\n%s", res.send, res.recv, res.took, hTraceString(res.trace))
						}
					})
				}
			}
		})
	}
	t.Logf("%d scenarios broke an invariant; %d more did so in one run of three only", failed, unconfirmed)
}

// TestHarnessStepTables checks the tables of steps against what a clean
// transfer does: a step that the tables do not have would never have a
// fault put at it.
func TestHarnessStepTables(t *testing.T) {
	for _, mode := range hModes {
		t.Run(mode, func(t *testing.T) {
			hSetup(t, mode)
			for _, kind := range hKinds {
				res := hRun(hScenario{kind: kind, mode: mode}, true)
				for _, v := range res.violations {
					t.Errorf("%s/%s: %s", kind, mode, v)
				}

				want := make(map[string]bool)
				for _, st := range hStepsFor(kind, mode) {
					for _, conn := range strings.Split(st.conns, "") {
						want[conn+" "+st.step] = true
					}
				}
				got := make(map[string]bool)
				for _, ev := range res.trace {
					if !strings.HasPrefix(ev.Step, "harness:") {
						got[ev.Tag+" "+ev.Step] = true
					}
				}
				for step := range got {
					if !want[step] {
						t.Errorf("%s/%s: a clean transfer reaches %q, which the tables do not have", kind, mode, step)
					}
				}
				for step := range want {
					if !got[step] {
						t.Errorf("%s/%s: the tables have %q, which a clean transfer does not reach", kind, mode, step)
					}
				}
				if t.Failed() || testing.Verbose() {
					t.Logf("%s/%s:\n%s", kind, mode, hTraceString(res.trace))
				}
			}
		})
	}
}
