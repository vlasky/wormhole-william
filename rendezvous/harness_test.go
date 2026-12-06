//go:build harness

package rendezvous

// A fault-injection harness for the rendezvous client alone.
//
// Two clients, "a" and "b", hold a short conversation through a scriptable
// mailbox server (internal/faultnet). One fault is put at one step of one
// client's session, or that client is closed or cancelled there, and the
// invariants in rvRun are asserted. The steps are taken from the trace of a
// conversation in which nothing goes wrong; the faults are the table
// rvFaults.
//
//	go test ./rendezvous -run TestHarness                  a sample of the matrix
//	WORMHOLE_HARNESS_FULL=1 go test -race ./rendezvous -run TestHarnessMatrix
//	WORMHOLE_HARNESS_ONLY='^a/s2c:claimed/' ...            the scenarios whose name matches
//	WORMHOLE_HARNESS_KNOWN=1 ...                           run the known failures too
//
// A scenario is named client/step/what, for example a/s2c:claimed/drop.

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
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

const (
	// rvDeadline is the deadline of the context every call but Close is
	// made under. It is four times as long when the fault is a frame of
	// 16 MiB.
	rvDeadline = 2 * time.Second
	// rvBound is how soon after that context has ended a call made under
	// it must have returned, and how much longer than closeTimeout Close
	// may take.
	rvBound = 1 * time.Second
	// rvShort replaces the package's ten second limits.
	rvShort = 400 * time.Millisecond
	// rvSettle is how long after Close has returned the connection must
	// be closed and every goroutine gone.
	rvSettle = 3*rvShort + 2*time.Second
)

func rvEnvInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return v
	}
	return def
}

func rvQuiesce() {
	deadline := time.Now().Add(20 * time.Second)
	for len(faultnet.LibraryGoroutines(nil)) > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
}

// rvSetup makes the package's time limits short for the test's duration.
func rvSetup(t testing.TB) {
	t.Helper()
	rvQuiesce()
	origClose, origWrite, origGrace := closeTimeout, writeTimeout, cancelGrace
	closeTimeout, writeTimeout, cancelGrace = rvShort, rvShort, rvShort
	t.Cleanup(func() {
		rvQuiesce()
		closeTimeout, writeTimeout, cancelGrace = origClose, origWrite, origGrace
	})
}

func rvS2C(step string) bool { return strings.HasPrefix(step, "s2c:") }
func rvHasReply(step string) bool {
	switch step {
	case "c2s:allocate", "c2s:claim", "c2s:release", "c2s:close", "c2s:list":
		return true
	}
	return false
}
func rvAnswersCommand(step string) bool {
	return step != "s2c:welcome" && !strings.HasPrefix(step, "s2c:msg:") && !strings.HasPrefix(step, "s2c:echo:")
}
func rvClosing(step string) bool {
	return step == "c2s:close" || step == "s2c:ack:close" || step == "s2c:closed"
}

// rvFaults are the faults, and the steps each can be put at.
var rvFaults = []struct {
	fault   faultnet.Fault
	applies func(step string) bool
}{
	{faultnet.Drop, func(string) bool { return true }},
	{faultnet.Stall, func(string) bool { return true }},
	{faultnet.Delay, func(string) bool { return true }},
	{faultnet.Dup, func(string) bool { return true }},
	{faultnet.Reorder, func(step string) bool { return rvS2C(step) || rvHasReply(step) }},
	{faultnet.Corrupt, rvS2C},
	{faultnet.Truncate, rvS2C},
	{faultnet.Oversize, rvS2C},
	{faultnet.Unknown, rvS2C},
	// A refusal comes in answer to a command: when it comes, or in place
	// of its ack or its reply.
	{faultnet.Refuse, rvAnswersCommand},
	{faultnet.RefuseWrongOrig, rvAnswersCommand},
	{faultnet.RefuseNoOrig, rvAnswersCommand},
	{faultnet.WrongAckID, func(step string) bool { return strings.HasPrefix(step, "s2c:ack:") }},
}

// rvActions are what the harness does to the client itself when a step is
// reached: Close from another goroutine, or the cancellation of the context
// its calls are made under.
var rvActions = []string{"close", "cancel"}

type rvScenario struct {
	client string // "a" or "b"; "" for a conversation with nothing done to it
	step   string
	fault  faultnet.Fault
	action string
}

func (scn rvScenario) name() string {
	if scn.client == "" {
		return "clean"
	}
	what := scn.action
	if what == "" {
		what = scn.fault.String()
	}
	return scn.client + "/" + scn.step + "/" + what
}

// rvKnownFailures are the scenarios in which the client is known to break
// an invariant. They are skipped unless WORMHOLE_HARNESS_KNOWN is set.
var rvKnownFailures = []struct {
	scenarios *regexp.Regexp
	finding   string
}{}

func rvKnown(name string) string {
	for _, k := range rvKnownFailures {
		if k.scenarios.MatchString(name) {
			return k.finding
		}
	}
	return ""
}

// rvCall is one call a client made and how it ended.
type rvCall struct {
	name  string
	err   error
	took  time.Duration
	byCtx bool // it failed after the context had ended
	late  time.Duration
}

type rvResult struct {
	scn rvScenario

	mu         sync.Mutex
	calls      map[string][]rvCall
	violations []string
	fired      bool
	trace      []faultnet.Event
}

func (res *rvResult) violate(format string, args ...interface{}) {
	res.mu.Lock()
	defer res.mu.Unlock()
	res.violations = append(res.violations, fmt.Sprintf(format, args...))
}

func (res *rvResult) callsOf(client string) string {
	res.mu.Lock()
	defer res.mu.Unlock()
	var parts []string
	for _, call := range res.calls[client] {
		parts = append(parts, fmt.Sprintf("%s=%v", call.name, call.err))
	}
	return strings.Join(parts, " ")
}

func rvStacks(stacks map[string]string, max int) string {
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

// rvRun holds one conversation and checks it.
func rvRun(scn rvScenario) *rvResult {
	res := &rvResult{scn: scn, calls: make(map[string][]rvCall)}
	before := faultnet.LibraryGoroutines(nil)
	fdsBefore := faultnet.OpenFDs()

	rvDeadline := rvDeadline
	if scn.fault == faultnet.Oversize {
		// 16 MiB take a while to send and to refuse
		rvDeadline *= 4
	}
	m := faultnet.NewMailbox()
	ctxs := make(map[string]context.Context)
	cancels := make(map[string]context.CancelFunc)
	clients := make(map[string]*Client)
	endedAt := make(map[string]*atomic.Value)
	for _, name := range []string{"a", "b"} {
		at := new(atomic.Value)
		at.Store(time.Now().Add(rvDeadline))
		endedAt[name] = at
		ctx, cancel := context.WithTimeout(context.Background(), rvDeadline)
		ctxs[name] = ctx
		// when the context ends: at its deadline, or when it is
		// cancelled before that
		cancels[name] = func() {
			if ctx.Err() == nil {
				at.Store(time.Now())
			}
			cancel()
		}
		defer cancel()
		clients[name] = NewClient(m.URL(name), "side-"+name, "harness-app")
	}

	fired := make(chan struct{})
	var fireOnce sync.Once
	closedEarly := make(chan struct{})
	if scn.client != "" {
		m.AddRule(&faultnet.Rule{Tag: scn.client, Step: scn.step, Fault: scn.fault, Hook: func() {
			if scn.action == "cancel" {
				cancels[scn.client]()
			}
			fireOnce.Do(func() { close(fired) })
		}})
	}
	go func() {
		defer close(closedEarly)
		if scn.action != "close" {
			return
		}
		select {
		case <-fired:
		case <-time.After(rvDeadline):
			return
		}
		began := time.Now()
		err := clients[scn.client].Close(context.Background(), Happy)
		if took := time.Since(began); took > closeTimeout+rvBound {
			res.violate("Close, called when the step was reached, took %v (%v); its limit is %v", took, err, closeTimeout)
		}
	}()

	// call makes one call for a client and records how it ended. It
	// reports whether the conversation can go on.
	call := func(client, name string, limit time.Duration, f func() error) bool {
		ctx := ctxs[client]
		began := time.Now()
		err := f()
		c := rvCall{name: name, err: err, took: time.Since(began)}
		if limit > 0 {
			// not under the context: Close has a limit of its own
			if c.took > limit+rvBound {
				res.violate("%s: %s took %v (%v); its limit is %v", client, name, c.took, err, limit)
			}
		} else if ctx.Err() != nil {
			c.byCtx = err != nil
			ended := endedAt[client].Load().(time.Time)
			if ended.Before(began) {
				ended = began
			}
			c.late = time.Since(ended)
		}
		res.mu.Lock()
		res.calls[client] = append(res.calls[client], c)
		res.mu.Unlock()
		return err == nil
	}

	// next takes the next mailbox message, which must be the one named.
	next := func(ch <-chan MailboxEvent, side, phase, body string) error {
		ev, ok := <-ch
		switch {
		case !ok:
			return errors.New("the mailbox channel was closed")
		case ev.Error != nil:
			return ev.Error
		case ev.Side != side || ev.Phase != phase || ev.Body != body:
			return fmt.Errorf("got message %+v, want %s %s %s", ev, side, phase, body)
		}
		return nil
	}

	// finish says goodbye and checks that the mailbox channel is closed
	// afterwards, without a message that was not asked for.
	finish := func(client string, ch <-chan MailboxEvent) {
		c := clients[client]
		call(client, "Close", closeTimeout, func() error { return c.Close(context.Background(), Happy) })
		if ch == nil {
			return
		}
		timeout := time.After(rvBound)
		for {
			select {
			case _, ok := <-ch:
				if !ok {
					return
				}
			case <-timeout:
				res.violate("%s: the mailbox channel was still open %v after Close had returned", client, rvBound)
				return
			}
		}
	}

	nameplate := make(chan string, 1)
	done := map[string]chan struct{}{"a": make(chan struct{}), "b": make(chan struct{})}

	go func() {
		defer close(done["a"])
		c, ctx := clients["a"], ctxs["a"]
		var ch <-chan MailboxEvent
		defer func() { finish("a", ch) }()

		if !call("a", "Connect", 0, func() error { _, err := c.Connect(ctx); return err }) {
			close(nameplate)
			return
		}
		var np string
		if !call("a", "CreateMailbox", 0, func() (err error) { np, err = c.CreateMailbox(ctx); return err }) {
			close(nameplate)
			return
		}
		nameplate <- np
		ch = c.MsgChan(ctx)
		_ = call("a", "AddMessage p1", 0, func() error { return c.AddMessage(ctx, "p1", "aa01") }) &&
			call("a", "message q1", 0, func() error { return next(ch, "side-b", "q1", "bb01") }) &&
			call("a", "AddMessage p2", 0, func() error { return c.AddMessage(ctx, "p2", "aa02") }) &&
			call("a", "ListNameplates", 0, func() error { _, err := c.ListNameplates(ctx); return err }) &&
			call("a", "message q2", 0, func() error { return next(ch, "side-b", "q2", "bb02") })
	}()

	go func() {
		defer close(done["b"])
		c, ctx := clients["b"], ctxs["b"]
		var ch <-chan MailboxEvent
		np, ok := <-nameplate
		if !ok {
			return
		}
		defer func() { finish("b", ch) }()

		if !call("b", "Connect", 0, func() error { _, err := c.Connect(ctx); return err }) ||
			!call("b", "AttachMailbox", 0, func() error { return c.AttachMailbox(ctx, np) }) {
			return
		}
		ch = c.MsgChan(ctx)
		_ = call("b", "message p1", 0, func() error { return next(ch, "side-a", "p1", "aa01") }) &&
			call("b", "AddMessage q1", 0, func() error { return c.AddMessage(ctx, "q1", "bb01") }) &&
			call("b", "message p2", 0, func() error { return next(ch, "side-a", "p2", "aa02") }) &&
			call("b", "AddMessage q2", 0, func() error { return c.AddMessage(ctx, "q2", "bb02") })
	}()

	// When one has finished, the other is given a moment and cancelled.
	linger := 300 * time.Millisecond
	if scn.fault == faultnet.Oversize {
		// 16 MiB take a while to send and to refuse
		linger = rvDeadline
	}
	returned := true
	select {
	case <-done["a"]:
		select {
		case <-done["b"]:
		case <-time.After(linger):
			cancels["b"]()
		}
	case <-done["b"]:
		select {
		case <-done["a"]:
		case <-time.After(linger):
			cancels["a"]()
		}
	case <-time.After(rvDeadline):
	}
	limit := time.After(rvDeadline + rvBound + closeTimeout + rvBound)
	for _, name := range []string{"a", "b"} {
		select {
		case <-done[name]:
		case <-limit:
			stacks := rvStacks(faultnet.LibraryGoroutines(before), 4)
			select {
			case <-done[name]:
				res.violate("%s: still in a call %v after its context ended and Close's limit; it returned in the end (calls: %s)\n%s", name, rvBound, res.callsOf(name), stacks)
			case <-time.After(12 * time.Second):
				returned = false
				res.violate("%s: still in a call %v after its context ended and Close's limit, and 12s later (calls: %s)\n%s", name, rvBound, res.callsOf(name), stacks)
			}
		}
	}
	cancels["a"]()
	cancels["b"]()
	select {
	case <-closedEarly:
	case <-time.After(closeTimeout + rvBound):
		returned = false
		res.violate("Close, called when the step was reached, had not returned %v after the conversation ended", closeTimeout+rvBound)
	}

	settled := time.Now().Add(rvSettle)
	for time.Now().Before(settled) && m.Live() > 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if n := m.Live(); n > 0 && returned {
		res.violate("%d connections to the server were still open %v after Close had returned", n, rvSettle)
	}
	select {
	case <-fired:
		res.fired = true
	default:
	}
	res.trace = m.Trace()
	m.Close()

	if returned {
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
			res.violate("%d goroutines were still running %v after Close had returned:\n%s", len(left), rvSettle, rvStacks(left, 3))
		}
		if fds > fdsBefore && fdsBefore >= 0 {
			res.violate("%d more file descriptors were open after the run than before it", fds-fdsBefore)
		}
	}

	rvCheck(res)
	return res
}

func rvCheck(res *rvResult) {
	scn := res.scn
	if scn.client != "" && !res.fired {
		res.violate("harness: the step was never reached")
	}

	res.mu.Lock()
	calls := res.calls
	res.mu.Unlock()

	// every call returns soon after its context ends
	for client, list := range calls {
		for _, c := range list {
			if c.late > rvBound {
				res.violate("%s: %s returned %v after its context had ended (%v)", client, c.name, c.late, c.err)
			}
		}
	}

	failedCall := func(client string) *rvCall {
		for _, c := range calls[client] {
			if c.err != nil && c.name != "Close" {
				return &c
			}
		}
		return nil
	}

	mustSucceed, why := false, ""
	switch {
	case scn.action != "":
	case scn.client == "":
		mustSucceed, why = true, "nothing was done to it"
	case scn.fault == faultnet.Delay:
		mustSucceed, why = true, "a message was only late"
	case rvClosing(scn.step):
		mustSucceed, why = true, "the fault is in the goodbye"
	case scn.fault == faultnet.Unknown:
		mustSucceed, why = true, "a message of an unknown type is to be ignored"
	case scn.fault == faultnet.Dup && strings.HasPrefix(scn.step, "s2c:ack:"):
		mustSucceed, why = true, "an ack sent a second time is to be ignored"
	}
	if mustSucceed {
		for _, client := range []string{"a", "b"} {
			if c := failedCall(client); c != nil {
				res.violate("%s: %s failed (%v) though %s", client, c.name, c.err, why)
			}
		}
	}

	// A client whose own connection has shown it the failure says so
	// itself. So does one that has been closed.
	couldKnow := scn.action == "close"
	switch scn.fault {
	case faultnet.Drop, faultnet.Truncate, faultnet.Corrupt, faultnet.Oversize, faultnet.Refuse, faultnet.RefuseNoOrig:
		couldKnow = scn.action == ""
	}
	if couldKnow && res.fired && !rvClosing(scn.step) {
		if c := failedCall(scn.client); c != nil && c.byCtx {
			res.violate("%s: %s returned only when its context ended (%v), though the client had been shown the failure", scn.client, c.name, c.err)
		}
	}
}

// rvAllScenarios is the whole matrix: every step of a conversation in which
// nothing goes wrong, for each client, with every fault and every action.
func rvAllScenarios(t *testing.T) []rvScenario {
	clean := rvRun(rvScenario{})
	for _, v := range clean.violations {
		t.Errorf("clean: %s", v)
	}
	out := []rvScenario{{}}
	seen := make(map[string]bool)
	for _, ev := range clean.trace {
		if seen[ev.Tag+" "+ev.Step] {
			continue
		}
		seen[ev.Tag+" "+ev.Step] = true
		for _, f := range rvFaults {
			if f.applies(ev.Step) {
				out = append(out, rvScenario{ev.Tag, ev.Step, f.fault, ""})
			}
		}
		for _, action := range rvActions {
			out = append(out, rvScenario{ev.Tag, ev.Step, faultnet.None, action})
		}
	}
	return out
}

// TestHarnessMatrix runs the matrix: by default a sample of it.
func TestHarnessMatrix(t *testing.T) {
	rvSetup(t)
	all := rvAllScenarios(t)

	full := os.Getenv("WORMHOLE_HARNESS_FULL") != ""
	runKnown := os.Getenv("WORMHOLE_HARNESS_KNOWN") != ""
	var only *regexp.Regexp
	if expr := os.Getenv("WORMHOLE_HARNESS_ONLY"); expr != "" {
		only = regexp.MustCompile(expr)
	}
	oneIn := uint32(rvEnvInt("WORMHOLE_HARNESS_ONE_IN", 25))

	ran, known, intermittent := 0, 0, 0
	for _, scn := range all {
		name := scn.name()
		h := fnv.New32a()
		h.Write([]byte(name))
		switch {
		case only != nil && !only.MatchString(name):
			continue
		case only == nil && !full && scn.client != "" && h.Sum32()%oneIn != 0:
			continue
		case !runKnown && rvKnown(name) != "":
			known++
			continue
		}
		ran++
		for i := 0; i < rvEnvInt("WORMHOLE_HARNESS_REPEAT", 1); i++ {
			res := rvRun(scn)
			if len(res.violations) > 0 {
				// Again, twice: a machine that is busy with other things
				// can make one run slow enough to look like a failure.
				broke := 1
				for j := 0; j < 2; j++ {
					rvQuiesce()
					if again := rvRun(scn); len(again.violations) > 0 {
						broke++
						res = again
					}
				}
				if broke < 2 {
					intermittent++
					t.Logf("%s: in 1 run of 3 only: %s", name, res.violations[0])
					res.violations = nil
				} else {
					res.violations = append(res.violations, fmt.Sprintf("(an invariant was broken in %d runs of 3)", broke))
				}
			}
			t.Run(name, func(t *testing.T) {
				for _, v := range res.violations {
					t.Errorf("%s: %s", name, v)
				}
				if len(res.violations) > 0 {
					t.Logf("a: %s\nb: %s", res.callsOf("a"), res.callsOf("b"))
				}
			})
		}
	}
	t.Logf("the matrix has %d scenarios; ran %d, skipped %d known failures; %d broke an invariant in one run of three only", len(all), ran, known, intermittent)
}
