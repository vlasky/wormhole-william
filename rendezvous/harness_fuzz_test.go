package rendezvous

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/internal/faultnet"
	"github.com/psanford/wormhole-william/rendezvous/internal/msgs"
)

// rvFrameSeeds are frames of every kind the server sends, and some that it
// does not.
var rvFrameSeeds = []string{
	`{"type":"welcome","welcome":{"motd":"hello","error":""},"server_tx":1.5}`,
	`{"type":"welcome","welcome":{"error":"go away"}}`,
	`{"type":"ack","id":"0001"}`,
	`{"type":"ack"}`,
	`{"type":"allocated","nameplate":"7"}`,
	`{"type":"claimed","mailbox":"abc"}`,
	`{"type":"released"}`,
	`{"type":"closed"}`,
	`{"type":"nameplates","nameplates":[{"id":"1"},{"id":"2"}]}`,
	`{"type":"message","side":"side-b","phase":"pake","body":"00ff","id":"0002"}`,
	`{"type":"error","error":"crowded","orig":{"type":"claim","id":"0001","nameplate":"7"}}`,
	`{"type":"error","error":"x","orig":{"type":"add","id":"0001"}}`,
	`{"type":"error","error":"x","orig":"claim"}`,
	`{"type":"error","error":"x","orig":{"type":7,"id":[1]}}`,
	`{"type":"error"}`,
	`{"type":"pong","pong":1}`,
	`{"type":7}`,
	`{}`, `[]`, `null`, `"ack"`, `{"type":"ack","id":{}}`, ``, `{`,
	`{"type":"message","side":1,"phase":2,"body":3}`,
}

// FuzzServerFrameHandlers gives one frame from the server to everything
// that looks inside a frame once the reader has taken it off the
// connection, with a command being waited on, one given up on, and one in
// flight.
func FuzzServerFrameHandlers(f *testing.F) {
	for _, seed := range rvFrameSeeds {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		c := NewClient("ws://127.0.0.1:1/unused", "side-a", "harness-app")
		c.awaited["0001"] = false
		c.abandoned = []*abandonedCmd{
			{seq: 1, id: "0002", replyType: "claimed", ackOwed: true, replyOwed: true},
			{seq: 2, id: "0003", replyType: "", ackOwed: true},
		}
		c.inFlightID, c.inFlightSeq = "0001", 3

		var generic msgs.GenericServerMsg
		decodes := json.Unmarshal(raw, &generic) == nil

		reason, cmdType, id := quotedCommand(raw)
		if !decodes && (reason != "" || cmdType != "" || id != "") {
			t.Fatalf("quotedCommand found %q %q %q in a frame that is not JSON", reason, cmdType, id)
		}

		c.pendingMsgMu.Lock()
		keep, fatal := c.errorArrived(raw)
		if keep && fatal != nil {
			t.Fatal("errorArrived wants the error both kept and to end the session")
		}
		if keep && id != "0001" {
			t.Fatalf("errorArrived kept an error about command %q, which nobody is waiting on", id)
		}
		c.ackArrived(raw)
		for _, typ := range []string{"ack", "error", "claimed", generic.Type} {
			c.dropIfAbandoned(typ, raw)
		}
		if len(c.abandoned) > 2 {
			t.Fatalf("a frame made the list of abandoned commands grow to %d", len(c.abandoned))
		}
		c.pendingMsgs = append(c.pendingMsgs, pendingMsg{id: 1, msgType: "error", raw: raw})
		c.awaited["0001"] = true
		c.pendingMsgMu.Unlock()

		if got := c.takeErrorFor("0001"); got != nil && id != "0001" {
			t.Fatalf("takeErrorFor(0001) took an error about command %q", id)
		}
		c.stopAwaiting("0001")
		c.pendingMsgMu.Lock()
		left := len(c.pendingMsgs)
		c.pendingMsgMu.Unlock()
		if id == "0001" && left != 0 {
			t.Fatalf("an error about command 0001 was still queued once nobody was waiting on it")
		}
	})
}

// rvFuzzSteps are the steps of a session at which FuzzServerFrames has the
// server say something of the fuzzer's.
var rvFuzzSteps = []string{
	"s2c:welcome", "s2c:ack:bind", "s2c:ack:allocate", "s2c:allocated", "s2c:ack:claim", "s2c:claimed",
	"s2c:ack:open", "s2c:ack:add:p1", "s2c:echo:p1", "s2c:ack:list", "s2c:nameplates", "s2c:ack:close", "s2c:closed",
}

// FuzzServerFrames has a server send frames of the fuzzer's, one to a
// line, before one step of a real session over a real connection. Whatever
// they are, every call returns soon after its context ends, Close returns
// within its limit, and nothing panics.
func FuzzServerFrames(f *testing.F) {
	for i, seed := range rvFrameSeeds {
		f.Add([]byte(seed), uint8(i))
	}
	f.Add([]byte(`{"type":"ack","id":"0001"}`+"\n"+`{"type":"closed"}`+"\n"+`{"type":"claimed","mailbox":"x"}`), uint8(4))

	origClose, origWrite, origGrace := closeTimeout, writeTimeout, cancelGrace
	closeTimeout, writeTimeout, cancelGrace = 200*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond
	f.Cleanup(func() {
		rvQuiesce()
		closeTimeout, writeTimeout, cancelGrace = origClose, origWrite, origGrace
	})
	m := faultnet.NewMailbox()
	f.Cleanup(m.Close)

	const deadline = 300 * time.Millisecond
	const bound = 2 * time.Second

	f.Fuzz(func(t *testing.T, frames []byte, at uint8) {
		lines := bytes.Split(frames, []byte("\n"))
		if len(lines) > 16 {
			lines = lines[:16]
		}
		m.Reset()
		m.AddRule(&faultnet.Rule{Tag: "a", Step: rvFuzzSteps[int(at)%len(rvFuzzSteps)], Raw: func(write func([]byte) error) {
			for _, line := range lines {
				write(line)
			}
		}})

		done := make(chan string, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), deadline)
			defer cancel()
			c := NewClient(m.URL("a"), "side-a", "harness-app")
			began := time.Now()
			_, err := c.Connect(ctx)
			var ch <-chan MailboxEvent
			if err == nil {
				_, err = c.CreateMailbox(ctx)
			}
			if err == nil {
				ch = c.MsgChan(ctx)
				err = c.AddMessage(ctx, "p1", "aa01")
			}
			if err == nil {
				_, err = c.ListNameplates(ctx)
			}
			if took := time.Since(began); took > deadline+bound {
				done <- "the calls took " + took.String()
				return
			}
			began = time.Now()
			c.Close(context.Background(), Happy)
			if took := time.Since(began); took > closeTimeout+bound {
				done <- "Close took " + took.String()
				return
			}
			if ch != nil {
				timeout := time.After(bound)
				for open := true; open; {
					select {
					case _, open = <-ch:
					case <-timeout:
						done <- "the mailbox channel was still open after Close"
						return
					}
				}
			}
			done <- ""
		}()
		select {
		case problem := <-done:
			if problem != "" {
				t.Fatal(problem)
			}
		case <-time.After(deadline + closeTimeout + 3*bound):
			t.Fatalf("the session had not ended %v after its context did:\n%s", 3*bound, rvStacks(faultnet.LibraryGoroutines(nil), 4))
		}
	})
}
