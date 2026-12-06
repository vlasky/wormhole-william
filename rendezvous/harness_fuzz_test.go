//go:build harness

package rendezvous

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/internal/faultnet"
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

// FuzzServerFrameHandlers gives frames of the fuzzer's, one to a line, to
// what takes a frame from the server to whoever it is for, on a client
// that has no connection: nothing is waiting for any of them. It depends
// on one unexported name, the Client's dispatch method.
func FuzzServerFrameHandlers(f *testing.F) {
	for _, seed := range rvFrameSeeds {
		f.Add([]byte(seed))
	}
	f.Add([]byte(strings.Join(rvFrameSeeds, "\n")))
	f.Fuzz(func(t *testing.T, frames []byte) {
		c := NewClient("ws://127.0.0.1:1/unused", "side-a", "harness-app")
		for _, raw := range bytes.Split(frames, []byte("\n")) {
			c.dispatch(raw)
		}
		// What it made of them is for a listener to see, and to end.
		ctx, cancel := context.WithCancel(context.Background())
		ch := c.MsgChan(ctx)
		cancel()
		timeout := time.After(10 * time.Second)
		for open := true; open; {
			select {
			case _, open = <-ch:
			case <-timeout:
				t.Fatal("the mailbox channel was still open 10s after its context was cancelled")
			}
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
