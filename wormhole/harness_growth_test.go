//go:build harness

package wormhole

// What a hostile server or peer can make a transfer cost by sending a
// great many messages that nobody asked for.
//
// The first test builds an IncomingMessage on a connection of its own, so
// it depends on unexported names: the fields of IncomingMessage,
// newTransportCryptor, writeRecord. The third plays a sender by hand with
// newClientProtocol, WritePake, ReadPake, WriteVersion and ReadVersion.

import (
	"context"
	"crypto/sha256"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/internal/crypto"
	"github.com/psanford/wormhole-william/internal/faultnet"
	"github.com/psanford/wormhole-william/rendezvous"
)

func hHeap() int64 {
	runtime.GC()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return int64(ms.HeapAlloc)
}

func hFloodCount(def int) int {
	if os.Getenv("WORMHOLE_HARNESS_FULL") != "" {
		def = 100000
	}
	return hEnvInt("WORMHOLE_HARNESS_FLOOD", def)
}

// hFloodLimit is how long a transfer may take that has count unasked-for
// messages in front of it.
func hFloodLimit(count int) time.Duration {
	// Under the race detector, reading a thousand messages and dropping
	// them takes about 170ms; a peer's message is a round trip each, one
	// to three milliseconds on a busy machine.
	return 10*time.Second + time.Duration(count/1000)*5*time.Second
}

// A sender that sends 100,000 records with nothing in them, and then the
// file, costs the receiver no memory, and the file arrives.
func TestHarnessEmptyRecordFlood(t *testing.T) {
	const count = 100000
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	theirs, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer theirs.Close()
	ours, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer ours.Close()

	payload := hFileData[:5000]
	msg := &IncomingMessage{
		Type:                TransferFile,
		TransferBytes64:     int64(len(payload)),
		transferInitialized: true,
		cryptor:             newTransportCryptor(ours, hFuzzKey, "transit_record_sender_key", "transit_record_receiver_key"),
		sha256:              sha256.New(),
		ctx:                 context.Background(),
	}
	peer := newTransportCryptor(theirs, hFuzzKey, "transit_record_receiver_key", "transit_record_sender_key")
	go func() {
		for i := 0; i < count; i++ {
			if peer.writeRecord(nil) != nil {
				return
			}
		}
		peer.writeRecord(payload)
		io.Copy(io.Discard, theirs)
	}()

	before := hHeap()
	began := time.Now()
	var got []byte
	buf := make([]byte, 4096)
	reads, empty := 0, 0
	var slowest time.Duration
	for {
		readBegan := time.Now()
		n, err := msg.Read(buf)
		if took := time.Since(readBegan); took > slowest {
			slowest = took
		}
		reads++
		if n == 0 && err == nil {
			empty++
		}
		got = append(got, buf[:n]...)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("Read %d: %v", reads, err)
		}
		if time.Since(began) > time.Minute {
			t.Fatalf("still reading after a minute: %d reads, %d bytes", reads, len(got))
		}
	}
	grew := hHeap() - before
	runtime.KeepAlive(msg)
	t.Logf("%d empty records: %d reads, %d of them with no data and no error, in %v; slowest Read %v; heap %+d KiB",
		count, reads, empty, time.Since(began).Round(time.Millisecond), slowest.Round(time.Microsecond), grew>>10)
	if string(got) != string(payload) {
		t.Errorf("received %d bytes, sent %d, and they differ", len(got), len(payload))
	}
	if grew > 4<<20 {
		t.Errorf("the receiver held %d KiB more after %d empty records", grew>>10, count)
	}
}

// hFloods are the messages a hostile mailbox server sends without being
// asked.
var hFloods = []struct {
	name  string
	frame string
	// fatal is set for a message that ends the session by design.
	fatal bool
}{
	{"welcome", `{"type":"welcome","welcome":{"motd":"again"}}`, false},
	// an ack for a command that was not sent is an error by design
	{"ack", `{"type":"ack","id":"ffff"}`, true},
	{"allocated", `{"type":"allocated","nameplate":"99"}`, false},
	{"claimed", `{"type":"claimed","mailbox":"other"}`, false},
	{"released", `{"type":"released"}`, false},
	{"closed", `{"type":"closed"}`, false},
	{"nameplates", `{"type":"nameplates","nameplates":[{"id":"1"}]}`, false},
	{"unknown", `{"type":"faultnet-unknown","detail":[1,2,3]}`, false},
	{"error-unknown-command", `{"type":"error","error":"no","orig":{"type":"claim","id":"ffff"}}`, false},
	{"error-no-orig", `{"type":"error","error":"no"}`, true},
}

// hKnownFloods are the floods that are known to break a transfer or make it
// take too long. They are skipped unless WORMHOLE_HARNESS_KNOWN is set.
var hKnownFloods = map[string]string{}

// TestHarnessServerFlood sends a text while the mailbox server puts a
// great many unasked-for messages of one kind in front of the message that
// each side is waiting for: the offer for the receiver, the answer for the
// sender. The transfer must succeed all the same, in a time that grows no
// faster than the number of messages. By default that number is 3000; with
// WORMHOLE_HARNESS_FULL it is 100,000.
func TestHarnessServerFlood(t *testing.T) {
	// A text goes over the mailbox alone: no relay is needed, and none of
	// the library's time limits has to be changed for this.
	count := hFloodCount(3000)

	for _, flood := range hFloods {
		for _, side := range []string{"s", "r"} {
			name := flood.name + "/" + side
			t.Run(name, func(t *testing.T) {
				if finding := hKnownFloods[name]; finding != "" && os.Getenv("WORMHOLE_HARNESS_KNOWN") == "" {
					t.Skipf("known failure: %s", finding)
				}
				mb := faultnet.NewMailbox()
				defer mb.Close()
				mb.PhaseName = hPhaseName("text")
				step := map[string]string{"s": "s2c:msg:answer", "r": "s2c:msg:offer"}[side]
				frame := []byte(flood.frame)
				mb.AddRule(&faultnet.Rule{Tag: side, Step: step, Raw: func(write func([]byte) error) {
					for i := 0; i < count; i++ {
						if write(frame) != nil {
							return
						}
					}
				}})

				limit := hFloodLimit(count)
				ctx, cancel := context.WithTimeout(context.Background(), limit+10*time.Second)
				defer cancel()
				sender := &Client{RendezvousURL: mb.URL("s")}
				receiver := &Client{RendezvousURL: mb.URL("r")}

				began := time.Now()
				code, resultCh, err := sender.SendText(ctx, hText)
				if err != nil {
					t.Fatal(err)
				}
				var got []byte
				msg, recvErr := receiver.Receive(ctx, code)
				if recvErr == nil {
					got, recvErr = io.ReadAll(msg)
				}
				result := <-resultCh
				took := time.Since(began)
				cancel()
				t.Logf("%d x %s in front of %s: receiver %v, sender %+v, in %v", count, flood.name, step, recvErr, result, took.Round(time.Millisecond))

				if took > limit {
					t.Errorf("the transfer took %v with %d %s messages in front of %s; the limit is %v", took, count, flood.name, step, limit)
				}
				if flood.fatal {
					return
				}
				if recvErr != nil || !result.OK {
					t.Errorf("the transfer failed with %d %s messages in front of %s: receiver %v, sender %+v", count, flood.name, step, recvErr, result)
				} else if string(got) != hText {
					t.Errorf("the receiver got other text than was sent")
				}
			})
		}
	}
}

// TestHarnessPeerFlood has a sender that keeps to the protocol send a
// great many messages that mean nothing, properly sealed, before its
// offer. They are to be ignored, and the offer received.
func TestHarnessPeerFlood(t *testing.T) {
	// A text goes over the mailbox alone: no relay is needed, and none of
	// the library's time limits has to be changed for this.
	count := hFloodCount(2000)
	if count > 20000 {
		// each is a round trip to the server for the sender, a third of
		// a millisecond, and three times that under the race detector
		count = 20000
	}
	if finding := hKnownFloods["peer"]; finding != "" && os.Getenv("WORMHOLE_HARNESS_KNOWN") == "" {
		t.Skipf("known failure: %s", finding)
	}

	mb := faultnet.NewMailbox()
	defer mb.Close()
	limit := hFloodLimit(count)
	ctx, cancel := context.WithTimeout(context.Background(), limit+10*time.Second)
	defer cancel()

	side := crypto.RandSideID()
	rc := rendezvous.NewClient(mb.URL("s"), side, WormholeCLIAppID)
	if _, err := rc.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer rc.Close(context.Background(), rendezvous.Happy)
	nameplate, err := rc.CreateMailbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	code := nameplate + "-flood-code"
	cp := newClientProtocol(ctx, rc, side, WormholeCLIAppID)
	sent := make(chan error, 1)
	go func() {
		err := cp.WritePake(ctx, code)
		if err == nil {
			err = cp.ReadPake(ctx)
		}
		if err == nil {
			err = cp.WriteVersion(ctx)
		}
		if err == nil {
			_, err = cp.ReadVersion()
		}
		for i := 0; i < count && err == nil; i++ {
			err = rc.AddMessage(ctx, strconv.Itoa(i), hSealWith(cp.sharedKey, []byte(`{}`), side, strconv.Itoa(i)))
		}
		if err == nil {
			err = rc.AddMessage(ctx, strconv.Itoa(count), hSealWith(cp.sharedKey, []byte(`{"offer":{"message":"after the flood"}}`), side, strconv.Itoa(count)))
		}
		sent <- err
	}()

	began := time.Now()
	receiver := &Client{RendezvousURL: mb.URL("r")}
	msg, err := receiver.Receive(ctx, code)
	took := time.Since(began)
	t.Logf("%d meaningless messages before the offer: Receive returned %v after %v; sender %v", count, err, took.Round(time.Millisecond), <-sent)
	if err != nil {
		t.Fatalf("Receive failed after %d meaningless messages: %v", count, err)
	}
	if got, _ := io.ReadAll(msg); string(got) != "after the flood" {
		t.Errorf("received %q", got)
	}
	if took > limit {
		t.Errorf("Receive took %v; the limit is %v", took, limit)
	}
}
