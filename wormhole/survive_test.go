package wormhole

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zip"
	"github.com/psanford/wormhole-william/rendezvous/rendezvousservertest"
)

// survivalPoint is a point in a transfer after which a side no longer needs
// the rendezvous server: what sets a fault off there for the sender and for
// the receiver. during marks the point that the test sets off itself, when
// half of the data has been sent, which is tried for the sender alone: see
// TestTransferSurvivesTheRendezvousServer.
type survivalPoint struct {
	name     string
	sender   sessionFault
	receiver sessionFault
	during   bool
}

// unzipped returns the names and contents of the files in a zip archive.
func unzipped(t *testing.T, data []byte) map[string]string {
	t.Helper()
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("what was received is not the directory: %v", err)
	}
	files := make(map[string]string)
	for _, f := range r.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name] = string(content)
	}
	return files
}

// runSurvival runs one transfer in which the rendezvous session of the
// sender, of the receiver or of both goes wrong, in the way how says, at a
// point from which the transfer no longer needs the server. Both sides have
// to finish with success, and the receiver with what was sent.
func runSurvival(t *testing.T, rsURL, relayAddr, kind, who string, point survivalPoint, how string) {
	var proxies []*faultProxy
	side := func(name string, fault sessionFault) Client {
		c := Client{RendezvousURL: rsURL, TransitRelayAddress: relayAddr}
		if who == name || who == "both" {
			fault.how = how
			proxy := newFaultProxy(t, rsURL, fault)
			proxies = append(proxies, proxy)
			c.RendezvousURL = proxy.url
		}
		return c
	}
	sender := side("sender", point.sender)
	receiver := side("receiver", point.receiver)

	ctx, cancel := context.WithTimeout(context.Background(), safetyLimit)
	defer cancel()

	var once sync.Once
	progress := WithProgress(func(sent, total int64) {
		if point.during && sent >= total/2 {
			once.Do(func() {
				for _, proxy := range proxies {
					proxy.failNow()
				}
			})
		}
	})

	content := make([]byte, 120_000)
	rand.Read(content)
	text := hex.EncodeToString(content[:1000])
	var (
		code     string
		resultCh chan SendResult
		err      error
	)
	switch kind {
	case "text":
		code, resultCh, err = sender.SendText(ctx, text, progress)
	case "file":
		code, resultCh, err = sender.SendFile(ctx, "file.bin", bytes.NewReader(content), progress)
	default:
		entries := make([]DirectoryEntry, 3)
		for i := range entries {
			part := content[i*40_000 : (i+1)*40_000]
			entries[i] = DirectoryEntry{
				Path:   fmt.Sprintf("dir/file%d.bin", i),
				Reader: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(part)), nil },
			}
		}
		code, resultCh, err = sender.SendDirectory(ctx, "dir", entries, progress)
	}
	if err != nil {
		t.Fatal(err)
	}

	msg, err := receiver.Receive(ctx, code)
	if err != nil {
		t.Fatalf("Receive returned %v", err)
	}
	got, err := io.ReadAll(msg)
	if err != nil {
		t.Fatalf("after %d bytes the receiver's Read returned %v", len(got), err)
	}
	switch kind {
	case "text":
		if string(got) != text {
			t.Fatal("the receiver did not get the text that was sent")
		}
	case "file":
		if !bytes.Equal(got, content) {
			t.Fatalf("the receiver got %d bytes that are not the %d that were sent", len(got), len(content))
		}
	default:
		files := unzipped(t, got)
		for i := 0; i < 3; i++ {
			name := fmt.Sprintf("file%d.bin", i)
			if files[name] != string(content[i*40_000:(i+1)*40_000]) {
				t.Fatalf("the receiver's %s is not what was sent (it got %d files)", name, len(files))
			}
		}
	}

	select {
	case result, ok := <-resultCh:
		if !ok || !result.OK || result.Error != nil {
			t.Fatalf("the sender reported %+v (sent %v), want success", result, ok)
		}
	case <-ctx.Done():
		t.Fatal("the sender reported nothing")
	}

	// The fault did happen, on each side it was meant for.
	for _, proxy := range proxies {
		select {
		case <-proxy.fired:
		case <-time.After(safetyLimit):
			t.Fatal("the transfer ended without the session having been made to fail")
		}
	}
}

// Once the receiver has said "ok" and the sender has heard it, the two sides
// need only each other. Whatever happens to the rendezvous session of
// either from then on, the transfer is made: the connection to the server
// may be lost, the server may report an error, or a message that makes no
// sense may come over the mailbox. Each is tried right after the answer,
// while the transit connection is still being made; half way through the
// data; and at the goodbye to the server. The receiver gets exactly what
// was sent, and both sides report success.
//
// Half way through the data the fault is tried for the sender alone. The
// receiver says goodbye to the server as soon as the transit connection is
// made, and its first Read takes no data before the connection to the
// server is closed. So the receiver has no session left while it reads. A
// fault set off when the sender had sent half used to reach the receiver
// either in the middle of that goodbye, which is the third point, or, in
// about one run in three here, after its connection was closed, where it
// did nothing and the case passed all the same.
//
// e55f569 stopped the transit connection being made when the session ended
// for any reason, so that a transfer which only needed a moment more was
// given up. The whole test is a guard: every case passes on the code before
// the session could fail, and those at the other two points on e55f569 too.
func TestTransferSurvivesTheRendezvousServer(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()
	relayServer := newTestRelayServer()
	defer relayServer.close()
	defer func() { testDisableLocalListener = false }()

	// In direct mode the relay on offer pairs nobody, so a transfer that
	// completes did so directly.
	silent := newSilentListener(t)
	stopDraining := make(chan struct{})
	defer close(stopDraining)
	go func() {
		for {
			select {
			case <-silent.accepted:
			case <-silent.closed:
			case <-stopDraining:
				return
			}
		}
	}()

	points := []survivalPoint{
		{
			// The receiver's answer is its second numbered message.
			name:     "after the answer",
			sender:   sessionFault{failAfterPeer: "1"},
			receiver: sessionFault{failAfterOwn: addOf("1")},
		},
		{name: "during the data", during: true},
		{
			name:     "at the goodbye",
			sender:   sessionFault{failAfterOwn: command("close")},
			receiver: sessionFault{failAfterOwn: command("close")},
		},
	}

	for _, transit := range []string{"direct", "relay"} {
		if transit == "direct" && len(nonLocalhostAddresses()) == 0 {
			// no address to offer the receiver a direct connection on
			continue
		}
		relayAddr := relayServer.addr
		if transit == "direct" {
			relayAddr = silent.l.Addr().String()
		}
		for _, kind := range []string{"file", "directory"} {
			for _, point := range points {
				whos := []string{"sender", "receiver", "both"}
				if point.during {
					whos = []string{"sender"}
				}
				for _, who := range whos {
					for _, how := range []string{faultLost, faultStrayError, faultJunkMessage} {
						if how == faultJunkMessage && point.name == "after the answer" && who != "receiver" {
							// Not tried: a message that makes no sense arriving
							// straight after the answer can reach the collector
							// before the sender asks for the answer, and the
							// sender then reports the junk, not the answer. That
							// is a known limit, as it was before these changes,
							// and which of the two happens is a matter of timing.
							continue
						}
						if how != faultLost && kind == "directory" {
							// The loss of the connection is tried
							// everywhere. The others take the same way
							// through the code, and are tried for a
							// file.
							continue
						}
						if raceEnabled && (who != "both" && !point.during || kind == "directory" || how != faultLost && point.name != "after the answer") {
							// With the race detector, which makes each
							// transfer several times as slow: a file,
							// on both sides at once where both can
							// fail, and the faults other than a lost
							// connection at the point where they
							// matter. The rest is run without it.
							continue
						}
						name := fmt.Sprintf("%s/%s/%s/%s/%s", transit, kind, point.name, who, how)
						t.Run(name, func(t *testing.T) {
							testDisableLocalListener = transit == "relay"
							runSurvival(t, rs.WebSocketURL(), relayAddr, kind, who, point, how)
						})
					}
				}
			}
		}
	}
}

// The same for a text message, which is delivered over the rendezvous
// server itself: once the receiver's answer is with the sender, and the
// server has confirmed it to the receiver, nothing that happens to either
// session undoes a transfer that has been made.
//
// This is a guard for the loss of the connection and for a message that
// makes no sense, which pass on the code before the session could fail, and
// for an error from the server as well, which that code ignored.
func TestTextTransferSurvivesTheRendezvousServerAtTheEnd(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()

	points := []survivalPoint{
		{
			// The receiver's answer is its only numbered message.
			name:     "after the answer",
			sender:   sessionFault{failAfterPeer: "0"},
			receiver: sessionFault{failAfterOwn: addOf("0")},
		},
		{
			name:     "at the goodbye",
			sender:   sessionFault{failAfterOwn: command("close")},
			receiver: sessionFault{failAfterOwn: command("close")},
		},
	}
	for _, point := range points {
		for _, who := range []string{"sender", "receiver", "both"} {
			for _, how := range []string{faultLost, faultStrayError, faultJunkMessage} {
				if how == faultJunkMessage && point.name == "after the answer" && who != "receiver" {
					// Not tried: a message that makes no sense arriving
					// straight after the answer can reach the collector
					// before the sender asks for the answer, and the
					// sender then reports the junk, not the answer. That
					// is a known limit, as it was before these changes,
					// and which of the two happens is a matter of timing.
					continue
				}
				if raceEnabled && (who != "both" || how == faultJunkMessage) {
					// as in TestTransferSurvivesTheRendezvousServer
					continue
				}
				t.Run(point.name+"/"+who+"/"+how, func(t *testing.T) {
					runSurvival(t, rs.WebSocketURL(), "", "text", who, point, how)
				})
			}
		}
	}
}
