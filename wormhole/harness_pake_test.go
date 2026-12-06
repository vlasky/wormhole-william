//go:build harness

package wormhole

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/internal/faultnet"
)

// hBadPakes are key exchange messages that are not what a real one is, a
// byte that names the side and the 32 bytes of a point of the curve, in hex
// as they are sent.
var hBadPakes = map[string]string{
	"empty":       "",
	"side-only":   "53",
	"half":        "53" + strings.Repeat("01", 16),
	"not-a-point": "53" + strings.Repeat("00", 32),
}

// TestHarnessBadPake has the other side's key exchange message arrive
// too short, or of the right length and not a point of the curve. That message is not protected by anything: whoever
// knows the nameplate, or runs the server, can send it. The side that gets
// it must report a failed transfer.
//
// The transfer runs in a process of its own, since what is being looked for
// is a panic in one of the library's goroutines, which a test cannot
// recover from.
func TestHarnessBadPake(t *testing.T) {
	if victim := os.Getenv("WORMHOLE_HARNESS_PAKE_VICTIM"); victim != "" {
		hBadPakeChild(t, victim, os.Getenv("WORMHOLE_HARNESS_PAKE"))
		return
	}
	if os.Getenv("WORMHOLE_HARNESS_KNOWN") == "" {
		t.Skip("known failure: a key exchange message of no bytes or one, or of the right length that is not a point of the curve, makes the side that receives it panic, in gospake2's Finish or in its ed25519 group, which ends the process")
	}
	for _, victim := range []string{"sender", "receiver"} {
		for name := range hBadPakes {
			t.Run(victim+"/"+name, func(t *testing.T) {
				cmd := exec.Command(os.Args[0], "-test.run=^TestHarnessBadPake$", "-test.v")
				cmd.Env = append(os.Environ(), "WORMHOLE_HARNESS_PAKE_VICTIM="+victim, "WORMHOLE_HARNESS_PAKE="+name)
				out, err := cmd.CombinedOutput()
				if err != nil {
					text := string(out)
					if i := strings.Index(text, "panic:"); i >= 0 {
						text = text[i:]
					}
					if len(text) > 700 {
						text = text[:700]
					}
					t.Fatalf("the %s's process ended with %v:\n%s", victim, err, text)
				}
			})
		}
	}
}

func hBadPakeChild(t *testing.T, victim, pake string) {
	body := hex.EncodeToString([]byte(`{"pake_v1":"` + hBadPakes[pake] + `"}`))
	DefaultTransitRelayAddress = ""
	mb := faultnet.NewMailbox()
	defer mb.Close()
	// The server hands the victim the bad message in front of the other
	// side's.
	tag := map[string]string{"sender": "s", "receiver": "r"}[victim]
	mb.AddRule(&faultnet.Rule{Tag: tag, Step: "s2c:msg:pake", Raw: func(write func([]byte) error) {
		write([]byte(`{"type":"message","side":"someone-else","phase":"pake","body":"` + body + `"}`))
	}})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sender := &Client{RendezvousURL: mb.URL("s")}
	receiver := &Client{RendezvousURL: mb.URL("r")}
	code, resultCh, err := sender.SendFile(ctx, "file", bytes.NewReader([]byte("data")))
	if err != nil {
		t.Fatal(err)
	}
	_, recvErr := receiver.Receive(ctx, code)
	result := <-resultCh
	t.Logf("receiver: %v; sender: %+v", recvErr, result)
	if recvErr == nil || result.OK {
		t.Errorf("the transfer did not fail")
	}
}
