package wormhole

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/internal/crypto"
	"github.com/psanford/wormhole-william/rendezvous"
	"github.com/psanford/wormhole-william/rendezvous/rendezvousservertest"
)

// malformedPeerBodies are pake bodies a peer could send that are not a side
// byte followed by a valid group element, with the error each should give.
var malformedPeerBodies = map[string]struct {
	body []byte
	want string
}{
	"empty":                      {[]byte{}, "pake message is 0 bytes"},
	"side byte only":             {[]byte{0x53}, "pake message is 1 bytes"},
	"33 bytes small order point": {append([]byte{0x53}, make([]byte, 32)...), "not in right group"},
	"33 bytes not on curve":      {append([]byte{0x53, 2}, make([]byte, 31)...), "not on curve"},
}

// sendMalformedPake joins the mailbox for code as a peer and sends body as
// its pake message.
func sendMalformedPake(t *testing.T, ctx context.Context, url, code string, body []byte) *rendezvous.Client {
	t.Helper()
	rc := rendezvous.NewClient(url, crypto.RandSideID(), WormholeCLIAppID)
	if _, err := rc.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	nameplate, err := nameplateFromCode(code)
	if err != nil {
		t.Fatal(err)
	}
	if err := rc.AttachMailbox(ctx, nameplate); err != nil {
		t.Fatal(err)
	}
	pm := pakeMsg{Body: hex.EncodeToString(body)}
	if err := rc.AddMessage(ctx, "pake", jsonHexMarshal(pm)); err != nil {
		t.Fatal(err)
	}
	return rc
}

func TestSenderRejectsMalformedPake(t *testing.T) {
	for name, tc := range malformedPeerBodies {
		t.Run(name, func(t *testing.T) {
			rs := rendezvousservertest.NewServer()
			defer rs.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			sender := Client{RendezvousURL: rs.WebSocketURL()}
			code, resultCh, err := sender.SendText(ctx, "hello")
			if err != nil {
				t.Fatal(err)
			}

			rc := sendMalformedPake(t, ctx, rs.WebSocketURL(), code, tc.body)
			defer rc.Close(context.Background(), rendezvous.Happy)

			select {
			case result := <-resultCh:
				if result.OK || result.Error == nil {
					t.Fatalf("sender reported success for a malformed pake")
				}
				if !strings.Contains(result.Error.Error(), tc.want) {
					t.Fatalf("sender reported %v, want %q", result.Error, tc.want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("sender never reported a result")
			}
		})
	}
}

func TestReceiverRejectsMalformedPake(t *testing.T) {
	for name, tc := range malformedPeerBodies {
		t.Run(name, func(t *testing.T) {
			rs := rendezvousservertest.NewServer()
			defer rs.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			code := "7-guitarist-revenge"
			rc := sendMalformedPake(t, ctx, rs.WebSocketURL(), code, tc.body)
			defer rc.Close(context.Background(), rendezvous.Happy)

			receiver := Client{RendezvousURL: rs.WebSocketURL()}
			recvErr := make(chan error, 1)
			go func() {
				_, err := receiver.Receive(ctx, code)
				recvErr <- err
			}()

			select {
			case err := <-recvErr:
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("Receive returned %v, want %q", err, tc.want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("receiver never returned")
			}
		})
	}
}
