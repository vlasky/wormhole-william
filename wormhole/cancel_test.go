package wormhole

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/internal/crypto"
	"github.com/psanford/wormhole-william/rendezvous"
	"github.com/psanford/wormhole-william/rendezvous/rendezvousservertest"
	"golang.org/x/crypto/nacl/secretbox"
)

// A sender waiting for the receiver's answer has to report the cancellation
// of its context, every time, and as a context error.
func TestSendReportsCancelWhileWaitingForAnswer(t *testing.T) {
	testDisableLocalListener = true
	defer func() { testDisableLocalListener = false }()

	for i := 0; i < lessUnderRace(10, 3); i++ {
		rs := rendezvousservertest.NewServer()
		relayServer := newTestRelayServer()

		sender := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}
		receiver := Client{RendezvousURL: rs.WebSocketURL(), TransitRelayAddress: relayServer.addr}

		ctx, cancel := context.WithCancel(context.Background())
		code, resultCh, err := sender.SendFile(ctx, "file.txt", bytes.NewReader([]byte("hello")))
		if err != nil {
			t.Fatal(err)
		}

		// The receiver gets the offer and does not answer it.
		recvCtx, recvCancel := context.WithCancel(context.Background())
		if _, err := receiver.Receive(recvCtx, code); err != nil {
			t.Fatal(err)
		}

		cancel()

		select {
		case result := <-resultCh:
			if !errors.Is(result.Error, context.Canceled) {
				t.Errorf("run %d: sender reported %v, want context.Canceled", i, result.Error)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("run %d: sender reported nothing after its context was cancelled", i)
		}

		recvCancel()
		rs.Close()
		relayServer.close()
	}
}

// Cancelling while the key exchange is waiting for the other side must be
// reported as the cancellation it is, every time.
func TestReceiveReportsCancelWhileWaitingForPeer(t *testing.T) {
	rs := rendezvousservertest.NewServer()
	defer rs.Close()

	for i := 0; i < lessUnderRace(20, 5); i++ {
		// A nameplate is allocated by a sender that then never proceeds.
		holder := rendezvous.NewClient(rs.WebSocketURL(), crypto.RandSideID(), WormholeCLIAppID)
		if _, err := holder.Connect(context.Background()); err != nil {
			t.Fatal(err)
		}
		nameplate, err := holder.CreateMailbox(context.Background())
		if err != nil {
			t.Fatal(err)
		}

		receiver := Client{RendezvousURL: rs.WebSocketURL()}
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, err := receiver.Receive(ctx, nameplate+"-no-one-there")
			errCh <- err
		}()

		// The receiver's key-exchange message reaching the mailbox means
		// it has sent its part and is now waiting for ours.
		select {
		case <-holder.MsgChan(context.Background()):
		case <-time.After(5 * time.Second):
			t.Fatalf("run %d: the receiver never started the key exchange", i)
		}
		cancel()

		select {
		case err := <-errCh:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("run %d: Receive returned %v, want context.Canceled", i, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("run %d: Receive still waiting 5s after it was cancelled", i)
		}
		holder.Close(context.Background(), rendezvous.Happy)
	}
}

// The peer's answer must not be lost because the rendezvous connection
// dropped right after delivering it.
func TestCollectorKeepsMessagesReceivedBeforeConnectionLoss(t *testing.T) {
	sharedKey := make([]byte, 32)
	side := "0123456789abcdef"

	answer, err := json.Marshal(&genericMessage{Answer: &answerMsg{MessageAck: "ok"}})
	if err != nil {
		t.Fatal(err)
	}
	phaseKey := derivePhaseKey(string(sharedKey), side, "0")
	var sealKey [32]byte
	copy(sealKey[:], phaseKey)
	nonce := crypto.RandNonce()
	body := hex.EncodeToString(secretbox.Seal(nonce[:], answer, &nonce, &sealKey))

	ch := make(chan rendezvous.MailboxEvent, 2)
	ch <- rendezvous.MailboxEvent{Side: side, Phase: "0", Body: body}
	ch <- rendezvous.MailboxEvent{Error: errors.New("connection lost")}

	collector := newMsgCollector(sharedKey)
	defer collector.close()
	go collector.collect(context.Background(), ch)

	// Let the collector take both events before anyone asks for the answer.
	for len(ch) > 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(10 * time.Millisecond)

	var got answerMsg
	if err := collector.waitFor(&got); err != nil {
		t.Fatalf("waitFor returned %v for an answer that had arrived", err)
	}
	if got.MessageAck != "ok" {
		t.Fatalf("got answer %+v", got)
	}

	// Nothing else can arrive: asking again must fail, not wait.
	var again answerMsg
	if err := collector.waitFor(&again); err == nil {
		t.Fatal("waitFor succeeded with nothing left to deliver")
	}
}

// A mailbox message too short to hold a nonce is a failed decryption, not a
// panic: the body comes from the other side, by way of the server.
func TestShortMailboxMessageIsRejected(t *testing.T) {
	for _, body := range []string{"", "00", hex.EncodeToString(make([]byte, 23))} {
		var msg genericMessage
		err := openAndUnmarshal(&msg, rendezvous.MailboxEvent{Side: "side", Phase: "0", Body: body}, make([]byte, 32))
		if err != errDecryptFailed {
			t.Errorf("body of %d hex digits: err = %v, want errDecryptFailed", len(body), err)
		}
	}
}
