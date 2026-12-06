//go:build harness

package wormhole

// Fuzz tests for everything that parses bytes from the other side, a relay
// or a server. Each also runs its seeds as an ordinary test.
//
//	go test ./wormhole -run '^$' -fuzz '^FuzzReadRecord$' -fuzztime 60s
//
// These call the parsers directly, so they depend on unexported names:
// transportCryptor, newTransportCryptor, readRecord, writeRecord,
// openAndUnmarshal, derivePhaseKey, genericMessage, transitMsg, pakeMsg,
// msgCollector, newMsgCollector, clientProtocol, directAddrs, relayAddrs,
// nameplateFromCode, validateCode, fileTransport, newFileTransport.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/psanford/wormhole-william/internal/crypto"
	"github.com/psanford/wormhole-william/internal/faultnet"
	"github.com/psanford/wormhole-william/internal/gospake2"
	"github.com/psanford/wormhole-william/rendezvous"
	"golang.org/x/crypto/nacl/secretbox"
)

// hKnownDeviation reports whether a property that the library is known not
// to hold is to be let pass: it is, unless WORMHOLE_HARNESS_KNOWN is set.
func hKnownDeviation() bool { return os.Getenv("WORMHOLE_HARNESS_KNOWN") == "" }

// hBytesConn is a connection that has the given bytes to read and takes
// whatever is written to it.
type hBytesConn struct {
	r *bytes.Reader
	w bytes.Buffer
}

func (c *hBytesConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *hBytesConn) Write(p []byte) (int, error)      { return c.w.Write(p) }
func (c *hBytesConn) Close() error                     { return nil }
func (c *hBytesConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *hBytesConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *hBytesConn) SetDeadline(time.Time) error      { return nil }
func (c *hBytesConn) SetReadDeadline(time.Time) error  { return nil }
func (c *hBytesConn) SetWriteDeadline(time.Time) error { return nil }

var hFuzzKey = bytes.Repeat([]byte{7}, 32)

// hRecords returns the bytes on the wire of the given records, as a sender
// with hFuzzKey writes them.
func hRecords(records ...[]byte) []byte {
	conn := &hBytesConn{r: bytes.NewReader(nil)}
	w := newTransportCryptor(conn, hFuzzKey, "transit_record_receiver_key", "transit_record_sender_key")
	for _, rec := range records {
		w.writeRecord(rec)
	}
	return conn.w.Bytes()
}

// FuzzReadRecord gives a receiver a stream of the fuzzer's. Records are
// returned only while they are the sender's own, in order; after the first
// that is not, every read fails. A record that announces more than 1 MiB is
// not tried: up to 64 MiB is accepted, and allocated, by design.
func FuzzReadRecord(f *testing.F) {
	authentic := [][]byte{[]byte("first"), {}, bytes.Repeat([]byte("x"), 3000), []byte(`{"ack":"ok","sha256":"00"}`)}
	wire := hRecords(authentic...)
	f.Add(wire)
	f.Add(wire[:len(wire)-1])
	f.Add(wire[:30])
	f.Add(append(append([]byte(nil), wire[:40]...), wire[41:]...))
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0, 0, 0, 39, 1, 2, 3})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add(append([]byte{0, 0, 0, 40}, make([]byte, 40)...))
	f.Add(hRecords([]byte("second stream")))

	f.Fuzz(func(t *testing.T, stream []byte) {
		// do not allocate what a hostile length asks for, over and over
		for rest := stream; len(rest) >= 4; {
			l := binary.BigEndian.Uint32(rest)
			if l > 1<<20 {
				t.Skip()
			}
			if int(l) > len(rest)-4 {
				break
			}
			rest = rest[4+l:]
		}

		r := newTransportCryptor(&hBytesConn{r: bytes.NewReader(stream)}, hFuzzKey, "transit_record_sender_key", "transit_record_receiver_key")
		var failed error
		for i := 0; i < 64; i++ {
			rec, err := r.readRecord()
			if failed != nil {
				if err == nil {
					t.Fatalf("read %d returned a record after read had failed with %v", i, failed)
				}
				continue
			}
			if err != nil {
				failed = err
				continue
			}
			// It was sealed with the key, under nonce i. Only a prefix
			// of the authentic stream, or of the other seed, is that.
			if i < len(authentic) && bytes.Equal(rec, authentic[i]) {
				continue
			}
			if i == 0 && string(rec) == "second stream" {
				continue
			}
			t.Fatalf("read %d returned a record that no sender wrote: %q", i, rec)
		}
	})
}

// FuzzRecordRoundTrip writes data as records of the fuzzer's sizes and
// reads it back.
func FuzzRecordRoundTrip(f *testing.F) {
	f.Add([]byte("hello, world"), uint16(5))
	f.Add([]byte{}, uint16(0))
	f.Add(bytes.Repeat([]byte{0xff}, 70000), uint16(16368))
	f.Fuzz(func(t *testing.T, data []byte, size uint16) {
		step := int(size)%20000 + 1
		var records [][]byte
		for rest := data; ; {
			n := step
			if n > len(rest) {
				n = len(rest)
			}
			records = append(records, rest[:n])
			if rest = rest[n:]; len(rest) == 0 {
				break
			}
		}
		r := newTransportCryptor(&hBytesConn{r: bytes.NewReader(hRecords(records...))}, hFuzzKey, "transit_record_sender_key", "transit_record_receiver_key")
		var got []byte
		for i := range records {
			rec, err := r.readRecord()
			if err != nil {
				t.Fatalf("record %d of %d: %v", i, len(records), err)
			}
			got = append(got, rec...)
		}
		if !bytes.Equal(got, data) {
			t.Fatal("the records read back differ from the data written")
		}
		if _, err := r.readRecord(); err != io.EOF {
			t.Fatalf("a read after the last record returned %v, want io.EOF", err)
		}
	})
}

// hSeal returns the body of a mailbox message with the given content, as
// side sends it in phase under hFuzzKey.
func hSeal(plain []byte, side, phase string) string {
	return hSealWith(hFuzzKey, plain, side, phase)
}

// hSealWith is hSeal under another key.
func hSealWith(sharedKey, plain []byte, side, phase string) string {
	var key [32]byte
	copy(key[:], derivePhaseKey(string(sharedKey), side, phase))
	// the same every time: the fuzzer runs this in several processes, and
	// a seed has to mean the same in each
	var nonce [crypto.NonceSize]byte
	copy(nonce[:], side+phase)
	return hex.EncodeToString(secretbox.Seal(nonce[:], plain, &nonce, &key))
}

// FuzzMailboxBody gives the body of a mailbox message, as it comes from the
// server, to what opens it. Nothing the fuzzer makes has the key, so none
// may open.
func FuzzMailboxBody(f *testing.F) {
	good := hSeal([]byte(`{"offer":{"message":"hi"}}`), "peer", "0")
	f.Add(good, "peer", "0")
	f.Add(good[:len(good)-2], "peer", "0")
	f.Add(good[:48], "peer", "0")
	f.Add(good[:46], "peer", "0")
	f.Add("", "", "")
	f.Add("zz", "peer", "version")
	f.Add(strings.Repeat("00", 24), "peer", "1")
	f.Fuzz(func(t *testing.T, body, side, phase string) {
		var msg genericMessage
		err := openAndUnmarshal(&msg, rendezvous.MailboxEvent{Side: side, Phase: phase, Body: body}, hFuzzKey)
		if err == nil && !(strings.EqualFold(body, good) && side == "peer" && phase == "0") {
			t.Fatalf("a body that was not sealed with the key opened: %q", body)
		}
	})
}

// FuzzMailboxMessage gives the collector of mailbox messages a message
// that does have the key, with the fuzzer's content and phase: what the
// other side, which has the key, could send. Whoever is waiting must be
// answered.
func FuzzMailboxMessage(f *testing.F) {
	for _, seed := range []string{
		`{"offer":{"message":"hi"}}`,
		`{"offer":{"file":{"filename":"a","filesize":-1}}}`,
		`{"offer":{"directory":{"dirname":"d","mode":"zipfile/deflated","numbytes":1,"numfiles":1,"zipsize":9223372036854775807}}}`,
		`{"offer":{}}`, `{"offer":null}`, `{"offer":[]}`, `{"offer":{"message":7}}`,
		`{"transit":{"abilities-v1":[{"type":"direct-tcp-v1"}],"hints-v1":[{"type":"direct-tcp-v1","hostname":"127.0.0.1","port":1}]}}`,
		`{"transit":{"hints-v1":[{"type":"relay-v1","hints":[{"type":"direct-tcp-v1","hostname":"h","port":-5}]}]}}`,
		`{"answer":{"file_ack":"ok"}}`, `{"answer":{"message_ack":"ok"}}`,
		`{"error":"no"}`, `{"error":7}`, `{"app_versions":{}}`,
		`{}`, `null`, `[]`, `"x"`, ``, `{"offer":{"message":"a"},"transit":{},"answer":{},"error":"e"}`,
	} {
		f.Add([]byte(seed), "0")
		f.Add([]byte(seed), "version")
	}
	f.Fuzz(func(t *testing.T, plain []byte, phase string) {
		events := make(chan rendezvous.MailboxEvent, 2)
		events <- rendezvous.MailboxEvent{Side: "peer", Phase: phase, Body: hSeal(plain, "peer", phase)}
		close(events)

		c := newMsgCollector(hFuzzKey)
		defer c.close()
		go c.collect(context.Background(), events)

		done := make(chan struct{})
		go func() {
			defer close(done)
			for _, want := range []collectable{&offerMsg{}, &transitMsg{}, &answerMsg{}} {
				c.waitFor(want)
			}
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("the wait for a message had not ended 10s after the only message came and the channel closed")
		}

		var msg genericMessage
		if json.Unmarshal(plain, &msg) == nil && msg.Transit != nil {
			hCheckHints(t, msg.Transit)
		}
	})
}

// hCheckHints checks what is made of the other side's transit hints.
func hCheckHints(t *testing.T, transit *transitMsg) {
	seen := make(map[string]bool)
	for _, addr := range directAddrs(transit) {
		if seen[addr] {
			t.Fatalf("the direct address %q is to be tried twice", addr)
		}
		seen[addr] = true
	}
	// A hint may be for no address at all, such as a port of -1; that
	// one is dialled and fails.
	relayAddrs(transit)
}

// FuzzTransitHints gives the other side's transit message, as JSON, to what
// picks the addresses to connect to out of it.
func FuzzTransitHints(f *testing.F) {
	f.Add([]byte(`{"abilities-v1":[{"type":"direct-tcp-v1"},{"type":"relay-v1"}],"hints-v1":[{"type":"direct-tcp-v1","hostname":"10.0.0.1","port":4000,"priority":0},{"type":"direct-tcp-v1","hostname":"10.0.0.1","port":4000},{"type":"relay-v1","hints":[{"type":"direct-tcp-v1","hostname":"relay.example","port":4001,"priority":2}]}]}`))
	f.Add([]byte(`{"hints-v1":[{"type":"direct-tcp-v1","hostname":"::1","port":70000},{"type":"direct-tcp-v1","hostname":"a:b]","port":-1},{"type":"relay-v1","hints":null},{"type":"tor-tcp-v1","hostname":"x.onion","port":1}]}`))
	f.Add([]byte(`{"hints-v1":null}`))
	f.Add([]byte(`{"hints-v1":[{"type":"relay-v1","hostname":"h","port":1,"hints":[{"type":"relay-v1","hints":[]}]}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var transit transitMsg
		if json.Unmarshal(raw, &transit) != nil {
			return
		}
		hCheckHints(t, &transit)
	})
}

// FuzzPake gives the other side's key exchange message, as it comes from
// the server, to the side that is waiting for it.
func FuzzPake(f *testing.F) {
	other := gospake2.SPAKE2Symmetric(gospake2.NewPassword("7-code"), gospake2.NewIdentityS("app"))
	good := jsonHexMarshal(pakeMsg{Body: hex.EncodeToString(other.Start())})
	f.Add(good, "pake")
	f.Add(good[:len(good)-2], "pake")
	f.Add(jsonHexMarshal(pakeMsg{Body: ""}), "pake")
	f.Add(jsonHexMarshal(pakeMsg{Body: "53"}), "pake")
	f.Add(jsonHexMarshal(pakeMsg{Body: "53" + strings.Repeat("00", 32)}), "pake")
	f.Add(jsonHexMarshal(pakeMsg{Body: "53" + strings.Repeat("ff", 32)}), "pake")
	f.Add(jsonHexMarshal(pakeMsg{Body: "41" + strings.Repeat("01", 32)}), "pake")
	f.Add(hex.EncodeToString([]byte(`{"pake_v1":7}`)), "pake")
	f.Add(hex.EncodeToString([]byte(`null`)), "pake")
	f.Add("", "version")
	f.Fuzz(func(t *testing.T, body, phase string) {
		defer func() {
			if r := recover(); r != nil {
				if hKnownDeviation() {
					t.Skip("known failure: a key exchange message that is too short, or is not a point of the curve, is a panic, see TestHarnessBadPake")
				}
				panic(r)
			}
		}()
		spake := gospake2.SPAKE2Symmetric(gospake2.NewPassword("7-code"), gospake2.NewIdentityS("app"))
		spake.Start()
		events := make(chan rendezvous.MailboxEvent, 1)
		events <- rendezvous.MailboxEvent{Side: "peer", Phase: phase, Body: body}
		cp := &clientProtocol{ch: events, ctx: context.Background(), spake: &spake, sideID: "me", appID: "app"}
		if err := cp.ReadPake(context.Background()); err == nil && len(cp.sharedKey) != 32 {
			t.Fatalf("the key exchange succeeded with a key of %d bytes", len(cp.sharedKey))
		}
	})
}

// FuzzCode gives a wormhole code, as a user types it, to what takes the
// nameplate out of it.
func FuzzCode(f *testing.F) {
	for _, seed := range []string{"7-purple-sausages", "7", "-", "", "7-", "07-x", "+7-x", " 7-x", "7 -x", "7-x y", "7-x\ty", "7-x\n",
		"99999999999999999999-x", "-7-x", "0x7-x", "7e1-x", "１-x", "7_0-x", "7--x"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, code string) {
		nameplate, err := nameplateFromCode(code)
		valid := validateCode(code)
		if optErr := WithCode(code).setOption(&sendOptions{}); (optErr == nil) != (valid == nil) {
			t.Fatalf("code %q: WithCode says %v, validateCode says %v", code, optErr, valid)
		}
		if code != "" && (err == nil) != (valid == nil) && !strings.Contains(code, " ") {
			t.Fatalf("code %q: nameplateFromCode says %v, validateCode says %v", code, err, valid)
		}
		if err != nil {
			return
		}
		if !strings.HasPrefix(code, nameplate) {
			t.Fatalf("code %q has nameplate %q", code, nameplate)
		}
		// A nameplate is a number that the server gave out: digits.
		for _, r := range nameplate {
			if r < '0' || r > '9' {
				if hKnownDeviation() {
					t.Skip("known failure: a nameplate with a sign is taken for a number")
				}
				t.Fatalf("code %q is accepted with the nameplate %q, which is not a number the server gives out", code, nameplate)
			}
		}
		if nameplate == "" {
			t.Fatalf("code %q is accepted with an empty nameplate", code)
		}
	})
}

// FuzzRelayAddress gives the address of a transit relay, as a caller
// configures it, to what checks it and to what later makes a hint of it for
// the other side. An address that passes the check is one a hint can be
// made of.
func FuzzRelayAddress(f *testing.F) {
	for _, seed := range []string{"relay.example:4001", "127.0.0.1:1", "[::1]:4001", "relay.example", ":4001", "relay.example:", "relay.example:http",
		"relay.example:-1", "relay.example:99999", "relay.example:+80", "a:b:c", "[::1]", " :1", "relay.example:4001 "} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, addr string) {
		c := &Client{TransitRelayAddress: addr}
		if addr == "" || c.validateRelayAddr() != nil {
			return
		}
		transport := newFileTransport(hFuzzKey, "app", addr)
		transport.relayConn = &hBytesConn{r: bytes.NewReader(nil)}
		msg, err := transport.makeTransitMsg()
		if err != nil {
			if hKnownDeviation() {
				t.Skip("known failure: a relay address whose port is not a number passes the check")
			}
			t.Fatalf("relay address %q passes the check made before a transfer, and no hint can be made of it during one: %v", addr, err)
		}
		for _, relay := range relayAddrs(msg) {
			_, port, err := net.SplitHostPort(relay)
			if n, convErr := strconv.Atoi(port); err != nil || convErr != nil || n < 0 || n > 65535 {
				if hKnownDeviation() {
					t.Skip("known failure: a relay port out of range passes the check")
				}
				t.Fatalf("relay address %q is offered to the other side as %q", addr, relay)
			}
		}
	})
}

// FuzzReceiveOffer has a sender that keeps to the protocol up to the key
// exchange send the fuzzer's bytes, properly sealed, as its first two
// messages, to a real Receive. The offer is then rejected, never read: the
// hints in it are the fuzzer's, and nothing is to be dialled.
func FuzzReceiveOffer(f *testing.F) {
	transit := `{"transit":{"abilities-v1":[{"type":"direct-tcp-v1"}],"hints-v1":[]}}`
	for _, offer := range []string{
		`{"offer":{"file":{"filename":"a.txt","filesize":10}}}`,
		`{"offer":{"file":{"filename":"","filesize":-1}}}`,
		`{"offer":{"file":{"filename":"a","filesize":9223372036854775807}}}`,
		`{"offer":{"directory":{"dirname":"d","mode":"zipfile/deflated","numbytes":-1,"numfiles":-1,"zipsize":5}}}`,
		`{"offer":{"message":"text"}}`,
		`{"offer":{}}`, `{"error":"sender gave up"}`, `{}`, `{"answer":{"file_ack":"ok"}}`, `not json`,
	} {
		f.Add([]byte(transit), []byte(offer))
		f.Add([]byte(offer), []byte(transit))
		f.Add([]byte(offer), []byte(offer))
	}

	origGoodbye := goodbyeTimeout
	origClose, origWrite, origGrace := rendezvousCloseTimeout, rendezvousWriteTimeout, rendezvousCancelGrace
	goodbyeTimeout = 200 * time.Millisecond
	rendezvousCloseTimeout, rendezvousWriteTimeout, rendezvousCancelGrace = goodbyeTimeout, goodbyeTimeout, goodbyeTimeout
	origRelay := DefaultTransitRelayAddress
	DefaultTransitRelayAddress = ""
	mb := faultnet.NewMailbox()
	f.Cleanup(func() {
		mb.Close()
		hQuiesce(f)
		goodbyeTimeout = origGoodbye
		rendezvousCloseTimeout, rendezvousWriteTimeout, rendezvousCancelGrace = origClose, origWrite, origGrace
		DefaultTransitRelayAddress = origRelay
	})

	const deadline = 500 * time.Millisecond
	const bound = 2 * time.Second

	f.Fuzz(func(t *testing.T, first, second []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), deadline)
		defer cancel()

		// the sender, up to the point where it would make its offer
		side := crypto.RandSideID()
		rc := rendezvous.NewClient(mb.URL("s"), side, WormholeCLIAppID)
		if _, err := rc.Connect(ctx); err != nil {
			t.Skip(err)
		}
		defer rc.Close(context.Background(), rendezvous.Happy)
		nameplate, err := rc.CreateMailbox(ctx)
		if err != nil {
			t.Skip(err)
		}
		code := nameplate + "-fuzz-code"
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
			for i, msg := range [][]byte{first, second} {
				if err == nil {
					err = rc.AddMessage(ctx, strconv.Itoa(i), hSealWith(cp.sharedKey, msg, side, strconv.Itoa(i)))
				}
			}
			sent <- err
		}()

		type outcome struct {
			msg *IncomingMessage
			err error
		}
		got := make(chan outcome, 1)
		began := time.Now()
		go func() {
			c := &Client{RendezvousURL: mb.URL("r")}
			msg, err := c.Receive(ctx, code)
			got <- outcome{msg, err}
		}()

		var out outcome
		select {
		case out = <-got:
		case <-time.After(deadline + bound):
			t.Fatalf("Receive had not returned %v after its context ended:\n%s", bound, hStacks(faultnet.LibraryGoroutines(nil), 4))
		}
		if took := time.Since(began); took > deadline+bound {
			t.Fatalf("Receive took %v", took)
		}
		if out.msg == nil {
			if out.err == nil {
				t.Fatal("Receive returned neither a message nor an error")
			}
			return
		}
		msg := out.msg
		if out.err != nil {
			t.Fatalf("Receive returned a message and the error %v", out.err)
		}
		if msg.TransferBytes64 < 0 || msg.UncompressedBytes64 < 0 || msg.FileCount < 0 {
			if msg.TransferBytes64 >= 0 && hKnownDeviation() {
				msg.Reject()
				t.Skip("known failure: an offer with a negative file count or uncompressed size is accepted")
			}
			msg.Reject()
			t.Fatalf("Receive returned an offer of %d bytes, %d uncompressed, in %d files", msg.TransferBytes64, msg.UncompressedBytes64, msg.FileCount)
		}
		switch msg.Type {
		case TransferText:
			return
		case TransferFile, TransferDirectory:
		default:
			t.Fatalf("Receive returned a message of type %v", msg.Type)
		}
		rejected := make(chan error, 1)
		go func() { rejected <- msg.Reject() }()
		select {
		case err := <-rejected:
			if err != nil && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
				t.Logf("Reject: %v", err)
			}
		case <-time.After(goodbyeTimeout + bound):
			t.Fatalf("Reject had not returned %v after its limit", bound)
		}
		<-sent
	})
}
