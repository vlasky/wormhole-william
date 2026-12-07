package wormhole

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/psanford/wormhole-william/internal/crypto"
	"github.com/psanford/wormhole-william/internal/rendezvoushooks"
	"github.com/psanford/wormhole-william/rendezvous"
)

// testHookReceiveRendezvous exists for tests only, and nothing else sets it.
// If set, it is given the rendezvous client of each Receive. Some tests
// need to wait until that client has learnt that its session failed, and
// only the client can tell them: when the connection to the server is
// lost, nothing on the wire shows when the client has noticed.
var testHookReceiveRendezvous func(*rendezvous.Client)

// Receive receives a message sent by a wormhole client.
//
// It returns an IncomingMessage with metadata about the payload being sent.
// To read the contents of the message call IncomingMessage.Read().
//
// A text message, once it has been received, is returned with a nil error
// even if the answer to the sender could not be sent or confirmed, or ctx
// is cancelled while that is tried.
func (c *Client) Receive(ctx context.Context, code string) (fr *IncomingMessage, returnErr error) {
	sideID := crypto.RandSideID()
	appID := c.appID()
	rc := rendezvous.NewClient(c.url(), sideID, appID)
	if testHookReceiveRendezvous != nil {
		testHookReceiveRendezvous(rc)
	}

	var clientProto *clientProtocol

	defer func() {
		mood := rendezvous.Errory
		if returnErr == nil {
			// don't close our connection in this case
			// wait until the user actually accepts the transfer
			return
		} else if returnErr == errDecryptFailed {
			mood = rendezvous.Scary
		}
		// The sender may be waiting for us, for our answer to its
		// offer for one.
		c.closeRendezvous(ctx, rc, mood, tellPeerOfFailure(clientProto, returnErr, "receiver"))
	}()

	_, err := rc.Connect(ctx)
	if err != nil {
		return nil, err
	}
	nameplate, err := nameplateFromCode(code)
	if err != nil {
		return nil, err
	}

	err = rc.AttachMailbox(ctx, nameplate)
	if err != nil {
		return nil, err
	}

	clientProto = newClientProtocol(ctx, rc, sideID, appID)

	err = clientProto.WritePake(ctx, code)
	if err != nil {
		return nil, err
	}

	err = clientProto.ReadPake(ctx)
	if err != nil {
		return nil, err
	}

	err = clientProto.WriteVersion(ctx)
	if err != nil {
		return nil, err
	}

	_, err = clientProto.ReadVersion()
	if err != nil {
		return nil, err
	}

	if c.VerifierOk != nil {
		verifier, err := clientProto.Verifier()
		if err != nil {
			return nil, err
		}

		if ok := c.VerifierOk(hex.EncodeToString(verifier)); !ok {
			errMsg := "sender rejected verification check, abandoned transfer"
			writeErr := clientProto.WriteAppData(ctx, &genericMessage{
				Error: &errMsg,
			})
			if writeErr != nil {
				return nil, writeErr
			}

			return nil, errors.New(errMsg)
		}
	}

	collector, err := clientProto.Collect(collectOffer, collectTransit)
	if err != nil {
		return nil, err
	}
	// For a file offer the collector is kept after this returns: while the
	// transfer is being set up it is how the sender's failure is heard.
	keepCollector := false
	defer func() {
		if !keepCollector {
			collector.close()
		}
	}()

	var offer offerMsg
	err = collector.waitFor(&offer)
	if err != nil {
		return nil, err
	}

	fr = &IncomingMessage{}

	if offer.Message != nil {
		answer := genericMessage{
			Answer: &answerMsg{
				MessageAck: "ok",
			},
		}

		// We have the text, and the caller gets it whatever becomes of
		// the answer, as with the reference client, which shows the
		// text before it answers. The answer may not go out, or its ack
		// may not come; the sender may have it all the same. Either
		// way the sender is told nothing more, and the goodbye is said
		// with the mood of a session that went wrong. A server that
		// does not ack is waited for no longer than the goodbye limit.
		answerCtx, stopAnswer := context.WithTimeout(ctx, c.goodbyeLimit())
		defer stopAnswer()
		err = clientProto.WriteAppData(answerCtx, &answer)
		if err != nil {
			c.closeRendezvous(answerCtx, rc, rendezvous.Errory, nil)
		} else {
			c.closeRendezvous(ctx, rc, rendezvous.Happy, nil)
		}

		text := *offer.Message
		fr.TransferBytes = len(text)
		fr.TransferBytes64 = int64(fr.TransferBytes)
		fr.UncompressedBytes = fr.TransferBytes
		fr.UncompressedBytes64 = fr.TransferBytes64

		fr.Type = TransferText
		fr.textReader = strings.NewReader(text)
		return fr, nil
	} else if offer.File != nil {
		fr.Type = TransferFile
		fr.Name = offer.File.FileName
		fr.TransferBytes = int(offer.File.FileSize)
		fr.TransferBytes64 = offer.File.FileSize
		fr.UncompressedBytes = int(offer.File.FileSize)
		fr.UncompressedBytes64 = offer.File.FileSize
		fr.FileCount = 1
		fr.ctx = ctx
	} else if offer.Directory != nil {
		fr.Type = TransferDirectory
		fr.Name = offer.Directory.Dirname
		fr.TransferBytes = int(offer.Directory.ZipSize)
		fr.TransferBytes64 = offer.Directory.ZipSize
		fr.UncompressedBytes = int(offer.Directory.NumBytes)
		fr.UncompressedBytes64 = offer.Directory.NumBytes
		fr.FileCount = int(offer.Directory.NumFiles)
		fr.ctx = ctx
	} else {
		return nil, errors.New("got non-file transfer offer")
	}

	if fr.TransferBytes64 < 0 {
		// The size is the sender's claim, and everything downstream
		// counts towards it.
		errStr := "invalid offer: negative size"
		clientProto.WriteAppData(ctx, &genericMessage{Error: &errStr})
		return nil, errors.New(errStr)
	}

	var gotTransitMsg transitMsg
	err = collector.waitFor(&gotTransitMsg)
	if err != nil {
		return nil, err
	}

	transitKey := deriveTransitKey(clientProto.sharedKey, appID)
	transport := newFileTransport(transitKey, appID, c.relayAddr())

	transitMsg, err := transport.makeTransitMsg()
	if err != nil {
		return nil, fmt.Errorf("make transit msg error: %s", err)
	}

	err = clientProto.WriteAppData(ctx, &genericMessage{
		Transit: transitMsg,
	})
	if err != nil {
		return nil, err
	}

	reject := func() error {
		defer collector.close()

		// The caller's context may already be cancelled, and the sender
		// should hear of the rejection all the same; but a server that
		// does not answer must not keep the caller here for ever. One
		// limit covers the message and the goodbye.
		byeCtx, cancel := context.WithTimeout(context.Background(), c.goodbyeLimit())
		defer cancel()

		var errStr = "transfer rejected"
		err := clientProto.WriteAppData(byeCtx, &genericMessage{
			Error: &errStr,
		})

		mood := rendezvous.Happy
		if err != nil {
			mood = rendezvous.Errory
		}
		rc.Close(byeCtx, mood)

		return err
	}

	// defer actually sending the "ok" message until
	// the caller does a read on the IncomingMessage object.
	acceptAndInitialize := func() (initErr error) {
		defer collector.close()
		defer func() {
			mood := rendezvous.Happy
			var tell func(context.Context)
			if initErr != nil {
				mood = rendezvous.Errory
				// We could not answer, or said "ok" and then could not
				// connect, or were cancelled. Either way the sender is
				// waiting, for the answer or for a connection, and has
				// to be told that it is not coming; it used to be left
				// waiting for ever. This holds even when sending the
				// answer failed: it may have reached the sender all
				// the same.
				tell = tellPeerOfFailure(clientProto, initErr, "receiver")
			}
			c.closeRendezvous(ctx, rc, mood, tell)
		}()

		answer := &genericMessage{
			Answer: &answerMsg{
				FileAck: "ok",
			},
		}
		// Cancelling the caller's context stops the answer being sent
		// and the connection attempts. The answer used to be sent under
		// a context of its own, which nothing could interrupt when the
		// server did not confirm it.
		connectCtx := ctx

		answerPhase := strconv.Itoa(clientProto.phaseCounter)
		err = clientProto.WriteAppData(connectCtx, answer)
		if err != nil {
			return err
		}

		// While we try to connect, the sender may give up, and say so
		// over the mailbox. Without this we kept trying a sender that
		// had gone until the attempts timed out. The same goes when the
		// server refuses the answer we just sent, which it does after
		// confirming it: the sender never had it and is not coming.
		//
		// Nothing else that happens to the rendezvous session stops the
		// attempts. The sender has our answer, and from here on the two
		// sides need only each other: the connection to the server may
		// be lost, the server may report some other error, or a message
		// that makes no sense may come over the mailbox, and the
		// transfer can still be made. A sender that gives up is heard
		// for as long as the connection to the server lasts, also once
		// the session has failed.
		tryCtx, stopTrying := context.WithCancelCause(connectCtx)
		defer stopTrying(nil)
		go func() {
			// This returns when the session fails; it is not an answer
			// that is waited for.
			var never answerMsg
			err := collector.waitFor(&never)
			if phase, refused := rendezvoushooks.RefusedMessage(err); refused && phase == answerPhase {
				stopTrying(err)
				return
			}
			err = collector.waitForEnd()
			var fromPeer *peerError
			if errors.As(err, &fromPeer) {
				stopTrying(err)
			}
		}()

		conn, err := transport.connect(tryCtx, &gotTransitMsg)
		if err != nil || conn == nil {
			if ctxErr := connectCtx.Err(); ctxErr != nil {
				return ctxErr
			}
			if cause := context.Cause(tryCtx); cause != nil {
				return cause
			}
			if err != nil {
				return err
			}
			return errors.New("failed to establish connection")
		}
		if err := connectCtx.Err(); err != nil {
			// cancelled just as the connection was made
			conn.Close()
			return err
		}

		// Cancelling the caller's context closes the connection, which is
		// what interrupts a Read that is waiting on a stalled sender.
		stopCloseOnCancel := context.AfterFunc(connectCtx, func() {
			conn.Close()
		})

		cryptor := newTransportCryptor(conn, transitKey, "transit_record_sender_key", "transit_record_receiver_key")

		// A Read that finds the context cancelled closes the connection
		// without waiting for this one, so it may look at the same time.
		fr.mu.Lock()
		fr.stopCloseOnCancel = stopCloseOnCancel
		fr.cryptor = cryptor
		fr.sha256 = sha256.New()
		fr.mu.Unlock()
		return nil
	}

	fr.initializeTransfer = acceptAndInitialize
	fr.rejectTransfer = reject

	// A caller that is cancelled before it has read or rejected never
	// reaches either of those, and they are what close the rendezvous
	// connection.
	fr.stopAbandon = context.AfterFunc(ctx, func() {
		if fr.claimed.CompareAndSwap(false, true) {
			// The sender is waiting for an answer to its offer.
			collector.close()
			c.closeRendezvous(ctx, rc, rendezvous.Errory, tellPeerOfFailure(clientProto, ctx.Err(), "receiver"))
		}
	})
	keepCollector = true

	return fr, nil
}

// A IncomingMessage contains information about a payload sent to this wormhole client.
//
// The Type field indicates if the sender sent a single file or a directory.
// If the Type is TransferDirectory then reading from the IncomingMessage will
// read a zip file of the contents of the directory.
type IncomingMessage struct {
	// Name is the name of the file or directory being transferred.
	Name string
	// The type of file transfer being offered.
	Type TransferType
	// Deprecated: TransferBytes has been replaced with with TransferBytes64
	// to allow transfer of >2 GiB files on 32 bit systems
	TransferBytes int
	// TransferBytes64 is the offered size of the file transfer from the peer.
	// This is expected to be the number of bytes sent over the network to
	// perform the file transfer, however a malicious client could lie about this.
	// The primary purpose of this field is to allow the user to choose to accept
	// or reject the transfer if the file size is unexpected.
	//
	// For client implementation convenience, TransferBytes64 is also set for text messages.
	// Note that the message has already been fully transferred by the time this value is known.
	TransferBytes64 int64
	// Deprecated: UncompressedBytes has been replaced with UncompressedBytes64
	// to allow transfers of > 2 GiB files on 32 bit systems
	UncompressedBytes int
	// UncompressedBytes64 is the offered size of the files on disk post decompression.
	// This is sent from the peer as part of the offer and a malicious peer could lie
	// about this.
	// The primary purpose of this field is to allow the user to choose to accept
	// or reject the transfer if the file size is unexpected.
	//
	// For client implementation convenience, UncompressedBytes64 is also set for text messages.
	// Note that the message has already been fully transferred by the time this value is known.
	UncompressedBytes64 int64
	// FileCount is the number of files in a TransferDirectory offer. This is sent
	// as part of the offer from the peer and a malicious peer could lie about this.
	FileCount int

	textReader io.Reader

	// reading is held by the one Read that is at work: Read may be called
	// from several goroutines, and the others wait for it. It is a channel
	// and not a mutex so that the wait ends when the context is cancelled,
	// whatever the Read that holds it is doing. It is made on first use,
	// under mu.
	reading chan struct{}

	// mu guards transferInitialized and readErr, which decide whether a
	// Read or a Reject gets the transfer, and writes to cryptor, sha256 and
	// stopCloseOnCancel. It is never held across anything that waits: not
	// while the transfer is set up, rejected or read from.
	mu sync.Mutex

	transferInitialized bool
	initializeTransfer  func() error
	rejectTransfer      func() error

	// cryptor and sha256 are set, under mu, by the Read that sets up the
	// transfer, and used by the Read that holds reading. Anything else
	// reads cryptor under mu.
	cryptor   *transportCryptor
	buf       []byte
	readCount int64
	// recvCount is the number of bytes received from the sender, of which
	// readCount have been handed to the caller.
	recvCount int64
	sha256    hash.Hash

	ackOnEOF bool

	// claimed is set by whichever comes first: the first Read, Reject,
	// or the cancellation of the context before either. That one owns
	// the rendezvous connection from then on.
	claimed     atomic.Bool
	stopAbandon func() bool

	// readErr is the error that ended the transfer, which every later Read
	// returns. It is set once, see setReadErr, except by Reject, which
	// sets it only when it is not set. Guarded by mu.
	readErr error

	ctx context.Context
	// stopCloseOnCancel detaches the transit connection from ctx. It is
	// called when the transfer ends, so that a long-lived context does not
	// keep a reference to every connection it ever carried.
	stopCloseOnCancel func() bool
}

// errTransferRejected is what Read returns once Reject has been called.
var errTransferRejected = errors.New("the transfer was rejected")

// Read the decrypted contents sent to this client.
//
// Read and Reject may be called from several goroutines. Reads take turns,
// and one that is waiting for its turn, or for the sender, returns when the
// context passed to Receive is cancelled.
func (f *IncomingMessage) Read(p []byte) (int, error) {
	switch f.Type {
	case TransferText:
		if err := f.beginRead(); err != nil {
			return 0, err
		}
		defer f.endRead()
		return f.readText(p)
	case TransferFile, TransferDirectory:
		if err := f.beginRead(); err != nil {
			return 0, err
		}
		defer f.endRead()
		return f.readCrypt(p)
	default:
		if err := f.getReadErr(); err != nil {
			return 0, err
		}
		return 0, fmt.Errorf("unknown Receiver type %d", f.Type)
	}
}

func (f *IncomingMessage) readText(p []byte) (int, error) {
	return f.textReader.Read(p)
}

// Reject an incoming file or directory transfer. This must be
// called before any calls to Read. This does nothing for
// text message transfers.
func (f *IncomingMessage) Reject() error {
	switch f.Type {
	case TransferFile, TransferDirectory:
	default:
		return errors.New("can only reject File and Directory transfers")
	}

	f.mu.Lock()
	if f.readErr != nil {
		err := f.readErr
		f.mu.Unlock()
		return err
	}

	if f.transferInitialized {
		f.mu.Unlock()
		return errors.New("cannot Reject after calls to Read")
	}

	f.transferInitialized = true
	// A Read after this has nothing to read from. It is recorded before
	// the sender is told, so that a Read made meanwhile gets it too.
	f.readErr = errTransferRejected
	f.mu.Unlock()

	if !f.claim() {
		// The context was cancelled first, and the sender has been told
		// that the receiver cancelled: the offer is declined either way.
		return nil
	}

	return f.rejectTransfer()
}

// claim takes the transfer for the caller. It reports false when the
// context was cancelled first and the transfer has been given up.
func (f *IncomingMessage) claim() bool {
	if !f.claimed.CompareAndSwap(false, true) {
		return false
	}
	if f.stopAbandon != nil {
		f.stopAbandon()
	}
	return true
}

// getReadErr returns the error that ended the transfer, if it has ended.
func (f *IncomingMessage) getReadErr() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.readErr
}

// setReadErr records err as the error that ended the transfer, unless one
// is on record already: the first one stands, since a Read may have returned
// it. It returns the error on record, which is what the caller is to return.
func (f *IncomingMessage) setReadErr(err error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readErr == nil {
		f.readErr = err
	}
	return f.readErr
}

// beginRead waits for the caller's turn to read, which endRead gives up. It
// returns an error, without the turn, if the transfer has ended or the
// context is cancelled, before or during the wait. It does not wait for a
// Read that is held up by the sender: after a cancellation every Read
// returns, in whatever order they were made.
func (f *IncomingMessage) beginRead() error {
	f.mu.Lock()
	if f.reading == nil {
		f.reading = make(chan struct{}, 1)
	}
	reading := f.reading
	f.mu.Unlock()

	if err := f.endedOrCancelled(); err != nil {
		return err
	}

	var cancelled <-chan struct{}
	if f.ctx != nil {
		cancelled = f.ctx.Done()
	}
	select {
	case reading <- struct{}{}:
	case <-cancelled:
		return f.endedOrCancelled()
	}

	// The Read before this one may have ended the transfer.
	if err := f.endedOrCancelled(); err != nil {
		<-reading
		return err
	}
	return nil
}

func (f *IncomingMessage) endRead() {
	<-f.reading
}

// endedOrCancelled returns the error that ended the transfer. If there is
// none and the context is cancelled, that ends it: the transit connection
// is closed, which also releases a Read that is waiting on it.
func (f *IncomingMessage) endedOrCancelled() error {
	if err := f.getReadErr(); err != nil {
		return err
	}
	if f.ctx == nil {
		// a text message
		return nil
	}
	// The context is the caller's, and its methods are not called with
	// mu held: they may do anything, call Reject for one.
	ctxErr := f.ctx.Err()
	if ctxErr == nil {
		return nil
	}
	err := f.setReadErr(ctxErr)
	f.endTransit()
	return err
}

// startRead reports whether the calling Read is the one that has to set up
// the transfer. It returns an error if the transfer has ended, which
// includes a Reject that got in first.
func (f *IncomingMessage) startRead() (initialize bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.readErr != nil {
		return false, f.readErr
	}
	if f.transferInitialized {
		return false, nil
	}
	f.transferInitialized = true
	return true, nil
}

// readCrypt is called with the caller's turn to read, see beginRead, which
// has checked that the transfer has not ended.
func (f *IncomingMessage) readCrypt(p []byte) (int, error) {
	initialize, err := f.startRead()
	if err != nil {
		return 0, err
	}

	if initialize {
		var err error
		if f.claim() {
			err = f.initializeTransfer()
		} else {
			err = f.ctx.Err()
		}
		if err != nil {
			// Remember it: a later Read must get this error again and
			// not go on to use a transfer that was never set up.
			return 0, f.setReadErr(err)
		}
		if err := f.ctx.Err(); err != nil {
			// Cancelled while the goodbye to the rendezvous server was
			// under way, after the transit connection was made. The
			// cancel has closed that connection. For an empty file no
			// read would find that out, and the acknowledgement that
			// cannot be sent would pass for a clean end.
			err = f.setReadErr(err)
			f.endTransit()
			return 0, err
		}
	}

	// For an empty file the sender sends no records, so nothing is read
	// and we go straight to the acknowledgement.
	if len(f.buf) == 0 && f.recvCount < f.TransferBytes64 {
		rec, err := f.cryptor.readRecord()
		if err != nil {
			f.endTransit()
			if ctxErr := f.ctx.Err(); ctxErr != nil {
				// The read failed because cancelling the context
				// closed the connection: report the cause.
				err = ctxErr
			} else if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, f.setReadErr(err)
		}

		f.recvCount += int64(len(rec))
		if f.recvCount > f.TransferBytes64 {
			// More than was offered. The size in the offer is what the
			// user agreed to and what the caller sized things by; data
			// beyond it is not delivered, and the transfer is not
			// acknowledged.
			f.endTransit()
			err := fmt.Errorf("sender sent more than the %d bytes it offered", f.TransferBytes64)
			return 0, f.setReadErr(err)
		}
		f.buf = rec
	}

	n := copy(p, f.buf)
	f.buf = f.buf[n:]
	f.readCount += int64(n)
	f.sha256.Write(p[:n])

	if f.readCount >= f.TransferBytes64 {
		if f.ackOnEOF && (n > 0 || len(p) == 0) {
			// These are the last bytes. The acknowledgement waits for
			// the caller to come back, which it does once it has dealt
			// with them.
			return n, nil
		}

		// If the transfer was ended meanwhile, by a Read that found the
		// context cancelled, that stands, and is what later Reads go
		// on returning. The sender is then not told that all is well:
		// it must not hear "ok" for a transfer that this side reports
		// as cancelled.
		ended := f.setReadErr(io.EOF)
		if ended == io.EOF {
			sum := f.sha256.Sum(nil)
			ack := fileTransportAck{
				Ack:    "ok",
				SHA256: hex.EncodeToString(sum),
			}

			// If this cannot be sent the sender reports a failure, but
			// the data is all here, and the caller gets a clean end all
			// the same.
			msg, _ := json.Marshal(ack)
			f.cryptor.writeRecord(msg)
		}
		f.endTransit()

		if n == 0 && len(p) > 0 {
			return 0, ended
		}
	}

	return n, nil
}

// AckOnEOF changes when the sender is told that the transfer succeeded.
//
// By default the acknowledgement is sent by the Read call that returns the
// last bytes of the file, before the caller has done anything with them. If
// the caller then fails to store them, a full disk for example, the sender
// has already been told that all is well.
//
// After AckOnEOF the acknowledgement is sent by the following Read call
// instead, the one that reports the end of the data, as io.Copy and
// io.ReadAll make. A caller that cannot store the data stops reading and
// cancels the context passed to Receive; the sender then sees the transfer
// fail.
//
// The caller must therefore read until Read reports io.EOF: one that stops
// after the last byte never acknowledges the transfer, and the sender waits.
//
// It must be called before the first Read.
func (f *IncomingMessage) AckOnEOF() {
	f.ackOnEOF = true
}

// endTransit closes the transit connection and detaches it from the context.
//
// It may be called while a Read is at work, which that Read then sees as a
// failed connection.
func (f *IncomingMessage) endTransit() {
	f.mu.Lock()
	stopCloseOnCancel := f.stopCloseOnCancel
	cryptor := f.cryptor
	f.mu.Unlock()

	if stopCloseOnCancel != nil {
		stopCloseOnCancel()
	}
	if cryptor != nil {
		cryptor.Close()
	}
}
