package wormhole

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"strconv"
	"time"

	"github.com/psanford/wormhole-william/internal/crypto"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/nacl/secretbox"
)

type fileTransportAck struct {
	Ack    string `json:"ack"`
	SHA256 string `json:"sha256"`
}

type TransferType int

const (
	TransferFile TransferType = iota + 1
	TransferDirectory
	TransferText
)

func (tt TransferType) String() string {
	switch tt {
	case TransferFile:
		return "TransferFile"
	case TransferDirectory:
		return "TransferDirectory"
	case TransferText:
		return "TransferText"
	default:
		return fmt.Sprintf("TransferTypeUnknown<%d>", tt)
	}
}

type transportCryptor struct {
	conn           net.Conn
	prefixBuf      []byte
	nextReadNonce  *big.Int
	nextWriteNonce uint64
	err            error
	readKey        [32]byte
	writeKey       [32]byte
}

func newTransportCryptor(c net.Conn, transitKey []byte, readPurpose, writePurpose string) *transportCryptor {
	r := hkdf.New(sha256.New, transitKey, nil, []byte(readPurpose))
	var readKey [32]byte
	_, err := io.ReadFull(r, readKey[:])
	if err != nil {
		panic(err)
	}

	r = hkdf.New(sha256.New, transitKey, nil, []byte(writePurpose))
	var writeKey [32]byte
	_, err = io.ReadFull(r, writeKey[:])
	if err != nil {
		panic(err)
	}

	return &transportCryptor{
		conn:          c,
		prefixBuf:     make([]byte, 4+crypto.NonceSize),
		nextReadNonce: big.NewInt(0),
		readKey:       readKey,
		writeKey:      writeKey,
	}
}
func (d *transportCryptor) Close() error {
	return d.conn.Close()
}

// maxRecordSize is the longest transit record, nonce and authenticator
// included, that readRecord accepts: 64 MiB of content, which is the upper
// limit the transit specification recommends. File senders use records of a
// few kilobytes (this one sends 16 KiB).
const maxRecordSize = 64<<20 + crypto.NonceSize + secretbox.Overhead

func (d *transportCryptor) readRecord() ([]byte, error) {
	if d.err != nil {
		return nil, d.err
	}
	_, err := io.ReadFull(d.conn, d.prefixBuf)
	if err != nil {
		d.err = err
		return nil, d.err
	}

	l := binary.BigEndian.Uint32(d.prefixBuf[:4])
	// The length is read before anything has been authenticated, so it
	// must be checked before it sizes a buffer: one too small to hold the
	// nonce and the authenticator would make the subtraction below wrap
	// around, and a large one would have us allocate up to 4 GiB.
	if l < crypto.NonceSize+secretbox.Overhead || l > maxRecordSize {
		d.err = fmt.Errorf("received record with invalid length %d", l)
		return nil, d.err
	}

	var nonce [24]byte
	copy(nonce[:], d.prefixBuf[4:])

	var bigNonce big.Int
	bigNonce.SetBytes(nonce[:])

	if bigNonce.Cmp(d.nextReadNonce) != 0 {
		d.err = errors.New("received out-of-order record")
		return nil, d.err
	}

	d.nextReadNonce.Add(d.nextReadNonce, big.NewInt(1))

	sealedMsg := make([]byte, l-crypto.NonceSize)
	_, err = io.ReadFull(d.conn, sealedMsg)
	if err != nil {
		d.err = err
		return nil, d.err
	}

	out, ok := secretbox.Open(nil, sealedMsg, &nonce, &d.readKey)
	if !ok {
		d.err = errDecryptFailed
		return nil, d.err
	}

	return out, nil
}

func (d *transportCryptor) writeRecord(msg []byte) error {
	var nonce [crypto.NonceSize]byte

	if d.nextWriteNonce == math.MaxUint64 {
		panic("Nonce exhaustion")
	}

	binary.BigEndian.PutUint64(nonce[crypto.NonceSize-8:], d.nextWriteNonce)
	d.nextWriteNonce++

	sealedMsg := secretbox.Seal(nil, msg, &nonce, &d.writeKey)

	nonceAndSealedMsg := append(nonce[:], sealedMsg...)

	// we do an explit cast to int64 to avoid compilation failures
	// for 32bit systems.
	nonceAndSealedMsgSize := int64(len(nonceAndSealedMsg))

	if nonceAndSealedMsgSize >= math.MaxUint32 {
		panic(fmt.Sprintf("writeRecord too large: %d", len(nonceAndSealedMsg)))
	}

	l := make([]byte, 4)
	binary.BigEndian.PutUint32(l, uint32(len(nonceAndSealedMsg)))

	lenNonceAndSealedMsg := append(l, nonceAndSealedMsg...)

	_, err := d.conn.Write(lenNonceAndSealedMsg)
	return err
}

func newFileTransport(transitKey []byte, appID, relayAddr string) *fileTransport {
	return &fileTransport{
		transitKey:  transitKey,
		appID:       appID,
		relayAddr:   relayAddr,
		relaySideID: crypto.RandHex(8),
	}
}

type fileTransport struct {
	// offeredDirect is set by makeTransitMsg when it gave the other side
	// an address for our listener.
	offeredDirect bool
	listener      net.Listener
	relayConn     net.Conn
	relayAddr     string
	transitKey    []byte
	appID         string

	// relaySideID identifies this end to a relay. It is the same on every
	// connection we make: a relay pairs two connections that present the
	// same token with different sides, so with a side per connection it
	// could pair two of ours with each other.
	relaySideID string
}

// close releases the listener and the relay connection, whether or not they
// came to be used.
func (t *fileTransport) close() {
	if t.listener != nil {
		t.listener.Close()
	}
	if t.relayConn != nil {
		t.relayConn.Close()
	}
}

var (
	// How long a connection to a peer's direct hint, or to the relay it
	// named, may take to be established. It is also how long the direct
	// hints are given before the relay is tried as well.
	directConnectTimeout = 5 * time.Second
	relayConnectTimeout  = 5 * time.Second

	// How long the transit handshake may take once a connection is
	// established. The peer decides when to start and when to confirm: a
	// sender starts only once it has heard our answer, and one that is
	// suspended meanwhile starts when it wakes. The limit is there so that
	// a host which accepts the connection and never speaks is not waited
	// on for ever, which it was while there was none; it is not meant to
	// hurry a real peer.
	transitHandshakeTimeout = 5 * time.Minute

	// How long a relay may take to report that the peer is connected to
	// it too. A sender is on its relay before it makes the offer, or joins
	// it within a few seconds, so a relay that has nobody to pair us with
	// by now is not going to: the sender has gone. This used to be part of
	// the 5 seconds allowed for connecting to the relay.
	relayPairTimeout = 15 * time.Second

	// How long a sender may take to connect to its own transit relay.
	relayListenTimeout = 30 * time.Second
)

// directAddrs returns the addresses of the peer's direct hints.
func directAddrs(otherTransit *transitMsg) []string {
	var addrs []string
	seen := make(map[string]struct{})

	for _, hint := range otherTransit.HintsV1 {
		if hint.Type == "direct-tcp-v1" {
			addr := net.JoinHostPort(hint.Hostname, strconv.Itoa(hint.Port))

			// if the other peer sends multiple hints for the same address, only attempt
			// one connection
			if _, exists := seen[addr]; exists {
				continue
			}
			seen[addr] = struct{}{}

			addrs = append(addrs, addr)
		}
	}

	return addrs
}

// relayAddrs returns the addresses of the relays the peer named.
func relayAddrs(otherTransit *transitMsg) []string {
	var addrs []string

	for _, outerHint := range otherTransit.HintsV1 {
		if outerHint.Type == "relay-v1" {
			for _, innerHint := range outerHint.Hints {
				if innerHint.Type == "direct-tcp-v1" {
					addrs = append(addrs, net.JoinHostPort(innerHint.Hostname, strconv.Itoa(innerHint.Port)))
				}
			}
		}
	}

	return addrs
}

// connect establishes the transit connection to the peer described by
// otherTransit. It returns a nil connection, and no error, if no attempt
// completed the transit handshake.
//
// The direct hints are tried first. If none of them has produced a
// connection after directConnectTimeout, the relay hints are tried as well,
// without giving up on the direct ones: a direct attempt may simply be slow,
// and may equally be a host that accepted the connection and will never
// speak, which cannot be told apart from outside. Whichever attempt
// completes the handshake first wins.
//
// Every attempt is over by the time connect returns. Each is limited by the
// connect and handshake timeouts, and all are cancelled when one has won or
// when ctx is cancelled. Cancelling an attempt closes its connection, which
// is what gets it out of a blocked read.
func (t *fileTransport) connect(ctx context.Context, otherTransit *transitMsg) (net.Conn, error) {
	return t.connectAddrs(ctx, directAddrs(otherTransit), relayAddrs(otherTransit))
}

func (t *fileTransport) connectAddrs(ctx context.Context, direct, relay []string) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	successChan := make(chan net.Conn)
	failChan := make(chan string)

	// the number of attempts that have not reported back yet
	var pending int

	for _, addr := range direct {
		pending++
		go t.connectToSingleHost(ctx, addr, successChan, failChan)
	}

	relayStarted := false
	startRelay := func() {
		if relayStarted || ctx.Err() != nil {
			return
		}
		relayStarted = true

		for _, addr := range relay {
			pending++
			go t.connectToRelay(ctx, addr, successChan, failChan)
		}
	}

	var relayTimer <-chan time.Time
	if pending == 0 {
		startRelay()
	} else {
		timer := time.NewTimer(directConnectTimeout)
		defer timer.Stop()
		relayTimer = timer.C
	}

	var conn net.Conn

	for pending > 0 {
		select {
		case <-failChan:
			pending--
			if pending == 0 && conn == nil {
				// every direct attempt has failed: no need to wait
				startRelay()
			}
		case c := <-successChan:
			pending--
			if conn != nil {
				// the peer picks a single connection, but if it ever
				// confirmed a second one, don't leak it
				c.Close()
				continue
			}
			conn = c
			// we have our connection: stop the remaining attempts, and
			// start no more
			relayStarted = true
			cancel()
		case <-relayTimer:
			relayTimer = nil
			if conn == nil {
				startRelay()
			}
		}
	}

	return conn, nil
}

// closeOnCancel closes conn if ctx is cancelled before the returned stop
// function is called. stop reports whether it got there first, i.e. whether
// conn is still open and now belongs to the caller.
func closeOnCancel(ctx context.Context, conn net.Conn) (stop func() bool) {
	return context.AfterFunc(ctx, func() {
		conn.Close()
	})
}

// dialTransit connects to addr, allowing timeout for the connection to be
// established and transitHandshakeTimeout, from then, for the handshake that
// follows. The returned stop function is closeOnCancel's.
func dialTransit(ctx context.Context, addr string, timeout time.Duration) (conn net.Conn, stop func() bool, err error) {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var d net.Dialer
	conn, err = d.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}

	conn.SetDeadline(time.Now().Add(transitHandshakeTimeout))
	return conn, closeOnCancel(ctx, conn), nil
}

func (t *fileTransport) connectToRelay(ctx context.Context, addr string, successChan chan net.Conn, failChan chan string) {
	conn, stop, err := dialTransit(ctx, addr, relayConnectTimeout)
	if err != nil {
		failChan <- addr
		return
	}

	// first the relay's "ok", then the handshake with the peer behind it
	conn.SetDeadline(time.Now().Add(relayPairTimeout))

	_, err = conn.Write(t.relayHandshakeHeader())
	if err != nil {
		stop()
		conn.Close()
		failChan <- addr
		return
	}
	gotOk := make([]byte, 3)
	_, err = io.ReadFull(conn, gotOk)
	if err != nil {
		stop()
		conn.Close()
		failChan <- addr
		return
	}

	if !bytes.Equal(gotOk, []byte("ok\n")) {
		stop()
		conn.Close()
		failChan <- addr
		return
	}

	conn.SetDeadline(time.Now().Add(transitHandshakeTimeout))

	t.directRecvHandshake(addr, conn, stop, successChan, failChan)
}

func (t *fileTransport) connectToSingleHost(ctx context.Context, addr string, successChan chan net.Conn, failChan chan string) {
	conn, stop, err := dialTransit(ctx, addr, directConnectTimeout)
	if err != nil {
		failChan <- addr
		return
	}

	t.directRecvHandshake(addr, conn, stop, successChan, failChan)
}

// directRecvHandshake runs the receiving side of the transit handshake on
// conn and reports the outcome on successChan or failChan. stop is the
// function closeOnCancel returned for conn.
func (t *fileTransport) directRecvHandshake(addr string, conn net.Conn, stop func() bool, successChan chan net.Conn, failChan chan string) {
	expectHeader := t.senderHandshakeHeader()

	gotHeader := make([]byte, len(expectHeader))

	_, err := io.ReadFull(conn, gotHeader)
	if err != nil {
		stop()
		conn.Close()
		failChan <- addr
		return
	}

	if subtle.ConstantTimeCompare(gotHeader, expectHeader) != 1 {
		stop()
		conn.Close()
		failChan <- addr
		return
	}

	_, err = conn.Write(t.receiverHandshakeHeader())
	if err != nil {
		stop()
		conn.Close()
		failChan <- addr
		return
	}

	gotGo := make([]byte, 3)
	_, err = io.ReadFull(conn, gotGo)
	if err != nil {
		stop()
		conn.Close()
		failChan <- addr
		return
	}

	if !bytes.Equal(gotGo, []byte("go\n")) {
		stop()
		conn.Close()
		failChan <- addr
		return
	}

	if !stop() {
		// cancelled while the handshake was finishing: the connection
		// has been closed under us
		failChan <- addr
		return
	}

	// the handshake is done; the transfer itself has no time limit
	conn.SetDeadline(time.Time{})

	successChan <- conn
}

func (t *fileTransport) makeTransitMsg() (*transitMsg, error) {
	msg := transitMsg{
		AbilitiesV1: []transitAbility{
			{
				Type: "direct-tcp-v1",
			},
			{
				Type: "relay-v1",
			},
		},
		// make a slice so this jsons to [] and not null
		HintsV1: make([]transitHintsV1, 0),
	}

	if t.listener != nil {
		_, portStr, err := net.SplitHostPort(t.listener.Addr().String())
		if err != nil {
			return nil, err
		}

		port, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("port isn't an integer? %s", portStr)
		}

		addrs := nonLocalhostAddresses()
		t.offeredDirect = len(addrs) > 0

		for _, addr := range addrs {
			msg.HintsV1 = append(msg.HintsV1, transitHintsV1{
				Type:     "direct-tcp-v1",
				Priority: 0.0,
				Hostname: addr,
				Port:     port,
			})
		}
	}

	if t.relayConn != nil {
		relayHost, portStr, err := net.SplitHostPort(t.relayAddr)
		if err != nil {
			return nil, err
		}

		relayPort, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("port isn't an integer? %s", portStr)
		}

		msg.HintsV1 = append(msg.HintsV1, transitHintsV1{
			Type: "relay-v1",
			Hints: []transitHintsV1Hint{
				{
					Type:     "direct-tcp-v1",
					Priority: 2.0,
					Hostname: relayHost,
					Port:     relayPort,
				},
			},
		})
	}

	return &msg, nil
}

func (t *fileTransport) senderHandshakeHeader() []byte {
	purpose := "transit_sender"

	r := hkdf.New(sha256.New, t.transitKey, nil, []byte(purpose))
	out := make([]byte, 32)

	_, err := io.ReadFull(r, out)
	if err != nil {
		panic(err)
	}

	return []byte(fmt.Sprintf("transit sender %x ready\n\n", out))
}

func (t *fileTransport) receiverHandshakeHeader() []byte {
	purpose := "transit_receiver"

	r := hkdf.New(sha256.New, t.transitKey, nil, []byte(purpose))
	out := make([]byte, 32)

	_, err := io.ReadFull(r, out)
	if err != nil {
		panic(err)
	}

	return []byte(fmt.Sprintf("transit receiver %x ready\n\n", out))
}

func (t *fileTransport) relayHandshakeHeader() []byte {
	purpose := "transit_relay_token"

	r := hkdf.New(sha256.New, t.transitKey, nil, []byte(purpose))
	out := make([]byte, 32)

	_, err := io.ReadFull(r, out)
	if err != nil {
		panic(err)
	}

	return []byte(fmt.Sprintf("please relay %x for side %s\n", out, t.relaySideID))
}

// Test option to disable local listeners
var testDisableLocalListener bool

func (t *fileTransport) listen() error {
	if testDisableLocalListener {
		return nil
	}

	l, err := net.Listen("tcp", ":0")
	if err != nil {
		return err
	}

	t.listener = l
	return nil
}

// dialRelay connects the sender to its transit relay. Tests replace it.
var dialRelay = func(ctx context.Context, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: relayListenTimeout}
	return d.DialContext(ctx, "tcp", addr)
}

func (t *fileTransport) listenRelay(ctx context.Context) error {
	if t.relayAddr == "" {
		return nil
	}
	conn, err := dialRelay(ctx, t.relayAddr)
	if err != nil {
		return fmt.Errorf("connect to transit relay: %w", err)
	}

	_, err = conn.Write(t.relayHandshakeHeader())
	if err != nil {
		conn.Close()
		return err
	}

	t.relayConn = conn
	return nil
}

func (t *fileTransport) waitForRelayPeer(conn net.Conn, cancelCh chan struct{}) error {
	okCh := make(chan struct{})
	watcherGone := make(chan struct{})
	go func() {
		defer close(watcherGone)
		select {
		case <-cancelCh:
			conn.Close()
		case <-okCh:
		}
	}()

	// The watcher must be gone before the connection is used any further.
	// Left running, it could find both channels ready once this connection
	// had gone on to win, which closes cancelCh, and then close the winner:
	// the sender failed with "use of closed network connection" on a
	// transfer that had just been set up.
	defer func() {
		close(okCh)
		<-watcherGone
	}()

	gotOk := make([]byte, 3)
	_, err := io.ReadFull(conn, gotOk)
	if err != nil {
		conn.Close()
		return err
	}

	if !bytes.Equal(gotOk, []byte("ok\n")) {
		conn.Close()
		return errors.New("got non ok status from relay server")
	}

	return nil
}

// reachableDirectly reports whether the receiver was given an address of
// ours to connect to. A listener alone is not enough: on a host with no
// address but loopback it is open and nothing was offered for it, and the
// relay is then the only way in.
func (t *fileTransport) reachableDirectly() bool {
	return t.listener != nil && t.offeredDirect
}

func (t *fileTransport) acceptConnection(ctx context.Context) (net.Conn, error) {
	readyCh := make(chan net.Conn)
	cancelCh := make(chan struct{})
	// Room for one error from each of the two goroutines below: neither
	// may be left blocked on it after this function has returned.
	acceptErrCh := make(chan error, 2)

	if t.relayConn != nil {
		go func() {
			waitErr := t.waitForRelayPeer(t.relayConn, cancelCh)
			if waitErr != nil {
				if !t.reachableDirectly() {
					// The relay was the only way in, and it is gone.
					select {
					case acceptErrCh <- fmt.Errorf("transit relay: %w", waitErr):
					default:
					}
				}
				return
			}
			if !t.handleIncomingConnection(t.relayConn, readyCh, cancelCh) && !t.reachableDirectly() {
				// The relay paired us with something that did not
				// complete the handshake, and a relay connection
				// is good for one pairing.
				select {
				case acceptErrCh <- errors.New("transit relay: the peer did not complete the handshake"):
				default:
				}
			}
		}()
	}

	if t.listener != nil {
		defer t.listener.Close()

		go func() {
			for {
				conn, err := t.listener.Accept()
				if err == io.EOF {
					break
				} else if err != nil {
					acceptErrCh <- err
					break
				}

				go t.handleIncomingConnection(conn, readyCh, cancelCh)
			}
		}()
	}

	select {
	case <-ctx.Done():
		close(cancelCh)
		return nil, ctx.Err()
	case acceptErr := <-acceptErrCh:
		close(cancelCh)
		return nil, acceptErr
	case conn := <-readyCh:
		close(cancelCh)
		_, err := conn.Write([]byte("go\n"))
		if err != nil {
			conn.Close()
			return nil, err
		}

		return conn, nil
	}
}

// handleIncomingConnection plays the sender's side of the handshake on
// conn. It reports false when the handshake failed.
func (t *fileTransport) handleIncomingConnection(conn net.Conn, readyCh chan<- net.Conn, cancelCh chan struct{}) (handedOver bool) {
	okCh := make(chan struct{})

	go func() {
		select {
		case <-cancelCh:
			conn.Close()
		case <-okCh:
		}
	}()

	_, err := conn.Write(t.senderHandshakeHeader())
	if err != nil {
		conn.Close()
		close(okCh)
		return false
	}

	expectHeader := t.receiverHandshakeHeader()

	gotHeader := make([]byte, len(expectHeader))

	_, err = io.ReadFull(conn, gotHeader)
	if err != nil {
		conn.Close()
		close(okCh)
		return false
	}

	if subtle.ConstantTimeCompare(gotHeader, expectHeader) != 1 {
		conn.Close()
		close(okCh)
		return false
	}

	select {
	case okCh <- struct{}{}:
	case <-cancelCh:
	}

	select {
	case <-cancelCh:
		// One of the other connections won, shut this one down
		conn.Write([]byte("nevermind\n"))
		conn.Close()
	case readyCh <- conn:
	}
	return true
}

var nonLocalhostAddresses = func() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}

	dedupAddrs := make(map[string]struct{})

	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ipnet.IP.To4() != nil {
				dedupAddrs[ipnet.IP.String()] = struct{}{}
			}
		}
	}

	outAddrs := make([]string, 0, len(dedupAddrs))
	for addr := range dedupAddrs {
		outAddrs = append(outAddrs, addr)
	}

	return outAddrs
}
