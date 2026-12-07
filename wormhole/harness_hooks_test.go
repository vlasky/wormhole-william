//go:build harness

package wormhole

// Everything in the transfer harness (harness_test.go, harness_pairs_test.go
// and the server flood test) that depends on a name the library does not
// export is in this file, so that a rename there is a change here and
// nowhere else. The fuzz tests and two of the flood tests call the parsers
// directly, and list what they use at the top of their own files.
//
// Used here, all of them names that the library's own tests also set:
//
//	wormhole:    Client.goodbyeTimeout (a field, set by hClient),
//	             directConnectTimeout, relayConnectTimeout,
//	             relayPairTimeout, transitHandshakeTimeout,
//	             testDisableLocalListener, nonLocalhostAddresses
//	rendezvous:  closeTimeout, writeTimeout, cancelGrace (by go:linkname)
//
// and the exported DefaultRendezvousURL and DefaultTransitRelayAddress.

import (
	"sort"
	"testing"
	"time"
	_ "unsafe" // for go:linkname

	"github.com/psanford/wormhole-william/internal/faultnet"
)

// The rendezvous package's time limits. They are not exported, and a
// transfer that runs into one of them takes ten seconds; the harness makes
// them short for its own runs, as the rendezvous package's tests do.

//go:linkname rendezvousCloseTimeout github.com/psanford/wormhole-william/rendezvous.closeTimeout
var rendezvousCloseTimeout time.Duration

//go:linkname rendezvousWriteTimeout github.com/psanford/wormhole-william/rendezvous.writeTimeout
var rendezvousWriteTimeout time.Duration

//go:linkname rendezvousCancelGrace github.com/psanford/wormhole-william/rendezvous.cancelGrace
var rendezvousCancelGrace time.Duration

// hQuiesce waits for the library's goroutines from earlier tests to end, so
// that changing a package variable does not race with one of them.
func hQuiesce(t testing.TB) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for len(faultnet.LibraryGoroutines(nil)) > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
}

// hClient returns c with its goodbye limit set to goodbye in place of the
// library's ten seconds. The limit is a field of each client, not a package
// variable, so every client a harness transfer uses is made through here.
func hClient(c *Client, goodbye time.Duration) *Client {
	c.goodbyeTimeout = goodbye
	return c
}

// hSetup points the library at nothing outside this machine and makes its
// time limits short, for the test's duration; the goodbye limit, which is
// set per client, is shortened by hClient. mode is "relay" or "direct".
func hSetup(t testing.TB, mode string) {
	t.Helper()
	hQuiesce(t)

	origURL, origRelay := DefaultRendezvousURL, DefaultTransitRelayAddress
	origClose, origWrite, origGrace := rendezvousCloseTimeout, rendezvousWriteTimeout, rendezvousCancelGrace
	origDirect, origRelayConnect, origPair, origHandshake := directConnectTimeout, relayConnectTimeout, relayPairTimeout, transitHandshakeTimeout
	origListener, origAddrs := testDisableLocalListener, nonLocalhostAddresses

	// never the public servers
	DefaultRendezvousURL = "ws://127.0.0.1:1/unused"
	DefaultTransitRelayAddress = ""

	rendezvousCloseTimeout, rendezvousWriteTimeout, rendezvousCancelGrace = hShort, hShort, hShort
	directConnectTimeout = 400 * time.Millisecond
	relayConnectTimeout = time.Second
	relayPairTimeout = 800 * time.Millisecond
	transitHandshakeTimeout = 1200 * time.Millisecond

	testDisableLocalListener = mode != "direct"
	if mode == "direct" {
		// The library listens on every address, and offers the ones that
		// are not loopback. It is given one of those to offer, and not
		// 127.0.0.1: a port that is free on every address may be in use
		// on 127.0.0.1 by another listener, of this harness or of
		// another process, and that listener then gets the connection.
		addrs := origAddrs()
		if len(addrs) == 0 {
			t.Skip("this machine has no address but loopback to offer for a direct connection")
		}
		sort.Strings(addrs)
		nonLocalhostAddresses = func() []string { return addrs[:1] }
	}

	t.Cleanup(func() {
		hQuiesce(t)
		DefaultRendezvousURL, DefaultTransitRelayAddress = origURL, origRelay
		rendezvousCloseTimeout, rendezvousWriteTimeout, rendezvousCancelGrace = origClose, origWrite, origGrace
		directConnectTimeout, relayConnectTimeout, relayPairTimeout, transitHandshakeTimeout = origDirect, origRelayConnect, origPair, origHandshake
		testDisableLocalListener, nonLocalhostAddresses = origListener, origAddrs
	})
}
