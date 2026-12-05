package wormhole

import (
	"time"
	_ "unsafe" // for go:linkname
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
