// Package rendezvoushooks gives package wormhole access to parts of package
// rendezvous that are not part of its public API. Package rendezvous sets
// the variables when it is initialised, so they are ready for use by any
// package that imports it.
package rendezvoushooks

import "context"

// Client is a *rendezvous.Client. It is declared here, rather than the
// type being used, because this package cannot import package rendezvous.
type Client interface {
	AddMessage(ctx context.Context, phase, body string) error
}

var (
	// NotSent reports whether err, returned by one of a rendezvous
	// Client's methods, means that the request was never sent to the
	// server. A caller that numbers its messages can then use the number
	// again.
	NotSent func(err error) bool

	// AddLastMessage adds a message to c's opened mailbox like
	// AddMessage, and does so on a session that has failed as well. It
	// is for telling the other side that the transfer is over. On a
	// failed session the message is written to the server and the
	// failure is then returned at once, without waiting for the server
	// to confirm the message. c must be a *rendezvous.Client.
	AddLastMessage func(ctx context.Context, c Client, phase, body string) error

	// RefusedMessage reports whether err, returned by one of a
	// rendezvous Client's methods or carried by an event of its MsgChan,
	// is the server's refusal of a message that was added to the
	// mailbox, and if so the phase of that message.
	RefusedMessage func(err error) (phase string, ok bool)
)
