// Package rendezvoushooks gives package wormhole access to parts of package
// rendezvous that are not part of its public API. Package rendezvous sets
// the variables when it is initialised, so they are ready for use by any
// package that imports it.
package rendezvoushooks

// NotSent reports whether err, returned by one of a rendezvous Client's
// methods, means that the request was never sent to the server. A caller
// that numbers its messages can then use the number again.
var NotSent func(err error) bool
