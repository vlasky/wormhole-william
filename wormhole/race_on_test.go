//go:build race

package wormhole

// raceEnabled reports whether the tests were built with the race detector,
// under which the tests that repeat one transfer many times, or run it for
// every kind of transfer, do less: see lessUnderRace.
const raceEnabled = true
