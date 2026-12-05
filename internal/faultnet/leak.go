package faultnet

import (
	"os"
	"runtime"
	"strings"
)

// LibraryGoroutines returns the stacks of the goroutines that are running
// the library's code or its websocket client's, keyed by goroutine id. The
// servers in this package and in rendezvousservertest, code in test files,
// and the goroutines named in ignore are left out.
//
// The servers here use gorilla/websocket, so a goroutine of nhooyr.io's
// belongs to a client of the library.
func LibraryGoroutines(ignore map[string]string) map[string]string {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}

	out := make(map[string]string)
	for _, stack := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(stack, "faultnet.LibraryGoroutines") {
			continue
		}
		lines := strings.Split(stack, "\n")
		for i, line := range lines {
			lib := strings.HasPrefix(line, "github.com/psanford/wormhole-william/")
			ws := strings.HasPrefix(line, "nhooyr.io/websocket")
			if !lib && !ws {
				continue
			}
			if lib {
				if i+1 >= len(lines) || strings.Contains(lines[i+1], "_test.go") ||
					strings.Contains(line, "/internal/faultnet") || strings.Contains(line, "rendezvousservertest") {
					continue
				}
			}
			fields := strings.Fields(stack)
			if len(fields) < 2 {
				break
			}
			id := fields[0] + " " + fields[1]
			if _, ok := ignore[id]; !ok {
				out[id] = stack
			}
			break
		}
	}
	return out
}

// OpenFDs returns the number of file descriptors the process has open, or
// -1 if that cannot be told on this system.
func OpenFDs() int {
	for _, dir := range []string{"/dev/fd", "/proc/self/fd"} {
		f, err := os.Open(dir)
		if err != nil {
			continue
		}
		names, err := f.Readdirnames(-1)
		f.Close()
		if err != nil {
			continue
		}
		// one of them was the directory itself
		return len(names) - 1
	}
	return -1
}
