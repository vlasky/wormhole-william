#!/usr/bin/env bash
# Run the interoperability tests (wormhole/interop_test.go): start the
# Python mailbox server and transit relay on free ports of 127.0.0.1, run
# the tests against them with the Python and Rust clients as the other side,
# and stop the servers on exit.
#
# Needs, on PATH or named by the variables below:
#   twist        from magic-wormhole-mailbox-server and
#                magic-wormhole-transit-relay (WORMHOLE_INTEROP_TWIST)
#   wormhole     the Python client, magic-wormhole (WORMHOLE_INTEROP_PYTHON)
#   wormhole-rs  the Rust client, magic-wormhole-cli (WORMHOLE_INTEROP_RUST)
# A client that is missing has its cases skipped; twist is required.
#
# Arguments are passed to `go test`, e.g. -run 'TestInterop/python/'.
#
# If /etc/hosts maps relay.magic-wormhole.io to a loopback address (the CI
# job does that), the tests listen there and fail on any connection to the
# public servers' ports.
set -euo pipefail

cd "$(dirname "$0")/.."

twist=${WORMHOLE_INTEROP_TWIST:-$(command -v twist || true)}
if [[ -z $twist ]]; then
	echo "interop: twist not found; install magic-wormhole-mailbox-server and magic-wormhole-transit-relay" >&2
	exit 1
fi
export WORMHOLE_INTEROP_PYTHON=${WORMHOLE_INTEROP_PYTHON:-$(command -v wormhole || true)}
export WORMHOLE_INTEROP_RUST=${WORMHOLE_INTEROP_RUST:-$(command -v wormhole-rs || true)}

work=$(mktemp -d "${TMPDIR:-/tmp}/wormhole-interop.XXXXXX")
# shellcheck disable=SC2329 # invoked by the trap
cleanup() {
	local f pid
	for f in "$work"/*.pid; do
		[[ -e $f ]] || continue
		pid=$(cat "$f")
		kill "$pid" 2>/dev/null || true
		for _ in $(seq 50); do
			kill -0 "$pid" 2>/dev/null || break
			sleep 0.1
		done
	done
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# start NAME LOGLINE ARGS...: start a twist plugin on a port the system
# chooses, and print that port, which twist logs as "LOGLINE starting on N".
# It runs in a subshell, so the server's pid goes to a file for cleanup.
start() {
	local name=$1 logline=$2
	shift 2
	(cd "$work" && exec "$twist" "$@" --port "tcp:0:interface=127.0.0.1") >"$work/$name.log" 2>&1 &
	echo $! >"$work/$name.pid"
	local port=
	for _ in $(seq 100); do
		port=$(sed -n "s/.*\"$logline starting on \([0-9][0-9]*\)\".*/\1/p" "$work/$name.log" | head -n 1)
		if [[ -n $port ]] && (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
			echo "$port"
			return
		fi
		sleep 0.1
	done
	echo "interop: $name did not start; its log:" >&2
	cat "$work/$name.log" >&2
	exit 1
}

mailbox_port=$(start mailbox PrivacyEnhancedSite wormhole-mailbox \
	--usage-db="$work/usage.sqlite" --channel-db="$work/channel.sqlite")
relay_port=$(start relay ServerFactory transitrelay)

export WORMHOLE_INTEROP_MAILBOX_URL="ws://127.0.0.1:$mailbox_port/v1"
export WORMHOLE_INTEROP_RELAY="127.0.0.1:$relay_port"

tripwire=$(awk '!/^[[:space:]]*#/ { for (i = 2; i <= NF; i++) if ($i == "relay.magic-wormhole.io") { print $1; exit } }' /etc/hosts)
if [[ $tripwire == 127.* ]]; then
	export WORMHOLE_INTEROP_TRIPWIRE=$tripwire
fi

echo "interop: mailbox $WORMHOLE_INTEROP_MAILBOX_URL, relay $WORMHOLE_INTEROP_RELAY"
echo "interop: python ${WORMHOLE_INTEROP_PYTHON:-(none)}, rust ${WORMHOLE_INTEROP_RUST:-(none)}, tripwire ${WORMHOLE_INTEROP_TRIPWIRE:-(none)}"

status=0
go test -tags interop -run '^TestInterop$' -count=1 -timeout 30m -v "$@" ./wormhole || status=$?
if [[ $status -ne 0 ]]; then
	for name in mailbox relay; do
		echo "interop: last lines of the $name log:" >&2
		sed -n 's/.*"log_text": "\([^"]*\)".*/\1/p' "$work/$name.log" | tail -n 20 >&2
	done
fi
exit "$status"
