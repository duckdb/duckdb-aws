#!/usr/bin/env bash
# Wait until something accepts TCP connections on localhost:<port>.
# Usage: scripts/wait_for_port.sh <port> [timeout_seconds]
set -euo pipefail
port="$1"
timeout="${2:-60}"
deadline=$((SECONDS + timeout))
until (exec 3<>"/dev/tcp/127.0.0.1/${port}") 2>/dev/null; do
	if ((SECONDS >= deadline)); then
		echo "nothing is listening on port ${port} after ${timeout}s" >&2
		exit 1
	fi
	sleep 0.5
done
echo "port ${port} is accepting connections"
