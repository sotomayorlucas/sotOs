#!/usr/bin/env bash
# sotOs · health check · is the GUEST serving, not just is QEMU alive.
#
# A supervisor can only see whether the process is alive.  That is not the same
# question as whether the deception is up: a guest can be mid-boot, wedged, or
# have lost its network stack while QEMU sits there perfectly healthy, and
# Restart=always will never fire.  This asks the GUEST instead.
#
# It asks by reading the SSH identification string.  RFC 4253 has the server
# send "SSH-2.0-..." before the client sends anything, so a bare TCP read
# suffices -- no auth, no client, no dependency on ssh(1) being installed.
#
# Measured, so the timing is not guessed at: this host's synthetic SSH face
# answers within about two seconds of launch, well before a shell is reachable.
# So a green health check means "the face is up", not "a session will succeed" --
# it is a liveness probe, not an end-to-end one.
#
# The "accepted but silent" branch below is defensive rather than commonly hit:
# with QEMU user-mode networking a guest that is not listening usually shows up
# as connection-refused, which lands in UNREACHABLE.  I kept the branch because
# a hung guest that has already accepted is exactly the failure a process-liveness
# check misses, and costing one timeout to catch it is worth it.
# Exit: 0 serving · 1 reachable but not serving · 2 not reachable.
set -uo pipefail

HOST="${SOTOS_HEALTH_HOST:-127.0.0.1}"
PORT="${SOTOS_HEALTH_PORT:-${SOTOS_SSH_PORT:-22}}"
TIMEOUT="${SOTOS_HEALTH_TIMEOUT:-5}"

# A brace group, not a subshell: the redirection has to leave fd 3 open in THIS
# shell for the banner read below, while still swallowing bash's own connect
# message (2>/dev/null on the redirection alone does not suppress it).
if ! { exec 3<>"/dev/tcp/$HOST/$PORT"; } 2>/dev/null; then
    echo "[sotos-health] UNREACHABLE · nothing accepting on $HOST:$PORT"
    exit 2
fi

banner=""
if read -r -t "$TIMEOUT" -u 3 banner 2>/dev/null; then :; fi
exec 3<&- 3>&- 2>/dev/null

case "$banner" in
    SSH-2.0-*)
        echo "[sotos-health] SERVING · $HOST:$PORT · ${banner%%$'\r'}"
        exit 0 ;;
    "")
        # Accepted and then said nothing: this is the hostfwd-without-a-guest
        # case, which is precisely what "is the process alive" cannot see.
        echo "[sotos-health] NOT SERVING · $HOST:$PORT accepted but sent no SSH banner in ${TIMEOUT}s"
        exit 1 ;;
    *)
        echo "[sotos-health] NOT SERVING · $HOST:$PORT answered with something that is not SSH: ${banner:0:40}"
        exit 1 ;;
esac
