# shellcheck shell=bash
# sotOs · shared network precondition for the egress-dependent gates.
#
# THE PROBLEM THIS SOLVES
# -----------------------
# Several gates decided "no network here, SKIP (exit 0)" by grepping the GUEST's
# output for strings like "Temporary failure resolving" or "Network is
# unreachable".  Those are exactly the strings a guest prints when its own
# network stack is broken — so a real regression in sotnet, virtio-net, DNS or
# the egress policy produced the same clean exit 0 as running the gate on a
# machine with no internet.  The gate could not distinguish "this environment
# has no egress" from "sotOs lost its egress", and reported the second as the
# first.
#
# THE DISCRIMINATOR
# -----------------
# Probe the HOST independently.  The host's connectivity is not affected by
# anything sotOs does, so:
#
#   host has no egress  → SKIP is honest; the gate genuinely cannot run.
#   host HAS egress and the guest could not reach the network → FAIL. The
#   environment was capable and sotOs was not, which is the regression the gate
#   exists to catch.
#
# tools/egress-http-gate.sh and tools/egress-python-gate.sh already did this
# correctly; this factors their check out so the apt/apk gates share it rather
# than each re-deriving the wrong answer.

# host_has_egress · 0 (true) when the host can reach the internet.
host_has_egress() {
    timeout 5 getent hosts example.com >/dev/null 2>&1 && return 0
    timeout 5 bash -c '</dev/tcp/1.1.1.1/53' 2>/dev/null && return 0
    return 1
}

# guest_net_verdict <gate-name> <log>
#
# Call when the guest's log shows it could not reach the network.  Exits the
# calling gate with the right code and message; never returns.
guest_net_verdict() {
    local gate="$1" log="$2"
    if host_has_egress; then
        echo "FAIL · [$gate] the guest could not reach the network, but the HOST can."
        echo "       This is not an environment skip: egress was available and sotOs did not use it."
        echo "       Check sotnet / virtio-net / DNS / the egress policy. (log: $log)"
        exit 1
    fi
    echo "SKIP · [$gate] no egress from this host either · gate cannot run here (exit 0)"
    exit 0
}

# need_url <gate> <url>…
#
# Un gate que baja algo de un sitio no puede juzgar a sotOs si el ANFITRION no llega a ese sitio; tener
# salida no alcanza.  Pregunta como el invitado, que le consulta a 1.1.1.1 y no al resolvedor del
# anfitrion: el 2026-12-29 el de esta red negaba example.com y el sitio andaba.
# Sale con 3 (BLOCKED), no con 0: lo que no se probo no es un aprobado.
need_url() {
    local gate="$1" url host ip; shift
    for url in "$@"; do
        host=${url#*://}; host=${host%%/*}
        curl -s -o /dev/null -m 15 "$url" && continue
        ip=$(resolve_public "$host")
        [ -n "$ip" ] && curl -s -o /dev/null -m 15 --resolve "$host:443:$ip" "$url" && continue
        echo "[$gate] BLOCKED · este anfitrion no llega a $url: no hay con que juzgar al invitado"; exit 3
    done
}

# resolve_public <nombre> · la primera direccion que da 1.1.1.1
resolve_public() {
    python3 - "$1" <<'PY' 2>/dev/null
import socket, struct, sys
q = struct.pack(">HHHHHH", 7, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in sys.argv[1].split(".")) + b"\0\0\1\0\1"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4); s.sendto(q, ("1.1.1.1", 53)); r = s.recv(999)
o = len(q)
for _ in range(struct.unpack(">H", r[6:8])[0]):
    kind, _, _, n = struct.unpack(">HHIH", r[o + 2:o + 12])
    if kind == 1:
        print(".".join(map(str, r[o + 12:o + 12 + n]))); break
    o += 12 + n
PY
}
