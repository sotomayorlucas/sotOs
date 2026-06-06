#!/usr/bin/env bash
# Phase 1 — characterize Wine startup syscall surface on host Alpine.
# Usage: scripts/wine-spike/phase1-characterize.sh
# Output: /tmp/wine-spike/ (raw straces, version pins, .so list, histogram)
set -euo pipefail

OUT=/tmp/wine-spike
mkdir -p "$OUT"

# A throwaway image: alpine 3.20 + wine + strace. wine is in the community repo.
cat > "$OUT/Dockerfile" <<'EOF'
FROM alpine:3.20
RUN apk add --no-cache wine strace
# Wine on musl needs a home for the prefix; keep it tiny and offline.
ENV WINEPREFIX=/root/.wine
ENV WINEDLLOVERRIDES="mscoree,mshtml="
ENV WINEDEBUG=-all
EOF

podman build -t wine-spike:3.20 -f "$OUT/Dockerfile" "$OUT"

# Pin EXACT versions into the report.
podman run --rm wine-spike:3.20 sh -c \
  'apk list --installed 2>/dev/null | grep -E "^(wine|musl)-[0-9]"; echo "---"; wine --version 2>/dev/null || true' \
  | tee "$OUT/versions.txt"

# Run the three startup probes under strace -f. Each gets its own raw file.
# -f follow threads; -y decode fds; -e trace=all; timestamps relative.
run_probe () {
  local name="$1"; shift
  echo "=== strace probe: $name ($*) ==="
  podman run --rm -v "$OUT:/out:Z" wine-spike:3.20 sh -c \
    "strace -f -y -tt -e trace=all -o /out/strace-$name.raw $* 2>/out/strace-$name.stderr || true; \
     echo exit=\$? >> /out/strace-$name.stderr"
}

run_probe version  wine --version
run_probe wineboot wineboot --init
run_probe cmdver   wine cmd /c ver

echo "Raw straces in $OUT/strace-*.raw"
