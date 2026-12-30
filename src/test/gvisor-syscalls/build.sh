#!/usr/bin/env bash
# sotOs · build gVisor's syscall tests as ONE static x86_64 Linux ELF.
#
# ADR 0008 decided to inherit gVisor's suite as a compatibility ORACLE: the
# first 80% of a Linux ABI is easy, the cost is the edge cases, and this suite
# is where somebody already paid for them.  Nothing of gVisor's RUNTIME comes
# in — no Sentry, no Go.  Only the tests, compiled as an ordinary guest binary.
#
# Why one binary and not 295.  The binstore holds at most 96 entries in a 68 MiB
# region (scripts/build-binstore.sh) and 86 are already spoken for, so a binary
# per test is not on the table.  gtest links many suites into one image happily,
# and --gtest_filter selects at run time.
#
# Why NOT Bazel.  gVisor builds with Bazel; requiring it to get a test oracle
# would put a large build system between sotOs and its own regression signal.
# Only two of gVisor's support files actually need Bazel (google/benchmark and
# the runfiles tree) and shim.cc replaces both without touching an assertion.
#
# Why static.  A sotbox is a LucAs guest: it runs a standard x86_64 Linux ELF
# and LucAs traps its raw `syscall` instructions.  Static means the result
# depends on sotOs's syscall layer and nothing else — which is the measurement.
#
# Usage:  bash src/test/gvisor-syscalls/build.sh [output-path]
# Deps are fetched into external/ (gitignored) on first run · needs network then.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

OUT="${1:-build/gvisor-syscalls.bin}"
HERE="src/test/gvisor-syscalls"
GVISOR="external/gvisor"
GTEST="external/googletest"
ABSL="external/abseil-cpp"
DEPS="build/gvisor-deps"          # gitignored · gtest + absl install trees

# Una revision, no una rama: con `master` cada quien comparaba contra otra suite, y las cifras de dos fechas no eran la misma cuenta.
GVISOR_REF="${GVISOR_REF:-76c2715c383549a56be4ffbcc89ae533e48289e7}"
GTEST_REF="v1.15.2"
ABSL_REF="20240722.0"

log() { echo "[gvisor-oracle] $*"; }

# ---- sources -------------------------------------------------------------
# Sparse: the suite plus its helpers is ~8 MiB; the whole repo is not.
if [ ! -d "$GVISOR/test/syscalls/linux" ]; then
    log "fetching gVisor ($GVISOR_REF · sparse: test/ only)…"
    rm -rf "$GVISOR"
    git init -q "$GVISOR"
    git -C "$GVISOR" remote add origin https://github.com/google/gvisor.git
    git -C "$GVISOR" sparse-checkout set test/syscalls/linux test/util >/dev/null 2>&1
    git -C "$GVISOR" fetch -q --depth 1 --filter=blob:none origin "$GVISOR_REF"
    git -C "$GVISOR" checkout -q FETCH_HEAD
fi
[ -d "$GTEST" ] || { log "fetching googletest $GTEST_REF…"
    git clone --depth 1 -b "$GTEST_REF" https://github.com/google/googletest.git "$GTEST" >/dev/null 2>&1; }
[ -d "$ABSL" ] || { log "fetching abseil $ABSL_REF…"
    git clone --depth 1 -b "$ABSL_REF" https://github.com/abseil/abseil-cpp.git "$ABSL" >/dev/null 2>&1; }

# ---- dependencies (built once) -------------------------------------------
if [ ! -f "$DEPS/gtest/lib/libgtest.a" ]; then
    log "building googletest (static)…"
    cmake -S "$GTEST" -B "$DEPS/gtest-build" -DCMAKE_BUILD_TYPE=Release \
          -DBUILD_SHARED_LIBS=OFF -DCMAKE_CXX_STANDARD=17 \
          -DCMAKE_INSTALL_PREFIX="$PWD/$DEPS/gtest" -DCMAKE_INSTALL_LIBDIR=lib >/dev/null
    cmake --build "$DEPS/gtest-build" -j"$(nproc)" >/dev/null
    cmake --install "$DEPS/gtest-build" >/dev/null
fi
if [ ! -d "$DEPS/absl/lib" ]; then
    log "building abseil (static · a few minutes)…"
    cmake -S "$ABSL" -B "$DEPS/absl-build" -DCMAKE_BUILD_TYPE=Release \
          -DABSL_PROPAGATE_CXX_STD=ON -DCMAKE_CXX_STANDARD=17 \
          -DBUILD_SHARED_LIBS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=OFF \
          -DCMAKE_INSTALL_PREFIX="$PWD/$DEPS/absl" -DCMAKE_INSTALL_LIBDIR=lib >/dev/null
    cmake --build "$DEPS/absl-build" -j"$(nproc)" >/dev/null
    cmake --install "$DEPS/absl-build" >/dev/null
fi

# ---- test selection ------------------------------------------------------
TESTS=()
while read -r line; do
    line="${line%%#*}"; line="${line// /}"
    [ -n "$line" ] || continue
    src="$GVISOR/test/syscalls/linux/$line.cc"
    [ -f "$src" ] || { echo "[gvisor-oracle] no such test: $line.cc" >&2; exit 2; }
    # Dos veces el mismo archivo es dos veces cada prueba, y con una parametrizada gtest se niega a correr la suite entera.
    [[ " ${TESTS[*]} " == *" $src "* ]] && continue
    TESTS+=("$src")
    # A few suites keep their fixtures in a sibling <name>_common.cc that Bazel
    # lists as a separate dependency (readv/preadv/writev share readv_common).
    # Without it the link fails on kReadvTestData rather than on anything real.
    companion="$GVISOR/test/syscalls/linux/${line}_common.cc"
    [ -f "$companion" ] && TESTS+=("$companion")
done < "$HERE/TESTS"
log "${#TESTS[@]} test file(s) selected"

# gVisor's own helper library, minus the pieces that need Bazel-only deps
# (shim.cc replaces those two) and minus the helpers for subsystems this slice
# does not exercise.  *_test.cc are tests OF the helpers, not helpers.
UTIL=$(ls "$GVISOR"/test/util/*.cc | grep -vE \
    "_test\.cc|fuchsia|io_uring|cgroup|fuse_util|save_util_other|test_util_impl|test_util_runfiles")

# Most suites get their entry point from test/util/test_main.cc, but a few ship
# their own: fcntl re-executes itself with --child_set_lock_on to obtain a
# second process for the file-lock tests, and that lives in its main().  Keep
# whichever main the selection brings and drop test_main.cc, rather than lose
# those cases.  Two such suites in one binary cannot both keep their main, so
# say so instead of emitting a confusing linker error.
OWN_MAIN=$(grep -l '^int main' "${TESTS[@]}" 2>/dev/null || true)
if [ -n "$OWN_MAIN" ]; then
    n=$(echo "$OWN_MAIN" | wc -l)
    if [ "$n" -gt 1 ]; then
        echo "[gvisor-oracle] these selected tests each define main(), so they cannot" >&2
        echo "                share one binary — split them across builds:" >&2
        echo "$OWN_MAIN" | sed 's|^|                  |' >&2
        exit 2
    fi
    log "using $(basename "$OWN_MAIN")'s own main() · dropping test_main.cc"
    UTIL=$(echo "$UTIL" | grep -v 'test_main\.cc')
fi

# ---- link ----------------------------------------------------------------
# --start-group: absl ships ~90 archives with cycles between them, so a single
# pass leaves CityHash32/uint128 undefined.
mkdir -p "$(dirname "$OUT")"
SKIPS_BAKED=$(grep -vE '^[[:space:]]*(#|$)' "$HERE/SKIP" 2>/dev/null | tr '\n' ':' | sed 's/:$//')
printf '#define SOTOS_ORACLE_DEFAULT_SKIP "%s"\n' "$SKIPS_BAKED" > "$HERE/skip_default.h"
log "compiling → $OUT (static)…"
g++ -std=c++17 -O1 -w -static \
    -I"$GVISOR" -I"$DEPS/gtest/include" -I"$DEPS/absl/include" \
    $UTIL "$HERE/shim.cc" "${TESTS[@]}" \
    -o "$OUT" \
    -L"$DEPS/gtest/lib" -L"$DEPS/absl/lib" \
    -Wl,--start-group -lgmock -lgtest $(ls "$DEPS"/absl/lib/*.a) -Wl,--end-group \
    -lpthread
strip "$OUT" 2>/dev/null || true
log "built $(stat -c%s "$OUT") bytes · $("$OUT" --gtest_list_tests 2>/dev/null | grep -c '^  ') cases"

# Publish the default exclusion as a filter fragment (informational, for the
# gate's log) AND compile it INTO the binary.
#
# Baked in on purpose.  Passing it as --gtest_filter meant typing a 220-char
# line into the operator console, and the console input path truncates at ~117
# characters WITHOUT saying so: the guest received half the list, ran the very
# test the list exists to exclude, and the run died at case 56 of 720 while the
# gate reported the filter it had sent.  An exclusion that only works when the
# invocation is short enough is not an exclusion.  The list belongs to the
# oracle, so it travels with it.
SKIPS=$(grep -vE '^[[:space:]]*(#|$)' "$HERE/SKIP" 2>/dev/null | tr '\n' ':' | sed 's/:$//')
printf '%s' "$SKIPS" > "$(dirname "$OUT")/gvisor-syscalls.skip"
if [ -n "$SKIPS" ]; then
    log "default exclusions: $(grep -cvE '^[[:space:]]*(#|$)' "$HERE/SKIP") pattern(s) - see $HERE/SKIP"
fi
