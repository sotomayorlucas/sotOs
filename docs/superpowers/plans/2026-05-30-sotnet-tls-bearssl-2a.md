# sotNet γ-3-γ-2a · BearSSL vendor + build + on-target self-handshake — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Vendor BearSSL 0.6, build it as a static lib for the responder's seL4/musl toolchain, bake a self-signed cert, and prove at boot — on the real target — that a full TLS 1.2 handshake runs (a `br_ssl_server_context` and `br_ssl_client_context` in the same process complete a handshake over two in-memory buffers).

**Architecture:** BearSSL is vendored under `external/bearssl/` and exposed as a CMake static-lib target (`bearssl`) via the proven `find_package(musllibc)` + `add_library(... STATIC)` + `target_link_libraries(... muslc)` recipe (mirrors `external/util_libs/libfdt`), registered through a `projects/bearssl` symlink. The `sotOs-net-phantom` responder links it and runs a one-shot in-process loopback handshake at startup. No byte-pipe, sockets, session table, or client fixture — those are 2b/2c.

**Tech Stack:** C, BearSSL 0.6 (freestanding TLS 1.2), seL4/musl cross-toolchain (`external/musllibc`), CMake, host `openssl` + BearSSL `brssl` tool (cert generation, build-time only).

**Spec:** `docs/superpowers/specs/2026-05-30-sotnet-tls-bearssl-2a-design.md`

**Verification model:** sotOs has no host unit-test harness; the oracle is the boot serial. Each code task ends with `just build` (clean compile) + (for the smoke) fresh image → `just run-headless 160 <unique /tmp log>` → grep the gate line → **regression-delta** vs a fresh baseline boot of the parent commit (NOT exit 0 — per the sandbox-smoke-baseline discipline) → no rootserver fault. **NEVER `pkill` the operator's QEMU** (it holds the `sotfs.img` write lock; if a boot can't get the lock, stop and report). The negotiated-suite line is **controller-eyeballed**. Neutral framing for any subagent (the responder is a "network test responder"; avoid loaded wording).

---

## File Structure

**New:**
- `external/bearssl/` — vendored BearSSL 0.6 (`src/`, `inc/`, `tools/`, `T0/`, `mk/`, `Makefile` from the release tarball, committed). Responsibility: the upstream library source.
- `external/bearssl/CMakeLists.txt` — the seL4/musl static-lib target `bearssl` (separate from BearSSL's own Makefile, which is host-only). One responsibility: build BearSSL for the target.
- `projects/bearssl` — symlink → `../external/bearssl` so `tools/cmake-tool/projects.cmake`'s `projects/*/CMakeLists.txt` glob registers it.
- `include/net-phantom/tls_cert.h` — baked self-signed RSA-2048 cert + key + trust anchor as `static const` C structs (host-generated via `openssl` + `brssl`). One responsibility: the embedded credential.
- `src/net-phantom/tls_rng.{c,h}` — `rdtsc`-seeded HMAC-DRBG helper. One responsibility: PRNG seeding.
- `src/net-phantom/tls_selftest.{c,h}` — the in-process loopback handshake smoke. One responsibility: prove the engine runs on-target.

**Modified:**
- `src/net-phantom/CMakeLists.txt` — add `tls_rng.c tls_selftest.c` to the executable; add `bearssl` to `target_link_libraries`.
- `src/net-phantom/main.c` — call `tls_selftest_run()` once at startup (after the existing startup logs, before the `while(1)` recv loop).
- `docs/superpowers/specs/2026-05-30-sotnet-tls-bearssl-2a-design.md` — mark 2a SHIPPED (Task 6).

---

## Task 1: Vendor BearSSL 0.6 + build the host `brssl` tool

**Files:**
- Create: `external/bearssl/**` (vendored source)

- [ ] **Step 1: Fetch + verify the 0.6 tarball**

Run:
```bash
cd /home/lkz/sotOs
mkdir -p /tmp/bearssl-fetch && cd /tmp/bearssl-fetch
curl -sSL -o bearssl-0.6.tar.gz https://bearssl.org/bearssl-0.6.tar.gz
ls -l bearssl-0.6.tar.gz   # expect content-length 765094 bytes
sha256sum bearssl-0.6.tar.gz
```
Expected: `bearssl-0.6.tar.gz` ~765094 bytes. Record the sha256 in the commit message. (BearSSL 0.6 published sha256 is `6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14` — verify it matches; if not, STOP and report a supply-chain mismatch.)

- [ ] **Step 2: Extract the vendored source into the tree**

Run:
```bash
cd /tmp/bearssl-fetch && tar xzf bearssl-0.6.tar.gz
rm -rf /home/lkz/sotOs/external/bearssl
mkdir -p /home/lkz/sotOs/external/bearssl
cp -r bearssl-0.6/src bearssl-0.6/inc bearssl-0.6/tools bearssl-0.6/T0 \
      bearssl-0.6/mk bearssl-0.6/Makefile bearssl-0.6/LICENSE.txt \
      /home/lkz/sotOs/external/bearssl/
ls /home/lkz/sotOs/external/bearssl/src/ssl/*.c | head   # ssl_engine.c, ssl_hs_*.c, ssl_io.c, ssl_rec_*.c, etc.
```
Expected: `external/bearssl/src/ssl/`, `src/rsa/`, `src/hash/`, `src/x509/`, `inc/bearssl.h` present.

- [ ] **Step 3: Build the host `brssl` tool (for Task 3 cert encoding)**

The vendored `Makefile` builds with the HOST compiler (not the cross-toolchain). This produces `brssl` + `libbearssl.a` for host use only (cert/key → C-struct conversion). It does NOT enter the seL4 build.
Run:
```bash
cd /home/lkz/sotOs/external/bearssl && make -j4
ls -l build/brssl   # host ELF
./build/brssl version 2>&1 | head -1
```
Expected: `build/brssl` exists and runs.

- [ ] **Step 4: Commit the vendored source (exclude the host build artifacts)**

Run:
```bash
cd /home/lkz/sotOs
printf 'build/\n*.o\n*.a\n' > external/bearssl/.gitignore
git add external/bearssl/src external/bearssl/inc external/bearssl/tools \
        external/bearssl/T0 external/bearssl/mk external/bearssl/Makefile \
        external/bearssl/LICENSE.txt external/bearssl/.gitignore
git commit -m "vendor: BearSSL 0.6 (src+inc+tools) · sha256 <recorded> · γ-3-γ-2a task 1"
```
Expected: commit lands; `git status` shows the host `build/` ignored.

---

## Task 2: CMake static-lib target for the OS-musl toolchain + cross-compile de-risk

**Files:**
- Create: `external/bearssl/CMakeLists.txt`
- Create: `projects/bearssl` (symlink)
- Modify: `src/net-phantom/CMakeLists.txt`

- [ ] **Step 1: Write `external/bearssl/CMakeLists.txt`**

```cmake
# sotOs · BearSSL 0.6 as a static lib for the seL4/musl target.
# Mirrors external/util_libs/libfdt/CMakeLists.txt. The vendored upstream
# Makefile is host-only (builds brssl); this file is the cross-target build.
cmake_minimum_required(VERSION 3.16)
project(bearssl C)

# All of BearSSL's library sources (freestanding C · codec/hash/kdf/mac/rsa/
# ec/ssl/aead/block/x509/rand/int/symcipher). Excludes tools/ (host brssl).
file(GLOB_RECURSE bearssl_srcs CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/*.c")
list(SORT bearssl_srcs)

add_library(bearssl STATIC EXCLUDE_FROM_ALL ${bearssl_srcs})
target_include_directories(bearssl PUBLIC inc PRIVATE src)
target_link_libraries(bearssl muslc)
# BearSSL is endian/printf-free freestanding C; silence its benign warnings so
# the build stays clean under the project's flags.
target_compile_options(bearssl PRIVATE -Wno-unused-function -Wno-sign-compare)
```

- [ ] **Step 2: Register via the projects symlink**

Run:
```bash
cd /home/lkz/sotOs
ln -s ../external/bearssl projects/bearssl
ls -l projects/bearssl   # → ../external/bearssl
```
(`tools/cmake-tool/projects.cmake:9` globs `projects/*/CMakeLists.txt` and add_subdirectory's each; order is irrelevant — `target_link_libraries` resolves at generate time, per the comment in the top-level `CMakeLists.txt:43-44`.)

- [ ] **Step 3: Link `bearssl` into the responder**

Modify `src/net-phantom/CMakeLists.txt` — add `bearssl` to the link list:
```cmake
target_link_libraries(sotOs-net-phantom
    sotos-string
    sel4
    muslc
    sel4muslcsys
    sel4debug
    utils
    bearssl)
```

- [ ] **Step 4: Build the bearssl target alone (the cross-compile de-risk)**

Run:
```bash
cd /home/lkz/sotOs
just build 2>&1 | tail -2          # reconfigures so the bearssl target exists
ninja -C build bearssl 2>&1 | tail -20
ls -l build/projects/bearssl/libbearssl.a
```
Expected: `libbearssl.a` builds with **zero errors** (warnings tolerable). This is the de-risk: it proves all of BearSSL cross-compiles against `muslc` under `-nostdinc -ffreestanding`.

If BearSSL fails to compile (e.g. a missing freestanding intrinsic or a `<string.h>` edge), record the exact error and fix minimally (a small `target_compile_definitions` or an added `-include` — do NOT patch BearSSL source unless a single upstream `#if` truly requires it). Re-run until clean.

- [ ] **Step 5: Commit**

```bash
git add external/bearssl/CMakeLists.txt projects/bearssl src/net-phantom/CMakeLists.txt
git commit -m "build(sotnet): BearSSL static-lib target for OS-musl + link into net-phantom · γ-3-γ-2a task 2"
```

---

## Task 3: Generate + bake the self-signed cert / key / trust anchor

**Files:**
- Create: `include/net-phantom/tls_cert.h`

- [ ] **Step 1: Generate the self-signed cert + key on the host**

Run:
```bash
cd /tmp/bearssl-fetch
openssl req -x509 -nodes -newkey rsa:2048 -keyout sk.pem -out crt.pem \
    -days 3650 -subj "/CN=sotos-phantom" 2>/dev/null
openssl x509 -in crt.pem -noout -subject   # subject=CN=sotos-phantom
```

- [ ] **Step 2: Convert to BearSSL C structs via the host `brssl`**

Run:
```bash
BRSSL=/home/lkz/sotOs/external/bearssl/build/brssl
$BRSSL skey  -C sk.pem  > /tmp/skey.c    # → br_rsa_private_key + key byte arrays
$BRSSL chain    crt.pem > /tmp/chain.c   # → br_x509_certificate CHAIN[] + cert DER
$BRSSL ta       crt.pem > /tmp/ta.c      # → br_x509_trust_anchor (non-CA · pubkey)
head -5 /tmp/skey.c /tmp/chain.c /tmp/ta.c
```

- [ ] **Step 3: Assemble `include/net-phantom/tls_cert.h`**

Create `include/net-phantom/tls_cert.h` with this skeleton, pasting the `brssl` outputs into the marked regions and exposing stable names (`SERVER_KEY`, `CHAIN`, `CHAIN_LEN`, `TAS`, `TAS_LEN`):

```c
/*
 * sotOs · net-phantom · baked self-signed TLS credential (RSA-2048, CN=sotos-phantom).
 * DECEPTION HONEYPOT credential — NOT a security boundary.
 * Regenerate:
 *   openssl req -x509 -nodes -newkey rsa:2048 -keyout sk.pem -out crt.pem \
 *       -days 3650 -subj "/CN=sotos-phantom"
 *   brssl skey -C sk.pem   (paste into the SERVER KEY region below)
 *   brssl chain   crt.pem  (paste into the CERT CHAIN region below)
 *   brssl ta      crt.pem  (paste into the TRUST ANCHOR region below)
 */
#ifndef NET_PHANTOM_TLS_CERT_H
#define NET_PHANTOM_TLS_CERT_H

#include <bearssl.h>

/* ===== begin brssl skey -C sk.pem ===== */
/* (paste: the RSA_N/RSA_E/RSA_P/... arrays + `static const br_rsa_private_key RSA;`) */
/* ===== end brssl skey ===== */
#define SERVER_KEY RSA          /* alias brssl's `RSA` to the stable name */

/* ===== begin brssl chain crt.pem ===== */
/* (paste: the CERT0 byte array + `static const br_x509_certificate CHAIN[] = {...};`) */
/* ===== end brssl chain ===== */
#define CHAIN_LEN ((size_t)(sizeof CHAIN / sizeof CHAIN[0]))

/* ===== begin brssl ta crt.pem ===== */
/* (paste: the TA0_DN array + TA0_RSA_N/E + `static const br_x509_trust_anchor TAS[] = {...};`) */
/* ===== end brssl ta ===== */
#define TAS_LEN ((size_t)(sizeof TAS / sizeof TAS[0]))

#endif /* NET_PHANTOM_TLS_CERT_H */
```

Note: `brssl skey -C` names the key struct `RSA`; `brssl chain` names the array `CHAIN`; `brssl ta` names the array `TAS`. Confirm the exact emitted identifiers from the captured output and adjust the `#define` aliases so `SERVER_KEY`, `CHAIN`/`CHAIN_LEN`, `TAS`/`TAS_LEN` resolve. The trust anchor from `brssl ta` of a self-signed cert is non-CA by default (flags `0`), which is the pinned-key mode the client uses.

- [ ] **Step 4: Compile-check the header**

Run (host syntax sanity only — the real build is Task 5):
```bash
cd /home/lkz/sotOs
gcc -fsyntax-only -I external/bearssl/inc -I include \
    -x c - <<'EOF'
#include <net-phantom/tls_cert.h>
int main(void){ (void)SERVER_KEY; (void)CHAIN; (void)CHAIN_LEN; (void)TAS; (void)TAS_LEN; return 0; }
EOF
echo "syntax OK"
```
Expected: `syntax OK` (no undefined identifiers).

- [ ] **Step 5: Commit**

```bash
git add include/net-phantom/tls_cert.h
git commit -m "feat(sotnet): baked self-signed TLS cert/key/TA for the responder · γ-3-γ-2a task 3"
```

---

## Task 4: `rdtsc`-seeded HMAC-DRBG helper

**Files:**
- Create: `src/net-phantom/tls_rng.h`, `src/net-phantom/tls_rng.c`

- [ ] **Step 1: Write `src/net-phantom/tls_rng.h`**

```c
/* sotOs · net-phantom · PRNG seeding for the TLS engine.
 * HONEYPOT entropy: rdtsc jitter folded into a 128-bit HMAC-DRBG seed. NOT a
 * security boundary — sufficient for a contained-sample threat model. TPM-RNG
 * top-up (OBSD-η) is a future enhancement, not in 2a. */
#ifndef NET_PHANTOM_TLS_RNG_H
#define NET_PHANTOM_TLS_RNG_H
#include <bearssl.h>
/* Seed `drbg` (HMAC-DRBG over SHA-256) from rdtsc jitter. */
void tls_rng_seed_drbg(br_hmac_drbg_context *drbg);
#endif
```

- [ ] **Step 2: Write `src/net-phantom/tls_rng.c`**

```c
#include "tls_rng.h"
#include <stdint.h>

static inline uint64_t rdtsc_(void) {
    uint32_t lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

void tls_rng_seed_drbg(br_hmac_drbg_context *drbg) {
    uint8_t seed[16] = {0};
    volatile uint64_t acc = 0;
    /* Fold >=16 rdtsc samples into the 16-byte seed, with variable-length
     * busy-work between reads so the low bits decorrelate. */
    for (int i = 0; i < 24; i++) {
        uint64_t t = rdtsc_();
        acc += t * 1000003u + 1u;
        seed[i % 16] ^= (uint8_t)(t ^ (t >> 11) ^ (t >> 23) ^ (acc >> (i & 7)));
        for (volatile int j = 0; j < (int)(t & 0x3F); j++) { acc ^= (uint64_t)j; }
    }
    br_hmac_drbg_init(drbg, &br_sha256_vtable, seed, sizeof seed);
}
```

- [ ] **Step 3: Defer build to Task 5** (compiled when added to the net-phantom target). No standalone build step.

- [ ] **Step 4: Commit**

```bash
git add src/net-phantom/tls_rng.h src/net-phantom/tls_rng.c
git commit -m "feat(sotnet): rdtsc HMAC-DRBG seeder for the TLS engine · γ-3-γ-2a task 4"
```

---

## Task 5: In-process loopback self-handshake smoke + boot gate

**Files:**
- Create: `src/net-phantom/tls_selftest.h`, `src/net-phantom/tls_selftest.c`
- Modify: `src/net-phantom/CMakeLists.txt`, `src/net-phantom/main.c`

- [ ] **Step 1: Write `src/net-phantom/tls_selftest.h`**

```c
/* sotOs · net-phantom · γ-3-γ-2a · in-process TLS 1.2 loopback self-handshake.
 * Proves BearSSL's engine + cert + RNG run on-target, with no transport. */
#ifndef NET_PHANTOM_TLS_SELFTEST_H
#define NET_PHANTOM_TLS_SELFTEST_H
/* Run once at startup. Logs '[bearssl] self-handshake OK · suite=0x%04x' on
 * success, or a FAILED/STALLED line otherwise. Non-fatal (never blocks boot). */
void tls_selftest_run(void);
#endif
```

- [ ] **Step 2: Write `src/net-phantom/tls_selftest.c`**

```c
#include "tls_selftest.h"
#include "tls_rng.h"
#include <net-phantom/tls_cert.h>
#include <bearssl.h>
#include <stdio.h>
#include <string.h>

/* Half/bidi engine buffers (BSS · ~33 KiB each · freed conceptually at return). */
static unsigned char g_srv_iobuf[BR_SSL_BUFSIZE_BIDI];
static unsigned char g_cli_iobuf[BR_SSL_BUFSIZE_BIDI];

/* Move up to one buffer's worth of record bytes from `from` to `to`.
 * Returns the number of bytes moved (0 if nothing to move). */
static size_t pump_one(br_ssl_engine_context *from, br_ssl_engine_context *to) {
    size_t slen = 0, rlen = 0;
    unsigned char *sbuf = br_ssl_engine_sendrec_buf(from, &slen);
    if (slen == 0) return 0;
    unsigned char *rbuf = br_ssl_engine_recvrec_buf(to, &rlen);
    if (rlen == 0) return 0;
    size_t n = slen < rlen ? slen : rlen;
    memcpy(rbuf, sbuf, n);
    br_ssl_engine_recvrec_ack(to, n);
    br_ssl_engine_sendrec_ack(from, n);
    return n;
}

void tls_selftest_run(void) {
    static br_ssl_server_context sc;
    static br_ssl_client_context cc;
    static br_x509_minimal_context xc;
    br_hmac_drbg_context drbg_s, drbg_c;

    tls_rng_seed_drbg(&drbg_s);
    tls_rng_seed_drbg(&drbg_c);

    /* Server: static-RSA single suite (TLS_RSA_WITH_AES_128_CBC_SHA). */
    br_ssl_server_init_minr2g(&sc, CHAIN, CHAIN_LEN, &SERVER_KEY);
    br_ssl_engine_set_buffer(&sc.eng, g_srv_iobuf, sizeof g_srv_iobuf, 1);
    br_ssl_engine_set_prng(&sc.eng, &br_hmac_drbg_vtable, &drbg_s);
    br_ssl_server_reset(&sc);

    /* Client: pins the server's self-signed cert as a non-CA trust anchor. */
    br_ssl_client_init_full(&cc, &xc, TAS, TAS_LEN);
    br_ssl_engine_set_buffer(&cc.eng, g_cli_iobuf, sizeof g_cli_iobuf, 1);
    br_ssl_engine_set_prng(&cc.eng, &br_hmac_drbg_vtable, &drbg_c);
    br_ssl_client_reset(&cc, "sotos-phantom", 0);

    int done = 0, failed = 0;
    for (int i = 0; i < 64 && !done && !failed; i++) {
        pump_one(&cc.eng, &sc.eng);   /* client -> server */
        pump_one(&sc.eng, &cc.eng);   /* server -> client */
        if (br_ssl_engine_last_error(&sc.eng) != 0 ||
            br_ssl_engine_last_error(&cc.eng) != 0) { failed = 1; break; }
        unsigned sst = br_ssl_engine_current_state(&sc.eng);
        unsigned cst = br_ssl_engine_current_state(&cc.eng);
        if ((sst & BR_SSL_SENDAPP) && (cst & BR_SSL_SENDAPP)) { done = 1; }
    }

    if (done) {
        br_ssl_session_parameters sp;
        br_ssl_engine_get_session_parameters(&sc.eng, &sp);
        printf("[bearssl] self-handshake OK · suite=0x%04x\n",
               (unsigned)sp.cipher_suite);
    } else {
        printf("[bearssl] self-handshake FAILED · srv_err=%d cli_err=%d "
               "srv_state=0x%x cli_state=0x%x\n",
               br_ssl_engine_last_error(&sc.eng),
               br_ssl_engine_last_error(&cc.eng),
               br_ssl_engine_current_state(&sc.eng),
               br_ssl_engine_current_state(&cc.eng));
    }
}
```

- [ ] **Step 3: Add the sources + keep `bearssl` linked**

Modify `src/net-phantom/CMakeLists.txt`:
```cmake
add_executable(sotOs-net-phantom main.c personae.c tls_rng.c tls_selftest.c)
```
(The `target_link_libraries(... bearssl)` from Task 2 already propagates `inc/` as a PUBLIC include dir, so `<bearssl.h>` resolves in these new sources.)

- [ ] **Step 4: Call the smoke at responder startup**

In `src/net-phantom/main.c`, add the include near the others:
```c
#include "tls_selftest.h"
```
Then, after the existing `[phantom-srv] spawned · ...` startup print and before the `while (1)` recv loop, add:
```c
    /* γ-3-γ-2a · prove BearSSL runs a full TLS 1.2 handshake on-target. */
    tls_selftest_run();
```

- [ ] **Step 5: Build**

Run: `just build 2>&1 | tail -3`
Expected: clean compile + link of `sotOs-net-phantom` (now pulling BearSSL objects from `libbearssl.a`). Fix any link error (e.g. a missing BearSSL source in the glob) before proceeding.

- [ ] **Step 6: Fresh-image boot + verify the gate**

Run:
```bash
cd /home/lkz/sotOs
pgrep -af qemu | grep -v grep && echo "QEMU RUNNING — STOP, ask operator" || echo "no qemu"
rm -f build/images/sotfs.img && just build 2>&1 | tail -1
just run-headless 160 /tmp/bearssl-2a.log 2>&1 | tail -2
grep -nE "bearssl\] self-handshake" /tmp/bearssl-2a.log
```
Expected: `[bearssl] self-handshake OK · suite=0x002f` (TLS_RSA_WITH_AES_128_CBC_SHA). Then verify **no rootserver fault** (`grep -nE 'rootserver.*[Ff]ault|vm fault' /tmp/bearssl-2a.log` → none new) and a clean poweroff. **Controller eyeballs the line.**

- [ ] **Step 7: Regression-delta vs baseline**

Boot the parent commit fresh (checkout parent of this branch's first commit → build → boot → grep the gate set), confirm every gate that fired on the parent still fires and only `[bearssl] self-handshake OK` is added. (Inline executor: reuse the established baseline-delta method from the byte-pipe arc.)

- [ ] **Step 8: Commit**

```bash
git add src/net-phantom/tls_selftest.h src/net-phantom/tls_selftest.c \
        src/net-phantom/CMakeLists.txt src/net-phantom/main.c
git commit -m "feat(sotnet): in-process TLS 1.2 self-handshake smoke · gate BEARSSL·self-handshake · γ-3-γ-2a task 5"
```

---

## Task 6: Docs + memory + super-PR + tag

**Files:**
- Modify: `docs/superpowers/specs/2026-05-30-sotnet-tls-bearssl-2a-design.md`

- [ ] **Step 1: Mark 2a shipped in the spec**

Add a `> **SHIPPED** vX.Y.Z-sotnet-tls-bearssl` note to the spec header: BearSSL 0.6 vendored + builds for the OS-musl target; the on-target in-process TLS 1.2 self-handshake completes (gate `BEARSSL·self-handshake` · suite 0x002f); regression-delta 0. Note 2b is unblocked (the engine is proven; 2b wires it to the byte-pipe + adds the guest-musl build + client fixture).

- [ ] **Step 2: Commit the doc**

```bash
git add docs/superpowers/specs/2026-05-30-sotnet-tls-bearssl-2a-design.md
git commit -m "docs(sotnet): γ-3-γ-2a SHIPPED · BearSSL engine proven on-target · γ-3-γ-2a task 6"
```

- [ ] **Step 3: Hand back to the controller for the release**

Run `superpowers:finishing-a-development-branch`: super-PR squash `sotnet-tls-bearssl-2a` → `main`, annotated tag `vX.Y.Z-sotnet-tls-bearssl` (next after v0.51.0), push, prune. Update the memory note `project_sotnet_phantom.md` (BearSSL vendored + engine proven on-target via the loopback smoke; 2b/2c remain) + the `MEMORY.md` index.

---

## Self-Review

**Spec coverage** (against `2026-05-30-sotnet-tls-bearssl-2a-design.md`):
- "Vendor BearSSL 0.6 → external/bearssl/" → Task 1. ✓
- "CMake static lib (libfdt pattern) · OS-musl target · link into net-phantom" → Task 2. ✓
- "Cert: openssl + brssl → committed .h" → Task 3. ✓
- "RNG: rdtsc → HMAC-DRBG" → Task 4. ✓
- "In-process loopback self-handshake at boot · minr2g · cert · non-CA TA pin · pump loop · log suite" → Task 5. ✓
- "Gate BEARSSL·self-handshake · regression-delta · no rootserver fault" → Task 5 Steps 6-7. ✓
- "Build only the OS-musl target (guest-musl is 2b)" → Task 2 (single `bearssl` target). ✓
- "Cross-compile is the de-risk" → Task 2 Step 4 (build `bearssl` alone before any consumer). ✓

**Placeholder scan:** No TBD/TODO. The one non-literal region is `tls_cert.h`'s pasted `brssl` output (Task 3 Step 3) — unavoidable (the bytes are host-generated at execution); the skeleton + exact `brssl` commands + the stable-name aliases are fully specified. No other placeholders.

**Type/name consistency:** `SERVER_KEY` (`br_rsa_private_key`), `CHAIN`/`CHAIN_LEN` (`br_x509_certificate[]`), `TAS`/`TAS_LEN` (`br_x509_trust_anchor[]`), `tls_rng_seed_drbg(br_hmac_drbg_context*)`, `tls_selftest_run(void)`, `pump_one`, the `bearssl` CMake target, the gate string `[bearssl] self-handshake OK · suite=0x%04x` — all used consistently across Tasks 3/4/5. BearSSL API (`br_ssl_server_init_minr2g`, `br_ssl_client_init_full`, `br_ssl_engine_set_buffer/set_prng`, `br_ssl_engine_sendrec_buf/_ack`, `br_ssl_engine_recvrec_buf/_ack`, `br_ssl_engine_current_state`, `br_ssl_engine_last_error`, `br_ssl_engine_get_session_parameters`, `BR_SSL_SENDAPP`, `BR_SSL_BUFSIZE_BIDI`, `br_hmac_drbg_init`, `br_hmac_drbg_vtable`, `br_sha256_vtable`) matches the grounded BearSSL 0.6 interface.

**Risk note:** the highest-uncertainty step is Task 2 Step 4 (does BearSSL cross-compile clean against `muslc`?) — which is exactly the de-risk this sub-arc exists to resolve, intentionally placed before any protocol code.
