#!/usr/bin/env bash
# Assemble the sotKernel boot image next to the user space built with -DSOTK=ON, under the file names the image tooling expects, so every
# gate that takes BUILD_DIR (or SOTOS_IMAGES) runs on sotKernel unchanged:
#   sotkernel/tools/sotk_image.sh [build-dir]       (default build)
#     kernel-x86_64-pc99, sotOs-root-image-x86_64-pc99, sotfs.img, vdso.so  -> <build-dir>/images/
# The kernel is built with the production table sizes (512 MiB pool, 2^18 capabilities, 2^17 root slots): SOTK_* override them.
set -euo pipefail
cd "$(dirname "$0")/../.."
B="${1:-build}"
[ -d "$B/images" ] || { echo "no $B/images: build the SOTK user space first (see sotkernel/compat/README.md)" >&2; exit 1; }
SOTK_MEM_PAGES="${SOTK_MEM_PAGES:-524288}" SOTK_MAX_CAPS="${SOTK_MAX_CAPS:-262144}" SOTK_ARENA_MAX="${SOTK_ARENA_MAX:-1024}" \
SOTK_PRODUCTION="${SOTK_PRODUCTION:-1}" SOTK_EXTRA="-DROOT_WAIT_FOREVER ${SOTK_EXTRA:-}" SOTK_ROOT_SLOTS="${SOTK_ROOT_SLOTS:-131072}" bash sotkernel/tools/build_kernel.sh "$PWD/$B/images/kernel-x86_64-pc99" >/dev/null
cp -f "$B/images/sotk-root.elf" "$B/images/sotOs-root-image-x86_64-pc99"
ls -la "$B/images/"
