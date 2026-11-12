#!/bin/bash
# Kept for old habits: the gates now boot build/, which IS the sotKernel build (sotKernel is the default).  Runs the gate as it is.
#   sotkernel/tools/run_gate_sotk.sh tools/<name>-gate.sh [args...]
set -u
root="$(cd "$(dirname "$0")/../.." && pwd)"
g="$1"; shift
cd "$root" && exec bash "$g" "$@"
