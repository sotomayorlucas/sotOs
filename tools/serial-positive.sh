#!/usr/bin/env bash
# Positive serial evidence: 0 MATCH, 1 MISSING, 2 INCONCLUSIVE.
#
# Reconstruction is a diagnostic, never authority for a positive assertion.
# Moving bytes can manufacture a marker by assigning an unrelated continuation
# to a prefix. An absent precondition likewise cannot prove "not exercised":
# arbitrary, unframed intruders can destroy its last visible occurrence.
#
# Source this file and call serial_positive RAW NORMALIZED PATTERN [PRECONDITION].
# Patterns use grep ERE, just like the smoke suite. SERIAL_POSITIVE_REASON explains
# the result. This does not authenticate emitters or prove absence of faults;
# it prevents the normalizer and missing preconditions from inventing success.
# In particular, guest output or a command echo can contain the same substring.
# MATCH means observed raw bytes, not a verified event from the named component.
serial_positive() {
    local raw="$1" diagnostic="$2" pattern="$3" pre="${4:-}" rc
    SERIAL_POSITIVE_REASON=""
    if [[ ! -r "$raw" || ! -r "$diagnostic" ]]; then
        SERIAL_POSITIVE_REASON="serial evidence unreadable"
        return 2
    fi
    if [[ -n "$pre" ]]; then
        if grep -aqE -- "$pre" "$raw"; then
            :
        else
            rc=$?
            if (( rc > 1 )); then
                SERIAL_POSITIVE_REASON="precondition pattern/read error"
            else
                SERIAL_POSITIVE_REASON="precondition absent from raw serial; exercise unknown"
            fi
            return 2
        fi
    fi
    if grep -aqE -- "$pattern" "$raw"; then
        SERIAL_POSITIVE_REASON="raw substring observed; emitter attribution unverified"
        return 0
    else
        rc=$?
        if (( rc > 1 )); then
            SERIAL_POSITIVE_REASON="result pattern/read error"
            return 2
        fi
    fi
    if grep -aqE -- "$pattern" "$diagnostic"; then
        SERIAL_POSITIVE_REASON="result exists only after heuristic reconstruction"
        return 2
    else
        rc=$?
        if (( rc > 1 )); then
            SERIAL_POSITIVE_REASON="diagnostic pattern/read error"
            return 2
        fi
    fi
    SERIAL_POSITIVE_REASON="expected result missing; inspect product and raw serial"
    return 1
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    if (( $# < 3 || $# > 4 )); then
        echo "usage: $0 RAW NORMALIZED PATTERN [PRECONDITION]" >&2
        exit 2
    fi
    if serial_positive "$@"; then rc=0; else rc=$?; fi
    echo "[serial-positive] $SERIAL_POSITIVE_REASON" >&2
    exit "$rc"
fi
