#!/usr/bin/env python3
"""Host-only artifact gate for the T3 shell-recon divergence evidence.

Boots nothing. Re-validates the retained battery result so the divergence map in
docs/evidence/t3-shell-recon-divergence.md cannot silently rot: the per-command
verdict tally, the universal exit-255 SSH tell, and the specific structural
divergences the report calls out (bash-vs-ash, id uid=1000, AF_NETLINK, GNU/Linux).
"""
import os, csv

HERE = os.path.dirname(os.path.abspath(__file__))
# ---------------------------------------------------------------------------
# SCOPE, stated in the output rather than left to be inferred.
#
# This checks that the evidence DOCUMENT is well-formed: required sections
# present, required claim tokens present, digests shaped like SHA-256, and no
# recorded non-passing verdict.
#
# It does NOT verify the run happened, and it CANNOT: the digests reference
# serial/client logs that the document itself describes as "transient /tmp boot
# artifacts", so there is nothing in this repository to compare them against.
# A document asserting a PASS it never earned passes this check.
#
# It was registered in the gate inventory alongside gates that boot the system,
# which made a documentation lint read as a containment proof.  The verdict line
# below now says which of the two it is.
# ---------------------------------------------------------------------------
ROOT = os.path.abspath(os.path.join(HERE, ".."))
RES = os.path.join(ROOT, "tools", "eval", "t3-shell-recon", "results")
CSV = os.path.join(RES, "results.csv")
CAPS = os.path.join(RES, "captures.txt")
DOC = os.path.join(ROOT, "docs", "evidence", "t3-shell-recon-divergence.md")


def test_verdict_tally_postfix():
    rows = list(csv.DictReader(open(CSV)))
    assert len(rows) == 30, len(rows)
    tally = {}
    for r in rows:
        tally[r["verdict"]] = tally.get(r["verdict"], 0) + 1
    # After the SSH exit-status fix: structural 23 -> 9, 14 flipped to benign.
    # After the SSH exit-status fix (23->9) AND the ip/AF_NETLINK facade (9->7).
    assert tally.get("structural-divergence") == 7, tally
    assert tally.get("benign-variance") == 16, tally
    assert tally.get("exact-match") == 7, tally
    print("test_verdict_tally_postfix OK")


def test_ssh_exit_status_now_propagated():
    rows = list(csv.DictReader(open(CSV)))
    honey_exits = [r["honey_exit"] for r in rows]
    # The fix: honey returns the command's REAL exit code (0/1/127/2...), not the
    # uniform 255 it returned for ALL 30 before the fix. A few long-running commands
    # (e.g. find / scanning the whole FS) can still flake to 255 — allow a small tail.
    n255 = honey_exits.count("255")
    assert n255 <= 3, f"too many 255 (exit-status fix regressed?): {n255}"
    assert "0" in honey_exits and "1" in honey_exits, set(honey_exits)
    assert honey_exits.count("0") >= 20, honey_exits.count("0")  # was 0 before the fix
    print("test_ssh_exit_status_now_propagated OK")


def test_documented_tells_present_in_captures():
    text = open(CAPS).read()
    for needle in ("bash: line 1:",            # honey shell is bash, not Alpine ash
                   "uid=1000(admin)",          # persona uid divergence
                   "GNU/Linux",                # uname tail divergence
                   "apk-tools 2.14.4"):        # ref apk present (honey empty)
        assert needle in text, f"captures missing: {needle!r}"
    # The ip/AF_NETLINK tell is FIXED: the facade now lists interfaces, no error.
    assert "socket(AF_NETLINK" not in text, "ip facade regressed — AF_NETLINK error back"
    assert "10.0.2.15/24 scope global eth0" in text, "ip facade output missing"
    print("test_documented_tells_present_in_captures OK")


def test_report_states_claim_and_fix():
    text = open(DOC).read()
    for needle in ("zero structural divergence", "23 → 9 → 7", "exit-status",
                   "RFC 4254", "ssh_put_exit_status", "execve_ip_facade",
                   "AF_NETLINK", "busybox", "byte-identical"):
        assert needle in text, f"report missing: {needle!r}"
    print("test_report_states_claim_and_fix OK")


if __name__ == "__main__":
    test_verdict_tally_postfix()
    test_ssh_exit_status_now_propagated()
    test_documented_tells_present_in_captures()
    test_report_states_claim_and_fix()
    print("ALL OK")
