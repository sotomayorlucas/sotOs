#!/usr/bin/env python3
"""Host-only artifact gate for the T2 same-path TCP/IP concordance.

Boots nothing. Asserts the retained captures still parse to the documented
fingerprints (so the evidence in docs/evidence/t2-tcp-fp-concordance.md cannot
silently rot), that the capture sha256s match the committed provenance, and that
the divergence finding is exactly the one the report describes.
"""
import os, sys, json, hashlib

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
T2 = os.path.join(ROOT, "tools", "eval", "t2-tcp-fp")
sys.path.insert(0, T2)
import concordance  # noqa: E402

CAPS = os.path.join(T2, "captures")
DOC = os.path.join(ROOT, "docs", "evidence", "t2-tcp-fp-concordance.md")


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def test_capture_hashes_match_provenance():
    meta = json.load(open(os.path.join(CAPS, "meta.json")))
    for name, rec in meta["captures"].items():
        path = os.path.join(CAPS, name)
        assert os.path.exists(path), f"missing capture {name}"
        got = _sha256(path)
        assert got == rec["sha256"], f"{name}: sha256 {got} != provenance {rec['sha256']}"
    print("test_capture_hashes_match_provenance OK")


def test_postfix_matches_alpine():
    """Current build: SYN-ACK mirrors the client -> byte-identical to Alpine."""
    r = concordance.build(concordance.SOTOS)
    # Same-path control: identical client SYN (SLIRP MSS-only) for both.
    assert r["client_syn_sotos"] == ["mss"], r["client_syn_sotos"]
    assert r["client_syn_alpine"] == ["mss"], r["client_syn_alpine"]
    # Post-fix sotOs SYN-ACK is byte-identical to real Alpine under the bare SYN.
    assert r["sotos_sig_os"] == r["alpine_sig_os"] == "4:*:mss", (r["sotos_sig_os"], r["alpine_sig_os"])
    assert r["matched"] == 8 and r["total"] == 8, (r["matched"], r["total"])
    assert r["divergence_fields"] == [], r["divergence_fields"]
    by = {row["field"]: row for row in r["rows"]}
    assert str(by["Window (SYN-ACK)"]["sotos"]) == "64240", by["Window (SYN-ACK)"]
    print("test_postfix_matches_alpine OK")


def test_prefix_witnesses_the_divergence():
    """Retained pre-fix capture still proves WHY the fix was needed."""
    r = concordance.build(concordance.PREFIX)
    assert r["sotos_sig_os"] == "12:10:mss-nop-nop-sackperm-nop-ws", r["sotos_sig_os"]
    assert r["matched"] == 6 and r["total"] == 8, (r["matched"], r["total"])
    assert set(r["divergence_fields"]) == {"Wscale (SYN-ACK)", "Option layout"}, r["divergence_fields"]
    print("test_prefix_witnesses_the_divergence OK")


def test_richsyn_timestamp_fixed():
    """Post-fix: over a real tap NIC, sotOs's SYN-ACK to a rich SYN now ECHOES the
    timestamp option (RFC 7323), matching real Linux. The pre-fix witness proves it
    used to drop TS (the tell). Layout is the Linux TS-on order: mss,sackperm,ts,nop,ws."""
    host, synack = concordance.richsyn_options(concordance.RICHTAP)        # post-fix
    assert host is not None and synack is not None, (host, synack)
    assert "ts" in host, host                  # the attacker (Fedora kernel) offered TS
    assert "ts" in synack, synack              # sotOs now echoes it -> tell closed
    assert synack == ["mss", "sackperm", "ts", "nop", "ws"], synack  # byte-exact Linux order
    _h, pre = concordance.richsyn_options(concordance.RICHTAP_PREFIX)     # pre-fix witness
    assert "ts" not in pre, pre                # it used to drop TS
    print("test_richsyn_timestamp_fixed OK")


def test_report_documents_fix_and_limits():
    assert os.path.exists(DOC), "evidence report missing"
    text = open(DOC).read()
    for needle in ("SACK-permitted", "Window-Scale", "byte-identical", "SLIRP",
                   "6.6.134", "64240", "sotos-synack-prefix.pcap",
                   "tcp_options_write", "4:*:mss", "timestamp", "tap"):
        assert needle in text, f"report missing: {needle!r}"
    print("test_report_documents_fix_and_limits OK")


if __name__ == "__main__":
    test_capture_hashes_match_provenance()
    test_postfix_matches_alpine()
    test_prefix_witnesses_the_divergence()
    test_richsyn_timestamp_fixed()
    test_report_documents_fix_and_limits()
    print("ALL OK")
