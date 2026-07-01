#!/usr/bin/env python3
"""Deterministic tests for the T2 nmap log analyzer.

These fixtures cover nmap report wording only. They do not run nmap, open the
network, or assert any new TCP/IP fidelity result.
"""
import csv
import importlib.util
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("t2_analyze", HERE / "analyze.py")
t2_analyze = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(t2_analyze)


def _tmp_log(text):
    f = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
    try:
        f.write(text)
        return f.name
    finally:
        f.close()


def test_os_details_and_debug_confidence():
    path = _tmp_log(
        "Nmap scan report for sotos\n"
        "OS Details: Linux 5.4 - 5.15, Alpine Linux 3.20\n"
        "Confidence = 95%\n"
        "TTL=64 DF=Y\n"
    )
    result = t2_analyze.parse_nmap_log(path)
    fields = t2_analyze.extract_tcp_fp_fields(path)

    assert result["os_consensus"] == "Linux 5.4 - 5.15, Alpine Linux 3.20", result
    assert result["confidence_avg"] == 95, result
    assert fields["ttl_synack"] == 64, fields
    assert fields["df_synack"] == 1, fields


def test_aggressive_guesses_confidence():
    path = _tmp_log(
        "Nmap scan report for host\n"
        "Aggressive OS guesses: Linux 5.0 - 5.14 (95%), Linux 4.19 (92%)\n"
    )
    result = t2_analyze.parse_nmap_log(path)

    assert result["os_consensus"].startswith("Linux 5.0 - 5.14"), result
    assert result["confidence_avg"] == 93.5, result


def test_raw_nmap_fingerprint_fields():
    path = _tmp_log(
        "TCP/IP fingerprint:\n"
        "OS:OPS(O1=M5B4NW10ST11%O2=M5B4NW10ST11)\n"
        "OS:WIN(W1=FAF0%W2=FAF0)\n"
        "OS:T1(R=Y%DF=Y%T=40%S=O%A=S+%F=AS%RD=0%Q=)\n"
    )
    fields = t2_analyze.extract_tcp_fp_fields(path)

    assert fields["ttl_synack"] == 64, fields
    assert fields["df_synack"] == 1, fields
    assert fields["window_synack"] == 64240, fields
    assert fields["options"] == ["mss", "nop", "ws", "sackperm", "ts"], fields


def test_generate_csv_marks_known_matches():
    with tempfile.NamedTemporaryFile("r", suffix=".csv", delete=False) as out:
        output = out.name

    sample = {
        "ttl_synack": 64,
        "df_synack": 1,
        "window_synack": 64240,
        "mss": 1460,
        "wscale": 10,
        "options": ["mss", "nop", "nop", "sackperm", "nop", "ws"],
        "os_consensus": "Linux",
        "confidence_avg": 95,
    }
    t2_analyze.generate_csv(sample, dict(sample), output)

    with open(output, newline="") as f:
        rows = list(csv.DictReader(f, fieldnames=["Field", "Description", "sotOs Value", "Alpine Value", "Match", "Notes"]))

    ttl = next(row for row in rows if row["Field"] == "TTL (SYN-ACK)")
    assert ttl["Match"] == "YES", rows


if __name__ == "__main__":
    test_os_details_and_debug_confidence()
    test_aggressive_guesses_confidence()
    test_raw_nmap_fingerprint_fields()
    test_generate_csv_marks_known_matches()
    print("[test_t2_analyze] OK")
