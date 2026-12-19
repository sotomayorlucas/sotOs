#!/usr/bin/env python3
"""Host gate for the framed console channel: the kernel's emitter and its reader.

The stream under test is produced by the KERNEL'S OWN CODE: the framed-channel
half of sotkernel/core/arch/x86_64/serial.c is compiled for the host with the
debugcon port replaced by a file.  Nothing here re-implements the format, so a
change to the emitter that the reader does not follow fails this file.

What has to hold
    writers     every record carries the identity it was emitted with
    interleave  lines of writers that alternate mid-line come back whole
    loss        a record that never arrived is a sequence gap
    truncation  a stream cut inside a record is reported, not read as shorter
    corruption  a changed payload byte fails its checksum
    silence     a record the kernel could NOT emit (channel busy) still spends
                its number; the mutant that does not is caught
    verdicts    --absent proves absence only on an intact channel
"""
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("serial_frames", ROOT / "tools/serial-frames.py")
sf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sf)

SOURCE = (ROOT / "sotkernel/core/arch/x86_64/serial.c").read_text(encoding="utf-8")
START = SOURCE.index("#define DBGCON")
KERNEL_HALF = SOURCE[START:]

HARNESS_HEAD = r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static FILE *port;
static int device_present = 1;
static void outb(uint16_t p, uint8_t v) { if (p == 0xE9) fputc(v, port); }
static uint8_t inb(uint16_t p) { return p == 0xE9 && device_present ? 0xE9 : 0xFF; }
static unsigned raw_chars;
void console_putc_raw(char c) { (void)c; raw_chars++; }
void frame_init(void); void console_frame(uint32_t, const char *, unsigned); void console_putc(char);
'''

HARNESS_TAIL = r'''
#define W(slot, gen) (((uint32_t)(slot) << 16) | (gen))
static void say(uint32_t w, const char *s) { console_frame(w, s, (unsigned)strlen(s)); }
static void ksay(const char *s) { while (*s) console_putc(*s++); }
int main(int argc, char **argv)
{
    const char *scenario = argv[1];
    port = fopen(argv[2], "wb");
    (void)argc;
    if (!strcmp(scenario, "absent-device")) {
        device_present = 0;
        frame_init();
        say(W(3, 1), "nobody listens\n");
        ksay("kernel line\n");
        fclose(port);
        return 0;
    }
    frame_init();
    if (!strcmp(scenario, "writers")) {
        ksay("sotkernel boot\n");
        say(W(3, 1), "[orch] alive\n");
        /* two writers alternate inside their lines: torn on a shared stream */
        say(W(3, 1), "[orch] FAULT Cap");
        say(W(4, 1), "[procd] slot=");
        say(W(3, 1), "Fault in box 7\n");
        say(W(4, 1), "12 ready\n");
        /* the same slot, a later thread: a different writer */
        say(W(4, 2), "[sotshell] prompt\n");
        ksay("a kernel line that is longer than one record can hold: ");
        for (int i = 0; i < 20; i++) ksay("0123456789");
        ksay("\n");
        say(W(5, 1), "no newline at the end");
        char big[128]; memset(big, 'x', sizeof big); big[127] = '\n';
        console_frame(W(6, 1), big, sizeof big);
        console_frame(W(6, 1), big, 129);       /* over the limit: refused, no number spent */
        console_frame(W(6, 1), big, 0);
    } else if (!strcmp(scenario, "busy")) {
        say(W(3, 1), "before\n");
        frame_busy = 1;                          /* an interrupted holder never lets go */
        say(W(3, 1), "this record cannot be emitted\n");
        frame_busy = 0;
        say(W(3, 1), "after\n");
    }
    fclose(port);
    return 0;
}
'''

fails = []


def check(name, condition, detail=""):
    print(("  ok   " if condition else "  FAIL ") + name + ("" if condition else f"  {detail}"))
    if not condition:
        fails.append(name)


def build(tmp, name, defines=()):
    source, binary = tmp / f"{name}.c", tmp / name
    source.write_text(HARNESS_HEAD + KERNEL_HALF + HARNESS_TAIL, encoding="utf-8")
    subprocess.run(["cc", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror", *[f"-D{d}" for d in defines],
                    str(source), "-o", str(binary)], check=True)
    return binary


def emit(binary, scenario, tmp):
    out = tmp / f"{binary.name}-{scenario}.frames"
    subprocess.run([str(binary), scenario, str(out)], check=True, timeout=120)
    return out.read_bytes()


def kinds(report):
    return [item["kind"] for item in report["damage"]]


def cli(path, *args):
    return subprocess.run([sys.executable, str(ROOT / "tools/serial-frames.py"), str(path), *args],
                          capture_output=True, text=True).returncode


def main():
    with tempfile.TemporaryDirectory(prefix="sotos-frames-") as name:
        tmp = Path(name)
        kernel = build(tmp, "emitter")
        good = emit(kernel, "writers", tmp)
        report, lines = sf.analyse(good)
        texts = {(writer, text) for _seq, writer, text in lines}

        print("emitter and reader agree")
        check("intact stream is INTACT", report["status"] == "INTACT", json.dumps(report["damage"]))
        check("sequence starts at 0 and is dense", report["first_seq"] == 0 and
              report["last_seq"] == report["records"] - 1)
        check("the kernel is its own writer", ("ffff.0000", "sotkernel boot") in texts)
        check("slot and generation name the writer", ("0003.0001", "[orch] alive") in texts and
              ("0004.0002", "[sotshell] prompt") in texts)
        check("a reused slot is a different writer", {"0004.0001", "0004.0002"} <= set(report["writers"]))
        check("interleaved lines come back whole", ("0003.0001", "[orch] FAULT CapFault in box 7") in texts and
              ("0004.0001", "[procd] slot=12 ready") in texts)
        # orch's and procd's alternating lines, and the tail left open when the next writer spoke
        check("the tears on the raw console are counted", report["raw_torn_lines"] == 3,
              str(report["raw_torn_lines"]))
        long_line = "a kernel line that is longer than one record can hold: " + "0123456789" * 20
        check("a line longer than a record is rebuilt", ("ffff.0000", long_line) in texts)
        check("a line without its newline is an open tail, not a line",
              report["open_tails"].get("0005.0001") == "no newline at the end" and
              not any(writer == "0005.0001" for writer, _ in texts))
        check("a full 128-byte record is carried", report["writers"]["0006.0001"] ==
              {"records": 1, "bytes": 128, "lines": 1}, str(report["writers"].get("0006.0001")))

        print("a device that is not there")
        check("nothing is written to an absent port", emit(kernel, "absent-device", tmp) == b"")
        check("an empty channel proves nothing", sf.analyse(b"")[0]["status"] == "EMPTY")

        print("damage")
        records, _ = sf.parse(good)
        victim = next(r for r in records if r[2] == b"[orch] alive\n")
        size = sf.HEADER_LEN + len(victim[2]) + sf.TRAILER_LEN
        lost = good[:victim[3]] + good[victim[3] + size:]
        report = sf.analyse(lost)[0]
        check("a lost record is a sequence gap", report["status"] == "DAMAGED" and
              kinds(report) == ["lost-records"] and report["damage"][0]["first"] == victim[0], str(report["damage"]))
        report = sf.analyse(good[records[1][3]:])[0]
        check("a lost FIRST record is a gap too", kinds(report) == ["lost-records"] and
              report["damage"][0]["first"] == 0, str(report["damage"]))
        last = records[-1]
        report = sf.analyse(good[:last[3] + sf.HEADER_LEN + 40])[0]
        check("a stream cut inside a payload is truncated", kinds(report) == ["truncated-record"] and
              report["damage"][0]["seq"] == last[0], str(report["damage"]))
        report = sf.analyse(good[:last[3] + 7])[0]
        check("a stream cut inside a header is truncated", kinds(report) == ["truncated-header"], str(report["damage"]))
        flipped = bytearray(good)
        flipped[victim[3] + sf.HEADER_LEN + 2] ^= 0x20
        report = sf.analyse(bytes(flipped))[0]
        check("a changed payload byte fails the checksum", "checksum" in kinds(report), str(report["damage"]))
        report = sf.analyse(good[:victim[3]] + b"\r\nstray console noise" + good[victim[3]:])[0]
        check("bytes between records are stray, the records survive",
              kinds(report) == ["stray-bytes"] and report["records"] == len(records), str(report["damage"]))
        swapped = good[:victim[3]] + good[victim[3] + size:records[3][3]] + good[victim[3]:victim[3] + size] + \
            good[records[3][3]:]
        check("records out of order are reported", "sequence-went-back" in kinds(sf.analyse(swapped)[0]))
        forged = good + b"\x0100000063 0003.0001 05\x02FAULT\x03zz\n"
        check("a record with a malformed trailer is not accepted", "bad-trailer" in kinds(sf.analyse(forged)[0]))

        print("a record the kernel could not emit")
        busy = sf.analyse(emit(kernel, "busy", tmp))[0]
        check("it spends its sequence number", busy["status"] == "DAMAGED" and kinds(busy) == ["lost-records"] and
              busy["damage"][0]["count"] == 1, str(busy["damage"]))
        mutant = sf.analyse(emit(build(tmp, "mutant", ["MUT_FRAME_SILENT_LOSS"]), "busy", tmp))[0]
        check("MUT_FRAME_SILENT_LOSS loses it silently (so the check above is real)",
              mutant["status"] == "INTACT" and mutant["records"] == 2, str(mutant))

        print("verdicts")
        intact, damaged = tmp / "intact.frames", tmp / "damaged.frames"
        intact.write_bytes(good)
        damaged.write_bytes(lost)
        check("--absent PASS on an intact channel", cli(intact, "--absent", "Invocation of invalid cap") == 0)
        check("--absent FAIL finds a string that was torn across writers",
              cli(intact, "--absent", "FAULT CapFault") == 1)
        check("--absent finds it in an open tail", cli(intact, "--absent", "no newline at the end") == 1)
        check("--absent is INCONCLUSIVE on a damaged channel", cli(damaged, "--absent", "Invocation of invalid cap") == 3)
        check("--absent still FAILS on a damaged channel that shows it", cli(damaged, "--absent", "FAULT CapFault") == 1)
        check("--present PASS", cli(intact, "--present", r"\[procd\] slot=12 ready") == 0)
        check("--present FAIL on an intact channel", cli(intact, "--present", "never printed") == 1)
        check("--present is INCONCLUSIVE when a damaged channel lacks it", cli(damaged, "--present", "never printed") == 3)
        check("--writer restricts the claim", cli(intact, "--writer", "0004.0001", "--absent", "CapFault") == 0)
        check("an intact channel alone exits 0, a damaged one 3", cli(intact) == 0 and cli(damaged) == 3)

        print("the raw console and the absence tool")
        raw_bytes = b"".join(r[2] for r in records).replace(b"\n", b"\r\n")
        check("the records reproduce the raw console byte for byte", sf.agrees_with_raw(records, raw_bytes)[0])
        check("QEMU's own stderr in the capture is not console output",
              sf.agrees_with_raw(records, raw_bytes + b"qemu-system-x86_64: terminating on signal 15\n")[0])
        cut = sf.agrees_with_raw(records, raw_bytes + b"[orch] FAULT in fli")
        check("a boot cut mid-write agrees, and the unrecorded tail is handed back",
              cut[0] and cut[2] == b"[orch] FAULT in fli")
        check("more than one write of surplus does not agree", not sf.agrees_with_raw(records, raw_bytes + b"x" * 300)[0])
        check("a raw log missing a line does not agree", not sf.agrees_with_raw(records, raw_bytes.replace(b"[orch] alive\r\n", b""))[0])
        check("--raw that differs is INCONCLUSIVE", cli(intact, "--raw", str(damaged)) == 3)

        def absent(folder, frames, *needles, env=None):
            folder.mkdir(exist_ok=True)
            (folder / "serial.log").write_bytes(raw_bytes)
            if frames is not None:
                (folder / "frames.log").write_bytes(frames)
            import os
            run = subprocess.run([sys.executable, str(ROOT / "tools/serial-absent.py"), str(folder / "serial.log"), *needles],
                                 capture_output=True, text=True, env=dict(os.environ, **(env or {})))
            return run.returncode
        # On the raw stream the string is split by another writer's text on the SAME line, which the tear
        # heuristic (a later line BEGINNING with the tail) cannot see: it answers ABSENT.
        check("raw log alone misses a string torn inside one line", absent(tmp / "raw-only", None, "FAULT CapFault") == 0)
        check("with intact agreeing frames it is PRESENT", absent(tmp / "framed", good, "FAULT CapFault") == 1)
        check("and a string nobody printed is ABSENT", absent(tmp / "framed", good, "Invocation of invalid cap") == 0)
        check("damaged frames change nothing", absent(tmp / "framed-damaged", lost, "FAULT CapFault") == 0)
        check("frames of another boot change nothing",
              absent(tmp / "framed-foreign", emit(kernel, "busy", tmp), "FAULT CapFault") == 0)
        raw_bytes += b"[orch] root server abo"
        check("the unrecorded tail of a cut boot is searched too", absent(tmp / "framed-cut", good, "root server abo") == 1)
        check("SOTOS_FRAMES=none ignores them", absent(tmp / "framed", good, "FAULT CapFault", env={"SOTOS_FRAMES": "none"}) == 0)

    print(f"\n[serial-frames] {'FAIL · ' + str(len(fails)) + ' check(s)' if fails else 'all checks passed'}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
