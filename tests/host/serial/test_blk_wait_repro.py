#!/usr/bin/env python3
"""tools/blk-wait-repro.py reads three lines the virtio-blk driver prints.  If the driver's wording moves, the tool would
classify nothing and call it INCONCLUSIVE for ever: so the lines here are BUILT from the driver's own format strings."""
import importlib.util
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
spec = importlib.util.spec_from_file_location("blk_wait_repro", os.path.join(ROOT, "tools", "blk-wait-repro.py"))
repro = importlib.util.module_from_spec(spec)
spec.loader.exec_module(repro)

DRIVER = open(os.path.join(ROOT, "src", "sotfs", "storage_virtio_blk.c"), encoding="utf-8").read()


def driver_line(marker, values):
    """The printf whose format contains `marker`, with its adjacent string literals joined and its conversions filled in."""
    i = DRIVER.index(marker)
    start = DRIVER.rindex("printf(", 0, i)
    end = DRIVER.index(");", start)
    fmt = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', DRIVER[start:end]))
    out, vals = "", list(values)
    for part in re.split(r"(%l?l?[usd])", fmt):
        out += str(vals.pop(0)) if re.fullmatch(r"%l?l?[usd]", part) else part
    assert not vals, (marker, fmt)
    return out.replace("\\n", "\n")


class BlkWaitRepro(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(repro.classify(9000, 8990), "stalled-vcpu")
        self.assertEqual(repro.classify(12000, 3), "slow-device")
        self.assertEqual(repro.classify(10000, 3000), "mixed")       # a stall inside a slow request is both
        self.assertEqual(repro.classify(10000, 5000), "stalled-vcpu")
        self.assertEqual(repro.classify(10000, 1000), "slow-device")
        self.assertEqual(repro.classify(0, 0), "mixed")

    def test_the_drivers_own_lines_are_read(self):
        done = driver_line("completo igual", ["write", 524288, 11682, 5616698581, 2])
        hung = driver_line("COLGADO · status=", ["read", 64, 255, 7, 8, 60001, 4096, 59990])
        warn = driver_line("lento · paso el presupuesto", ["write", 524288, 5000, 4096, 1])
        r = repro.parse("ruido\n" + warn + done + hung)
        self.assertEqual(r["warned"], 1)
        self.assertEqual(len(r["waits"]), 2)
        d = next(w for w in r["waits"] if w["end"] == "done")
        self.assertEqual((d["op"], d["sector"], d["mcycles"], d["spins"], d["max_gap_mcycles"], d["class"]),
                         ("write", 524288, 11682, 5616698581, 2, "slow-device"))
        h = next(w for w in r["waits"] if w["end"] == "hung")
        self.assertEqual((h["op"], h["sector"], h["mcycles"], h["spins"], h["max_gap_mcycles"], h["class"]),
                         ("read", 64, 60001, 4096, 59990, "stalled-vcpu"))

    def test_a_quiet_boot_has_nothing(self):
        r = repro.parse("[virtio-blk] init done · DRIVER_OK set\n[virtio-blk] read sector 0 OK\n")
        self.assertEqual(r, {"waits": [], "warned": 0})

    def test_the_historical_line_is_not_mistaken_for_a_measurement(self):
        # the old driver's TIMEOUT line carried neither number: it must not parse as a classified wait
        r = repro.parse("[virtio-blk] write sector 524288 TIMEOUT · status still 0xFF\n")
        self.assertEqual(r["waits"], [])


if __name__ == "__main__":
    unittest.main(verbosity=1)
