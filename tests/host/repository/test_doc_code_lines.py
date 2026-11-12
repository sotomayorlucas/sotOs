#!/usr/bin/env python3
"""sotOs · doc-linter · the code reference's line numbers must point at the function they name.

WHY THIS EXISTS
    sotOs/13 Referencia de codigo carries, for every function of sotkernel/, a header like

        ### `freemap_build`
        `void freemap_build(uint64_t kernel_end)`  ·  `memmap.c:160`

    Those numbers are the one part of the reference that rots on its own: any edit above a
    function moves it, and nothing complains.  After one session of kernel work, 74 of 738
    headers pointed somewhere else -- several at a DIFFERENT function, which is worse than
    carrying no number at all: it sends the reader to the wrong code with full confidence.

    sotkernel/tools/doc_lines.py resolves each name against the source the note declares in its
    `fuente:` front matter.  This test runs it in report mode; `--fix` rewrites them.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]


class DocCodeLines(unittest.TestCase):
    def test_every_header_points_at_its_function(self):
        tool = ROOT / "sotkernel/tools/doc_lines.py"
        self.assertTrue(tool.exists(), "falta sotkernel/tools/doc_lines.py")
        r = subprocess.run([sys.executable, str(tool)], capture_output=True, text=True, cwd=str(ROOT))
        self.assertEqual(r.returncode, 0,
                         "la referencia de código tiene líneas desfasadas · corré "
                         "`python3 sotkernel/tools/doc_lines.py --fix`\n" + r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
