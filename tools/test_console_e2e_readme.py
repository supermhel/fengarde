"""tools/console_e2e/README.md must tell people to serve docs/ on the port the scripts open.

Run: python tools/test_console_e2e_readme.py
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

E2E = Path(__file__).resolve().parent / "console_e2e"
SERVE = re.compile(r"http\.server (\d+) --directory docs")


class ConsoleE2eReadmePorts(unittest.TestCase):
    def test_demo_row_names_the_port_demo_mjs_opens(self):
        script = re.search(r"FENGARDE_DEMO_URL \|\| \"http://127\.0\.0\.1:(\d+)/", (E2E / "demo.mjs").read_text(encoding="utf-8"))
        self.assertIsNotNone(script, "demo.mjs no longer has a default URL")
        readme = (E2E / "README.md").read_text(encoding="utf-8")
        row = next(line for line in readme.splitlines() if line.startswith("| `demo.mjs` |"))
        self.assertEqual(SERVE.findall(row), [script[1]])

    def test_every_serve_command_uses_one_port(self):
        ports = {p for f in ("README.md", "demo.mjs", "pages.mjs")
                 for p in SERVE.findall((E2E / f).read_text(encoding="utf-8"))}
        self.assertEqual(len(ports), 1, ports)


if __name__ == "__main__":
    unittest.main()
