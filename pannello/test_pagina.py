"""Checks on the panel's pages: the JavaScript tests (run by node), and the consistency of files, icons and ids."""
import re
import shutil
import subprocess
import unittest
from pathlib import Path

import pannello

HERE = Path(__file__).resolve().parent
INDEX = (HERE / "index.html").read_text(encoding="utf-8")
SCRIPTS = re.findall(r'<script src="/([^"]+\.js)"', INDEX)
JS_FILES = sorted(HERE.glob("*.js"))
# Ids the page uses that neither index.html nor the scripts write as a literal (none for now).
EXTRA_IDS = set()


def read(name):
    return (HERE / name).read_text(encoding="utf-8")


class JavaScriptTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node non installato")
    def test_prova_pagina_passes(self):
        done = subprocess.run(["node", str(HERE / "prova-pagina.js")], capture_output=True, text=True, encoding="utf-8", timeout=120)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


class PageConsistencyTests(unittest.TestCase):
    def test_every_script_of_the_page_is_served(self):
        served = set(pannello.FILES)
        for name in SCRIPTS:
            self.assertIn("/" + name, served, name + " is in index.html but not served by pannello.py")
            self.assertTrue((HERE / name).is_file(), name + " is missing from the folder")
        self.assertIn("/app.js", served)

    def test_every_icon_used_exists(self):
        app = read("app.js")
        block = app[app.index("const ICONS = {"):]
        block = block[:block.index("\n};")]
        known = set(re.findall(r"^\s+(\w+): '", block, re.M))
        self.assertTrue(known, "no icons found in app.js")
        used = set()
        for path in JS_FILES:
            code = path.read_text(encoding="utf-8")
            used |= set(re.findall(r"\bicon\('(\w+)'", code))
            used |= set(re.findall(r"panelTitle\('(\w+)'", code))
            if path.name == "testi.js":
                used |= set(re.findall(r"icon: '(\w+)'", code))
        self.assertEqual(sorted(used - known), [], "icon names missing from ICONS")

    def test_every_id_used_exists(self):
        html_ids = set(re.findall(r'\bid="([^"]+)"', INDEX))
        made = set()
        used = set()
        for path in JS_FILES:
            code = path.read_text(encoding="utf-8")
            made |= set(re.findall(r"\.id = '([^']+)'", code))
            used |= set(re.findall(r"\$\('([^']+)'\)", code))
            used |= set(re.findall(r"getElementById\('([^']+)'\)", code))
        missing = sorted(used - html_ids - made - EXTRA_IDS)
        self.assertEqual(missing, [], "ids used by $() that no page or script creates")


if __name__ == "__main__":
    unittest.main()
