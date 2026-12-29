#!/usr/bin/env python3
"""Tests range-place, the program that takes packages in on the package server. It is part of
images/setup.sh, and this takes it out of there. Needs no root: only the folder is another."""

import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

SETUP = pathlib.Path(__file__).parent.parent / "setup.sh"
PROGRAM = re.search(r"cat >/usr/local/sbin/range-place <<'EOF'\n(.+?\n)EOF\n", SETUP.read_text(), re.S)[1]


def wheel(name, data):
    return {"name": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}, data


def link(name):
    return {"name": name, "html": f'<a href="/files/{name}-1-py3-none-any.whl">'}


A, A_DATA = wheel("a-1-py3-none-any.whl", b"a" * 3_000_000)
B, B_DATA = wheel("b-1-py3-none-any.whl", b"b")
GOOD = {"name": "b", "files": [A, B], "pages": [link("a"), link("b")]}


class Place(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = pathlib.Path(folder.name)
        for name in ("pages", "files", ".incoming"):
            (self.root / name).mkdir()

    def program(self, *changes):
        text = PROGRAM
        for old, new in [('"/srv/packages"', repr(str(self.root))), *changes]:
            self.assertEqual(text.count(old), 1, old)
            text = text.replace(old, new)
        return [sys.executable, "-I", "-c", text]

    def place(self, bundle, data, *changes):
        header = bundle if isinstance(bundle, bytes) else json.dumps(bundle).encode()
        return subprocess.run(self.program(*changes), input=header + b"\n" + data, capture_output=True)

    def there(self):
        return sorted(str(p.relative_to(self.root)) for p in self.root.glob("*/*"))

    def visible(self):
        """What nginx can serve"""
        return [p for p in self.there() if not p.startswith(".incoming")]

    def refused(self, bundle, data, message):
        before = self.visible()
        result = self.place(bundle, data)
        self.assertEqual((result.returncode, result.stdout), (1, b""))
        self.assertRegex(result.stderr.decode(), rf"\Arange-place: .*{message}.*\n\Z")
        self.assertEqual(self.visible(), before)

    ALL = ["files/" + A["name"], "files/" + B["name"], "pages/a.html", "pages/b.html"]

    def test_good(self):
        for _ in range(2):  # the second time, everything is there already
            result = self.place(GOOD, A_DATA + B_DATA)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"placed b\n", b""))
            self.assertEqual(self.there(), self.ALL)
        self.assertEqual((self.root / self.ALL[0]).read_bytes(), A_DATA)
        for path in self.ALL:  # nginx is another user
            self.assertEqual((self.root / path).stat().st_mode & 0o777, 0o644)

    def test_bad_input(self):
        self.refused(GOOD, A_DATA, "too short")
        self.refused(GOOD, A_DATA + B_DATA + b"!", "too long")
        self.refused(GOOD, A_DATA + b"x", "wrong hash: b-1")
        self.refused({**GOOD, "files": [A, A]}, A_DATA + A_DATA, "File exists")
        self.refused(b"not JSON", b"", "Expecting value")
        self.refused(b"[]", b"", "indices")
        self.refused({"name": "b"}, b"", "files")
        for name in ("../b", "/etc/b", "B", "b_c", "-b", "", "b\n", ".", 7):
            self.refused({**GOOD, "name": name}, A_DATA + B_DATA, "")
            self.refused({**GOOD, "pages": [link("a"), {"name": name, "html": ""}]}, A_DATA + B_DATA, "")
        for name in ("../b.whl", "a/b.whl", ".b.whl", "b.html", "b.whl\n", "b c.whl", 7):
            self.refused({**GOOD, "files": [A, {**B, "name": name}]}, A_DATA + B_DATA, "")

    def test_a_file_never_changes(self):
        self.place(GOOD, A_DATA + B_DATA)
        other, data = wheel(B["name"], b"other")
        self.refused({**GOOD, "files": [other]}, data, "another hash")
        self.assertEqual((self.root / self.ALL[1]).read_bytes(), B_DATA)

    def test_killed_while_it_reads(self):
        with subprocess.Popen(self.program(), stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as process:
            # A pipe holds 64 KB, so when all of this is written, the program has read most of it
            process.stdin.write(json.dumps(GOOD).encode() + b"\n" + A_DATA)
            process.stdin.flush()
            process.kill()
        self.assertEqual(self.there(), [".incoming/b"])
        self.assertEqual(self.place(GOOD, A_DATA + B_DATA).returncode, 0)
        self.assertEqual(self.there(), self.ALL)

    def test_killed_between_two_renames(self):
        for done in range(len(self.ALL) + 1):
            with self.subTest(done=done):
                self.setUp()
                result = self.place(GOOD, A_DATA + B_DATA, ("in moves:", f"in moves[:{done}]:"),
                                    ("os.rmdir(work)", "os.kill(os.getpid(), 9)"))
                self.assertEqual(result.returncode, -9)
                self.assertEqual(self.visible(), self.ALL[:done])  # files, then a, then b
                self.assertEqual(self.place(GOOD, A_DATA + B_DATA).returncode, 0)
                self.assertEqual(self.there(), self.ALL)

    def test_one_at_a_time(self):
        first = subprocess.Popen(self.program(), stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        first.stdin.write(json.dumps(GOOD).encode() + b"\n" + A_DATA)
        first.stdin.flush()
        second = subprocess.Popen(self.program(), stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        with self.assertRaises(subprocess.TimeoutExpired):
            second.communicate(json.dumps({"name": "c", "files": [], "pages": [link("c")]}).encode() + b"\n", timeout=0.5)
        self.assertEqual(first.communicate(B_DATA)[0], b"placed b\n")
        self.assertEqual(second.communicate()[0], b"placed c\n")
        self.assertEqual(self.there(), self.ALL + ["pages/c.html"])


if __name__ == "__main__":
    unittest.main()
