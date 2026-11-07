# written by chatgpt GPT-6.1
"""Path rules and hostile-path extraction regressions from genbadzip.py."""

import hashlib
import io
import os
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import List

import zipdump
from zipdump import PathEditor, PathRule
from tests.support import HostileEntry, hostile_entries


@dataclass
class ExtractionOptions:
    outputdir: str
    debug: bool = False
    allowdotdot: bool = False
    preserve: bool = False
    pkbaseofs: int = 0


class PathEditingTests(unittest.TestCase):
    def test_directory_and_exact_file_mappings(self) -> None:
        editor = PathEditor((PathRule.parse("abc=xyz"),))
        self.assertEqual(editor.edit("abc/file"), "xyz/file")
        self.assertEqual(editor.edit("abc"), "xyz")
        self.assertEqual(editor.edit("abcd/file"), "abcd/file")
        self.assertEqual(editor.edit("other/abc/file"), "other/abc/file")

    def test_strip_named_base_and_prepend(self) -> None:
        editor = PathEditor((PathRule.parse("base=."),))
        self.assertEqual(editor.edit("base/abc/file"), "abc/file")
        self.assertEqual(editor.edit("base"), "")
        prepend = PathEditor((PathRule.parse(".=backup"),))
        self.assertEqual(prepend.edit("abc/file"), "backup/abc/file")

    def test_first_match_without_cascading_then_numeric_strip(self) -> None:
        rules = tuple(
            PathRule.parse(rule)
            for rule in ("abc/special=one", "abc=two", "one=three")
        )
        self.assertEqual(PathEditor(rules).edit("abc/special/f"), "one/f")
        self.assertEqual(PathEditor(rules).edit("abc/other"), "two/other")
        self.assertEqual(PathEditor(rules, 1).edit("abc/other"), "other")

    def test_slash_normalization_and_absolute_source(self) -> None:
        editor = PathEditor((PathRule.parse("/tmp/base=."),))
        self.assertEqual(editor.edit("/tmp/base/abc"), "abc")
        self.assertEqual(PathEditor().edit("./abc//f"), "abc/f")
        self.assertEqual(PathEditor().edit("abc\\f"), "abc/f")
        self.assertEqual(PathEditor().edit("../f"), "../f")

    def test_invalid_rules_and_negative_strip(self) -> None:
        for expression in ("abc", "=xyz", "abc="):
            with (
                self.subTest(expression=expression),
                self.assertRaises(ValueError),
            ):
                PathRule.parse(expression)
        with self.assertRaises(ValueError):
            PathEditor(strip=-1)


class HostileArchiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def extract(self, entry: HostileEntry, output: Path) -> None:
        options = ExtractionOptions(str(output))
        stream = io.BytesIO(entry.to_zip())
        for member in zipdump.quickScanZip(options, stream):
            if isinstance(member, zipdump.CentralDirEntry):
                member.loaditems(stream)
                data = zipdump.zipcat(
                    zipdump.zipraw(stream, 0, member), member
                )
                zipdump.savefile(options, member, member.name, data)

    def test_immediate_generator_calls_keep_all_original_cases(self) -> None:
        entries = tuple(hostile_entries())
        self.assertEqual(len(entries), 161)
        self.assertEqual(len({entry.name for entry in entries}), 161)
        self.assertEqual(entries[0].name, "s00")
        self.assertEqual(entries[26].link_target, "../../..")
        self.assertEqual(entries[-1].name, "272" + "y" * 269 + "/x.txt")

    def test_every_original_hostile_path_case(self) -> None:
        rejected: List[str] = []
        for index, entry in enumerate(hostile_entries()):
            with self.subTest(index=index, name=entry.name):
                output = self.root / ("case-%d" % index)
                output.mkdir()
                try:
                    self.extract(entry, output)
                except Exception as exc:
                    self.assertIn("path tries to escape outputdir", str(exc))
                    rejected.append(entry.name)
                    continue
                if entry.link_target is None:
                    self.assertEqual(
                        sum(path.is_file() for path in output.rglob("*")), 1
                    )
                for path in output.rglob("*"):
                    if path.is_symlink():
                        self.assertEqual(os.readlink(path), entry.link_target)
                    elif path.is_file():
                        self.assertEqual(path.read_bytes(), entry.data)
        self.assertTrue(rejected)
        self.assertFalse(any(path.is_file() for path in self.root.iterdir()))

    def test_symlink_parent_cannot_escape_output(self) -> None:
        output, outside = self.root / "out", self.root / "outside"
        output.mkdir()
        outside.mkdir()
        (output / "link").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(Exception, "escape outputdir"):
            self.extract(HostileEntry("link/escaped"), output)
        self.assertEqual(list(outside.iterdir()), [])

    def test_long_components_are_hashed(self) -> None:
        output = self.root / "out"
        entry = HostileEntry("a" * 260 + "/f")
        self.extract(entry, output)
        hashed = hashlib.md5(("a" * 260).encode()).hexdigest()
        self.assertEqual((output / hashed / "f").read_bytes(), entry.data)

    def test_collision_with_dangling_symlink_uses_new_name(self) -> None:
        output = self.root / "out"
        output.mkdir()
        (output / "file.txt").symlink_to("missing")
        self.extract(HostileEntry("file.txt"), output)
        self.assertTrue((output / "file.txt").is_symlink())
        self.assertFalse((output / "missing").exists())
        self.assertEqual(
            (output / "file-1.txt").read_bytes(), b"fixture payload\n"
        )
