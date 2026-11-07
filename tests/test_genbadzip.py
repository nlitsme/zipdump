# written by chatgpt GPT-6.1
"""Regressions for the user's original explicit ZIP record encoders."""

import hashlib
import io
import tempfile
import unittest
import zipfile
from pathlib import Path

import genbadzip


class OriginalWriterTests(unittest.TestCase):
    def test_combined_archive_is_byte_identical_to_original_writer(
        self,
    ) -> None:
        # Hash of the uploaded original's oldmakezip(), before any edits.
        expected = (
            "8fb8348c0b103940ab0a1633e6da7ac84c17e11b6df7d10868dbf91c90470bed"
        )
        with tempfile.TemporaryDirectory() as temporary:
            combined = Path(temporary) / "combined.zip"
            reference = Path(temporary) / "old.zip"
            genbadzip.makezip(str(combined))
            genbadzip.oldmakezip(str(reference))
            actual = combined.read_bytes()
            self.assertEqual(len(actual), 55882)
            self.assertEqual(hashlib.sha256(actual).hexdigest(), expected)
            self.assertEqual(actual, reference.read_bytes())

    def test_writer_accepts_bytes_text_streams_and_symlinks(self) -> None:
        archive = genbadzip.Zipfile()
        archive.addfile("raw", b"bytes")
        archive.addfile("text", "text")
        archive.addfile("stream", io.BytesIO(b"stream"))
        archive.addsymlink("link", "../target")
        output = io.BytesIO()
        archive.save(genbadzip.Writer(output))
        # zipfile is an independent reader here, not the writer under test.
        with zipfile.ZipFile(io.BytesIO(output.getvalue())) as check:
            self.assertEqual(check.read("raw"), b"bytes")
            self.assertEqual(check.read("text"), b"text")
            self.assertEqual(check.read("stream"), b"stream")
            self.assertEqual(check.read("link"), b"../target")
            self.assertEqual(
                check.getinfo("link").external_attr >> 16, 0o120777
            )
            self.assertIsNone(check.testzip())

    def test_makezips_retains_all_161_individual_archives(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary) / "esc"
            genbadzip.makezips(str(base))
            paths = tuple(sorted(Path(temporary).glob("esc-*.zip")))
            self.assertEqual(len(paths), 161)
            with zipfile.ZipFile(paths[0]) as check:
                self.assertEqual(check.namelist(), ["s00"])
                self.assertEqual(check.read("s00"), b"/")
            with zipfile.ZipFile(paths[-1]) as check:
                self.assertEqual(
                    check.namelist(), ["272" + "y" * 269 + "/x.txt"]
                )
