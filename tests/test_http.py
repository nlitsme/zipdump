# written by chatgpt GPT-6.1
"""getpart.py seeks and tests.sh remote ZIP cases, using localhost only."""

import importlib
import io
import os
import struct
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from typing import Iterator

import urlstream
from tests.support import (
    HttpFixture,
    PAYLOAD,
    ZipdumpCLI,
    regular_zip,
    sparse_zip64,
)


def transports() -> Iterator[ModuleType]:
    yield urlstream
    if importlib.util.find_spec("urllib3") is not None:
        yield importlib.import_module("urlstream3")


class HttpSeekTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name)
        cls.raw = regular_zip()
        cls.path = cls.root / "fixture.zip"
        cls.path.write_bytes(cls.raw)
        cls.http = HttpFixture(cls.path).__enter__()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.http.__exit__()
        cls.temporary.cleanup()

    def setUp(self) -> None:
        self.http.reset()

    def test_original_three_getpart_seek_sequences(self) -> None:
        for transport in transports():
            for read_size, read_prefix in (
                (22, False),
                (None, False),
                (None, True),
            ):
                with self.subTest(
                    transport=transport.__name__,
                    size=read_size,
                    prefix=read_prefix,
                ):
                    with transport.open(self.http.url()) as stream:
                        if read_prefix:
                            self.assertEqual(stream.read(100), self.raw[:100])
                        self.assertEqual(
                            stream.seek(-22, os.SEEK_END), len(self.raw) - 22
                        )
                        end = stream.read(read_size)
                        self.assertEqual(end, self.raw[-22:])
                        self.assertEqual(end[:4], b"PK\x05\x06")
                        # Only decode EOCD offset; other fields are skipped.
                        (offset,) = struct.unpack_from("<L", end, 16)
                        stream.seek(offset)
                        directory = stream.read(42)
                        self.assertEqual(
                            directory, self.raw[offset : offset + 42]
                        )
                        self.assertEqual(directory[:4], b"PK\x01\x02")

    def test_stream_matches_bytesio_across_seeks_and_eof(self) -> None:
        for transport in transports():
            with self.subTest(transport=transport.__name__):
                reference = io.BytesIO(self.raw)
                with transport.open(
                    self.http.url(), read_ahead=False
                ) as stream:
                    for offset, whence, size in (
                        (0, 0, 0),
                        (30, 0, 17),
                        (-5, 1, 23),
                        (-22, 2, -1),
                        (len(self.raw) + 7, 0, 12),
                        (0, 0, -1),
                    ):
                        self.assertEqual(
                            stream.seek(offset, whence),
                            reference.seek(offset, whence),
                        )
                        self.assertEqual(
                            stream.read(size), reference.read(size)
                        )
                        self.assertEqual(stream.tell(), reference.tell())
                    with self.assertRaises(OSError):
                        stream.seek(-1)
                with self.assertRaises(ValueError):
                    stream.read(1)

    def test_no_range_server_downloads_once(self) -> None:
        for transport in transports():
            with self.subTest(transport=transport.__name__):
                self.http.reset()
                with transport.open(self.http.url("ignore")) as stream:
                    stream.seek(-22, os.SEEK_END)
                    self.assertEqual(stream.read(), self.raw[-22:])
                    stream.seek(0)
                    self.assertEqual(stream.read(), self.raw)
                self.assertEqual(len(self.http.requests), 1)

    def test_strict_range_mode_refuses_full_download(self) -> None:
        for transport in transports():
            with self.subTest(transport=transport.__name__):
                with transport.open(
                    self.http.url("ignore"), require_ranges=True
                ) as stream:
                    with self.assertRaises(urlstream.RangeNotSupportedError):
                        stream.read(1)

    def test_exact_bounded_read_uses_only_requested_range(self) -> None:
        for transport in transports():
            with self.subTest(transport=transport.__name__):
                self.http.reset()
                with transport.open(
                    self.http.url(), read_ahead=False
                ) as stream:
                    stream.seek(15)
                    self.assertEqual(stream.read(11), self.raw[15:26])
                self.assertEqual(
                    self.http.requests[0].range_header, "bytes=15-25"
                )
                self.assertEqual(self.http.transferred(), 11)

    def test_optional_urllib3_transport_installed(self) -> None:
        if importlib.util.find_spec("urllib3") is None:
            self.skipTest("urllib3 optional dependency is not installed")
        self.assertEqual(
            importlib.import_module("urlstream3").RangeStream,
            urlstream.RangeStream,
        )


class RemoteArchiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.cli = ZipdumpCLI(self.root)

    def test_remote_signed_descriptor_archive_and_multiple_cat(self) -> None:
        path = self.root / "descriptor.zip"
        path.write_bytes(regular_zip(descriptor=True))
        with HttpFixture(path) as http:
            result = self.cli.run(
                http.url(),
                "-q",
                "--cat",
                "Restore.plist",
                "--cat",
                "base/BuildManifest.plist",
            )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(result.stdout, PAYLOAD + b"manifest\n")

    def test_sparse_zip64_beyond_four_gibibytes_uses_small_ranges(
        self,
    ) -> None:
        path = self.root / "sparse.zip"
        size = sparse_zip64(path)
        self.assertGreater(size, 1 << 32)
        with HttpFixture(path) as http:
            result = self.cli.run(
                http.url(),
                "-q",
                "--cat",
                "Restore.plist",
                "--cat",
                "base/BuildManifest.plist",
            )
            transferred = http.transferred()
            requests = tuple(http.requests)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(result.stdout, PAYLOAD + b"manifest\n")
        self.assertTrue(requests)
        self.assertLess(transferred, 1 << 20)
        self.assertTrue(all(request.range_header for request in requests))
