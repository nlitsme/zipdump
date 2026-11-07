# written by chatgpt GPT-6.1
"""Typed fixtures and a localhost HTTP range server."""

import io
import os
import re
import struct
import subprocess
import sys
import threading
import zipfile

import genbadzip
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Iterator, List, Optional

PROJECT = Path(__file__).resolve().parents[1]
PAYLOAD = b"fixture payload\n" * 100


@dataclass(frozen=True)
class HostileEntry:
    """Test adapter around the original field-by-field ZIP writer."""

    name: str
    data: bytes = b"fixture payload\n"
    link_target: Optional[str] = None

    def to_zip(self) -> bytes:
        archive = genbadzip.Zipfile()
        if self.link_target is None:
            archive.addfile(self.name, self.data)
        else:
            archive.addsymlink(self.name, self.link_target)
        stream = io.BytesIO()
        archive.save(genbadzip.Writer(stream))
        return stream.getvalue()


def hostile_entries() -> Iterator[HostileEntry]:
    # Invoke each callback before advancing, as makezip() and makezips() do.
    for generate in genbadzip.zipgenerators():
        archive = genbadzip.Zipfile()
        generate(archive)
        for entry in archive.entries:
            target = entry.data.decode("utf-8") if entry.islink else None
            yield HostileEntry(entry.name.decode("utf-8"), entry.data, target)


class NonSeekable(io.BytesIO):
    def seek(self, offset: int, whence: int = 0) -> int:
        raise OSError("fixture intentionally cannot seek")


def regular_zip(
    *,
    descriptor: bool = False,
    compression: int = zipfile.ZIP_DEFLATED,
    comment: bytes = b"",
) -> bytes:
    # Independent test fixtures/oracles may use zipfile; production does not.
    stream = NonSeekable() if descriptor else io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression) as archive:
        archive.writestr("Restore.plist", PAYLOAD)
        archive.writestr("base/BuildManifest.plist", b"manifest\n")
        archive.comment = comment
    return stream.getvalue()


def sparse_zip64(path: Path) -> int:
    """Move the directory past 4 GiB, leaving the large gap sparse."""
    raw = regular_zip(compression=zipfile.ZIP_STORED)
    end = raw.rfind(b"PK\x05\x06")
    # Disk/count/comment fields are fixture constants, not decoded here.
    directory_size, directory_offset = struct.unpack_from("<LL", raw, end + 12)
    directory = raw[directory_offset : directory_offset + directory_size]
    offset = (1 << 32) + 4096
    with path.open("wb") as stream:
        stream.write(raw[:directory_offset])
        stream.seek(offset)
        stream.write(directory)
        zip64_offset = stream.tell()
        stream.write(
            struct.pack(
                "<4sQHHLLQQQQ",
                b"PK\x06\x06",
                44,
                45,
                45,
                0,
                0,
                2,
                2,
                len(directory),
                offset,
            )
        )
        stream.write(struct.pack("<4sLQL", b"PK\x06\x07", 0, zip64_offset, 1))
        stream.write(
            struct.pack(
                "<4sHHHHLLH",
                b"PK\x05\x06",
                0,
                0,
                0xFFFF,
                0xFFFF,
                0xFFFFFFFF,
                0xFFFFFFFF,
                0,
            )
        )
        return stream.tell()


@dataclass(frozen=True)
class RequestRecord:
    path: str
    range_header: str
    bytes_sent: int


@dataclass
class HttpFixture:
    path: Path
    requests: List[RequestRecord] = field(default_factory=list)
    server: Optional[ThreadingHTTPServer] = None
    thread: Optional[threading.Thread] = None

    def __enter__(self) -> "HttpFixture":
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                pass

            def do_GET(self) -> None:
                fixture.respond(self)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        assert self.server is not None and self.thread is not None
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def url(self, route: str = "range") -> str:
        assert self.server is not None
        return "http://127.0.0.1:%d/%s" % (self.server.server_port, route)

    def respond(self, handler: BaseHTTPRequestHandler) -> None:
        size = self.path.stat().st_size
        range_header = handler.headers.get("Range", "")
        match = re.fullmatch(r"bytes=(\d+)-(\d+)", range_header)
        start, end = 0, size - 1
        ranged = handler.path != "/ignore" and match is not None
        if ranged:
            assert match is not None
            start, end = int(match[1]), min(int(match[2]), size - 1)
            if start >= size:
                handler.send_response(416)
                handler.send_header("Content-Range", "bytes */%d" % size)
                handler.end_headers()
                return
        handler.send_response(206 if ranged else 200)
        if ranged:
            handler.send_header(
                "Content-Range", "bytes %d-%d/%d" % (start, end, size)
            )
        handler.send_header("Content-Length", str(end - start + 1))
        handler.end_headers()
        with self.path.open("rb") as stream:
            stream.seek(start)
            data = stream.read(end - start + 1)
        self.requests.append(
            RequestRecord(handler.path, range_header, len(data))
        )
        handler.wfile.write(data)

    def reset(self) -> None:
        self.requests.clear()

    def transferred(self) -> int:
        return sum(request.bytes_sent for request in self.requests)


@dataclass(frozen=True)
class ZipdumpCLI:
    directory: Path

    def run(
        self, *arguments: str, stdin: Optional[bytes] = None
    ) -> subprocess.CompletedProcess:
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(PROJECT)
        return subprocess.run(
            [sys.executable, str(PROJECT / "zipdump.py"), *arguments],
            cwd=str(self.directory),
            input=stdin,
            capture_output=True,
            env=environment,
            timeout=20,
            check=False,
        )
