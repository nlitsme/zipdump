#!/usr/bin/env python3
# written by chatgpt GPT-6
"""Inspect 7z metadata in local files or HTTP(S) resources, without extraction.

Examples:
    sevendump.py archive.7z
    sevendump.py --list https://example.org/large.7z
    sevendump.py -vv --dumpraw --limit 0x1000 archive.7z
    sevendump.py -H 'Authorization: Bearer ...' https://example.org/large.7z

Python 3.10+. Local files need only the standard library. HTTP(S) uses
urlstream3 (preferred) or urlstream, with require_ranges=True and
read_ahead=False. HTTP behavior belongs entirely to those modules.

Default output lists files with unpacked sizes, UTC modification times,
CRCs, and solid-block IDs. --list groups files by block; -v shows physical
header/stream ranges and coder descriptions; -vv traces parsed fields with
byte offsets. --dumpraw dumps metadata bytes, never archived file data.
Decoded offsets are explicitly distinguished from physical file offsets.

Only metadata is buffered. --max-metadata bounds combined fetched and
decoded metadata bytes; --max-items bounds record counts. Main file streams
are described but never fetched, decoded, or CRC-verified. Unknown bounded
properties are skipped with warnings. Unsupported structures fail explicitly.
Header decoding supports single-stage Copy, LZMA1, LZMA2, BZip2 and Deflate.
Encrypted/multi-stage headers and external folder descriptions are unsupported.
Nonseekable stdin is rejected rather than silently downloading an archive.
"""

from __future__ import annotations

import argparse
import bz2
import contextlib
import datetime as dt
import importlib
import lzma
import os
import stat
import sys
import zlib
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import BinaryIO, Iterator, Protocol, TypedDict


SIGNATURE = b"7z\xbc\xaf\x27\x1c"


class SevenError(Exception):
    """Invalid, unsupported, or over-limit archive metadata."""


class Tag(IntEnum):
    END = 0x00
    HEADER = 0x01
    ARCHIVE_PROPERTIES = 0x02
    ADDITIONAL_STREAMS = 0x03
    MAIN_STREAMS = 0x04
    FILES = 0x05
    PACK_INFO = 0x06
    UNPACK_INFO = 0x07
    SUBSTREAMS = 0x08
    SIZE = 0x09
    CRC = 0x0a
    FOLDER = 0x0b
    CODERS_UNPACK_SIZE = 0x0c
    NUM_UNPACK_STREAM = 0x0d
    EMPTY_STREAM = 0x0e
    EMPTY_FILE = 0x0f
    ANTI = 0x10
    NAME = 0x11
    CTIME = 0x12
    ATIME = 0x13
    MTIME = 0x14
    ATTRIBUTES = 0x15
    ENCODED_HEADER = 0x17
    START_POS = 0x18
    DUMMY = 0x19


def tag_name(value: int) -> str:
    try:
        return Tag(value).name
    except ValueError:
        return f"UNKNOWN_{value:02x}"


def warn(message: str) -> None:
    print(f"WARNING: {message}", file=sys.stderr)


@dataclass
class Limits:
    metadata: int = 64 * 1024**2
    dictionary: int = 256 * 1024**2
    items: int = 1_000_000
    used: int = 0

    def charge(self, size: int, label: str) -> None:
        if size < 0 or size > self.metadata - self.used:
            raise SevenError(f"{label}: --max-metadata budget exceeded")
        self.used += size

    def count(self, value: int, label: str) -> int:
        if value > self.items:
            raise SevenError(f"{label}: --max-items exceeded ({value})")
        return value


@dataclass
class Reporter:
    verbose: int = 0
    streamdebug: bool = False
    dumpraw: bool = False
    dump_limit: int | None = None

    def detail(self, message: str) -> None:
        if self.verbose:
            print(message)

    def record(self, where: str, raw: memoryview, label: str,
               value: str) -> None:
        if self.verbose < 2:
            return
        preview = raw[:16].hex(" ")
        if len(raw) > 16:
            preview += " ..."
        print(f"{where} +0x{len(raw):x} {preview:<51} {label}: {value}")

    def dump(self, blob: MetadataBlob) -> None:
        if not self.dumpraw:
            return
        size = len(blob.data)
        shown = size if self.dump_limit is None else min(size, self.dump_limit)
        print(f"\nHex dump: {blob.origin}, {size} bytes")
        for offset in range(0, shown, 16):
            chunk = blob.data[offset:min(offset + 16, shown)]
            ascii_text = "".join(
                chr(value) if 32 <= value < 127 else "." for value in chunk
            )
            print(f"{blob.base + offset:08x}  {chunk.hex(' '):<47} "
                  f"|{ascii_text}|")
        if shown < size:
            print(f"... {size - shown} metadata bytes omitted by --limit")


@dataclass(frozen=True)
class MetadataBlob:
    data: bytes
    origin: str
    base: int = 0

    def cursor(self, report: Reporter, limits: Limits) -> Cursor:
        return Cursor(memoryview(self.data), self.origin, self.base,
                      report, limits)


@dataclass
class Cursor:
    data: memoryview
    origin: str
    base: int
    report: Reporter
    limits: Limits
    position: int = 0

    def where(self) -> str:
        return f"{self.origin}+0x{self.base + self.position:x}"

    def fail(self, message: str) -> SevenError:
        return SevenError(f"{self.where()}: {message}")

    def take(self, size: int) -> memoryview:
        if size < 0 or size > len(self.data) - self.position:
            raise self.fail(f"truncated record: need {size} bytes")
        start = self.position
        self.position += size
        return self.data[start:self.position]

    def fixed(self, size: int, label: str) -> int:
        where = self.where()
        raw = self.take(size)
        value = int.from_bytes(raw, "little")
        self.report.record(where, raw, label, f"0x{value:x} ({value})")
        return value

    def byte(self, label: str) -> int:
        return self.fixed(1, label)

    def number(self, label: str) -> int:
        start = self.position
        where = self.where()
        first = self.take(1)[0]
        value, mask = 0, 0x80
        for index in range(8):
            if not first & mask:
                value |= (first & (mask - 1)) << (8 * index)
                break
            value |= self.take(1)[0] << (8 * index)
            mask >>= 1
        self.report.record(where, self.data[start:self.position],
                           label, f"0x{value:x} ({value})")
        return value

    def count(self, label: str) -> int:
        return self.limits.count(self.number(label), label)

    def blob(self, size: int, label: str) -> bytes:
        where = self.where()
        raw = self.take(size)
        self.report.record(where, raw, label, f"{size} bytes")
        return bytes(raw)

    def section(self, size: int) -> Cursor:
        base = self.base + self.position
        return Cursor(self.take(size), self.origin, base,
                      self.report, self.limits)

    def tag(self) -> int:
        where = self.where()
        raw = self.take(1)
        value = raw[0]
        self.report.record(where, raw, "Tag", tag_name(value))
        return value

    def expect(self, expected: int) -> None:
        actual = self.tag()
        if actual != expected:
            raise self.fail(
                f"expected {tag_name(expected)}, got {tag_name(actual)}"
            )

    def bits(self, count: int, label: str) -> list[bool]:
        raw = self.blob((count + 7) // 8, label)
        return [bool(raw[i // 8] & (0x80 >> (i % 8)))
                for i in range(count)]

    def defined(self, count: int) -> list[bool]:
        value = self.byte("AllAreDefined")
        if value not in (0, 1):
            raise self.fail("invalid AllAreDefined flag")
        return [True] * count if value else self.bits(count, "Defined")

    def digests(self, count: int) -> list[int | None]:
        return [self.fixed(4, f"CRC[{i}]") if present else None
                for i, present in enumerate(self.defined(count))]

    def finish(self) -> None:
        if self.position != len(self.data):
            raise self.fail(
                f"{len(self.data) - self.position} undecoded trailing bytes"
            )

    def skip(self, label: str) -> None:
        size = len(self.data) - self.position
        warn(f"{self.where()}: skipped {size} undecoded bytes: {label}")
        self.blob(size, f"UNDECODED {label}")


class Source(Protocol):
    fetched: int

    def read_at(self, offset: int, size: int) -> bytes: ...
    def close(self) -> None: ...


@dataclass
class StreamSource:
    """Metadata reads over a normal local or URL stream."""

    stream: BinaryIO
    report: Reporter
    owned: bool = True
    fetched: int = 0

    @property
    def length(self) -> int | None:
        if hasattr(self.stream, "contentLength"):
            return self.stream.contentLength
        position = self.stream.tell()
        self.stream.seek(0, os.SEEK_END)
        length = self.stream.tell()
        self.stream.seek(position)
        return length

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise SevenError("negative source range")
        if self.report.streamdebug:
            print(f"READ 0x{offset:x}+0x{size:x}", file=sys.stderr)
        self.stream.seek(offset)
        data = self.stream.read(size)
        self.fetched += len(data)
        if len(data) != size:
            raise SevenError(f"short read at file offset 0x{offset:x}")
        return data

    def close(self) -> None:
        if self.owned:
            self.stream.close()


def check_crc(data: bytes, expected: int | None, label: str,
              report: Reporter) -> None:
    if expected is None:
        report.detail(f"{label}: CRC not stored, not verified")
        return
    actual = zlib.crc32(data) & 0xffffffff
    if actual != expected:
        raise SevenError(
            f"{label}: CRC {actual:08x} != expected {expected:08x}"
        )
    report.detail(f"{label}: CRC {actual:08x} OK")


@dataclass
class SignatureHeader:
    base: int = 0
    next_offset: int = 0
    next_size: int = 0
    next_crc: int = 0

    @classmethod
    def read(cls, source: Source, base: int, report: Reporter,
             limits: Limits) -> SignatureHeader:
        limits.charge(32, "signature header")
        raw = source.read_at(base, 32)
        report.detail(f"SignatureHeader: file+0x{base:x}, 32 bytes")
        cursor = MetadataBlob(raw, "file", base).cursor(report, limits)
        if cursor.blob(6, "Signature") != SIGNATURE:
            raise SevenError(f"no 7z signature at file offset 0x{base:x}")
        major = cursor.byte("MajorVersion")
        minor = cursor.byte("MinorVersion")
        report.detail(f"7z version {major}.{minor}")
        if major != 0:
            raise SevenError(f"unsupported archive major version {major}")
        crc = cursor.fixed(4, "StartHeaderCRC")
        header = cls(base=base)
        header.next_offset = cursor.fixed(8, "NextHeaderOffset")
        header.next_size = cursor.fixed(8, "NextHeaderSize")
        header.next_crc = cursor.fixed(4, "NextHeaderCRC")
        check_crc(raw[12:], crc, "StartHeader", report)
        return header

    @property
    def next_position(self) -> int:
        return self.base + 32 + self.next_offset


@dataclass(frozen=True)
class Coder:
    method: bytes
    inputs: int
    outputs: int
    properties: bytes

    @classmethod
    def read(cls, cursor: Cursor) -> Coder:
        flags = cursor.byte("CoderFlags")
        if flags & 0xc0 or flags & 15 == 0:
            raise cursor.fail("unsupported coder flags")
        method = cursor.blob(flags & 15, "MethodID")
        inputs = cursor.count("NumInStreams") if flags & 16 else 1
        outputs = cursor.count("NumOutStreams") if flags & 16 else 1
        if inputs == 0 or outputs == 0:
            raise cursor.fail("coder has no input/output streams")
        properties = b""
        if flags & 32:
            properties = cursor.blob(cursor.number("PropertiesSize"),
                                     "CoderProperties")
        return cls(method, inputs, outputs, properties)

    def name(self) -> str:
        names: dict[bytes, str] = {
            b"\x00": "Copy",
            b"\x03\x01\x01": "LZMA1",
            b"\x21": "LZMA2",
            b"\x04\x02\x02": "BZip2",
            b"\x04\x01\x08": "Deflate",
            b"\x03\x04\x01": "PPMd",
            b"\x06\xf1\x07\x01": "AES256",
            b"\x03\x03\x01\x03": "BCJ",
            b"\x03\x03\x01\x1b": "BCJ2",
            b"\x03": "Delta",
        }
        return names.get(self.method, f"method:{self.method.hex()}")


@dataclass(frozen=True)
class BindPair:
    input_index: int
    output_index: int


@dataclass
class PackedStream:
    size: int
    offset: int = 0
    crc: int | None = None


@dataclass
class Substream:
    size: int
    crc: int | None = None


@dataclass
class Folder:
    coders: list[Coder] = field(default_factory=list)
    bindings: list[BindPair] = field(default_factory=list)
    packed_indices: list[int] = field(default_factory=list)
    output_sizes: list[int] = field(default_factory=list)
    packs: list[PackedStream] = field(default_factory=list)
    substreams: list[Substream] = field(default_factory=list)
    crc: int | None = None
    final_output: int = 0
    substream_count: int = 1

    @classmethod
    def read(cls, cursor: Cursor) -> Folder:
        result = cls()
        result.coders = [Coder.read(cursor)
                         for _ in range(cursor.count("NumCoders"))]
        inputs = sum(coder.inputs for coder in result.coders)
        outputs = sum(coder.outputs for coder in result.coders)
        cursor.limits.count(inputs + outputs, "folder stream count")
        if not outputs or not inputs:
            raise cursor.fail("empty folder coder graph")
        result.bindings = [BindPair(cursor.count("BindInput"),
                                    cursor.count("BindOutput"))
                           for _ in range(outputs - 1)]
        result.read_connections(cursor, inputs, outputs)
        return result

    def read_connections(self, cursor: Cursor, inputs: int,
                         outputs: int) -> None:
        bound_inputs = {pair.input_index for pair in self.bindings}
        bound_outputs = {pair.output_index for pair in self.bindings}
        if (len(bound_inputs) != len(self.bindings)
                or len(bound_outputs) != len(self.bindings)
                or any(i >= inputs for i in bound_inputs)
                or any(i >= outputs for i in bound_outputs)):
            raise cursor.fail("invalid folder bind pairs")
        unbound = [i for i in range(inputs) if i not in bound_inputs]
        if not unbound:
            raise cursor.fail("folder has no packed input")
        if len(unbound) == 1:
            self.packed_indices = unbound
        else:
            self.packed_indices = [cursor.count("PackedInputIndex")
                                   for _ in unbound]
            if sorted(self.packed_indices) != unbound:
                raise cursor.fail("invalid packed input indices")
        self.final_output = next(i for i in range(outputs)
                                 if i not in bound_outputs)

    @property
    def unpack_size(self) -> int:
        return self.output_sizes[self.final_output]

    @property
    def pack_size(self) -> int:
        return sum(pack.size for pack in self.packs)

    def methods(self) -> str:
        return "+".join(coder.name() for coder in self.coders)


@dataclass
class Streams:
    packs: list[PackedStream] = field(default_factory=list)
    folders: list[Folder] = field(default_factory=list)

    @classmethod
    def read(cls, cursor: Cursor, archive_base: int) -> Streams:
        streams = cls()
        tag = cursor.tag()
        if tag == Tag.PACK_INFO:
            streams.read_packs(cursor, archive_base)
            tag = cursor.tag()
        if tag == Tag.UNPACK_INFO:
            streams.read_folders(cursor)
            tag = cursor.tag()
        if tag == Tag.SUBSTREAMS:
            streams.read_substreams(cursor)
            tag = cursor.tag()
        else:
            for folder in streams.folders:
                folder.substreams = [Substream(folder.unpack_size, folder.crc)]
        if tag != Tag.END:
            raise cursor.fail(f"unexpected StreamsInfo tag {tag_name(tag)}")
        streams.assign_packs(cursor)
        return streams

    def read_packs(self, cursor: Cursor, archive_base: int) -> None:
        position = archive_base + 32 + cursor.number("PackPos")
        count = cursor.count("NumPackStreams")
        cursor.expect(Tag.SIZE)
        for index in range(count):
            size = cursor.number(f"PackSize[{index}]")
            self.packs.append(PackedStream(size=size, offset=position))
            position += size
        tag = cursor.tag()
        if tag == Tag.CRC:
            for pack, crc in zip(self.packs, cursor.digests(count)):
                pack.crc = crc
            tag = cursor.tag()
        if tag != Tag.END:
            raise cursor.fail(f"unexpected PackInfo tag {tag_name(tag)}")

    def read_folders(self, cursor: Cursor) -> None:
        cursor.expect(Tag.FOLDER)
        count = cursor.count("NumFolders")
        if cursor.byte("ExternalFolders"):
            raise cursor.fail("external folder descriptions unsupported")
        self.folders = [Folder.read(cursor) for _ in range(count)]
        cursor.expect(Tag.CODERS_UNPACK_SIZE)
        for folder in self.folders:
            folder.output_sizes = [cursor.number("CoderUnpackSize")
                                   for coder in folder.coders
                                   for _ in range(coder.outputs)]
        tag = cursor.tag()
        if tag == Tag.CRC:
            for folder, crc in zip(self.folders, cursor.digests(count)):
                folder.crc = crc
            tag = cursor.tag()
        if tag != Tag.END:
            raise cursor.fail(f"unexpected UnPackInfo tag {tag_name(tag)}")

    def assign_packs(self, cursor: Cursor) -> None:
        position = 0
        for folder in self.folders:
            end = position + len(folder.packed_indices)
            folder.packs = self.packs[position:end]
            if len(folder.packs) != len(folder.packed_indices):
                raise cursor.fail("too few packed streams for folders")
            position = end
        if position != len(self.packs):
            raise cursor.fail("unassigned packed streams")

    def read_substreams(self, cursor: Cursor) -> None:
        tag = cursor.tag()
        if tag == Tag.NUM_UNPACK_STREAM:
            for folder in self.folders:
                folder.substream_count = cursor.count("NumUnpackStreams")
            tag = cursor.tag()
        total = sum(folder.substream_count for folder in self.folders)
        cursor.limits.count(total, "total substreams")
        for folder in self.folders:
            self.read_substream_sizes(cursor, folder, tag == Tag.SIZE)
        if tag == Tag.SIZE:
            tag = cursor.tag()
        if tag == Tag.CRC:
            self.read_substream_crcs(cursor)
            tag = cursor.tag()
        if tag != Tag.END:
            raise cursor.fail(f"unexpected SubStreamsInfo tag {tag_name(tag)}")

    @staticmethod
    def read_substream_sizes(cursor: Cursor, folder: Folder,
                             has_sizes: bool) -> None:
        count = folder.substream_count
        if count == 0:
            return
        if count > 1 and not has_sizes:
            raise cursor.fail("missing substream sizes")
        used = 0
        for _ in range(count - 1):
            size = cursor.number("SubstreamSize")
            folder.substreams.append(Substream(size))
            used += size
        if used > folder.unpack_size:
            raise cursor.fail("substream sizes exceed folder output")
        folder.substreams.append(Substream(folder.unpack_size - used))
        if count == 1:
            folder.substreams[0].crc = folder.crc

    def read_substream_crcs(self, cursor: Cursor) -> None:
        count = sum(folder.substream_count for folder in self.folders
                    if not (folder.substream_count == 1
                            and folder.crc is not None))
        digests = iter(cursor.digests(count))
        for folder in self.folders:
            if folder.substream_count == 1 and folder.crc is not None:
                continue
            for substream in folder.substreams:
                substream.crc = next(digests)

    def file_streams(self) -> Iterator[FileStream]:
        for block, folder in enumerate(self.folders):
            offset = 0
            for substream in folder.substreams:
                yield FileStream(block, offset, substream)
                offset += substream.size


@dataclass(frozen=True)
class FileStream:
    block: int
    offset: int
    substream: Substream


class FilterOptions(TypedDict, total=False):
    id: int
    dict_size: int
    lc: int
    lp: int
    pb: int


def lzma_options(coder: Coder, limits: Limits) -> FilterOptions:
    properties = coder.properties
    if coder.name() == "LZMA1" and len(properties) == 5:
        value = properties[0]
        if value >= 225:
            raise SevenError("invalid LZMA1 properties")
        options = FilterOptions(
            id=lzma.FILTER_LZMA1, lc=value % 9, lp=(value // 9) % 5,
            pb=value // 45, dict_size=int.from_bytes(properties[1:], "little"),
        )
    elif coder.name() == "LZMA2" and len(properties) == 1:
        value = properties[0]
        if value > 40:
            raise SevenError("invalid LZMA2 properties")
        size = ((2 | (value & 1)) << (value // 2 + 11)
                if value < 40 else 0xffffffff)
        options = FilterOptions(id=lzma.FILTER_LZMA2, dict_size=size)
    else:
        raise SevenError("invalid LZMA header coder properties")
    if options["dict_size"] > limits.dictionary:
        raise SevenError("header dictionary exceeds --max-dictionary")
    return options


def decompress_header(coder: Coder, data: bytes, size: int,
                      limits: Limits) -> bytes:
    method = coder.name()
    if method == "Copy":
        if coder.properties:
            raise SevenError("unexpected Copy properties")
        return data
    if method in ("LZMA1", "LZMA2"):
        decoder = lzma.LZMADecompressor(
            format=lzma.FORMAT_RAW, filters=[lzma_options(coder, limits)]
        )
        output = decoder.decompress(data, max_length=size + 1)
        if not decoder.eof:
            if method == "LZMA2":
                raise SevenError("LZMA2 header lacks an end marker")
            # 7z permits LZMA1 without EOS; declared size and CRC are checked.
        elif decoder.unused_data:
            raise SevenError("unused compressed header bytes")
        return output
    return decompress_other(coder, data, size)


def decompress_other(coder: Coder, data: bytes, size: int) -> bytes:
    if coder.properties:
        raise SevenError(f"unsupported {coder.name()} header properties")
    if coder.name() == "BZip2":
        decoder = bz2.BZ2Decompressor()
        output = decoder.decompress(data, max_length=size + 1)
        finished = decoder.eof and not decoder.unused_data
    elif coder.name() == "Deflate":
        inflater = zlib.decompressobj(-15)
        output = inflater.decompress(data, size + 1)
        finished = (inflater.eof and not inflater.unused_data
                    and not inflater.unconsumed_tail)
    else:
        raise SevenError(f"unsupported metadata decoder: {coder.name()}")
    if not finished:
        raise SevenError("incomplete or excess compressed metadata")
    return output


@dataclass
class MetadataDecoder:
    source: Source
    report: Reporter
    limits: Limits
    sequence: int = 0

    def fetch(self, offset: int, size: int, label: str) -> MetadataBlob:
        self.limits.charge(size, label)
        self.report.detail(f"{label}: file+0x{offset:x}, {size} bytes")
        return MetadataBlob(self.source.read_at(offset, size), "file", offset)

    def decode_folder(self, folder: Folder, label: str) -> MetadataBlob:
        if (len(folder.coders) != 1 or len(folder.packs) != 1
                or folder.coders[0].inputs != 1
                or folder.coders[0].outputs != 1):
            raise SevenError(
                f"{label}: multi-stage metadata coder unsupported "
                f"({folder.methods()}); no file data was read"
            )
        coder = folder.coders[0]
        if coder.name() == "AES256":
            raise SevenError("encrypted metadata requires a password; "
                             "encrypted headers are not supported")
        self.limits.charge(folder.unpack_size, "decoded metadata")
        pack = folder.packs[0]
        packed = self.fetch(pack.offset, pack.size, label)
        check_crc(packed.data, pack.crc, f"{label} packed", self.report)
        decoded = decompress_header(coder, packed.data, folder.unpack_size,
                                    self.limits)
        if len(decoded) != folder.unpack_size:
            raise SevenError(f"{label}: wrong decoded size {len(decoded)} "
                             f"(expected {folder.unpack_size})")
        check_crc(decoded, folder.crc, f"{label} decoded", self.report)
        self.sequence += 1
        origin = f"decoded[{self.sequence}]"
        self.report.detail(f"{origin}: {label}, {coder.name()}, "
                           f"{len(decoded)} bytes; NOT file offsets")
        return MetadataBlob(decoded, origin)

    def decode_streams(self, streams: Streams,
                       label: str) -> Iterator[MetadataBlob]:
        for index, folder in enumerate(streams.folders):
            blob = self.decode_folder(folder, f"{label} folder {index}")
            offset = 0
            for substream in folder.substreams:
                data = blob.data[offset:offset + substream.size]
                check_crc(data, substream.crc,
                          f"{label} substream", self.report)
                yield MetadataBlob(data, blob.origin, offset)
                offset += substream.size
            if offset != len(blob.data):
                raise SevenError(f"{label}: unassigned decoded metadata bytes")


@dataclass
class FileEntry:
    index: int
    name: str = ""
    empty_stream: bool = False
    empty_file: bool = False
    anti: bool = False
    attributes: int | None = None
    mtime: int | None = None
    ctime: int | None = None
    atime: int | None = None
    start_position: int | None = None
    stream: FileStream | None = None

    @property
    def size(self) -> int:
        return self.stream.substream.size if self.stream else 0

    @property
    def crc(self) -> int | None:
        return self.stream.substream.crc if self.stream else None

    def kind(self) -> str:
        if self.anti:
            return "anti"
        if self.empty_stream and not self.empty_file:
            return "dir"
        if self.attributes is not None:
            mode = self.attributes >> 16
            if stat.S_ISLNK(mode):
                return "link"
            if self.attributes & 16:
                return "dir"
        return "file"

    def display_name(self) -> str:
        # Keep terminal control characters and malformed UTF-16 visible.
        return "".join(char if char.isprintable() else ascii(char)[1:-1]
                       for char in self.name)

    def summary(self) -> str:
        crc = "--------" if self.crc is None else f"{self.crc:08x}"
        block = "-" if self.stream is None else str(self.stream.block)
        return (f"{self.size:12d}  {format_time(self.mtime)}  {crc} "
                f"{block:>5} {self.kind():4}  {self.display_name()}")

    def pretty(self) -> Iterator[str]:
        yield f"File[{self.index}]: {self.display_name()}"
        yield f"  type={self.kind()}, size={self.size}, CRC={self.crc_hex()}"
        if self.stream:
            yield (f"  block={self.stream.block}, decoded block offset="
                   f"0x{self.stream.offset:x} (not a physical file offset)")
        else:
            yield "  no data stream"
        yield f"  mtime={format_time(self.mtime)} UTC"
        yield f"  ctime={format_time(self.ctime)} UTC"
        yield f"  atime={format_time(self.atime)} UTC"
        if self.attributes is not None:
            yield f"  attributes=0x{self.attributes:08x}"
        if self.start_position is not None:
            yield f"  start-position=0x{self.start_position:x}"

    def crc_hex(self) -> str:
        return "not stored" if self.crc is None else f"{self.crc:08x}"


def format_time(value: int | None) -> str:
    if value is None:
        return "-------------------"
    try:
        epoch = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
        return (epoch + dt.timedelta(microseconds=value // 10)).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    except OverflowError:
        return f"FILETIME:{value:016x}"


@dataclass
class Files:
    entries: list[FileEntry] = field(default_factory=list)
    external: list[MetadataBlob] = field(default_factory=list)
    seen: set[int] = field(default_factory=set)

    def read(self, cursor: Cursor) -> None:
        count = cursor.count("NumFiles")
        self.entries = [FileEntry(index=i) for i in range(count)]
        while True:
            tag = cursor.tag()
            if tag == Tag.END:
                break
            if tag in self.seen and tag != Tag.DUMMY:
                raise cursor.fail(f"duplicate FilesInfo {tag_name(tag)}")
            self.seen.add(tag)
            section = cursor.section(cursor.number("PropertySize"))
            self.read_property(section, tag)
            section.finish()
        if self.entries and Tag.NAME not in self.seen:
            warn("file names absent; displaying index placeholders")
            for entry in self.entries:
                entry.name = f"<file-{entry.index}>"

    def external_cursor(self, cursor: Cursor) -> Cursor:
        flag = cursor.byte("External")
        if flag == 0:
            return cursor
        if flag != 1:
            raise cursor.fail("invalid External flag")
        index = cursor.count("DataIndex")
        if index >= len(self.external):
            raise cursor.fail(f"external metadata stream {index} unavailable")
        return self.external[index].cursor(cursor.report, cursor.limits)

    def read_property(self, cursor: Cursor, tag: int) -> None:
        if tag in (Tag.EMPTY_STREAM, Tag.EMPTY_FILE, Tag.ANTI):
            self.read_flags(cursor, tag)
        elif tag == Tag.NAME:
            data_cursor = self.external_cursor(cursor)
            self.read_names(data_cursor)
            data_cursor.finish()
        elif tag in (Tag.CTIME, Tag.ATIME, Tag.MTIME,
                     Tag.ATTRIBUTES, Tag.START_POS):
            self.read_values(cursor, tag)
        elif tag == Tag.DUMMY:
            raw = cursor.blob(len(cursor.data) - cursor.position, "Padding")
            if any(raw):
                warn("nonzero Dummy property bytes; retained only in hex dump")
        else:
            cursor.skip(f"FilesInfo property {tag_name(tag)}")

    def read_flags(self, cursor: Cursor, tag: int) -> None:
        if tag == Tag.EMPTY_STREAM:
            entries = self.entries
        else:
            if Tag.EMPTY_STREAM not in self.seen:
                raise cursor.fail("EmptyFile/Anti precedes EmptyStream")
            entries = [entry for entry in self.entries if entry.empty_stream]
        flags = cursor.bits(len(entries), tag_name(tag))
        for entry, value in zip(entries, flags):
            if tag == Tag.EMPTY_STREAM:
                entry.empty_stream = value
            elif tag == Tag.EMPTY_FILE:
                entry.empty_file = value
            else:
                entry.anti = value

    def read_names(self, cursor: Cursor) -> None:
        for entry in self.entries:
            start = cursor.position
            while True:
                if cursor.take(2) == b"\x00\x00":
                    break
            raw = cursor.data[start:cursor.position]
            entry.name = bytes(raw[:-2]).decode("utf-16-le", "surrogatepass")
            cursor.report.record(
                f"{cursor.origin}+0x{cursor.base + start:x}", raw,
                f"Name[{entry.index}]", entry.display_name(),
            )

    def read_values(self, cursor: Cursor, tag: int) -> None:
        defined = cursor.defined(len(self.entries))
        values = self.external_cursor(cursor)
        size = 4 if tag == Tag.ATTRIBUTES else 8
        for entry, present in zip(self.entries, defined):
            if not present:
                continue
            value = values.fixed(size, f"{tag_name(tag)}[{entry.index}]")
            if tag == Tag.ATTRIBUTES:
                entry.attributes = value
            elif tag == Tag.CTIME:
                entry.ctime = value
            elif tag == Tag.ATIME:
                entry.atime = value
            elif tag == Tag.MTIME:
                entry.mtime = value
            else:
                entry.start_position = value
        values.finish()

    def assign_streams(self, streams: Streams) -> None:
        iterator = streams.file_streams()
        for entry in self.entries:
            if entry.empty_stream:
                continue
            entry.stream = next(iterator, None)
            if entry.stream is None:
                raise SevenError("more nonempty files than data substreams")
        if next(iterator, None) is not None:
            raise SevenError("unassigned file-content substreams")


@dataclass
class Archive:
    source: Source
    report: Reporter
    limits: Limits
    base: int = 0
    main: Streams = field(default_factory=Streams)
    files: Files = field(default_factory=Files)

    def read(self) -> None:
        start = SignatureHeader.read(self.source, self.base,
                                     self.report, self.limits)
        decoder = MetadataDecoder(self.source, self.report, self.limits)
        blob = decoder.fetch(start.next_position, start.next_size,
                             "NextHeader")
        check_crc(blob.data, start.next_crc, "NextHeader", self.report)
        if not blob.data:
            self.report.detail("Empty archive: no next header")
            return
        blob = self.decode_headers(blob, decoder)
        cursor = blob.cursor(self.report, self.limits)
        self.read_header(cursor, decoder)
        cursor.finish()
        self.files.assign_streams(self.main)
        self.validate_ranges()

    def decode_headers(self, blob: MetadataBlob,
                       decoder: MetadataDecoder) -> MetadataBlob:
        for depth in range(5):
            self.report.dump(blob)
            if blob.data and blob.data[0] == Tag.HEADER:
                return blob
            cursor = blob.cursor(self.report, self.limits)
            cursor.expect(Tag.ENCODED_HEADER)
            if depth == 4:
                raise SevenError("too many nested encoded headers")
            streams = Streams.read(cursor, self.base)
            cursor.finish()
            decoded = list(decoder.decode_streams(streams, "encoded header"))
            if len(decoded) != 1:
                raise SevenError("encoded header must yield one header stream")
            blob = decoded[0]
        raise SevenError("no decoded header")

    def read_header(self, cursor: Cursor, decoder: MetadataDecoder) -> None:
        cursor.expect(Tag.HEADER)
        tag = cursor.tag()
        if tag == Tag.ARCHIVE_PROPERTIES:
            self.skip_archive_properties(cursor)
            tag = cursor.tag()
        if tag == Tag.ADDITIONAL_STREAMS:
            streams = Streams.read(cursor, self.base)
            self.files.external = list(
                decoder.decode_streams(streams, "additional metadata")
            )
            for blob in self.files.external:
                self.report.dump(blob)
            tag = cursor.tag()
        if tag == Tag.MAIN_STREAMS:
            self.main = Streams.read(cursor, self.base)
            tag = cursor.tag()
        if tag == Tag.FILES:
            self.files.read(cursor)
            tag = cursor.tag()
        if tag != Tag.END:
            raise cursor.fail(f"unexpected Header tag {tag_name(tag)}")

    @staticmethod
    def skip_archive_properties(cursor: Cursor) -> None:
        while True:
            tag = cursor.tag()
            if tag == Tag.END:
                return
            section = cursor.section(cursor.number("ArchivePropertySize"))
            section.skip(f"archive property 0x{tag:02x}")

    def validate_ranges(self) -> None:
        # Do not seek to or read any file-content stream to validate it.
        length = getattr(self.source, "length", None)
        for pack in self.main.packs:
            if length is not None and pack.offset + pack.size > length:
                raise SevenError("file-content stream extends past EOF")

    def print_blocks(self) -> None:
        for index, folder in enumerate(self.main.folders):
            print(block_description(index, folder))
            for stream_index, pack in enumerate(folder.packs):
                print(f"  packed[{stream_index}]: file+0x{pack.offset:x}, "
                      f"size=0x{pack.size:x}; payload NOT READ")
            for index, coder in enumerate(folder.coders):
                print(f"  coder[{index}]: {coder.name()}, "
                      f"method={coder.method.hex()}, in={coder.inputs}, "
                      f"out={coder.outputs}, props={coder.properties.hex()}")
            for pair in folder.bindings:
                print(f"  bind: output[{pair.output_index}] "
                      f"-> input[{pair.input_index}]")

    def display(self, grouped: bool, pretty: bool, quiet: bool) -> None:
        if self.report.verbose:
            self.print_blocks()
        if pretty:
            for entry in self.files.entries:
                for line in entry.pretty():
                    print(line)
        elif grouped:
            self.print_grouped()
        else:
            if not quiet:
                print("        Size  Modified (UTC)       CRC32    Block "
                      "Type  Name")
            for entry in self.files.entries:
                print(entry.summary())
        if not quiet:
            self.print_totals()

    def print_grouped(self) -> None:
        groups: dict[int | None, list[FileEntry]] = {}
        for entry in self.files.entries:
            block = entry.stream.block if entry.stream else None
            groups.setdefault(block, []).append(entry)
        for block, folder in enumerate(self.main.folders):
            print(block_description(block, folder))
            for entry in groups.get(block, ()):
                print("  " + entry.summary())
        if None in groups:
            print("Entries without data streams:")
            for entry in groups[None]:
                print("  " + entry.summary())

    def print_totals(self) -> None:
        entries = self.files.entries
        print(f"Total: {len(entries)} entries, "
              f"{len(self.main.folders)} blocks, "
              f"{sum(pack.size for pack in self.main.packs)} packed bytes, "
              f"{sum(entry.size for entry in entries)} unpacked bytes")
        print(f"Read {self.source.fetched} source bytes (metadata only). "
              "File-content CRCs were not verified.")


def block_description(index: int, folder: Folder) -> str:
    return (f"Block {index}: {folder.methods()}, packed={folder.pack_size}, "
            f"unpacked={folder.unpack_size}, "
            f"files={len(folder.substreams)}")


def auto_int(text: str) -> int:
    try:
        result = int(text, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer: {text}") from exc
    if result < 0:
        raise argparse.ArgumentTypeError("expected a nonnegative integer")
    return result


def parse_headers(values: list[str], parser: argparse.ArgumentParser
                  ) -> dict[str, str]:
    result: dict[str, str] = {}
    for value in values:
        name, separator, content = value.partition(":")
        name, content = name.strip(), content.strip()
        if not separator or not name or "\r" in value or "\n" in value:
            parser.error("headers must have the form 'Name: value'")
        reserved = ("range", "accept-encoding", "if-range", "if-match")
        if name.lower() in reserved:
            parser.error(f"{name} is managed by urlstream")
        result[name] = content
    result["Accept-Encoding"] = "identity"
    return result


def argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inspect local/remote 7z metadata without payload reads",
        epilog="No extraction or full scan. '-' accepts seekable stdin only.",
    )
    parser.add_argument("FILES", nargs="*", help="local paths or HTTP(S) URLs")
    parser.add_argument("-v", "--verbose", action="count", default=0,
                        help="-v: headers/blocks; -vv: fields and offsets")
    parser.add_argument("-q", "--quiet", action="store_true")
    parser.add_argument("--pretty", action="store_true",
                        help="multiline per-file details")
    parser.add_argument("--list", action="store_true", help="group by block")
    parser.add_argument("--dumpraw", action="store_true",
                        help="hex-dump metadata (never file payloads)")
    parser.add_argument("--limit", type=auto_int,
                        help="maximum bytes per metadata hex dump")
    parser.add_argument("-o", "--offset", type=auto_int, default=0,
                        help="physical 7z signature offset (default: 0)")
    add_io_arguments(parser)
    return parser


def add_io_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-H", "--headers", action="append", default=[],
                        metavar="NAME:VALUE", help="custom HTTP header")
    parser.add_argument("--urlstream", choices=(
        "auto", "urlstream", "urlstream3"), default="auto",
        help="auto prefers urlstream3, falling back to urlstream")
    parser.add_argument("--httptrace", action="store_true",
                        help="log HTTP ranges/status to stderr")
    parser.add_argument("--streamdebug", action="store_true",
                        help="log source byte ranges to stderr")
    parser.add_argument("--max-metadata", type=auto_int, default=64 * 1024**2,
                        help="combined fetched/decoded metadata byte budget")
    parser.add_argument("--max-dictionary", type=auto_int,
                        default=256 * 1024**2,
                        help="header decoder dictionary cap")
    parser.add_argument("--max-items", type=auto_int, default=1_000_000,
                        help="maximum files/streams/records per collection")
    parser.add_argument("-r", "--recurse", action="store_true",
                        help="recurse into directories for *.7z/*.7z.001")
    parser.add_argument("-L", "--skiplinks", action="store_true")
    parser.add_argument("--debug", action="store_true", help="show tracebacks")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argument_parser()
    args = parser.parse_args(argv)
    if args.pretty and args.list:
        parser.error("--pretty and --list are mutually exclusive")
    args.headers = parse_headers(args.headers, parser)
    return args


def open_url(path: str, args: argparse.Namespace) -> BinaryIO:
    candidates = (("urlstream3", "urlstream") if args.urlstream == "auto"
                  else (args.urlstream,))
    for name in candidates:
        try:
            module = importlib.import_module(name)
        except ModuleNotFoundError:
            if args.urlstream != "auto":
                raise SevenError(f"cannot import {name} or its dependencies")
            continue
        return module.open(
            path, headers=args.headers, trace=args.httptrace,
            require_ranges=True, read_ahead=False,
        )
    raise SevenError("HTTP input requires urlstream.py, optionally with "
                     "urlstream3.py and urllib3")


def open_source(path: str, args: argparse.Namespace,
                report: Reporter) -> StreamSource:
    if "://" in path:
        return StreamSource(open_url(path, args), report)
    if path == "-":
        stream = sys.stdin.buffer
        if not stream.seekable():
            raise SevenError("stdin is not seekable; use a file or HTTP URL "
                             "(archive spooling is deliberately disabled)")
        return StreamSource(stream, report, owned=False)
    return StreamSource(open(path, "rb"), report)


def enumerate_paths(paths: list[str],
                    args: argparse.Namespace) -> Iterator[str]:
    for name in paths:
        if "://" in name or name == "-":
            yield name
            continue
        path = Path(name)
        if path.is_symlink() and args.skiplinks:
            continue
        if path.is_dir():
            if not args.recurse:
                raise SevenError(f"{name}: directory needs --recurse")
            yield from enumerate_directory(path, args)
        else:
            yield name


def enumerate_directory(path: Path, args: argparse.Namespace) -> Iterator[str]:
    # Do not follow directory symlinks: avoids recursion cycles.
    for parent, _, names in os.walk(path, followlinks=False):
        for name in names:
            candidate = Path(parent) / name
            if args.skiplinks and candidate.is_symlink():
                continue
            if name.lower().endswith((".7z", ".7z.001")):
                yield str(candidate)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    failed = False
    try:
        for path in enumerate_paths(args.FILES or ["-"], args):
            try:
                report = Reporter(args.verbose, args.streamdebug,
                                  args.dumpraw, args.limit)
                if not args.quiet:
                    print(f"==> {path} <==")
                source = open_source(path, args, report)
                with contextlib.closing(source):
                    limits = Limits(args.max_metadata, args.max_dictionary,
                                    args.max_items)
                    archive = Archive(source, report, limits, args.offset)
                    archive.read()
                    archive.display(args.list, args.pretty,
                                    args.quiet)
            except Exception as exc:
                if isinstance(exc, BrokenPipeError) or args.debug:
                    raise
                warn(f"{path}: {exc}")
                failed = True
    except SevenError as exc:
        if args.debug:
            raise
        warn(str(exc))
        failed = True
    return int(failed)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        # Avoid another broken-pipe error during interpreter shutdown.
        sys.stdout = open(os.devnull, "w")
        sys.exit(0)
