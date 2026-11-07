#!/usr/bin/env python3
# written by chatgpt GPT-6
"""Inspect RAR4/RAR5 headers without reading archived file contents.

Requires Python 3.10+; local parsing uses only the standard library.
HTTP(S) uses the companion urlstream3/urlstream modules through their public
open/seek/read interface, with require_ranges=True and read_ahead=False.
No unrar executable, extraction, full-download fallback, or payload scan.

Examples:
    rardump.py archive.rar
    rardump.py --list https://example.org/archive.rar
    rardump.py -vv --dumpraw --limit 256 archive.rar
    rardump.py --offset 0x10000 selfextracting.exe

RAR headers are interleaved with payloads: each header is fetched separately,
then its data area is skipped by seeking. Only one header is buffered at a
time. All header structures are decoded here, without an archive library.

Encrypted headers are reported then rejected. Encrypted file contents with
readable headers can be listed. Multi-volume input lists only the supplied
volume(s), with split flags; it never fetches another volume automatically.
Old embedded comment headers are decoded; their compressed text is not.
Service data (comments, quick-open caches, recovery records, ACLs, streams)
is skipped and reported. File data checksums are displayed, not verified.
Unknown extra records are explicitly reported. File flags: S=solid
continuation, E=encrypted, <=split before, >=split after.
RAR4 DOS times lack a timezone;
RAR5 Unix/FILETIME timestamps are UTC.
Format reference: https://www.rarlab.com/technote.htm
"""

from __future__ import annotations

import argparse
import contextlib
import importlib
import os
import sys
import zlib
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

RAR4_SIGNATURE = b"Rar!\x1a\x07\x00"
RAR5_SIGNATURE = b"Rar!\x1a\x07\x01\x00"


class RarDumpError(Exception):
    """Invalid, unsupported, or over-budget metadata."""


def warn(message: str) -> None:
    print(f"WARNING: {message}", file=sys.stderr)


def safe_text(value: str) -> str:
    return "".join(char if char.isprintable() else ascii(char)[1:-1]
                   for char in value)


@dataclass
class Reader:
    stream: BinaryIO
    args: argparse.Namespace
    total: int = 0

    @property
    def length(self) -> int | None:
        if hasattr(self.stream, "contentLength"):
            return self.stream.contentLength
        position = self.stream.tell()
        self.stream.seek(0, os.SEEK_END)
        result = self.stream.tell()
        self.stream.seek(position)
        return result

    def read(self, size: int) -> bytes:
        if size < 0 or size > self.args.max_header:
            raise RarDumpError("header exceeds --max-header")
        if size > self.args.max_metadata - self.total:
            raise RarDumpError("read exceeds --max-metadata")
        position = self.stream.tell()
        if self.args.streamdebug:
            print(f"READ 0x{position:x}+0x{size:x}", file=sys.stderr)
        data = self.stream.read(size)
        self.total += len(data)
        if len(data) != size:
            raise RarDumpError(f"truncated header at file+0x{position:x}")
        return data

    def skip_data(self, position: int, size: int) -> None:
        end = position + size
        length = self.length
        if length is not None and end > length:
            raise RarDumpError(f"data at 0x{position:x}+0x{size:x} past EOF")
        self.stream.seek(end)


@dataclass
class Cursor:
    data: bytes
    base: int
    verbose: int = 0
    position: int = 0

    def take(self, size: int, label: str, *, display: bool = True) -> bytes:
        if size < 0 or size > len(self.data) - self.position:
            raise RarDumpError(
                f"file+0x{self.base + self.position:x}: truncated {label}"
            )
        start = self.position
        self.position += size
        raw = self.data[start:self.position]
        if display and self.verbose >= 2:
            preview = raw[:24].hex(" ") + (" ..." if size > 24 else "")
            print(f"  {self.base + start:08x} +{size:5d} "
                  f"{label}: {preview}")
        return raw

    def fixed(self, size: int, label: str) -> int:
        start = self.position
        value = int.from_bytes(self.take(size, label, display=False), "little")
        self.show_number(start, label, value)
        return value

    def vint(self, label: str) -> int:
        start = self.position
        value = 0
        for index in range(10):
            byte = self.take(1, label, display=False)[0]
            value |= (byte & 127) << (7 * index)
            if value > 0xffffffffffffffff:
                raise RarDumpError(f"{label}: oversized RAR vint")
            if not byte & 128:
                self.show_number(start, label, value)
                return value
        raise RarDumpError(f"{label}: unterminated RAR vint")

    def show_number(self, start: int, label: str, value: int) -> None:
        if self.verbose >= 2:
            print(f"  {self.base + start:08x} "
                  f"+{self.position - start:5d} "
                  f"{label}: 0x{value:x} ({value})")

    def rest(self, label: str, *, undecoded: bool = False) -> None:
        size = len(self.data) - self.position
        if size and undecoded:
            warn(f"file+0x{self.base + self.position:x}: "
                 f"{size} undecoded bytes: {label}")
        if size:
            self.take(size, label)


@dataclass
class FileInfo:
    filename: str = ""
    file_size: int = 0
    file_flags: int = 0
    flags: int = 0  # Normalized file flags: split 1/2, encrypted 4, solid 16.
    CRC: int | None = None
    compress_type: int = 0
    host_os: int = 0
    mode: int = 0
    directory: bool = False
    symlink: bool = False
    mtime: str | None = None
    ctime: str | None = None
    atime: str | None = None
    arctime: str | None = None
    blake2sp_hash: bytes | None = None
    file_redir: str | None = None
    next_volume: bool = False

    def isdir(self) -> bool:
        return self.directory and not self.symlink and self.file_redir is None

    def is_symlink(self) -> bool:
        return self.symlink


def time_text(seconds: int, nanos: int = 0, *, windows: bool = False) -> str:
    epoch = datetime(1601 if windows else 1970, 1, 1, tzinfo=timezone.utc)
    try:
        value = epoch + timedelta(seconds=seconds)
        suffix = f".{nanos:09d}".rstrip("0") if nanos else ""
        return value.strftime("%Y-%m-%d %H:%M:%S") + suffix + "Z"
    except OverflowError:
        return f"out-of-range timestamp ({seconds}s, {nanos}ns)"


def dos_time(value: int, nanos: int = 0, extra_second: bool = False) -> str:
    try:
        stamp = datetime(1980 + (value >> 25), (value >> 21) & 15,
                         (value >> 16) & 31, (value >> 11) & 31,
                         (value >> 5) & 63, (value & 31) * 2)
        stamp += timedelta(seconds=int(extra_second))
        suffix = f".{nanos:09d}".rstrip("0") if nanos else ""
        return str(stamp) + suffix
    except ValueError:
        return f"invalid DOS time 0x{value:08x}"


def unicode_name(raw: bytes, charset: str, unicode: bool) -> str:
    if not unicode:
        raw = raw.split(b"\0", 1)[0]
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode(charset, "replace")
    legacy, separator, encoded = raw.partition(b"\0")
    if not separator:
        return raw.decode("utf-8", "replace")
    cursor = Cursor(encoded, 0)
    high = cursor.fixed(1, "Unicode high byte")
    units: list[int] = []
    while cursor.position < len(encoded):
        flags = cursor.fixed(1, "Unicode flags")
        for shift in (6, 4, 2, 0):
            if cursor.position == len(encoded):
                break
            code = (flags >> shift) & 3
            if code < 3:
                value = cursor.fixed(2 if code == 2 else 1, "Unicode unit")
                units.append(value | (high << 8 if code == 1 else 0))
            else:
                length = cursor.fixed(1, "Unicode run length")
                correction = cursor.fixed(
                    1, "Unicode correction") if length & 128 else 0
                for _ in range((length & 127) + 2):
                    if len(units) >= len(legacy):
                        raise RarDumpError(
                            "Unicode name run exceeds legacy name")
                    value = legacy[len(units)]
                    if length & 128:
                        value = ((value + correction) & 255) | (high << 8)
                    units.append(value)
    return b"".join(unit.to_bytes(2, "little") for unit in units).decode(
        "utf-16le", "surrogatepass")


class HeaderDecoder:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args

    def decode(self, record: Record) -> FileInfo:
        record.info = FileInfo()
        cursor = Cursor(record.raw, record.offset, self.args.verbose)
        if self.args.verbose >= 2:
            print(f"{record.offset:08x}: decoding {record.name()}")
        if record.version == 4:
            self.rar4(cursor, record)
        else:
            verify_crc(record)
            self.rar5(cursor, record)
        return record.info

    def rar4(self, c: Cursor, r: Record) -> None:
        c.fixed(2, "HeaderCRC16")
        c.fixed(1, "HeaderType")
        c.fixed(2, "HeaderFlags")
        c.fixed(2, "HeaderSize")
        if r.flags & 0x8000:
            r.data_size = c.fixed(4, "PackedSizeLow/DataSize")
        crc_end = len(r.raw)
        if r.is_file or r.is_service:
            if not r.flags & 0x8000:
                r.data_size = c.fixed(4, "PackedSizeLow")
            self.file4(c, r)
            if r.is_file:
                crc_end = c.position
        elif r.type == 0x73:
            c.take(6, "Reserved")
            if r.flags & 0x200:
                c.fixed(1, "EncryptionVersion")
            crc_end = c.position
        elif r.is_end:
            r.info.next_volume = bool(r.flags & 1)
            if r.flags & 2:
                c.fixed(4, "ArchiveDataCRC32 (not verified)")
            if r.flags & 8:
                c.fixed(2, "VolumeNumber")
        elif r.type == 0x75:
            self.comment4(c)
            crc_end = 13
        elif r.type == 0x76:
            c.fixed(4, "CreationTime")
            c.fixed(2, "ArchiveNameSize")
            c.fixed(2, "UserNameSize")
            crc_end = c.position
        elif r.type == 0x79:
            c.fixed(1, "AVVersion")
            c.fixed(1, "AVMethod")
            c.fixed(1, "AVVersionNeeded")
            c.fixed(4, "AVInfoCRC")
            crc_end = c.position
        elif r.type == 0x77:
            subtype = c.fixed(2, "SubType")
            c.fixed(1, "Level")
            if subtype in (0x100, 0x101):
                warn("legacy subblock CRC includes payload: not verified")
                crc_end = None
        if crc_end is not None:
            verify_crc(r, crc_end)
        self.trailing4(c)

    def file4(self, c: Cursor, r: Record) -> None:
        info = r.info
        info.flags = r.flags
        info.file_size = c.fixed(4, "UnpackedSizeLow")
        info.host_os = c.fixed(1, "HostOS")
        info.CRC = c.fixed(4, "FileCRC32 (not verified)")
        mtime = c.fixed(4, "DOSTime")
        info.mtime = dos_time(mtime)
        c.fixed(1, "ExtractVersion")
        info.compress_type = c.fixed(1, "Method")
        name_size = c.fixed(2, "NameSize")
        info.mode = c.fixed(4, "Attributes")
        if r.flags & 0x100:
            r.data_size |= c.fixed(4, "PackedSizeHigh") << 32
            info.file_size |= c.fixed(4, "UnpackedSizeHigh") << 32
        raw = c.take(name_size, "Name")
        info.filename = unicode_name(
            raw, self.args.charset, bool(r.flags & 0x200))
        info.directory = (r.flags & 0xe0) == 0xe0
        info.symlink = info.host_os == 3 and (info.mode & 0xf000) == 0xa000
        if r.flags & 0x400:
            c.take(8, "Salt")
        if r.flags & 0x1000:
            flags = c.fixed(2, "ExtendedTimeFlags")
            for shift, name in ((12, "mtime"), (8, "ctime"),
                                (4, "atime"), (0, "arctime")):
                mode = (flags >> shift) & 15
                if mode & 8:
                    base = mtime if name == "mtime" else c.fixed(
                        4, name + " DOS")
                    count = mode & 3
                    fraction = c.fixed(
                        count, name + " fraction") << ((3 - count) * 8)
                    setattr(info, name, dos_time(
                        base, fraction * 100, bool(mode & 4)))

    def comment4(self, c: Cursor) -> None:
        c.fixed(2, "CommentUnpackedSize")
        c.fixed(1, "CommentExtractVersion")
        c.fixed(1, "CommentMethod")
        c.fixed(2, "CommentCRC16")
        c.rest("embedded comment bytes (not decompressed)", undecoded=True)

    def trailing4(self, c: Cursor) -> None:
        # Old comments are nested header records inside MAIN/FILE headers.
        while len(c.data) - c.position >= 7 and c.data[c.position + 2] == 0x75:
            start = c.position
            size = int.from_bytes(c.data[start + 5:start + 7], "little")
            if size < 7:
                raise RarDumpError("invalid nested RAR4 comment size")
            raw = c.take(size, "EmbeddedComment", display=False)
            nested = Record(c.base + start, raw, 4, 0x75,
                            int.from_bytes(raw[3:5], "little"), 0)
            self.decode(nested)
        c.rest("legacy/unknown header fields", undecoded=True)

    def rar5(self, c: Cursor, r: Record) -> None:
        c.fixed(4, "HeaderCRC32")
        c.vint("HeaderSize")
        c.vint("HeaderType")
        c.vint("HeaderFlags")
        extra = c.vint("ExtraSize") if r.flags & 1 else 0
        if r.flags & 2:
            r.data_size = c.vint("DataSize")
        if extra > len(c.data) - c.position:
            raise RarDumpError("RAR5 extra area exceeds header")
        end = len(c.data) - extra
        body = Cursor(c.data[:end], c.base, c.verbose, c.position)
        if r.is_file or r.is_service:
            self.file5(body, r)
        elif r.type == 1:
            flags = body.vint("ArchiveFlags")
            if flags & 2:
                body.vint("VolumeNumber")
        elif r.type == 4:
            self.encryption5(body, False)
        elif r.is_end:
            r.info.next_volume = bool(body.vint("EndFlags") & 1)
        body.rest("unknown header body", undecoded=True)
        extras = Cursor(c.data[end:], c.base + end, c.verbose)
        while extras.position < len(extras.data):
            size = extras.vint("ExtraRecordSize")
            start = extras.position
            raw = extras.take(size, "ExtraRecord", display=False)
            item = Cursor(raw, extras.base + start, c.verbose)
            kind = item.vint("ExtraType")
            if r.is_file or r.is_service:
                self.file_extra5(item, kind, r.info)
            elif r.type == 1:
                self.main_extra5(item, kind)
            item.rest(f"extra type {kind} unrecognized fields", undecoded=True)

    def file5(self, c: Cursor, r: Record) -> None:
        info = r.info
        info.file_flags = c.vint("FileFlags")
        info.file_size = c.vint("UnpackedSize")
        info.mode = c.vint("Attributes")
        info.directory = bool(info.file_flags & 1)
        if info.file_flags & 2:
            info.mtime = time_text(c.fixed(4, "UnixMTime"))
        if info.file_flags & 4:
            info.CRC = c.fixed(4, "FileCRC32 (not verified)")
        compression = c.vint("CompressionInfo")
        info.compress_type = (compression >> 7) & 7
        info.flags = ((16 if compression & 64 else 0)
                      | (1 if r.flags & 8 else 0) | (2 if r.flags & 16 else 0))
        info.host_os = c.vint("HostOS")
        info.filename = c.take(
            c.vint("NameSize"), "UTF8Name").decode("utf-8", "replace")

    def encryption5(self, c: Cursor, file: bool) -> None:
        c.vint("EncryptionVersion")
        flags = c.vint("EncryptionFlags")
        c.fixed(1, "KDFCount")
        c.take(16, "Salt")
        if file:
            c.take(16, "IV")
        if flags & 1:
            c.take(12, "PasswordCheck")

    def file_extra5(self, c: Cursor, kind: int, info: FileInfo) -> None:
        if kind == 1:
            info.flags |= 4
            self.encryption5(c, True)
        elif kind == 2:
            if c.vint("HashType") == 0:
                info.blake2sp_hash = c.take(32, "BLAKE2sp")
        elif kind == 3:
            self.times5(c, info)
        elif kind == 4:
            c.vint("VersionFlags")
            c.vint("FileVersion")
        elif kind == 5:
            redir = c.vint("RedirectionType")
            flags = c.vint("RedirectionFlags")
            name = c.take(c.vint("TargetNameSize"),
                          "TargetName").decode("utf-8", "replace")
            info.file_redir = f"type={redir} flags=0x{flags:x} target={name!r}"
            info.symlink = redir in (1, 2, 3)
        elif kind == 6:
            flags = c.vint("UnixOwnerFlags")
            for bit, label in ((1, "UserName"), (2, "GroupName")):
                if flags & bit:
                    c.take(c.vint(label + "Size"), label)
            if flags & 4:
                c.vint("UID")
            if flags & 8:
                c.vint("GID")

    def times5(self, c: Cursor, info: FileInfo) -> None:
        flags = c.vint("TimeFlags")
        values = []
        for bit, name in ((2, "mtime"), (4, "ctime"), (8, "atime")):
            if flags & bit:
                raw = c.fixed(4 if flags & 1 else 8, name)
                seconds, nanos = (raw, 0) if flags & 1 else divmod(
                    raw, 10_000_000)
                values.append((name, seconds, nanos * 100))
        for name, seconds, nanos in values:
            if flags & 1 and flags & 16:
                nanos = c.fixed(4, name + " nanoseconds")
            setattr(info, name, time_text(
                seconds, nanos, windows=not flags & 1))

    def main_extra5(self, c: Cursor, kind: int) -> None:
        if kind == 1:
            flags = c.vint("LocatorFlags")
            if flags & 1:
                c.vint("QuickOpenOffset (relative to MAIN; cache not read)")
            if flags & 2:
                c.vint("RecoveryOffset (relative to MAIN; data not read)")
        elif kind == 2:
            flags = c.vint("MetadataFlags")
            if flags & 1:
                c.take(c.vint("ArchiveNameSize"), "ArchiveName")
            if flags & 2:
                c.fixed(4 if flags & 4 and not flags &
                        8 else 8, "ArchiveCreationTime")


@dataclass
class Record:
    offset: int
    raw: bytes
    version: int
    type: int
    flags: int
    data_size: int
    info: FileInfo | None = None
    group: int | None = None

    @property
    def data_offset(self) -> int:
        return self.offset + len(self.raw)

    @property
    def is_file(self) -> bool:
        return self.type == (0x74 if self.version == 4 else 2)

    @property
    def is_service(self) -> bool:
        return self.type == (0x7a if self.version == 4 else 3)

    @property
    def is_end(self) -> bool:
        return self.type == (0x7b if self.version == 4 else 5)

    def name(self) -> str:
        names: dict[int, str] = (
            {0x73: "MAIN", 0x74: "FILE", 0x75: "OLD_COMMENT",
             0x76: "OLD_AUTH", 0x77: "OLD_SUB", 0x78: "RECOVERY",
             0x79: "OLD_EXTRA", 0x7a: "SERVICE", 0x7b: "END"}
            if self.version == 4 else
            {1: "MAIN", 2: "FILE", 3: "SERVICE", 4: "ENCRYPTION",
             5: "END"})
        return names.get(self.type, f"UNKNOWN_{self.type:x}")

    def encrypted_headers(self) -> bool:
        return ((self.version == 5 and self.type == 4)
                or (self.version == 4 and self.type == 0x73
                    and bool(self.flags & 0x80)))

    def describe(self) -> str:
        return (f"{self.offset:08x}: {self.name()} header={len(self.raw)} "
                f"flags=0x{self.flags:x} data=0x{self.data_offset:x}"
                f"+0x{self.data_size:x}")

    def summary(self) -> str:
        info = self.info
        size = str(info.file_size)
        if self.version == 5 and getattr(info, "file_flags", 0) & 8:
            size = "unknown"
        crc = "--------" if info.CRC is None else f"{info.CRC:08x}"
        group = "-" if self.group is None else str(self.group)
        kind = ("dir" if info.isdir() else
                "link" if info.is_symlink() else "file")
        flags = self.file_flags()
        return (f"{size:>12} {self.data_size:12} {timestamp(info):25} "
                f"{crc} {group:>5} {kind:4} {flags:7} "
                f"{safe_text(info.filename)}")

    def file_flags(self) -> str:
        flags = self.info.flags
        return "".join((
            "S" if flags & 0x10 else "-",
            "E" if flags & 4 else "-",
            "<" if flags & 1 else "-",
            ">" if flags & 2 else "-",
        ))

    def pretty(self) -> Iterator[str]:
        yield self.describe()
        yield "  " + self.summary()
        yield (f"  method=0x{self.info.compress_type:x}, "
               f"host_os={self.info.host_os}, attributes=0x{self.info.mode:x}")
        for name in ("mtime", "ctime", "atime", "arctime",
                     "blake2sp_hash", "file_redir"):
            value = getattr(self.info, name, None)
            if value is not None:
                if isinstance(value, bytes):
                    value = value.hex()
                yield f"  {name}={safe_text(str(value))}"


def timestamp(info: FileInfo) -> str:
    if info.mtime is not None:
        return str(info.mtime)
    return "-"


@dataclass
class Scanner:
    reader: Reader
    version: int = 0

    def signature(self) -> None:
        self.reader.stream.seek(self.reader.args.offset)
        signature = self.reader.read(7)
        if signature == RAR4_SIGNATURE:
            self.version = 4
        elif signature == RAR5_SIGNATURE[:7]:
            if self.reader.read(1) != b"\x00":
                raise RarDumpError("invalid RAR5 signature")
            self.version = 5
        else:
            raise RarDumpError("no RAR4/RAR5 signature; use --offset for SFX")
        if self.reader.args.verbose:
            print(f"{self.reader.args.offset:08x}: "
                  f"RAR{self.version} signature")

    def records(self) -> Iterator[Record]:
        self.signature()
        decoder = HeaderDecoder(self.reader.args)
        for _ in range(self.reader.args.max_items):
            offset = self.reader.stream.tell()
            if self.reader.length is not None and offset == self.reader.length:
                if self.version == 5:
                    raise RarDumpError("RAR5 archive has no END record")
                warn("RAR4 reached EOF without an END record")
                return
            record = (self.read4(offset) if self.version == 4
                      else self.read5(offset))
            decoder.decode(record)
            yield record
            if record.encrypted_headers():
                raise RarDumpError("encrypted archive headers unsupported; "
                                   "remaining headers were not read")
            self.reader.skip_data(record.data_offset, record.data_size)
            if record.is_end:
                self.report_end(record)
                return
        raise RarDumpError("header count exceeds --max-items")

    def read4(self, offset: int) -> Record:
        prefix = self.reader.read(7)
        cursor = Cursor(prefix, offset)
        cursor.fixed(2, "CRC16")
        kind = cursor.fixed(1, "Type")
        flags = cursor.fixed(2, "Flags")
        size = cursor.fixed(2, "HeaderSize")
        if size < 7 or size > self.reader.args.max_header:
            raise RarDumpError("invalid RAR4 header size")
        raw = prefix + self.reader.read(size - 7)
        extra = Cursor(raw, offset, position=7)
        data_size = extra.fixed(4, "DataSize") if flags & 0x8000 else 0
        return Record(offset, raw, 4, kind, flags, data_size)

    def read5(self, offset: int) -> Record:
        prefix = self.reader.read(5)
        for _ in range(2):
            if not prefix[-1] & 0x80:
                break
            prefix += self.reader.read(1)
        if prefix[-1] & 0x80:
            raise RarDumpError("RAR5 header-size vint exceeds three bytes")
        cursor = Cursor(prefix, offset, position=4)
        size = cursor.vint("HeaderSize")
        if size + len(prefix) > self.reader.args.max_header:
            raise RarDumpError("header exceeds --max-header")
        raw = prefix + self.reader.read(size)
        cursor = Cursor(raw, offset, position=len(prefix))
        kind = cursor.vint("Type")
        flags = cursor.vint("Flags")
        if flags & 1:
            cursor.vint("ExtraSize")
        data_size = cursor.vint("DataSize") if flags & 2 else 0
        return Record(offset, raw, 5, kind, flags, data_size)

    def report_end(self, record: Record) -> None:
        if record.info and record.info.next_volume:
            warn("another volume follows; only this volume was listed")
        length = self.reader.length
        end = record.data_offset + record.data_size
        if length is not None and end < length:
            count = length - record.data_offset - record.data_size
            if self.reader.args.verbose:
                print(f"Trailing bytes not read: {count}")


def verify_crc(record: Record, end: int | None = None) -> None:
    count = 2 if record.version == 4 else 4
    expected = int.from_bytes(record.raw[:count], "little")
    mask = (1 << (8 * count)) - 1
    actual = zlib.crc32(record.raw[count:end]) & mask
    if actual != expected:
        raise RarDumpError(f"header CRC mismatch at 0x{record.offset:x}: "
                           f"stored={expected:x}, calculated={actual:x}")


def dump_header(record: Record, limit: int | None) -> None:
    size = len(record.raw) if limit is None else min(limit, len(record.raw))
    for offset in range(0, size, 16):
        raw = record.raw[offset:min(size, offset + 16)]
        text = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in raw)
        print(f"{record.offset + offset:08x}  {raw.hex(' '):47} |{text}|")
    if size < len(record.raw):
        print(f"... {len(record.raw) - size} header bytes omitted by --limit")


@dataclass
class Listing:
    args: argparse.Namespace
    group: int = -1
    file_count: int = 0
    packed_size: int = 0
    unpacked_size: int = 0
    service_size: int = 0

    def record(self, record: Record) -> None:
        if self.args.verbose or self.args.dumpraw:
            print(record.describe())
        if self.args.dumpraw:
            dump_header(record, self.args.limit)
        if record.is_file:
            self.file(record)
        elif record.data_size:
            self.service_size += record.data_size
            print(f"{record.name()} {getattr(record.info, 'filename', '')!r}: "
                  f"skipped {record.data_size} data bytes at "
                  f"0x{record.data_offset:x}; NOT READ/decoded")

    def file(self, record: Record) -> None:
        info = record.info
        if not info.isdir():
            solid = bool(info.flags & 0x10)
            if self.group < 0 or not solid:
                self.group += 1
                if self.args.list:
                    print(f"Solid group {self.group} (in this volume):")
            record.group = self.group
        self.file_count += 1
        self.packed_size += record.data_size
        unknown_size = (record.version == 5
                        and getattr(info, "file_flags", 0) & 8)
        if not unknown_size:
            self.unpacked_size += info.file_size
        if self.args.pretty:
            for line in record.pretty():
                print(line)
        else:
            print(("  " if self.args.list else "") + record.summary())
        split_flags = (1
                       | 2)
        if info.flags & split_flags:
            warn(f"{safe_text(info.filename)}: split file; this volume only")

    def totals(self, reader: Reader) -> None:
        if not self.args.quiet:
            print(f"Total: {self.file_count} entries, "
                  f"{self.packed_size} packed bytes in this volume, "
                  f"{self.unpacked_size} known unpacked bytes")
            print(f"Read {reader.total} header bytes; "
                  "no file/service data read. "
                  "Payload checksums not verified.")


def integer(value: str) -> int:
    result = int(value, 0)
    if result < 0:
        raise argparse.ArgumentTypeError("expected a nonnegative integer")
    return result


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("FILES", nargs="+", help="local files or HTTP(S) URLs")
    parser.add_argument("-v", "--verbose", action="count", default=0)
    parser.add_argument("-q", "--quiet", action="store_true")
    parser.add_argument("--list", action="store_true",
                        help="label solid groups")
    parser.add_argument("--pretty", action="store_true")
    parser.add_argument("--dumpraw", action="store_true",
                        help="hex-dump headers")
    parser.add_argument("--limit", type=integer, help="hex bytes per header")
    parser.add_argument("-o", "--offset", type=integer, default=0)
    parser.add_argument("--max-header", type=integer, default=4 * 1024**2)
    parser.add_argument("--max-metadata", type=integer, default=64 * 1024**2)
    parser.add_argument("--max-items", type=integer, default=1_000_000)
    parser.add_argument("--charset", default="cp1252",
                        help="fallback charset for RAR4 non-Unicode names")
    parser.add_argument("--urlstream", default="auto",
                        choices=("auto", "urlstream", "urlstream3"))
    parser.add_argument("-H", "--headers", action="append", default=[])
    parser.add_argument("--httptrace", action="store_true")
    parser.add_argument("--streamdebug", action="store_true")
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args(argv)
    headers: dict[str, str] = {}
    for value in args.headers:
        name, separator, content = value.partition(":")
        if not separator or not name.strip() or "\n" in value or "\r" in value:
            parser.error("HTTP headers must have the form 'Name: value'")
        if name.strip().lower() in ("range", "accept-encoding"):
            parser.error("Range and Accept-Encoding are managed by urlstream")
        headers[name.strip()] = content.strip()
    args.headers = headers
    return args


def open_input(path: str, args: argparse.Namespace) -> BinaryIO:
    if "://" not in path:
        return Path(path).open("rb", buffering=0)
    names = (("urlstream3", "urlstream") if args.urlstream == "auto"
             else (args.urlstream,))
    for name in names:
        try:
            module = importlib.import_module(name)
        except ModuleNotFoundError:
            if args.urlstream != "auto":
                raise RarDumpError(f"cannot import {name} or its dependencies")
            continue
        return module.open(path, headers=args.headers, trace=args.httptrace,
                           require_ranges=True, read_ahead=False)
    raise RarDumpError("HTTP input requires urlstream.py "
                       "(optionally urlstream3.py and urllib3)")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    failed = False
    for path in args.FILES:
        try:
            if not args.quiet:
                print(f"==> {path} <==")
                print("        Size       Packed Modified                  "
                      "CRC32    Group Type Flags   Name")
            with contextlib.closing(open_input(path, args)) as stream:
                reader = Reader(stream, args)
                listing = Listing(args)
                for record in Scanner(reader).records():
                    listing.record(record)
                listing.totals(reader)
        except Exception as exc:
            if args.debug or isinstance(exc, BrokenPipeError):
                raise
            warn(f"{path}: {exc}")
            failed = True
    return int(failed)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.stdout = open(os.devnull, "w")
        sys.exit(0)
