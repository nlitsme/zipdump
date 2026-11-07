#!/usr/bin/env python3
# written by chatgpt GPT-6
"""Print a 7z signature header and hex-dump its decoded metadata.

Python 3.10+, standard library only. Supports plain headers and encoded
headers with one folder, one packed stream, and a Copy, LZMA1, or LZMA2 coder.
Encryption and other coder graphs are explicitly rejected. File-content
streams are never decoded. Decoded metadata is dumped, not interpreted.
"""

from __future__ import annotations

import argparse
import lzma
import struct
import sys
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator, TypedDict


SIGNATURE = b"7z\xbc\xaf\x27\x1c"


class FormatError(Exception):
    """Malformed or unsupported archive structure."""


class FilterOptions(TypedDict, total=False):
    """Options accepted by Python's raw LZMA decoder."""

    id: int
    dict_size: int
    lc: int
    lp: int
    pb: int


@dataclass
class Cursor:
    """Checked reader for the encoded-header descriptor."""

    data: bytes
    base: int
    position: int = 0

    def fail(self, message: str) -> FormatError:
        return FormatError(
            f"file offset 0x{self.base + self.position:x}: {message}"
        )

    def take(self, size: int) -> bytes:
        end = self.position + size
        if size < 0 or end > len(self.data):
            raise self.fail(f"truncated descriptor; need {size} bytes")
        value = self.data[self.position:end]
        self.position = end
        return value

    def byte(self) -> int:
        return self.take(1)[0]

    def expect(self, expected: int) -> None:
        actual = self.byte()
        if actual != expected:
            raise self.fail(
                f"expected tag 0x{expected:02x}, got 0x{actual:02x}"
            )

    def number(self) -> int:
        """Read 7z's 1..9-byte unsigned integer, not LEB128."""
        first = self.byte()
        value = 0
        mask = 0x80
        for index in range(8):
            if not first & mask:
                return value | ((first & (mask - 1)) << (8 * index))
            value |= self.byte() << (8 * index)
            mask >>= 1
        return value

    def digest(self) -> int | None:
        """Read a Digests structure containing exactly one stream."""
        all_defined = self.byte()
        if all_defined not in (0, 1):
            raise self.fail("invalid AllAreDefined byte")
        defined = bool(all_defined) or bool(self.byte() & 0x80)
        return int.from_bytes(self.take(4), "little") if defined else None


@dataclass(frozen=True)
class StartHeader:
    data: bytes
    base: int
    next_offset: int
    next_size: int
    next_crc: int

    @classmethod
    def read(cls, stream: BinaryIO, base: int, limit: int) -> StartHeader:
        data = read_at(stream, base, 32, limit)
        if data[:6] != SIGNATURE:
            raise FormatError(f"no 7z signature at file offset 0x{base:x}")
        offset, size, crc = struct.unpack_from("<QQI", data, 12)
        return cls(data, base, offset, size, crc)

    @property
    def next_position(self) -> int:
        return self.base + 32 + self.next_offset

    def show(self) -> None:
        print("Initial header (absolute file byte offsets):")
        self.show_field(0, 6, "Signature", self.data[:6].hex(" "))
        self.show_field(6, 1, "Major version", str(self.data[6]))
        self.show_field(7, 1, "Minor version", str(self.data[7]))
        start_crc = int.from_bytes(self.data[8:12], "little")
        self.show_field(8, 4, "StartHeaderCRC", f"0x{start_crc:08x}")
        self.show_field(12, 8, "NextHeaderOffset", f"0x{self.next_offset:x}")
        self.show_field(20, 8, "NextHeaderSize", str(self.next_size))
        self.show_field(28, 4, "NextHeaderCRC", f"0x{self.next_crc:08x}")
        print(f"Next header absolute position: 0x{self.next_position:x}")
        check_crc(self.data[12:32], start_crc, "Start header")
        if self.data[6] != 0:
            raise FormatError("unsupported 7z major version")

    def show_field(self, offset: int, size: int, name: str, value: str) -> None:
        raw = self.data[offset:offset + size].hex(" ")
        print(f"{self.base + offset:08x}  {raw:<23}  {name}: {value}")


@dataclass
class EncodedHeader:
    """Physical stream location plus the single supported decoding stage."""

    pack_position: int = 0
    pack_size: int = 0
    pack_crc: int | None = None
    method: bytes = b""
    properties: bytes = b""
    unpack_size: int = 0
    unpack_crc: int | None = None

    @classmethod
    def parse(cls, data: bytes, base: int) -> EncodedHeader:
        reader = Cursor(data, base)
        reader.expect(0x17)
        result = cls()
        result.read_pack_info(reader)
        result.read_unpack_info(reader)
        tag = reader.byte()
        if tag == 0x08:
            result.read_substreams(reader)
            tag = reader.byte()
        if tag != 0:
            raise reader.fail(f"unsupported StreamsInfo tag 0x{tag:02x}")
        if reader.position != len(data):
            raise reader.fail("undecoded trailing descriptor bytes")
        return result

    def read_pack_info(self, reader: Cursor) -> None:
        reader.expect(0x06)
        self.pack_position = reader.number()
        if reader.number() != 1:
            raise reader.fail("only one packed header stream is supported")
        reader.expect(0x09)
        self.pack_size = reader.number()
        tag = reader.byte()
        if tag == 0x0a:
            self.pack_crc = reader.digest()
            tag = reader.byte()
        if tag != 0:
            raise reader.fail(f"unsupported PackInfo tag 0x{tag:02x}")

    def read_unpack_info(self, reader: Cursor) -> None:
        reader.expect(0x07)
        reader.expect(0x0b)
        if reader.number() != 1:
            raise reader.fail("only one header folder is supported")
        if reader.byte() != 0:
            raise reader.fail("external folder descriptions are unsupported")
        self.read_coder(reader)
        reader.expect(0x0c)
        self.unpack_size = reader.number()
        tag = reader.byte()
        if tag == 0x0a:
            self.unpack_crc = reader.digest()
            tag = reader.byte()
        if tag != 0:
            raise reader.fail(f"unsupported UnPackInfo tag 0x{tag:02x}")

    def read_coder(self, reader: Cursor) -> None:
        if reader.number() != 1:
            raise reader.fail("multi-coder/encrypted header chains unsupported")
        flags = reader.byte()
        if flags & 0xc0 or not flags & 0x0f:
            raise reader.fail("unsupported coder flags or empty method ID")
        self.method = reader.take(flags & 0x0f)
        if flags & 0x10:
            inputs, outputs = reader.number(), reader.number()
            if inputs != 1 or outputs != 1:
                raise reader.fail("multi-stream coders unsupported")
        if flags & 0x20:
            self.properties = reader.take(reader.number())
        # A single 1-in/1-out coder has no bind pairs or packed indices.

    def read_substreams(self, reader: Cursor) -> None:
        tag = reader.byte()
        if tag == 0x0d:
            if reader.number() != 1:
                raise reader.fail("multiple header substreams unsupported")
            tag = reader.byte()
        if tag == 0x09:
            # For one substream its size is inherited; no size follows.
            tag = reader.byte()
        if tag == 0x0a:
            if self.unpack_crc is None:
                self.unpack_crc = reader.digest()
            else:
                # Zero additional digests: inherited folder CRC is sufficient.
                if reader.byte() not in (0, 1):
                    raise reader.fail("invalid empty Digests structure")
            tag = reader.byte()
        if tag != 0:
            raise reader.fail(f"unsupported SubStreamsInfo tag 0x{tag:02x}")

    def lzma_options(self, limit: int) -> FilterOptions:
        if self.method == b"\x03\x01\x01" and len(self.properties) == 5:
            value = self.properties[0]
            if value >= 225:
                raise FormatError("invalid LZMA1 properties")
            options = FilterOptions(
                id=lzma.FILTER_LZMA1,
                lc=value % 9,
                lp=(value // 9) % 5,
                pb=value // 45,
                dict_size=int.from_bytes(self.properties[1:], "little"),
            )
        elif self.method == b"\x21" and len(self.properties) == 1:
            value = self.properties[0]
            if value > 40:
                raise FormatError("invalid LZMA2 dictionary property")
            size = (2 | (value & 1)) << (value // 2 + 11)
            options = FilterOptions(
                id=lzma.FILTER_LZMA2,
                dict_size=0xffffffff if value == 40 else size,
            )
        else:
            raise FormatError(
                f"unsupported header coder/properties: method="
                f"{self.method.hex()}, properties={self.properties.hex()}; "
                "supported: Copy, LZMA1, LZMA2 (no encryption)"
            )
        if options["dict_size"] > limit:
            raise FormatError("dictionary exceeds --max-header limit")
        return options

    def decode(self, packed: bytes, limit: int) -> bytes:
        if self.unpack_size > limit:
            raise FormatError("decoded header exceeds --max-header limit")
        if self.method == b"\x00":
            if self.properties:
                raise FormatError("unexpected properties on Copy coder")
            decoded = packed
        else:
            options = self.lzma_options(limit)
            decoder = lzma.LZMADecompressor(
                format=lzma.FORMAT_RAW, filters=[options]
            )
            # LZMA1 streams in 7z may omit an end marker; size is authoritative.
            decoded = decoder.decompress(
                packed, max_length=self.unpack_size + 1
            )
            if decoder.eof and decoder.unused_data:
                raise FormatError("unused bytes after compressed header stream")
            if not decoder.eof and self.method == b"\x21":
                raise FormatError("LZMA2 header is missing its end marker")
            if not decoder.eof:
                print("Note: no end marker reached; validating size and CRC.")
        if len(decoded) != self.unpack_size:
            raise FormatError(
                f"decoded size {len(decoded)} != expected {self.unpack_size}"
            )
        check_crc(decoded, self.unpack_crc, "Decoded header")
        return decoded


def read_at(stream: BinaryIO, position: int, size: int, limit: int) -> bytes:
    if size > limit:
        raise FormatError(f"read size {size} exceeds --max-header limit")
    stream.seek(0, 2)
    if position < 0 or size < 0 or position + size > stream.tell():
        raise FormatError(f"range 0x{position:x}+0x{size:x} is outside file")
    stream.seek(position)
    data = stream.read(size)
    if len(data) != size:
        raise FormatError("short read")
    return data


def check_crc(data: bytes, expected: int | None, label: str) -> None:
    actual = zlib.crc32(data) & 0xffffffff
    if expected is None:
        print(f"{label} CRC32: {actual:08x} (not stored; not verified)")
    elif actual != expected:
        raise FormatError(
            f"{label} CRC32 mismatch: {actual:08x} != {expected:08x}"
        )
    else:
        print(f"{label} CRC32: {actual:08x} OK")


def hex_lines(data: bytes, base: int = 0) -> Iterator[str]:
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        text = "".join(
            chr(value) if 32 <= value < 127 else "." for value in chunk
        )
        yield f"{base + offset:08x}  {chunk.hex(' '):<47}  |{text}|"


def inspect(stream: BinaryIO, base: int, limit: int) -> None:
    header = StartHeader.read(stream, base, limit)
    header.show()
    if header.next_size == 0:
        check_crc(b"", header.next_crc, "Next header")
        print("No next header; no metadata to dump.")
        return
    data = read_at(stream, header.next_position, header.next_size, limit)
    check_crc(data, header.next_crc, "Next header")
    if data[0] == 0x17:
        print("\nEncoded-header descriptor (absolute file offsets):")
        for line in hex_lines(data, header.next_position):
            print(line)
        encoded = EncodedHeader.parse(data, header.next_position)
        position = base + 32 + encoded.pack_position
        print(f"\nPacked metadata: file offset 0x{position:x}, "
              f"{encoded.pack_size} bytes")
        print(f"Coder: {encoded.method.hex()}, "
              f"properties: {encoded.properties.hex()}, "
              f"decoded size: {encoded.unpack_size}")
        packed = read_at(stream, position, encoded.pack_size, limit)
        check_crc(packed, encoded.pack_crc, "Packed header")
        data = encoded.decode(packed, limit)
        location = "offsets relative to decoded metadata; NOT file offsets"
    else:
        location = (
            f"relative offsets; physical start = 0x{header.next_position:x}"
        )
    if not data or data[0] != 0x01:
        raise FormatError("metadata does not start with kHeader (0x01)")
    print(f"\nMetadata hex dump ({location}):")
    for line in hex_lines(data):
        print(line)
    print("\nMetadata records are not interpreted; all decoded bytes shown.")
    print("File-content streams and unrelated file regions were not decoded.")


def positive_int(text: str) -> int:
    value = int(text, 0)
    if value < 0:
        raise argparse.ArgumentTypeError("value must be nonnegative")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--offset", type=positive_int, default=0,
                        help="7z signature offset, e.g. 0x1000 (default: 0)")
    parser.add_argument("--max-header", type=positive_int, default=64 * 1024**2,
                        help="maximum packed/decoded header and dictionary "
                             "size in bytes (default: 67108864)")
    args = parser.parse_args()
    try:
        with args.archive.open("rb") as stream:
            inspect(stream, args.offset, args.max_header)
    except (OSError, FormatError, lzma.LZMAError, ValueError, OverflowError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.exit(0)
