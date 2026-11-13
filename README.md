# zipdump

Inspect ZIP archives on disk or over HTTP(S), extract selected members, and examine
archive records without an archive library. This repository also includes RAR and
7z metadata inspectors and utilities for probing and reading remote files.

I wrote `zipdump` because I wanted to look at the contents of lots of Apple iOS
firmware files without downloading hundreds of GB of data.

## Tools and installation

| File | Purpose | Requirements |
| --- | --- | --- |
| `zipdump.py` | List, analyze, decrypt, and extract ZIP members | Python 3.7+ |
| `rardump.py` | Inspect RAR4/RAR5 headers and file metadata without extraction | Python 3.10+ |
| `sevendump.py` | Inspect 7z file metadata, streams, coders, and solid blocks | Python 3.10+ |
| `sevenzip_header.py` | Show a local 7z signature header and hex-dump decoded metadata | Python 3.10+ |
| `webdump.py` | Hex-dump or save selected byte ranges from HTTP resources | Python 3.7+ |
| `webls.py` | List and compare HTTP HEAD and byte-range response metadata | Python 3.7+ |
| `genbadzip.py` | Generate ZIP fixtures with hostile paths, symlinks, and long names | Python 3.7+, `crcmod` |
| `urlstream.py` | Seekable, read-only HTTP stream using the standard library | Python 3.7+ |
| `urlstream3.py` | Alternative HTTP transport with connection pooling | Python 3.7+, `urllib3` |

Install from this directory:

```sh
python3 -m pip install .
# Optional pooled HTTP transport:
python3 -m pip install '.[http]'
```

The current `setup.py` installs only `zipdump`, `urlstream`, and `urlstream3`, and
provides the `zipdump` console command. Run the other tools directly from the
source directory using `python3 TOOL.py`; they are not installed as commands.
Local archive inspection needs no third-party archive package or external
archiver. `urllib3` is optional for remote access; `crcmod` is needed for the
fixture generator and automated tests.

## Listing and extracting ZIP files

The default mode finds the end-of-central-directory record and reads the central
directory, rather than scanning every byte. With HTTP byte-range support, it can
list a large remote archive without downloading its file contents.

```sh
python3 zipdump.py archive.zip
python3 zipdump.py https://example.org/firmware.zip
python3 zipdump.py -q --cat Restore.plist https://example.org/firmware.zip
python3 zipdump.py archive.zip --save 'images/*.png' -d out
python3 zipdump.py archive.zip --extract -d out --preserve
```

`--cat`, `--raw`, and `--save` accept repeatable, case-sensitive wildcard patterns.
Quote patterns to prevent shell expansion. Selection uses the original archive
name; selected members are processed in archive order. `--cat` writes decompressed
contents to stdout, `--raw` writes compressed member data, and `--save` extracts
matching members to disk. These modes and `--extract` are mutually exclusive.
Use `-q` with stdout output to suppress filename banners.

```sh
python3 zipdump.py archive.zip -q --cat one.txt --cat 'config/*' > selected.bin
python3 zipdump.py archive.zip -q --raw member.bin > member.compressed
```

Extraction supports stored and Deflate members, plus traditional PKZIP/ZipCrypto
decryption using `--password`, `--hexpassword`, or `--keys`. AES encryption is not
implemented. Other compression methods can be identified in headers but are not
decompressed. With a password or keys, `--raw` decrypts the stream but retains the
12-byte ZipCrypto header.

ZIP64 sizes and offsets, empty archives, long ZIP comments, and signed data
descriptors are supported. A full scan can recover missing local-header sizes
from a usable signed descriptor. Parsed extra fields include ZIP64, NTFS and
extended timestamps, and Unix UID/GID metadata. Malformed known extra fields
produce warnings. Extraction does not perform a general member CRC check.

### Stdin and multiple inputs

With no file arguments, ZIP bytes are read from stdin into a temporary file so
that the parser can seek. The complete input is copied before processing starts.

```sh
cat archive.zip | python3 zipdump.py -q --cat somefile.txt
python3 zipdump.py first.zip second.zip --save 'config/*' -d out
python3 zipdump.py -r -L archives/
```

`--recurse` (`-r`) searches directories; `--skiplinks` (`-L`) skips symbolic links
while enumerating inputs. A per-file exception normally produces a warning,
allows subsequent inputs to continue, and causes exit status 1. `--debug` raises
immediately. Some scanner diagnostics are warnings rather than exceptions, so
exit status is not a complete archive-validity check.

### Full analysis and nested ZIP listing

`--analyze` scans the input for recognizable PK records, including local headers,
central-directory records, data descriptors, ZIP64 records, and archive/spanning
markers. It is useful for damaged archives and embedded ZIP structures. Combined
with extraction, it uses local headers rather than the central directory.

`--list` provides a readable full scan with offsets, record types, packed/unpacked
sizes, compression methods, names, and totals. It indents recognizable ZIPs stored
inside other members and marks suspected nested ZIP containers. Deflated nested
ZIPs are inspected recursively, subject to a 32 MiB limit on both compressed and
decoded contents and a recursion limit. Encrypted nested members are not decoded.
Offsets inside decompressed nested ZIPs refer to the decoded ZIP, rather than the
outer file. Detection is heuristic; not every container will be recognized.

```sh
python3 zipdump.py archive.zip --list
python3 zipdump.py archive.zip --analyze -vv
python3 zipdump.py image.bin --analyze --offset 0x1000 --length 0x20000
python3 zipdump.py archive.zip --analyze --dumpraw --limit 0x100
```

`--list` cannot be combined with extraction or stdout member output. Both full
scan modes read the selected range, including payload bytes, and can transfer an
entire remote archive. `--offset` and `--length` bound full scans; they do not
create a bounded substream for the default central-directory scan. Negative
full-scan offsets count from EOF. `--chunksize` defaults to 1 MiB.

### Extraction path editing

`--map-path FROM=TO` (`-m FROM=TO`) rewrites a source path prefix to a destination
prefix for `--extract` and `--save`. The direction is **archive path → disk path**.

| Operation | Command | Result |
| --- | --- | --- |
| Rename a tree | `zipdump archive.zip --extract -d out --map-path abc=xyz` | `abc/f` → `out/xyz/f` |
| Select and rename a tree | `zipdump archive.zip --save 'abc/*' -d out --map-path abc=xyz` | Only matching archive entries are selected |
| Remove a named base | `zipdump archive.zip --extract -d out --map-path base=.` | `base/abc/f` → `out/abc/f` |
| Remove one component | `zipdump archive.zip --extract -d out --strip 1` | `base/abc/f` → `out/abc/f` |
| Rename one file | `zipdump archive.zip --save abc/f --map-path abc/f=xyz/g` | `abc/f` → `xyz/g` |

Rules match whole components at the start: `abc=xyz` matches `abc` and `abc/f`,
but does not match `abcd/f` or `other/abc/f`. Unmatched names stay unchanged.
Rules are repeatable; **the first match wins**, with no cascading. Put specific
rules before broader rules. `.` means an empty prefix. The first `=` separates
FROM and TO; quote the entire expression if it contains spaces.

Selection uses the original archive name. Then redundant separators and `.`
components are normalized, a mapping is applied, and `--strip N` (`-pN`, like
`patch -pN`) removes N leading components. Both slash styles are recognized.
`--raw` has no short alias; `-p` is reserved for stripping, and the previous `-j`
alias is removed. Destinations are relative to `--outputdir` (default `.`).
A file whose entire name is removed by stripping is skipped.

Extraction enforces the output-directory boundary, including symlink parents,
unless `--allowdotdot` is explicitly used. Existing names get numeric suffixes
(`f-1.txt`, etc.); dangling symlinks count as existing names. Components longer
than 255 encoded bytes are replaced by their MD5 hex digest; this does not fix
whole-path length limits. Path editing does not rewrite symlink target contents.
Explicit directory records are skipped, so empty directories are not recreated.
`--preserve` retains available permissions and timestamps.

### ZIP option reference

| Options | Effect |
| --- | --- |
| `--cat PATTERN`, `-c PATTERN` | Decompress selected members to stdout; repeatable |
| `--raw PATTERN` | Write selected compressed member streams to stdout; repeatable |
| `--save PATTERN`, `-s PATTERN` | Extract selected members; repeatable |
| `--extract`, `-e` | Extract all non-directory entries |
| `--outputdir DIR`, `-d DIR` | Extraction destination, default `.` |
| `--map-path FROM=TO`, `-m FROM=TO` | Rewrite the first matching path prefix |
| `--strip N`, `-pN` | Remove N leading components after mapping |
| `--preserve`, `-P` | Preserve available permissions and timestamps |
| `--allowdotdot` | Permit extraction outside the destination boundary |
| `--analyze` | Scan for PK records throughout the selected input range |
| `--list` | Readable full scan with nested-ZIP hints and totals |
| `--offset OFS`, `-o OFS`; `--length SIZE`, `-l SIZE` | Set the full-scan range |
| `--chunksize SIZE` | Scan chunk size, default `0x100000` |
| `--dumpraw`; `--limit SIZE` | Hex-dump local-header member data; limit bytes per dump |
| `--password TEXT` | UTF-8 password for traditional PKZIP decryption |
| `--hexpassword HEX` | Password bytes expressed as hexadecimal |
| `--keys K0,K1,K2` | Three internal ZipCrypto keys, e.g. `0x1,0x2,0x3` |
| `--headers 'Name: value'`, `-H 'Name: value'` | Custom HTTP request header; repeatable |
| `--httptrace`; `--streamdebug` | Trace HTTP traffic or stream operations |
| `--verbose`, `-v`; `-vv` | Show record headers; also dump extra fields and comments as hex |
| `--pretty` | Multiline record details |
| `--quiet`, `-q` | Suppress filename banners; does not hide normal listings |
| `--debug` | Raise exceptions with tracebacks |
| `--recurse`, `-r`; `--skiplinks`, `-L` | Recurse through input directories; skip input symlinks |

Byte offsets, sizes, and limits accept decimal or `0x` hexadecimal notation.
Use `--dumpraw` with `--analyze`: the default central-directory scan does not
visit the local headers whose member data is dumped.

## RAR metadata: rardump.py

Read RAR4/RAR5 headers, list names, sizes, timestamps, checksums, and solid groups,
and seek past file and service payloads. Header CRCs are verified; file checksums
are displayed without verifying contents. There is no extraction, payload
decompression, signature search, or automatic fetching of additional volumes.

```sh
python3 rardump.py archive.rar
python3 rardump.py --list https://example.org/archive.rar
python3 rardump.py -vv --dumpraw --limit 0x100 archive.rar
python3 rardump.py --offset 0x10000 selfextracting.exe
```

`--list` labels solid groups; `--pretty` shows detailed file information.
`-v`/`-vv` add header details; `--dumpraw` dumps header bytes only. `--offset`
specifies the physical signature position for prefixed/SFX archives. `--charset`
sets the fallback encoding for non-Unicode RAR4 names (default `cp1252`). RAR4
DOS timestamps have no timezone; RAR5 Unix/FILETIME timestamps are shown in UTC.

Encrypted file data can be listed when headers remain readable. Encrypted
headers are reported and rejected. Split flags describe only the supplied volume.
Service data, including comments and recovery information, is skipped and reported;
unknown extra records are reported explicitly.

Defaults are 4 MiB per header (`--max-header`), 64 MiB total metadata
(`--max-metadata`), and 1,000,000 records (`--max-items`). HTTP input requires byte
ranges and disables read-ahead. `--urlstream auto|urlstream|urlstream3` selects the
transport; `-H` adds headers; `--httptrace` and `--streamdebug` enable tracing.
Multiple inputs continue after per-file errors and return status 1 if any fail;
`--debug` stops with a traceback.

## 7z metadata: sevendump.py

Read 7z metadata without fetching or decoding main file-content streams. Default
output includes unpacked sizes, UTC modification times, CRCs, and solid-block IDs.
`--list` groups files by block; `--pretty` gives multiline file details. Header
CRCs are checked where available; file-content CRCs are displayed, not verified.

```sh
python3 sevendump.py archive.7z
python3 sevendump.py --list https://example.org/large.7z
python3 sevendump.py -vv --dumpraw --limit 0x1000 archive.7z
python3 sevendump.py --offset 0x1000 selfextracting.exe
python3 sevendump.py -r -L archives/
```

`-v` shows physical header/stream ranges and coder descriptions; `-vv` traces
fields and byte offsets. `--dumpraw` dumps metadata only, distinguishing decoded
metadata offsets from physical file offsets. `--list` and `--pretty` are mutually
exclusive. Recursive searches select `.7z` and `.7z.001` files; split volumes are
not assembled.

Encoded metadata supports single-stage Copy, LZMA1, LZMA2, BZip2, and Deflate.
Encrypted or multi-stage headers and external folder descriptions are unsupported.
Unknown bounded properties are skipped with warnings; unsupported structures fail
explicitly. These limits concern decoding metadata, not merely describing file
compression methods in readable headers.

Defaults are 64 MiB combined fetched/decoded metadata (`--max-metadata`), a 256 MiB
header dictionary cap (`--max-dictionary`), and 1,000,000 items per collection
(`--max-items`). HTTP requires byte ranges and disables read-ahead. Transport,
headers, and tracing use the same options as `rardump.py`. Per-file errors allow
subsequent inputs to continue and cause status 1; `--debug` raises immediately.

With no inputs, or an explicit `-`, stdin must be seekable. A regular-file redirect
such as `python3 sevendump.py < archive.7z` works. Pipes are rejected rather than
copied to a temporary file.

### Raw 7z headers: sevenzip_header.py

This local-file-only inspector prints the fields of the 32-byte signature header,
checks its CRC and the next-header CRC, then hex-dumps metadata. Encoded headers
are decoded when they contain one folder, one packed stream, and one Copy,
LZMA1, or LZMA2 coder. Available packed/decoded metadata CRCs are also checked.

```sh
python3 sevenzip_header.py archive.7z
python3 sevenzip_header.py selfextracting.exe --offset 0x1000 --max-header 0x4000000
```

`--max-header` defaults to 64 MiB and bounds packed metadata, decoded metadata,
and dictionary sizes. Encryption and more complex coder graphs are rejected.
Metadata records are not interpreted: all decoded bytes are shown. Decoded dump
offsets are relative to metadata; physical offsets are labelled separately.
File-content streams and unrelated regions are not decoded.

## HTTP inspection utilities

### webdump.py

Hex-dump remote byte ranges, or save the selected bytes with `-O`. No archive
format is assumed.

```sh
python3 webdump.py -o 0x1000 -l 0x100 https://example.org/large.bin
python3 webdump.py -o -256 -l 256 https://example.org/large.bin
python3 webdump.py -o 0x1000 -l 0x100 -O part.bin https://example.org/large.bin
```

`-e`/`--end` sets an exclusive end offset instead of a length. Negative offsets
and end positions count from EOF; a negative length sets the end relative to EOF.
`-1`, `-2`, `-4`, and `-8` select byte, little-endian 16-, 32-, or 64-bit display
items. `-w` sets items per line; `-s` sets the byte step between reads for sampling.
`-x` shows only hex; `-xx` only ASCII. Short final items are marked partial.
Multiple URLs are accepted; with `-O`, selected bytes are concatenated into one
output file. `--debug` enables HTTP transport logging.

### webls.py

Issue HEAD and `GET Range: bytes=0-0` for each URL, then show content type,
modification time, total size, and URL. Compare metadata from both responses,
including ETags and final URLs, and report inconsistencies or invalid ranges on
stderr. For HTTP 206, total size comes from `Content-Range`, rather than the
one-byte response length. Response bodies are not downloaded.

```sh
python3 webls.py https://example.org/archive.zip
python3 webls.py -v -H 'Authorization: Bearer TOKEN' https://example.org/archive.zip
python3 webls.py < urls.txt
```

URLs can be arguments, stdin lines when no URLs are given, or stdin lines inserted
with `-`. `-v` adds redirect chains and Content-Disposition filenames.
`--timeout` defaults to 30 seconds. Repeatable `-H`/`--header` applies to both
requests; Range is managed by the tool.

Processing continues across URLs. Request failures, HTTP errors, and metadata
inconsistencies cause status 1. A server merely ignoring Range is reported but
does not alone cause failure. Empty resources reported as HTTP 416 with
`Content-Range: bytes */0` are recognized.

### urlstream.py and urlstream3.py

Both expose `open(url, headers=..., trace=...)` and a read-only binary stream with
`read`, `seek`, `tell`, and context-manager support. Absolute, relative, and
EOF-relative seeks are supported. `urlstream.py` uses the standard library;
`urlstream3.py` adds optional `urllib3` connection pooling. Their docstrings
include usage examples.

By default, servers ignoring byte ranges are downloaded once into a temporary
file. `zipdump.py` and `webdump.py` use this fallback, so even a small requested
slice can require a full download. Callers can set `require_ranges=True` to
reject the fallback and `read_ahead=False` for exact bounded requests. The RAR
and 7z metadata inspectors set both options to avoid fetching payloads.

## Hostile ZIP fixtures: genbadzip.py

Run in a separate working directory:

```sh
python3 -m pip install crcmod
mkdir -p fixtures
(cd fixtures && python3 ../genbadzip.py)
```

It writes `escapedzip.zip` with all cases, plus `esc-0000.zip` through
`esc-0160.zip`, one case per file. Cases include symlinks, paths through symlinks,
dotted traversal paths, and oversized filename/directory components.

The original `Writer`, `FileEnt`, `DirEnt`, `EODEnt`, and `Zipfile` classes encode
each ZIP field explicitly. Generator callbacks are yielded and invoked
immediately; `oldmakezip()` remains as a regression reference.

## Automated tests

Run from the source directory:

```sh
python3 -m pip install '.[test]'
python3 -m unittest discover -s tests -t . -v
# Include the optional urllib3 transport:
python3 -m pip install '.[test,http]'
# Only HTTP/remote-archive tests:
python3 -m unittest tests.test_http -v
```

Tests use `unittest` and the generator's `crcmod` dependency. Fixtures live in
temporary directories; HTTP tests use a localhost server. Internet access and
firmware downloads are not needed. Optional `urllib3` tests are skipped when it
is unavailable.

Coverage includes all 161 hostile-path cases, symlink-parent escapes, long
components, dangling symlink collisions, the three original remote seek
sequences, servers with and without ranges, strict range mode, exact bounded
reads, signed descriptors, stored/Deflate data, ZipCrypto extraction, stdin,
long comments, nested listing, and path edits. A sparse ZIP64 fixture places its
central directory beyond 4 GiB with little physical storage; remote extraction
is checked to transfer less than 1 MiB. Fixtures are removed automatically.

A regression checks byte-for-byte identity with `oldmakezip()` output. The
standard library's `zipfile` is used only in tests as an independent producer and
reader, not to implement the ZIP tool or generator. The supplied suite covers
ZIP behavior and HTTP streams; it has no dedicated RAR/7z inspector tests.

## TODO

* Select a specific entry by index or physical offset, for difficult names.
* Rename `--pretty` to a more descriptive verbosity option.
* Extract each input archive into its own subdirectory.
* Provide a cleaner library interface for enumeration, lookup, and extraction.
* Add a filenames-only listing mode.

Path mapping, path containment checks, stdin input, and wildcard extraction
selection are implemented.

## History

This tool started out as a Perl script named `zipdbg` in 2003.

(c) 2016 Willem Hengeveld <itsme@xs4all.nl>
