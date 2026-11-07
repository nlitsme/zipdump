# zipdump
Analyze zipfile, either local, or from url

`zipdump` can either do a full zip analysis, finding all PK-like headers, or (default) it can do a quick scan ( like the usual `zip -v` type output ).

`zipdump -q`  works equally quick on web based resources as on local files.
This makes it quite easy to quickly investigate a large number of large .zip files without actually needing to download them.

I wrote this tool because i wanted to look at the contents of lots of apple ios firmware files without downloading 100s of GB of data.

For instance:

    python3 zipdump.py -q http://appldnld.apple.com/ios10.0/031-64655-20160705-A371AD14-3E3F-11E6-A58B-C84C60941A1E/com_apple_MobileAsset_SoftwareUpdate/d75e3af423ae0308a8b9e0847292375ba02e3b11.zip
  
`zipdump` needs Python 3.7 or later.


Or you could extract a specific file from lots of zips using:

    cat urllist | xargs zipdump -q --cat somefile.txt

EXTRACTION PATH EDITING
=======================

`--map-path FROM=TO` (`-m FROM=TO`) rewrites a source path prefix to a destination prefix.
It applies to `--extract` and `--save`. The direction is **archive path → disk path**.

| Operation | Command | Result |
| --- | --- | --- |
| Extract and rename a tree | `zipdump archive.zip --extract -d out --map-path abc=xyz` | `abc/f` → `out/xyz/f` |
| Extract only a selected tree | `zipdump archive.zip --save 'abc/*' -d out --map-path abc=xyz` | Only matching archive entries are selected |
| Extract and remove a named base | `zipdump archive.zip --extract -d out --map-path base=.` | `base/abc/f` → `out/abc/f` |
| Extract and remove one component | `zipdump archive.zip --extract -d out --strip 1` | `base/abc/f` → `out/abc/f` |
| Rename one extracted file | `zipdump archive.zip --save abc/f --map-path abc/f=xyz/g` | `abc/f` → `xyz/g` |

Rules match whole components at the start: `abc=xyz` matches `abc` and `abc/f`,
but does not match `abcd/f` or `other/abc/f`. Unmatched names stay unchanged.
Rules are repeatable; **the first match wins**, with no cascading. Put specific
rules before broader rules. `.` means an empty prefix. The first `=` separates
FROM and TO; quote the entire expression if it contains spaces.

Selections such as `--save 'abc/*'` use the original archive name. Then redundant
separators and `.` components are normalized, a mapping is applied, and finally
`--strip N` (`-pN`, like `patch -pN`) removes N leading components.
Both slash styles are recognized. `--raw` has no short alias; `-p` is reserved
for stripping, and the previous `-j` alias is removed.
The extraction destination is relative to `--outputdir` (default `.`).
A file whose entire name is removed by stripping is skipped during extraction.

Extraction continues to enforce the output-directory boundary, including
symlink parents, unless `--allowdotdot` is explicitly used. Existing output
names get numeric suffixes (`f-1.txt`, etc.); dangling symlinks count as existing
names. Path editing does not rewrite symlink target contents. Extraction retains
the existing behavior of skipping explicit directory records (empty directories
are therefore not recreated).

AUTOMATED TESTS
===============

Run from this directory:

```sh
./tests.sh
# Equivalent:
python3 -m unittest discover -s tests -t . -v
# Only the former getpart.py / remote-archive cases:
python3 getpart.py
```

Tests use the standard library's `unittest` and the original `genbadzip.py`
`crcmod` dependency. They create their own archives in temporary directories. HTTP tests run a localhost server; no internet access or
Apple firmware downloads are needed. If `urllib3` is installed, both HTTP
transports are exercised; otherwise that optional transport is reported skipped.
Install test dependencies with `python3 -m pip install '.[test]'`; use
`'.[test,http]'` to include tests of the optional HTTP transport.

Coverage includes all 161 hostile-path cases derived from `genbadzip.py`,
symlink-parent escapes, long components, dangling symlink collisions, all three
original `getpart.py` seek sequences, servers with and without byte ranges,
remote signed data descriptors, stored/deflated data, ZipCrypto extraction,
stdin input, long ZIP comments, nested listing, and extraction path edits.
A sparse ZIP64 fixture places its central directory beyond 4 GiB while using
very little physical storage; tests assert that remote extraction transfers
less than 1 MiB. Fixtures are removed automatically.

`genbadzip.py` retains the original `Writer`, `FileEnt`, `DirEnt`, `EODEnt`, and
`Zipfile` implementations, encoding every ZIP field explicitly. The original
lambda callbacks are retained and invoked immediately by the generating loops
and tests. Its original `crcmod` dependency is retained. A regression checks
that the combined hostile archive is byte for
byte identical to the original `oldmakezip()` output.

The hostile-path tests exercise the original generator. The standard library's
`zipfile` appears only in tests, as an independent producer/reader to check
interoperability; it is not used to implement the generator or the tool.
`urlstream.py` and `urlstream3.py` retain usage examples in their module docstrings.

COMMANDLINE OPTIONS
===================

 * `--cat` FILENAME    will decrypt, decompress the specified filename to stdout
 * `--raw` FILENAME    will decrypt, but not decompress the specified filename to stdout
 * `--save` FILENAME   will save the decrypted, decompressed file to the output directory
 * `--outputdir` DIR   specify where to save extracted files.
 * `--analyze`         Detailed .zip analysis, finds all PKnnn chunks.
 * `--offset OFS --length SIZE`   specify a chunk of a file to investigate
    you can used this to list zip contents from a zip file embeded in another binary file.
 * `--dumpraw`         hexdump the entire zip file contents, optionally limiting the amount of data printed.
   * `--limit LIMIT`     limit raw dump output
 * `--keys  0x1,0x2,0x3`  specify the internal encryption key for decrypting encrypted files.
 * `--password  PASSWD `  specify the password for decrypting encrypted files.
 * `--hexpassword  HEXPASSWD `  specify the password for decrypting encrypted files.
    useful when the password is not an ascii string.

 * `-H` "HDR: value"   add custom http headers to the http request.
 * `--httptrace`       print out all http traffic.

 * `--extract`         Extract all files to the `outputdir`, optionally stripping leading parts of the filename
   * `--strip N`, `-pN`  strip N leading components after path mapping
   * `--map-path FROM=TO`, `-m FROM=TO`  rewrite a source path prefix
   * `--preserve`        preserve permissions and timestamps
   * `--allowdotdot`     allow paths to walk outside of the output directory.

When searching for .zip files, you can recurse and skip links using these options:
 * `--recurse`         recurse into directories
 * `--skiplinks`       skip symbolic links

The zip file is read in `chunksize` chunks, default 1M, you can alter this using the `--chunksize` option.

Then there are several options controlling how much output is generated:
 * `--pretty`          very verbose output
 * `--verbose`
 * `--quiet`
 * `--debug`




TODO
====

 * add option to save a specific entry by index, or offset into the file.
     * this would be useful when an archive contains an entry with a difficult to type name.
 * DONE rename entries with `--map-path FROM=TO`.
 * DONE by default sanitize filenames before use, with option to disable sanitation.
 * DONE currently XTRA is printed only when specifying --dumpraw, i would like to see this
   parsed and printed with --verbose.
 * rename pretty to 'very verbose'
 * add option to save each file to a zipfile specific subdirectory. So you can extract
   multiple files in one command.
 * support stdin
 * as library: add better interface, which allows enumeration of contents, lookup of files, extraction of files.
 * add option to print only the filenames
 * add option to filter what to extract.


HISTORY
=======

This tool started out as a perl script named zipdbg in 2003.


(c) 2016 Willem Hengeveld <itsme@xs4all.nl>
