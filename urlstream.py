"""
urlstream wraps a web resource in a stream-like object supporting read, seek,
tell, and 'with'. Use urlstream.open as a read-only replacement for file.open.

Usage:

    import os
    import urlstream

    with urlstream.open("http://example.com/largezip.zip") as fh:
        fh.seek(-22, os.SEEK_END)
        data = fh.read(22)
        print(data)

Custom request headers:

    with urlstream.open(url, headers={"X-Example": "value"}) as fh:
        data = fh.read(100)

Only reading is supported: mode may be None, 'r', or 'rb'. read() reads through
EOF; seek uses os.SEEK_SET, os.SEEK_CUR, or os.SEEK_END and returns an absolute
position. Reads and seeks after closing raise ValueError.

By default, servers that ignore byte ranges are downloaded once into a temporary
file. Pass require_ranges=True to refuse that fallback. Pass read_ahead=False
for exact bounded requests rather than buffered reads. trace=True logs requests.

(C) 2016 Willem Hengeveld <itsme@xs4all.nl>
"""
import base64
import errno
import http.client
import io
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

debuglog = False
g_nretries = 3


def normalize_url(url, headers=None):
    """Quote a raw path without double-quoting existing percent escapes."""
    headers = dict(headers or {})
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ('http', 'https') or not parts.netloc:
        raise ValueError('expected an http:// or https:// URL')
    if parts.username is not None:
        password = parts.password or ''
        credentials = '%s:%s' % (urllib.parse.unquote(parts.username),
                                  urllib.parse.unquote(password))
        authorization = 'Basic ' + base64.b64encode(credentials.encode('utf-8')).decode('ascii')
        if not any(k.lower() == 'authorization' for k in headers):
            headers['Authorization'] = authorization
    if not any(k.lower() == 'accept-encoding' for k in headers):
        headers['Accept-Encoding'] = 'identity'
    netloc = parts.netloc.rsplit('@', 1)[-1]
    path = urllib.parse.quote(parts.path, safe="/%:@!$&'()*+,;=-._~")
    return urllib.parse.urlunsplit((parts.scheme, netloc, path, parts.query, parts.fragment)), headers


class RangeNotSupportedError(OSError):
    """A strict-range caller must not fall back to a full download."""


class RangeStream(io.IOBase):
    """Common HTTP range, EOF, buffering, and full-response fallback logic."""

    def __init__(self, *, require_ranges=False, read_ahead=True):
        self.require_ranges = require_ranges
        self.read_ahead = read_ahead
        self.absolutepos = 0
        self.buffer = b''
        self.bufferstart = 0
        self.contentLength = None
        self._whole = None
        self._closed = False

    def _request(self, range_header):
        """Return an open response with .status, .headers, .read, and .close."""
        raise NotImplementedError

    @staticmethod
    def _close_response(response):
        response.close()
        if hasattr(response, 'release_conn'):
            response.release_conn()

    def _fetch(self, start, size):
        """Fetch a bounded range or cache a full response if ranges are ignored."""
        request_range = 'bytes=%d-%d' % (start, start + size - 1)
        last_error = None
        for _ in range(g_nretries):
            response = None
            try:
                response = self._request(request_range)
                status = getattr(response, 'status', getattr(response, 'code', None))
                if debuglog:
                    print('%s -> %s %s' % (request_range, status, response.headers), file=sys.stderr)
                if status == 416:
                    match = re.fullmatch(r'bytes\s+\*/(\d+)', response.headers.get('Content-Range', ''))
                    if match:
                        self.contentLength = int(match.group(1))
                    return b''
                if status == 200:
                    if self.require_ranges:
                        raise RangeNotSupportedError(
                            'server ignored byte range; full download refused'
                        )
                    whole = tempfile.TemporaryFile()
                    try:
                        while True:
                            chunk = response.read(0x100000)
                            if not chunk:
                                break
                            whole.write(chunk)
                        self.contentLength = whole.tell()
                        self.buffer = b''
                        self._whole = whole
                        whole.seek(start)
                        return whole.read(size)
                    except Exception:
                        whole.close()
                        raise
                if status != 206:
                    raise OSError('HTTP status %s' % status)
                encoding = response.headers.get('Content-Encoding', 'identity')
                if encoding.lower() != 'identity':
                    raise OSError('unexpected Content-Encoding: %s' % encoding)
                match = re.fullmatch(r'bytes\s+(\d+)-(\d+)/(\d+|\*)',
                                     response.headers.get('Content-Range', ''))
                if not match or int(match.group(1)) != start:
                    raise OSError('invalid Content-Range for %s' % request_range)
                end = int(match.group(2))
                if end < start or end >= start + size:
                    raise OSError('invalid Content-Range end for %s' % request_range)
                if match.group(3) != '*':
                    length = int(match.group(3))
                    if self.contentLength is not None and length != self.contentLength:
                        raise OSError('remote file changed size during reading')
                    self.contentLength = length
                wanted = end - start + 1
                chunks = []
                while wanted:
                    chunk = response.read(wanted)
                    if not chunk:
                        raise http.client.IncompleteRead(b''.join(chunks), end - start + 1)
                    chunks.append(chunk)
                    wanted -= len(chunk)
                return b''.join(chunks)
            except RangeNotSupportedError:
                raise
            except (http.client.IncompleteRead, ConnectionError, TimeoutError,
                    urllib.error.URLError, OSError) as exc:
                last_error = exc
                if debuglog:
                    print('retrying: %s' % exc, file=sys.stderr)
            finally:
                if response is not None:
                    self._close_response(response)
        raise last_error

    def _size(self):
        if self.contentLength is None:
            self._fetch(0, 1)
        if self.contentLength is None:
            raise OSError('server did not provide the resource size')
        return self.contentLength

    def read(self, size=-1):
        if self._closed:
            raise ValueError('I/O operation on closed stream')
        if size is None:
            size = -1
        if size == 0:
            return b''
        if size < -1:
            raise ValueError('negative read length')
        if self._whole is not None:
            self._whole.seek(self.absolutepos)
            data = self._whole.read(size)
            self.absolutepos += len(data)
            return data
        blocks = []
        remaining = size
        while remaining != 0:
            if self.contentLength is not None and self.absolutepos >= self.contentLength:
                break
            index = self.absolutepos - self.bufferstart
            if index < 0 or index >= len(self.buffer):
                want = self._read_size(remaining)
                if self.contentLength is not None:
                    want = min(want, self.contentLength - self.absolutepos)
                self.bufferstart = self.absolutepos
                self.buffer = self._fetch(self.absolutepos, want)
                if self._whole is not None:
                    self._whole.seek(self.absolutepos)
                    data = self._whole.read(remaining)
                    self.absolutepos += len(data)
                    blocks.append(data)
                    break
                if not self.buffer:
                    break
                index = 0
            count = len(self.buffer) - index
            if remaining > 0:
                count = min(count, remaining)
            blocks.append(self.buffer[index:index + count])
            self.absolutepos += count
            if remaining > 0:
                remaining -= count
        return b''.join(blocks)

    def _read_size(self, remaining):
        if remaining <= 0:
            return 0x100000
        minimum = 0x10000 if self.read_ahead else 0
        return min(max(remaining, minimum), 0x100000)

    def seek(self, offset, whence=os.SEEK_SET):
        if self._closed:
            raise ValueError('I/O operation on closed stream')
        if whence == os.SEEK_SET:
            newpos = offset
        elif whence == os.SEEK_CUR:
            newpos = self.absolutepos + offset
        elif whence == os.SEEK_END:
            newpos = self._size() + offset
        else:
            raise OSError(errno.EINVAL, 'invalid whence')
        if newpos < 0:
            raise OSError(errno.EINVAL, 'negative seek position')
        self.absolutepos = newpos
        return newpos

    def tell(self):
        return self.absolutepos

    def readable(self):
        return True

    def seekable(self):
        return True

    def close(self):
        if not self._closed:
            if self._whole is not None:
                self._whole.close()
            self._closed = True
        super().close()


class urlstream(RangeStream):
    """urllib.request transport; accepts an existing urllib Request."""

    def __init__(self, req, trace=False, *, require_ranges=False,
                 read_ahead=True):
        super().__init__(require_ranges=require_ranges, read_ahead=read_ahead)
        self.req = req
        handlers = [urllib.request.HTTPHandler(debuglevel=int(trace)),
                    urllib.request.HTTPSHandler(debuglevel=int(trace))]
        self.opener = urllib.request.build_opener(*handlers)

    def _request(self, range_header):
        headers = dict(self.req.header_items())
        headers['Range'] = range_header
        req = urllib.request.Request(self.req.full_url, headers=headers)
        try:
            return self.opener.open(req, timeout=30)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                exc.close()
                raise FileNotFoundError(errno.ENOENT, 'not found', req.full_url)
            if exc.code == 416:
                return exc
            raise


def open(url, mode=None, trace=False, headers=None, *, require_ranges=False,
         read_ahead=True):
    """Open a URL with optional custom headers and request tracing.

    mode is accepted for file.open-style calls: None, 'r', and 'rb' only.
    require_ranges refuses full-download fallback; read_ahead controls buffering.
    """
    if mode not in (None, 'r', 'rb'):
        raise ValueError('urlstream is read-only')
    url, headers = normalize_url(url, headers)
    return urlstream(
        urllib.request.Request(url, headers=headers), trace=trace,
        require_ranges=require_ranges, read_ahead=read_ahead,
    )
