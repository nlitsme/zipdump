"""
urlstream3 wraps a web resource in a stream-like object supporting read, seek,
tell, and 'with'. Use urlstream3.open as a read-only replacement for file.open.

Usage:

    import os
    import urlstream3

    with urlstream3.open("http://example.com/largezip.zip") as fh:
        fh.seek(-22, os.SEEK_END)
        data = fh.read(22)
        print(data)

Custom request headers:

    with urlstream3.open(url, headers={"X-Example": "value"}) as fh:
        data = fh.read(100)

Only reading is supported: mode may be None, 'r', or 'rb'. read() reads through
EOF; seek uses os.SEEK_SET, os.SEEK_CUR, or os.SEEK_END and returns an absolute
position. Reads and seeks after closing raise ValueError.

By default, servers that ignore byte ranges are downloaded once into a temporary
file. Pass require_ranges=True to refuse that fallback. Pass read_ahead=False
for exact bounded requests rather than buffered reads. trace=True logs requests.

(C) 2024 Willem Hengeveld <itsme@xs4all.nl>
"""
import errno
import urllib3

from urlstream import RangeStream, normalize_url

debuglog = False
g_pool = urllib3.PoolManager()


class urlstream(RangeStream):
    def __init__(self, url, auth=None, headers=None, trace=False, *,
                 require_ranges=False, read_ahead=True):
        super().__init__(require_ranges=require_ranges, read_ahead=read_ahead)
        self.url = url
        self.headers = dict(headers or {})
        self.trace = trace
        if auth:
            self.headers['Authorization'] = urllib3.make_headers(basic_auth=auth)['authorization']

    def _request(self, range_header):
        headers = dict(self.headers)
        headers['Range'] = range_header
        response = g_pool.request('GET', self.url, headers=headers,
                                  preload_content=False, retries=3,
                                  timeout=urllib3.Timeout(connect=15, read=30))
        if self.trace or debuglog:
            import sys
            print('GET %s %s -> %d' % (self.url, range_header, response.status),
                  file=sys.stderr)
        if response.status == 404:
            self._close_response(response)
            raise FileNotFoundError(errno.ENOENT, 'not found', self.url)
        return response


def open(url, mode=None, trace=False, headers=None, *, require_ranges=False,
         read_ahead=True):
    """Open a URL with optional custom headers and request tracing.

    mode is accepted for file.open-style calls: None, 'r', and 'rb' only.
    require_ranges refuses full-download fallback; read_ahead controls buffering.
    """
    if mode not in (None, 'r', 'rb'):
        raise ValueError('urlstream3 is read-only')
    url, headers = normalize_url(url, headers)
    return urlstream(url, headers=headers, trace=trace,
                     require_ranges=require_ranges, read_ahead=read_ahead)
