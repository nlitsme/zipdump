# written by chatgpt GPT-6
"""urllib3 transport for the seekable HTTP stream in urlstream.py."""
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
    """Open an HTTP URL as a seekable binary stream."""
    if mode not in (None, 'r', 'rb'):
        raise ValueError('urlstream3 is read-only')
    url, headers = normalize_url(url, headers)
    return urlstream(url, headers=headers, trace=trace,
                     require_ranges=require_ranges, read_ahead=read_ahead)
