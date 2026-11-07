#!/usr/bin/env python3
# written by chatgpt GPT-5
"""List HTTP resource metadata and compare HEAD with GET Range: bytes=0-0.

Each URL produces one main line on stdout. -v adds redirect lines and a
Content-Disposition filename column. Differences and request problems go to
stderr. The GET response body is never read, including when Range is ignored.
"""

import argparse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.message import Message
from email.utils import collapse_rfc2231_value, parsedate_to_datetime
import re
import sys
import urllib.error
import urllib.request


class PreserveHeadRedirect(urllib.request.HTTPRedirectHandler):
    """urllib.request normally changes a redirected HEAD into a GET."""

    def redirect_request(self, request, fp, code, message, headers, newurl):
        redirects = getattr(request, 'redirects', None)
        if redirects is not None:
            redirects.append((request.get_method(), code, request.full_url, newurl))
        redirected = super().redirect_request(request, fp, code, message,
                                               headers, newurl)
        if redirected is not None and request.get_method() == 'HEAD':
            redirected.method = 'HEAD'
        if redirected is not None and redirects is not None:
            redirected.redirects = redirects
        return redirected


OPENER = urllib.request.build_opener(PreserveHeadRedirect())


@dataclass
class Probe:
    status: int | None = None
    content_type: str | None = None
    size: int | None = None
    modified: datetime | None = None
    etag: str | None = None
    disposition: str | None = None
    final_url: str | None = None
    problem: str | None = None
    redirects: list[tuple[str, int, str, str]] = field(default_factory=list)


def parse_date(value):
    if not value:
        return None
    try:
        date = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        # HTTP dates normally have second precision; accept fractional seconds
        # when a server supplies them anyway.
        try:
            date = datetime.strptime(value, '%a, %d %b %Y %H:%M:%S.%f GMT')
        except ValueError:
            return None
    if date.tzinfo is None:
        date = date.replace(tzinfo=timezone.utc)
    return date.astimezone(timezone.utc)


def parse_size(value):
    if value is None:
        return None
    value = value.strip()
    return int(value) if value.isdecimal() else None


def disposition_filename(value):
    if not value:
        return None
    message = Message()
    message['Content-Disposition'] = value
    params = message.get_params(header='content-disposition') or []
    # RFC 5987 filename* takes precedence over filename when both are present.
    extended = [item for key, item in params
                if key.lower() == 'filename' and isinstance(item, tuple)]
    filename = (collapse_rfc2231_value(extended[-1], errors='replace')
                if extended else message.get_filename())
    if filename is None:
        return None
    return ''.join(char if char.isprintable() else '?' for char in filename)


def probe(url, method, headers, timeout):
    request_headers = dict(headers)
    if method == 'GET':
        request_headers['Range'] = 'bytes=0-0'
    redirects = []
    try:
        request = urllib.request.Request(url, headers=request_headers, method=method)
        request.redirects = redirects
        response = OPENER.open(request, timeout=timeout)
    except urllib.error.HTTPError as error:
        response = error  # Preserve status and headers, including a 416.
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
        return Probe(problem='%s request failed: %s' % (method, error),
                     redirects=redirects)

    with response:
        status = response.getcode()
        fields = response.headers
        result = Probe(status=status, final_url=response.geturl(), redirects=redirects)
        if not (200 <= status < 300) and not (method == 'GET' and status == 416):
            result.problem = '%s returned HTTP %d' % (method, status)
            return result

        if method == 'GET' and status == 416:
            # These headers describe the error response, not the resource.
            match = re.fullmatch(r'bytes\s+\*/(\d+)',
                                 fields.get('Content-Range', ''), re.IGNORECASE)
            if match and int(match.group(1)) == 0:
                result.size = 0
            else:
                result.problem = 'GET 416 without Content-Range: bytes */0'
            return result

        result.content_type = fields.get('Content-Type')
        result.disposition = disposition_filename(fields.get('Content-Disposition'))
        result.modified = parse_date(fields.get('Last-Modified'))
        result.etag = fields.get('ETag')
        if fields.get('Last-Modified') and result.modified is None:
            result.problem = '%s has an invalid Last-Modified: %r' % (
                method, fields.get('Last-Modified'))

        if method == 'HEAD':
            result.size = parse_size(fields.get('Content-Length'))
            if fields.get('Content-Length') and result.size is None:
                result.problem = 'HEAD has an invalid Content-Length'
        elif status == 206:
            content_range = fields.get('Content-Range', '')
            match = re.fullmatch(r'bytes\s+(\d+)-(\d+)/(\d+|\*)',
                                 content_range, re.IGNORECASE)
            if not match or (match.group(1), match.group(2)) != ('0', '0'):
                result.problem = 'GET 206 has an invalid Content-Range: %r' % content_range
            elif match.group(3) != '*':
                result.size = int(match.group(3))
                if result.size < 1:
                    result.problem = 'GET 206 has an impossible Content-Range total'
                    result.size = None
            # Content-Length on 206 is the length of the returned range, not
            # the size of the complete resource.
            range_length = parse_size(fields.get('Content-Length'))
            if range_length is not None and range_length != 1:
                result.problem = 'GET 206 reports Content-Length %d for bytes=0-0' % range_length
        elif status == 200:
            result.size = parse_size(fields.get('Content-Length'))
            result.problem = 'GET ignored Range: bytes=0-0 (HTTP 200)'
        else:
            result.problem = 'GET returned unexpected HTTP %d' % status
        return result


def format_date(date):
    if date is None:
        return '-'
    value = date.strftime('%Y-%m-%d %H:%M:%S')
    if date.microsecond:
        value += '.%06d' % date.microsecond
    return value


def compare(head, ranged):
    differences = []
    for label, key, show in (
        ('type', 'content_type', str),
        ('size', 'size', str),
        ('modified', 'modified', format_date),
        ('disposition', 'disposition', str),
        ('ETag', 'etag', str),
        ('final URL', 'final_url', str),
    ):
        left, right = getattr(head, key), getattr(ranged, key)
        if (left is None) != (right is None):
            if (label in ('type', 'size', 'modified', 'disposition') and
                    head.status is not None and head.status < 400 and
                    ranged.status in (200, 206)):
                differences.append('%s: HEAD=%s; GET=%s' % (
                    label, show(left) if left is not None else '-',
                    show(right) if right is not None else '-'))
            continue
        if left is not None and right is not None:
            if label == 'type':
                equal = left.strip().casefold() == right.strip().casefold()
            else:
                equal = left == right
            if not equal:
                differences.append('%s: HEAD=%s; GET=%s' % (label, show(left), show(right)))
    return differences


def urls_from_arguments(arguments):
    if not arguments:
        yield from (line.strip() for line in sys.stdin if line.strip())
        return
    for argument in arguments:
        if argument == '-':
            yield from (line.strip() for line in sys.stdin if line.strip())
        else:
            yield argument


def main():
    parser = argparse.ArgumentParser(description='List and compare HTTP HEAD and byte-range metadata')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='show redirects and Content-Disposition filename')
    parser.add_argument('-H', '--header', action='append', default=[], metavar='NAME: VALUE',
                        help='send an additional header with both requests')
    parser.add_argument('--timeout', type=float, default=30, help='request timeout in seconds')
    parser.add_argument('urls', nargs='*', metavar='URL', help='URLs, or - for lines from stdin')
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error('--timeout must be positive')
    headers = {'Accept-Encoding': 'identity'}
    for entry in args.header:
        if ':' not in entry:
            parser.error('expected -H NAME: VALUE')
        key, value = entry.split(':', 1)
        if not key.strip() or key.strip().lower() == 'range':
            parser.error('Range is set by webls; use another header name')
        headers[key.strip()] = value.strip()

    failed = False
    for url in urls_from_arguments(args.urls):
        head = probe(url, 'HEAD', headers, args.timeout)
        ranged = probe(url, 'GET', headers, args.timeout)
        preferred = ranged if ranged.status in (200, 206, 416) else head
        if ranged.status is not None and ranged.status >= 400 and not (ranged.status == 416 and ranged.size == 0):
            print(f'HTTP {ranged.status} {url}')
        elif ranged.status is not None and not (200 <= ranged.status < 300) and ranged.status != 416:
            print(f'HTTP {ranged.status} {url}')
        elif ranged.status is None:
            print(f'ERROR {ranged.problem} {url}')
        else:
            content_type = preferred.content_type or head.content_type or ranged.content_type or '-'
            date = preferred.modified or head.modified or ranged.modified
            size = preferred.size if preferred.size is not None else head.size
            disp = preferred.disposition or head.disposition or ranged.disposition or '-'
            line = f'{content_type:<40} {format_date(date):<26} {str(size) if size is not None else "-":>12}'
            if args.verbose:
                line += f' {disp:<40}'
            print(f'{line} {url}')
        if args.verbose:
            for method, code, source, target in head.redirects + ranged.redirects:
                print(f'  {method} {code} {source} -> {target}')

        issues = [value for value in (head.problem, ranged.problem) if value]
        issues.extend(compare(head, ranged))
        for issue in issues:
            print('%s: %s' % (url, issue), file=sys.stderr)
        if head.status is None or ranged.status is None or head.status >= 400:
            failed = True
        if ranged.status is not None and ranged.status >= 400 and not (ranged.status == 416 and ranged.size == 0):
            failed = True
        if any(issue != 'GET ignored Range: bytes=0-0 (HTTP 200)' for issue in issues):
            failed = True
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
