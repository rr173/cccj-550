"""Small shared HTTP plumbing for the ingest services (stdlib only)."""

import json
import logging
import re
import traceback
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

logger = logging.getLogger('warc_ingest.http')


class ApiError(Exception):
    """An HTTP error response carrying a JSON body."""

    def __init__(self, status, message, **extra):
        super(ApiError, self).__init__(message)
        self.status = status
        self.payload = {'error': message}
        self.payload.update(extra)


class RawResponse(object):
    """A non-JSON HTTP response."""

    def __init__(self, data, content_type='application/octet-stream',
                 status=200, headers=None):
        self.data = data
        self.content_type = content_type
        self.status = status
        self.headers = headers or {}


class RestServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class RestHandler(BaseHTTPRequestHandler):
    """Base handler dispatching (method, path) to ``handle_<name>`` methods.

    Routes are declared on the subclass as ``routes = [(method, regex,
    handler_name), ...]`` where regex named groups become keyword arguments.
    Handlers return a dict/list (JSON 200), a ``(status, obj)`` tuple, or a
    :class:`RawResponse`.
    """

    protocol_version = 'HTTP/1.1'
    server_version = 'WarcIngest/1.0'
    routes = ()

    def log_message(self, fmt, *args):  # noqa: A003 - stdlib signature
        logger.debug('%s - %s', self.address_string(), fmt % args)

    # -- plumbing ---------------------------------------------------------

    def _handle(self):
        try:
            body = self._read_request_body()
            path = urlsplit(self.path).path
            for method, regex, handler_name in self.routes:
                if method != self.command:
                    continue
                match = regex.fullmatch(path)
                if match:
                    params = {key: unquote(value) for key, value
                              in match.groupdict().items()}
                    result = getattr(self, handler_name)(body=body, **params)
                    return self._respond(result)
            raise ApiError(404, 'not found')
        except ApiError as err:
            self._send_json(err.status, err.payload)
        except Exception:  # pragma: no cover - defensive
            logger.error('unhandled error:\n%s', traceback.format_exc())
            try:
                self._send_json(500, {'error': 'internal server error'})
            except Exception:
                pass

    do_GET = _handle
    do_POST = _handle

    def _read_request_body(self):
        if self.command not in ('POST', 'PUT'):
            return None
        length = self.headers.get('Content-Length')
        if length is None:
            raise ApiError(411, 'Content-Length required')
        try:
            length = int(length)
        except ValueError:
            raise ApiError(400, 'invalid Content-Length')
        if length > 256 * 1024 * 1024:
            raise ApiError(413, 'request too large')
        return self.rfile.read(length)

    def _read_json_body(self, body):
        if not body:
            raise ApiError(400, 'missing JSON body')
        try:
            obj = json.loads(body.decode('utf-8'))
        except (ValueError, UnicodeDecodeError):
            raise ApiError(400, 'invalid JSON body')
        return obj

    def _respond(self, result):
        if isinstance(result, RawResponse):
            return self._send_bytes(result.status, result.data,
                                    result.content_type, result.headers)
        if isinstance(result, tuple):
            status, obj = result
            return self._send_json(status, obj)
        return self._send_json(200, result)

    def _send_json(self, status, obj):
        data = json.dumps(obj, sort_keys=True).encode('utf-8')
        self._send_bytes(status, data, 'application/json', {})

    def _send_bytes(self, status, data, content_type, headers):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(data)


def route(method, pattern, handler_name):
    return (method, re.compile(pattern), handler_name)


# ---------------------------------------------------------------------------
# Minimal stdlib HTTP client helpers (services talk to each other and the
# capture clients talk to the gateway through these).
# ---------------------------------------------------------------------------

class HttpClientError(Exception):
    pass


def _open(req, timeout):
    try:
        return urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError as err:
        return err
    except (urllib.error.URLError, OSError) as err:
        raise HttpClientError(str(err))


def call_json(method, url, payload=None, timeout=10):
    """Call a JSON endpoint; returns (status, parsed_body)."""
    data = None
    headers = {'Accept': 'application/json'}
    if payload is not None:
        data = json.dumps(payload).encode('utf-8')
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    with _open(req, timeout) as resp:
        raw = resp.read()
    try:
        return resp.status, json.loads(raw.decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        raise HttpClientError('invalid JSON response from %s' % url)


def call_raw(method, url, timeout=10):
    """Call an endpoint returning raw bytes; returns (status, bytes)."""
    req = urllib.request.Request(url, method=method)
    with _open(req, timeout) as resp:
        return resp.status, resp.read()
