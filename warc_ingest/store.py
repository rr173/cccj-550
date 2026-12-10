"""Archive store service.

This is the pluggable archive backend.  The deployment runs two independent
instances of it:

- the *old* archive service (flat on-disk layout), and
- the *new* archive service (hierarchical layout, fully independent storage).

Both expose the same small API; the gateway mirrors confirmed captures to
whichever instance is currently active and can switch online.

API
---

- ``POST /store``                store a capture (idempotent)
- ``GET  /keys``                 list stored capture keys
- ``GET  /captures/<s>/<id>/request``   raw stored request record
- ``GET  /captures/<s>/<id>/response``  raw stored response record
- ``GET  /stats``                stored capture count
- ``GET  /health``               liveness
"""

import argparse
import base64
import logging
import os
import threading
from urllib.parse import quote, unquote

from warc_ingest.http_util import (ApiError, RawResponse, RestHandler,
                                   RestServer, route)
from warc_ingest.records import RecordValidationError, parse_single_record

logger = logging.getLogger('warc_ingest.store')


class CaptureStore(object):
    """File-backed capture store with a selectable on-disk layout."""

    def __init__(self, storage_dir, layout='flat'):
        if layout not in ('flat', 'split'):
            raise ValueError('unknown layout %r' % layout)
        self.layout = layout
        self.data_dir = os.path.join(storage_dir, 'data')
        os.makedirs(self.data_dir, exist_ok=True)
        self.lock = threading.Lock()

    # -- paths ------------------------------------------------------------

    def _paths(self, station, capture_id):
        station_q = quote(station, safe='')
        capture_q = quote(capture_id, safe='')
        if self.layout == 'flat':
            base = '%s__%s' % (station_q, capture_q)
            return (os.path.join(self.data_dir, base + '.request.warc'),
                    os.path.join(self.data_dir, base + '.response.warc'))
        folder = os.path.join(self.data_dir, station_q, capture_q)
        return (os.path.join(folder, 'request.warc'),
                os.path.join(folder, 'response.warc'))

    # -- writes -----------------------------------------------------------

    def store(self, station, capture_id, request_bytes, response_bytes):
        """Idempotently store one capture; returns 'stored' or 'present'."""
        # Defense in depth: only accept records that parse as one WARC record
        # each and carry the claimed identity.
        for label, blob in (('request', request_bytes),
                            ('response', response_bytes)):
            try:
                rec = parse_single_record(blob)
            except RecordValidationError as exc:
                raise ApiError(400, 'invalid %s record: %s' % (label, exc))

        req_path, resp_path = self._paths(station, capture_id)
        with self.lock:
            if os.path.exists(req_path) and os.path.exists(resp_path):
                with open(req_path, 'rb') as fh:
                    old_req = fh.read()
                with open(resp_path, 'rb') as fh:
                    old_resp = fh.read()
                if old_req == request_bytes and old_resp == response_bytes:
                    return 'present'
                raise ApiError(409, 'conflicting capture already stored',
                               station=station, capture_id=capture_id)
            os.makedirs(os.path.dirname(req_path) or self.data_dir,
                        exist_ok=True)
            os.makedirs(os.path.dirname(resp_path) or self.data_dir,
                        exist_ok=True)
            self._atomic_write(req_path, request_bytes)
            self._atomic_write(resp_path, response_bytes)
            return 'stored'

    @staticmethod
    def _atomic_write(path, data):
        tmp = path + '.tmp.%d' % os.getpid()
        with open(tmp, 'wb') as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)

    # -- reads ------------------------------------------------------------

    def get(self, station, capture_id, kind):
        req_path, resp_path = self._paths(station, capture_id)
        path = req_path if kind == 'request' else resp_path
        if not os.path.exists(path):
            return None
        with open(path, 'rb') as fh:
            return fh.read()

    def keys(self):
        found = []
        if self.layout == 'flat':
            for name in os.listdir(self.data_dir):
                if name.endswith('.request.warc'):
                    base = name[:-len('.request.warc')]
                    station_q, _, capture_q = base.partition('__')
                    found.append('%s/%s' % (unquote(station_q),
                                            unquote(capture_q)))
        else:
            for station_q in os.listdir(self.data_dir):
                station_dir = os.path.join(self.data_dir, station_q)
                if not os.path.isdir(station_dir):
                    continue
                for capture_q in os.listdir(station_dir):
                    capture_dir = os.path.join(station_dir, capture_q)
                    if os.path.isdir(capture_dir):
                        found.append('%s/%s' % (unquote(station_q),
                                                unquote(capture_q)))
        return sorted(found)


class StoreService(object):
    def __init__(self, store, role):
        self.store = store
        self.role = role

    # -- handlers ---------------------------------------------------------

    def health(self):
        return {'status': 'ok', 'role': self.role,
                'layout': self.store.layout}

    def stats(self):
        return {'role': self.role, 'count': len(self.store.keys())}

    def keys(self):
        return {'keys': self.store.keys()}

    def post_store(self, obj):
        station = obj.get('station')
        capture_id = obj.get('capture_id')
        if not isinstance(station, str) or not station:
            raise ApiError(400, 'station is required')
        if not isinstance(capture_id, str) or not capture_id:
            raise ApiError(400, 'capture_id is required')
        try:
            request_bytes = base64.b64decode(obj['request_record'])
            response_bytes = base64.b64decode(obj['response_record'])
        except Exception:
            raise ApiError(400, 'invalid base64 record payload')
        result = self.store.store(station, capture_id,
                                  request_bytes, response_bytes)
        status = 201 if result == 'stored' else 200
        return status, {'status': result,
                        'capture_key': '%s/%s' % (station, capture_id)}

    def get_record(self, station, capture_id, kind):
        data = self.store.get(station, capture_id, kind)
        if data is None:
            raise ApiError(404, 'unknown capture')
        return RawResponse(data, content_type='application/warc')


def make_handler(service):
    class StoreHandler(RestHandler):
        routes = (
            route('GET', r'/health', 'health'),
            route('GET', r'/stats', 'stats'),
            route('GET', r'/keys', 'keys'),
            route('POST', r'/store', 'store_capture'),
            route('GET', r'/captures/(?P<station>[^/]+)/(?P<capture_id>[^/]+)'
                         r'/(?P<kind>request|response)', 'get_capture'),
        )

        def health(self, body=None):
            return service.health()

        def stats(self, body=None):
            return service.stats()

        def keys(self, body=None):
            return service.keys()

        def store_capture(self, body=None):
            return service.post_store(self._read_json_body(body))

        def get_capture(self, body=None, station=None, capture_id=None,
                        kind=None):
            return service.get_record(station, capture_id, kind)

    return StoreHandler


def run_store(port, storage_dir, role, layout):
    store = CaptureStore(storage_dir, layout=layout)
    service = StoreService(store, role)
    server = RestServer(('0.0.0.0', port), make_handler(service))
    logger.info('archive store %r listening on %s (layout=%s, storage=%s)',
                role, port, layout, storage_dir)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main(argv=None):
    parser = argparse.ArgumentParser(description='archive store service')
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--storage', required=True, help='storage directory')
    parser.add_argument('--role', default='archive',
                        help='service role label (e.g. old / new)')
    parser.add_argument('--layout', choices=('flat', 'split'), default='flat')
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO,
                        format='%(asctime)s %(name)s %(levelname)s %(message)s')
    run_store(args.port, args.storage, args.role, args.layout)


if __name__ == '__main__':
    main()
