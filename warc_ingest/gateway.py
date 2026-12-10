"""Ingest gateway -- the stable entry point ("原入口") for archive receipt.

Capture clients are configured once with this gateway's address and never
reconfigured.  The gateway:

- confirms submissions of WARC request/response record pairs into its own
  durable journal (both records must validate -- parse with verified digests
  -- so they can be replayed as-is before anything is confirmed);
- identifies captures by (station, capture id); resending the same identity
  with the same content returns the original confirmation, different content
  is a conflict;
- mirrors every confirmed capture to the currently active archive service
  (old or new) and reconciles in the background;
- switches the active archive service online, migrating the backlog to the
  new service's independent storage without disturbing submissions;
- replays confirmed captures by identity (full HTTP headers and bodies),
  even after the old service and its storage are decommissioned;
- registers reviewer batches (a frozen, consistent cut of the captures
  confirmed for one or two stations) and serves each batch as a standalone
  WARC readable by any standard reader.

API
---

- ``POST /captures``                              submit a capture
- ``GET  /captures?station=..``                   list confirmed captures
- ``GET  /captures/<s>/<id>``                     capture metadata + confirmation
- ``GET  /captures/<s>/<id>/request|response``    replay the stored record
- ``POST /batches``                               register a reviewer batch
- ``GET  /batches`` / ``GET /batches/<id>``       batch metadata
- ``GET  /batches/<id>/warc``                     the batch WARC product
- ``POST /admin/switch``                          switch the active backend
- ``GET  /admin/state``                           routing/mirror state
- ``GET  /health``                                liveness
"""

import argparse
import base64
import json
import logging
import os
import re
import threading
import time
from datetime import datetime, timezone
from urllib.parse import quote

from warc_ingest.http_util import (ApiError, HttpClientError, RawResponse,
                                   RestHandler, RestServer, call_json, route)
from warc_ingest.records import (RecordValidationError, build_batch_warc,
                                 sha256_hex, validate_capture_records)

logger = logging.getLogger('warc_ingest.gateway')

NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')


def iso_now():
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')


class BackendError(Exception):
    pass


class Gateway(object):
    def __init__(self, storage_dir, backends, initial_backend='old',
                 reconcile_interval=0.4, copy_delay=0.02,
                 switch_min_duration=1.0, switch_confirm_timeout=30.0,
                 migrate_timeout=60.0):
        if initial_backend not in backends:
            raise ValueError('initial backend must be one of %r'
                             % sorted(backends))
        self.storage_dir = storage_dir
        self.journal_dir = os.path.join(storage_dir, 'journal')
        self.batch_dir = os.path.join(storage_dir, 'batches')
        os.makedirs(self.journal_dir, exist_ok=True)
        os.makedirs(self.batch_dir, exist_ok=True)

        self.backends = dict(backends)
        self.reconcile_interval = reconcile_interval
        self.copy_delay = copy_delay
        self.switch_min_duration = switch_min_duration
        self.switch_confirm_timeout = switch_confirm_timeout
        self.migrate_timeout = migrate_timeout

        self.lock = threading.RLock()
        self.registry = {}          # capture key -> entry dict
        self.seq = 0                # confirmation sequence
        self.batches = {}           # batch id -> batch dict
        self.batch_seq = 0
        self.backend = initial_backend
        self.switch_info = None     # dict while a switch is in progress
        self.stats = {'backend_errors': 0, 'reconciled': 0,
                      'last_backend_error': None}

        self._load_state()
        self._load_registry()
        self._load_batches()

        self._stop = threading.Event()
        self._reconciler = threading.Thread(target=self._reconcile_loop,
                                            name='backend-reconciler',
                                            daemon=True)
        self._reconciler.start()

    # ------------------------------------------------------------------
    # persistence
    # ------------------------------------------------------------------

    def _path(self, *parts):
        return os.path.join(self.storage_dir, *parts)

    def _journal_paths(self, station, capture_id):
        folder = os.path.join(self.journal_dir, quote(station, safe=''))
        return (os.path.join(folder, quote(capture_id, safe='') + '.request.warc'),
                os.path.join(folder, quote(capture_id, safe='') + '.response.warc'))

    @staticmethod
    def _atomic_write(path, data):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + '.tmp.%d' % os.getpid()
        if isinstance(data, str):
            data = data.encode('utf-8')
        with open(tmp, 'wb') as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)

    def _persist_state(self):
        self._atomic_write(self._path('state.json'),
                           json.dumps({'backend': self.backend}))

    def _persist_registry(self):
        payload = {'seq': self.seq, 'captures': self.registry}
        self._atomic_write(self._path('registry.json'), json.dumps(payload))

    def _persist_batch(self, batch):
        self._atomic_write(os.path.join(self.batch_dir,
                                        batch['batch_id'] + '.json'),
                           json.dumps(batch))

    def _load_state(self):
        try:
            with open(self._path('state.json'), 'r') as fh:
                state = json.load(fh)
            if state.get('backend') in self.backends:
                self.backend = state['backend']
        except (OSError, ValueError):
            pass

    def _load_registry(self):
        try:
            with open(self._path('registry.json'), 'r') as fh:
                payload = json.load(fh)
        except (OSError, ValueError):
            return
        self.seq = payload.get('seq', 0)
        for key, entry in payload.get('captures', {}).items():
            req_path, resp_path = self._journal_paths(entry['station'],
                                                      entry['capture_id'])
            if not (os.path.exists(req_path) and os.path.exists(resp_path)):
                logger.warning('journal files missing for %s; skipping', key)
                continue
            self.registry[key] = entry
        logger.info('recovered %d captures from registry', len(self.registry))

    def _load_batches(self):
        for name in sorted(os.listdir(self.batch_dir)):
            if not name.endswith('.json'):
                continue
            try:
                with open(os.path.join(self.batch_dir, name), 'r') as fh:
                    batch = json.load(fh)
            except (OSError, ValueError):
                continue
            self.batches[batch['batch_id']] = batch
            self.batch_seq = max(self.batch_seq, batch.get('seq', 0))

    # ------------------------------------------------------------------
    # submissions
    # ------------------------------------------------------------------

    def submit(self, station, capture_id, request_bytes, response_bytes):
        """Confirm a capture; idempotent on (identity, content)."""
        for label, value in (('station', station), ('capture_id', capture_id)):
            if not isinstance(value, str) or not NAME_RE.match(value):
                raise ApiError(400, 'invalid %s' % label)
        arrived_ts = time.time()
        try:
            validate_capture_records(station, capture_id,
                                     request_bytes, response_bytes)
        except RecordValidationError as exc:
            raise ApiError(400, 'capture records invalid: %s' % exc)

        request_hash = sha256_hex(request_bytes)
        response_hash = sha256_hex(response_bytes)
        key = '%s/%s' % (station, capture_id)

        with self.lock:
            existing = self.registry.get(key)
            if existing is not None:
                confirmation = existing['confirmation']
                if (confirmation['request_sha256'] == request_hash and
                        confirmation['response_sha256'] == response_hash):
                    # identical resend: return the original confirmation
                    return dict(confirmation)
                raise ApiError(
                    409, 'conflicting content for capture %s' % key,
                    capture_key=key,
                    request_sha256=confirmation['request_sha256'],
                    response_sha256=confirmation['response_sha256'])

            self.seq += 1
            confirmation = {
                'status': 'confirmed',
                'capture_key': key,
                'station': station,
                'capture_id': capture_id,
                'request_sha256': request_hash,
                'response_sha256': response_hash,
                'confirmed_at': iso_now(),
                'confirmed_ts': time.time(),
                'seq': self.seq,
            }
            entry = {
                'station': station,
                'capture_id': capture_id,
                'arrived_ts': arrived_ts,
                'backend': self.backend,
                'confirmation': confirmation,
            }
            # Journal first: a capture is only confirmed once it is durable
            # and replayable from the gateway's own storage.
            req_path, resp_path = self._journal_paths(station, capture_id)
            self._atomic_write(req_path, request_bytes)
            self._atomic_write(resp_path, response_bytes)
            self.registry[key] = entry
            self._persist_registry()
            backend = self.backend

        # Mirror to the active archive service (best effort; the background
        # reconciler repairs any miss, so legitimate submissions never fail
        # because a backend hiccups).
        try:
            self._push_to_backend(backend, key)
        except BackendError as exc:
            self.stats['backend_errors'] += 1
            self.stats['last_backend_error'] = str(exc)
            logger.warning('mirror to %s failed for %s: %s', backend, key, exc)

        return dict(confirmation)

    # ------------------------------------------------------------------
    # replay
    # ------------------------------------------------------------------

    def get_confirmation(self, station, capture_id):
        key = '%s/%s' % (station, capture_id)
        with self.lock:
            entry = self.registry.get(key)
            if entry is None:
                raise ApiError(404, 'unknown capture %s' % key)
            return {'station': station, 'capture_id': capture_id,
                    'confirmation': dict(entry['confirmation'])}

    def get_record_bytes(self, station, capture_id, kind):
        key = '%s/%s' % (station, capture_id)
        with self.lock:
            known = key in self.registry
        if not known:
            raise ApiError(404, 'unknown capture %s' % key)
        req_path, resp_path = self._journal_paths(station, capture_id)
        path = req_path if kind == 'request' else resp_path
        try:
            with open(path, 'rb') as fh:
                return fh.read()
        except OSError:
            raise ApiError(500, 'journal record missing for %s' % key)

    def list_captures(self, station=None):
        with self.lock:
            entries = sorted(self.registry.values(),
                             key=lambda e: e['confirmation']['seq'])
            captures = [{
                'capture_key': e['confirmation']['capture_key'],
                'station': e['station'],
                'capture_id': e['capture_id'],
                'confirmed_at': e['confirmation']['confirmed_at'],
                'confirmed_ts': e['confirmation']['confirmed_ts'],
                'seq': e['confirmation']['seq'],
            } for e in entries if station is None or e['station'] == station]
        return {'captures': captures, 'count': len(captures)}

    # ------------------------------------------------------------------
    # reviewer batches
    # ------------------------------------------------------------------

    def register_batch(self, stations, name=None):
        if (not isinstance(stations, list) or not 1 <= len(stations) <= 2 or
                not all(isinstance(s, str) and NAME_RE.match(s)
                        for s in stations) or
                len(set(stations)) != len(stations)):
            raise ApiError(400, 'stations must be one or two station names')
        if name is not None and (not isinstance(name, str) or
                                 not NAME_RE.match(name)):
            raise ApiError(400, 'invalid batch name')

        with self.lock:
            # The frozen cut: captures confirmed for the selected stations at
            # this point between the registration request and its response.
            self.batch_seq += 1
            batch_id = 'batch-%06d' % self.batch_seq
            selected = set(stations)
            captures = [e['confirmation']['capture_key']
                        for e in sorted(self.registry.values(),
                                        key=lambda e: e['confirmation']['seq'])
                        if e['station'] in selected]
            batch = {
                'batch_id': batch_id,
                'name': name,
                'stations': list(stations),
                'captures': captures,
                'capture_count': len(captures),
                'created_at': iso_now(),
                'created_ts': time.time(),
                'seq': self.batch_seq,
            }
            self.batches[batch_id] = batch
            self._persist_batch(batch)
        logger.info('registered %s with %d captures for stations %s',
                    batch_id, len(captures), stations)
        return batch

    def get_batch(self, batch_id):
        with self.lock:
            batch = self.batches.get(batch_id)
            if batch is None:
                raise ApiError(404, 'unknown batch %s' % batch_id)
            return dict(batch)

    def list_batches(self):
        with self.lock:
            return {'batches': [dict(b) for b in
                                sorted(self.batches.values(),
                                       key=lambda b: b['seq'])]}

    def get_batch_warc(self, batch_id):
        batch = self.get_batch(batch_id)

        def load_records(key):
            entry = self.registry.get(key)
            if entry is None:
                raise ApiError(500, 'capture %s missing from registry' % key)
            req_path, resp_path = self._journal_paths(entry['station'],
                                                      entry['capture_id'])
            with open(req_path, 'rb') as fh:
                request_bytes = fh.read()
            with open(resp_path, 'rb') as fh:
                response_bytes = fh.read()
            return request_bytes, response_bytes

        data = build_batch_warc(batch, load_records)
        return RawResponse(
            data, content_type='application/warc',
            headers={'Content-Disposition':
                     'attachment; filename="%s.warc"' % batch_id})

    # ------------------------------------------------------------------
    # backend mirroring and the online switch
    # ------------------------------------------------------------------

    def _backend_url(self, backend, path):
        return self.backends[backend].rstrip('/') + path

    def _push_to_backend(self, backend, key):
        with self.lock:
            entry = self.registry.get(key)
            if entry is None:
                return
            station, capture_id = entry['station'], entry['capture_id']
        req_path, resp_path = self._journal_paths(station, capture_id)
        with open(req_path, 'rb') as fh:
            request_bytes = fh.read()
        with open(resp_path, 'rb') as fh:
            response_bytes = fh.read()
        payload = {
            'station': station,
            'capture_id': capture_id,
            'request_record': base64.b64encode(request_bytes).decode('ascii'),
            'response_record': base64.b64encode(response_bytes).decode('ascii'),
        }
        try:
            status, obj = call_json('POST',
                                    self._backend_url(backend, '/store'),
                                    payload, timeout=10)
        except HttpClientError as exc:
            raise BackendError('%s unreachable: %s' % (backend, exc))
        if status not in (200, 201):
            raise BackendError('%s rejected capture %s: %s %s'
                               % (backend, key, status, obj))

    def _backend_keys(self, backend):
        try:
            status, obj = call_json('GET', self._backend_url(backend, '/keys'),
                                    timeout=10)
        except HttpClientError as exc:
            raise BackendError('%s unreachable: %s' % (backend, exc))
        if status != 200:
            raise BackendError('%s /keys returned %s' % (backend, status))
        return set(obj.get('keys', []))

    def _reconcile_loop(self):
        while not self._stop.is_set():
            self._stop.wait(self.reconcile_interval)
            if self._stop.is_set():
                break
            with self.lock:
                if self.switch_info is not None:
                    continue  # the switch itself drains the backlog
                backend = self.backend
                keys = list(self.registry.keys())
            try:
                present = self._backend_keys(backend)
            except BackendError as exc:
                self.stats['last_backend_error'] = str(exc)
                continue
            for key in keys:
                if key in present:
                    continue
                try:
                    self._push_to_backend(backend, key)
                    self.stats['reconciled'] += 1
                except BackendError as exc:
                    self.stats['backend_errors'] += 1
                    self.stats['last_backend_error'] = str(exc)
                    break

    def _migrate(self, target):
        """Copy every journaled capture to the target backend."""
        deadline = time.time() + self.migrate_timeout
        migrated = 0
        while True:
            with self.lock:
                keys = list(self.registry.keys())
            try:
                present = self._backend_keys(target)
            except BackendError:
                if time.time() > deadline:
                    raise
                time.sleep(0.2)
                continue
            missing = [key for key in keys if key not in present]
            if not missing:
                return migrated
            if time.time() > deadline:
                raise BackendError('migration to %s did not finish' % target)
            for key in missing:
                self._push_to_backend(target, key)
                migrated += 1
                if self.copy_delay:
                    time.sleep(self.copy_delay)

    def _wait_post_switch_confirmation(self, started_ts):
        """Wait until a submission that arrived after the switch began has
        been confirmed, so the switch never returns while traffic is only
        queued.  Returns the number of such confirmations."""
        deadline = time.time() + self.switch_confirm_timeout
        while True:
            with self.lock:
                count = sum(1 for e in self.registry.values()
                            if e['arrived_ts'] >= started_ts)
            if count >= 1 or time.time() >= deadline:
                return count
            time.sleep(0.05)

    def switch(self, target):
        """Switch the active archive service online."""
        if target not in self.backends:
            raise ApiError(400, 'unknown backend %r (known: %s)'
                           % (target, sorted(self.backends)))
        with self.lock:
            if self.switch_info is not None:
                raise ApiError(409, 'a switch is already in progress')
            if self.backend == target:
                return {'status': 'already-on-target', 'backend': target,
                        'current': target}
            previous = self.backend
            started_ts = time.time()
            started_at = iso_now()
            # Flip routing first: new submissions mirror to the target from
            # now on; the journal keeps every confirmation durable.
            self.backend = target
            self.switch_info = {'target': target, 'started_ts': started_ts,
                                'started_at': started_at}
            self._persist_state()

        migration_complete = True
        migration_error = None
        try:
            migrated = self._migrate(target)
        except BackendError as exc:
            # The reconciler keeps draining in the background; report but do
            # not fail the switch.
            migrated = -1
            migration_complete = False
            migration_error = str(exc)
            logger.error('migration to %s incomplete: %s', target, exc)

        post_switch = self._wait_post_switch_confirmation(started_ts)

        # Give the switch a minimum observable window so that in-flight
        # submissions deterministically overlap it.
        remaining = self.switch_min_duration - (time.time() - started_ts)
        if remaining > 0:
            time.sleep(remaining)

        finished_ts = time.time()
        with self.lock:
            self.switch_info = None
        summary = {
            'status': 'switched',
            'previous': previous,
            'current': target,
            'started_at': started_at,
            'started_ts': started_ts,
            'finished_at': iso_now(),
            'finished_ts': finished_ts,
            'migrated': migrated,
            'migration_complete': migration_complete,
            'post_switch_confirmations': post_switch,
        }
        if migration_error:
            summary['migration_error'] = migration_error
        logger.info('switch %s -> %s done: %s', previous, target, summary)
        return summary

    def admin_state(self):
        with self.lock:
            switching = dict(self.switch_info) if self.switch_info else None
            backend = self.backend
            capture_count = len(self.registry)
        mirrors = {}
        for name in self.backends:
            try:
                status, obj = call_json('GET',
                                        self._backend_url(name, '/stats'),
                                        timeout=3)
                mirrors[name] = {'reachable': status == 200,
                                 'stats': obj if status == 200 else None}
            except HttpClientError as exc:
                mirrors[name] = {'reachable': False, 'error': str(exc)}
        return {'backend': backend, 'switching': switching,
                'capture_count': capture_count, 'mirrors': mirrors,
                'stats': dict(self.stats)}

    def shutdown(self):
        self._stop.set()
        self._reconciler.join(timeout=5)


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

def make_handler(gateway):
    class GatewayHandler(RestHandler):
        routes = (
            route('GET', r'/health', 'health'),
            route('POST', r'/captures', 'submit'),
            route('GET', r'/captures', 'list_captures'),
            route('GET', r'/captures/(?P<station>[^/]+)/(?P<capture_id>[^/]+)',
                  'capture_meta'),
            route('GET', r'/captures/(?P<station>[^/]+)/(?P<capture_id>[^/]+)'
                         r'/(?P<kind>request|response)', 'replay'),
            route('POST', r'/batches', 'register_batch'),
            route('GET', r'/batches', 'list_batches'),
            route('GET', r'/batches/(?P<batch_id>[^/]+)', 'batch_meta'),
            route('GET', r'/batches/(?P<batch_id>[^/]+)/warc', 'batch_warc'),
            route('POST', r'/admin/switch', 'switch'),
            route('GET', r'/admin/state', 'admin_state'),
        )

        def health(self, body=None):
            return {'status': 'ok', 'backend': gateway.backend}

        def submit(self, body=None):
            obj = self._read_json_body(body)
            try:
                request_bytes = base64.b64decode(obj['request_record'])
                response_bytes = base64.b64decode(obj['response_record'])
            except Exception:
                raise ApiError(400, 'invalid base64 record payload')
            confirmation = gateway.submit(obj.get('station'),
                                          obj.get('capture_id'),
                                          request_bytes, response_bytes)
            return confirmation

        def list_captures(self, body=None):
            from urllib.parse import parse_qs, urlsplit
            query = parse_qs(urlsplit(self.path).query)
            station = query.get('station', [None])[0]
            return gateway.list_captures(station=station)

        def capture_meta(self, body=None, station=None, capture_id=None):
            return gateway.get_confirmation(station, capture_id)

        def replay(self, body=None, station=None, capture_id=None, kind=None):
            data = gateway.get_record_bytes(station, capture_id, kind)
            return RawResponse(data, content_type='application/warc')

        def register_batch(self, body=None):
            obj = self._read_json_body(body)
            batch = gateway.register_batch(obj.get('stations'),
                                           name=obj.get('name'))
            return 201, batch

        def list_batches(self, body=None):
            return gateway.list_batches()

        def batch_meta(self, body=None, batch_id=None):
            return gateway.get_batch(batch_id)

        def batch_warc(self, body=None, batch_id=None):
            return gateway.get_batch_warc(batch_id)

        def switch(self, body=None):
            obj = self._read_json_body(body)
            return gateway.switch(obj.get('target'))

        def admin_state(self, body=None):
            return gateway.admin_state()

    return GatewayHandler


def run_gateway(port, storage_dir, backends, **kwargs):
    gateway = Gateway(storage_dir, backends, **kwargs)
    server = RestServer(('0.0.0.0', port), make_handler(gateway))
    logger.info('gateway listening on %s (backend=%s, backends=%s)',
                port, gateway.backend, sorted(backends))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        gateway.shutdown()
        server.server_close()


def main(argv=None):
    parser = argparse.ArgumentParser(description='ingest gateway')
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--storage', required=True,
                        help='gateway journal/state directory')
    parser.add_argument('--backend-old', required=True,
                        help='base URL of the old archive service')
    parser.add_argument('--backend-new', required=True,
                        help='base URL of the new archive service')
    parser.add_argument('--initial-backend', default='old',
                        choices=('old', 'new'))
    parser.add_argument('--copy-delay', type=float, default=0.02,
                        help='per-capture delay while migrating (s)')
    parser.add_argument('--switch-min-duration', type=float, default=1.0,
                        help='minimum observable switch window (s)')
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO,
                        format='%(asctime)s %(name)s %(levelname)s %(message)s')
    backends = {'old': args.backend_old, 'new': args.backend_new}
    run_gateway(args.port, args.storage, backends,
                initial_backend=args.initial_backend,
                copy_delay=args.copy_delay,
                switch_min_duration=args.switch_min_duration)


if __name__ == '__main__':
    main()
