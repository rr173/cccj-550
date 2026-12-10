"""Capture client ("采集端").

A client belongs to one capture station and is configured once with the
gateway address (the original entry point); that configuration never
changes, across the archive-service switch.

Modes:

- ``run``    -- continuously capture: build the WARC request/response pair
                of each capture and submit it to the gateway.  Every capture
                is journaled locally (the exact record bytes that were
                accepted) and every attempt is logged as a JSONL event.
- ``verify`` -- replay this station's confirmed captures from the gateway
                (full HTTP headers and bodies), compare them against the
                local journal, then resend them and require the original
                confirmation back.
"""

import argparse
import hashlib
import json
import logging
import os
import sys
import time

from warc_ingest.http_util import HttpClientError, call_json, call_raw
from warc_ingest.records import build_capture_records, parse_single_record

logger = logging.getLogger('warc_ingest.client')


# ---------------------------------------------------------------------------
# capture content (deterministic per station + capture id)
# ---------------------------------------------------------------------------

def capture_messages(station, capture_id):
    """The raw HTTP request/response of this capture.

    Fully determined by (station, capture id), so any party can recompute
    the expected HTTP headers and body of a capture.
    """
    token = hashlib.sha256(
        ('%s|%s|warc-ingest' % (station, capture_id)).encode()).hexdigest()
    path = '/resource/%s' % capture_id
    uri = 'http://%s.example.org%s' % (station, path)
    raw_request = (
        'GET %s?station=%s HTTP/1.1\r\n'
        'Host: %s.example.org\r\n'
        'User-Agent: station-crawler/2.1 (%s)\r\n'
        'Accept: text/html,application/xhtml+xml\r\n'
        'Accept-Encoding: identity\r\n'
        'X-Capture-Seq: %s\r\n'
        '\r\n'
        % (path, station, station, station, capture_id)
    ).encode('latin-1')
    body = (
        '<html><head><title>%s %s</title></head>'
        '<body><h1>%s capture %s</h1><p>token %s</p></body></html>'
        % (station, capture_id, station, capture_id, token)
    ).encode('utf-8')
    raw_response = (
        'HTTP/1.1 200 OK\r\n'
        'Content-Type: text/html; charset=utf-8\r\n'
        'Content-Length: %d\r\n'
        'X-Origin-Station: %s\r\n'
        'X-Origin-Seq: %s\r\n'
        'Cache-Control: no-store\r\n'
        '\r\n'
        % (len(body), station, capture_id)
    ).encode('latin-1') + body
    return uri, raw_request, raw_response


def parse_raw_http(raw):
    """Split a raw HTTP message into (statusline, headers, body)."""
    head, _, body = raw.partition(b'\r\n\r\n')
    lines = head.split(b'\r\n')
    statusline = lines[0].decode('latin-1')
    headers = []
    for line in lines[1:]:
        name, _, value = line.partition(b': ')
        headers.append((name.decode('latin-1'), value.decode('latin-1')))
    return statusline, headers, body


def expected_http_parts(station, capture_id):
    """Expected (statusline, headers, body) of request and response."""
    _, raw_request, raw_response = capture_messages(station, capture_id)
    return (parse_raw_http(raw_request), parse_raw_http(raw_response))


def record_http_parts(record_bytes):
    """(first_line, headers, body) parsed out of a stored WARC record.

    warcio splits the HTTP verb of requests into ``protocol``; the original
    first line is always ``protocol + ' ' + statusline``.
    """
    rec = parse_single_record(record_bytes)
    http = rec['http_headers']
    first_line = http.statusline
    if http.protocol:
        first_line = http.protocol + ' ' + http.statusline
    return first_line, list(http.headers), rec['body']


# ---------------------------------------------------------------------------
# client state
# ---------------------------------------------------------------------------

class CaptureClient(object):
    def __init__(self, station, gateway, workdir):
        self.station = station
        self.gateway = gateway.rstrip('/')
        self.workdir = workdir
        self.sent_dir = os.path.join(workdir, 'sent')
        os.makedirs(self.sent_dir, exist_ok=True)
        self.log_path = os.path.join(workdir, 'log.jsonl')
        self.cursor_path = os.path.join(workdir, 'cursor.txt')

    # -- logging / cursor --------------------------------------------------

    def log_event(self, event, **fields):
        record = {'event': event, 'station': self.station,
                  'ts': time.time()}
        record.update(fields)
        with open(self.log_path, 'a') as fh:
            fh.write(json.dumps(record, sort_keys=True) + '\n')

    def _read_cursor(self):
        try:
            with open(self.cursor_path) as fh:
                return int(fh.read().strip())
        except (OSError, ValueError):
            return 1

    def _write_cursor(self, value):
        with open(self.cursor_path, 'w') as fh:
            fh.write(str(value))

    # -- captures -----------------------------------------------------------

    def build_capture(self, capture_id):
        uri, raw_request, raw_response = capture_messages(self.station,
                                                          capture_id)
        return build_capture_records(self.station, capture_id, uri,
                                     raw_request, raw_response)

    def submit(self, capture_id, request_bytes, response_bytes):
        import base64
        payload = {
            'station': self.station,
            'capture_id': capture_id,
            'request_record': base64.b64encode(request_bytes).decode('ascii'),
            'response_record': base64.b64encode(response_bytes).decode('ascii'),
        }
        return call_json('POST', self.gateway + '/captures', payload,
                         timeout=15)

    def _save_sent(self, capture_id, request_bytes, response_bytes):
        for kind, data in (('request', request_bytes),
                           ('response', response_bytes)):
            path = os.path.join(self.sent_dir,
                                '%s.%s.warc' % (capture_id, kind))
            if not os.path.exists(path):
                with open(path, 'wb') as fh:
                    fh.write(data)

    def sent_records(self, capture_id):
        paths = [os.path.join(self.sent_dir, '%s.request.warc' % capture_id),
                 os.path.join(self.sent_dir, '%s.response.warc' % capture_id)]
        if not all(os.path.exists(p) for p in paths):
            return None
        with open(paths[0], 'rb') as fh:
            request_bytes = fh.read()
        with open(paths[1], 'rb') as fh:
            response_bytes = fh.read()
        return request_bytes, response_bytes

    def sent_ids(self):
        ids = set()
        for name in os.listdir(self.sent_dir):
            if name.endswith('.request.warc'):
                ids.add(name[:-len('.request.warc')])
        return sorted(ids)

    # -- run loop -----------------------------------------------------------

    def run(self, interval):
        seq = self._read_cursor()
        logger.info('station %s submitting to %s from id %06d',
                    self.station, self.gateway, seq)
        while True:
            capture_id = '%06d' % seq
            request_bytes, response_bytes = self.build_capture(capture_id)
            started = time.time()
            try:
                status, obj = self.submit(capture_id,
                                          request_bytes, response_bytes)
            except HttpClientError as exc:
                self.log_event('error', capture_id=capture_id,
                               submit_start=started, submit_end=time.time(),
                               detail=str(exc))
                time.sleep(interval)
                continue
            finished = time.time()
            if status == 200:
                self._save_sent(capture_id, request_bytes, response_bytes)
                self.log_event('confirmed', capture_id=capture_id,
                               submit_start=started, submit_end=finished,
                               confirmation=obj)
                seq += 1
                self._write_cursor(seq)
            elif status == 409:
                # A fresh id must never conflict; log loudly and move on.
                self.log_event('conflict', capture_id=capture_id,
                               submit_start=started, submit_end=finished,
                               detail=obj)
                seq += 1
                self._write_cursor(seq)
            else:
                self.log_event('error', capture_id=capture_id,
                               submit_start=started, submit_end=finished,
                               status=status, detail=obj)
                time.sleep(interval)
                continue
            time.sleep(interval)

    # -- verify -------------------------------------------------------------

    def verify(self, ids=None):
        ids = ids if ids is not None else self.sent_ids()
        failures = []

        def fail(capture_id, message):
            failures.append({'capture_id': capture_id, 'error': message})
            logger.error('verify %s/%s: %s', self.station, capture_id, message)

        for capture_id in ids:
            key = '%s/%s' % (self.station, capture_id)
            try:
                # 1. replay both records by capture identity
                status_req, req_bytes = call_raw(
                    'GET', '%s/captures/%s/%s/request'
                    % (self.gateway, self.station, capture_id), timeout=15)
                status_resp, resp_bytes = call_raw(
                    'GET', '%s/captures/%s/%s/response'
                    % (self.gateway, self.station, capture_id), timeout=15)
            except HttpClientError as exc:
                fail(capture_id, 'replay failed: %s' % exc)
                continue
            if status_req != 200 or status_resp != 200:
                fail(capture_id, 'replay returned %s/%s'
                     % (status_req, status_resp))
                continue

            # 2. replayed bytes must equal what this station originally sent
            sent = self.sent_records(capture_id)
            if sent is not None and sent != (req_bytes, resp_bytes):
                fail(capture_id, 'replayed bytes differ from local journal')

            # 3. HTTP headers and bodies must be the capture's own
            try:
                expected = expected_http_parts(self.station, capture_id)
                if record_http_parts(req_bytes) != expected[0]:
                    fail(capture_id, 'request HTTP headers/body mismatch')
                if record_http_parts(resp_bytes) != expected[1]:
                    fail(capture_id, 'response HTTP headers/body mismatch')
            except Exception as exc:
                fail(capture_id, 'replayed records do not parse: %s' % exc)

            # 4. resend the replayed bytes: the original confirmation must
            #    come back
            try:
                status, obj = self.submit(capture_id, req_bytes, resp_bytes)
            except HttpClientError as exc:
                fail(capture_id, 'resend failed: %s' % exc)
                continue
            if status != 200:
                fail(capture_id, 'resend returned %s: %s' % (status, obj))
                continue
            try:
                meta_status, meta = call_json(
                    'GET', '%s/captures/%s/%s'
                    % (self.gateway, self.station, capture_id), timeout=15)
            except HttpClientError as exc:
                fail(capture_id, 'metadata fetch failed: %s' % exc)
                continue
            if meta_status != 200:
                fail(capture_id, 'metadata returned %s' % meta_status)
                continue
            if obj != meta.get('confirmation'):
                fail(capture_id, 'resend confirmation differs from original '
                                 'for %s' % key)

        return {'station': self.station, 'checked': len(ids),
                'failures': failures}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description='capture client')
    sub = parser.add_subparsers(dest='cmd')
    sub.required = True

    run_p = sub.add_parser('run', help='continuously submit captures')
    run_p.add_argument('--station', required=True)
    run_p.add_argument('--gateway', required=True)
    run_p.add_argument('--workdir', required=True)
    run_p.add_argument('--interval', type=float, default=0.25)

    verify_p = sub.add_parser('verify',
                              help='replay and resend confirmed captures')
    verify_p.add_argument('--station', required=True)
    verify_p.add_argument('--gateway', required=True)
    verify_p.add_argument('--workdir', required=True)
    verify_p.add_argument('--ids', default=None,
                          help='comma separated capture ids (default: all '
                               'locally journaled)')

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO,
                        format='%(asctime)s %(name)s %(levelname)s %(message)s')

    client = CaptureClient(args.station, args.gateway, args.workdir)
    if args.cmd == 'run':
        client.run(args.interval)
        return 0

    ids = args.ids.split(',') if args.ids else None
    summary = client.verify(ids)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not summary['failures'] else 1


if __name__ == '__main__':
    sys.exit(main())
