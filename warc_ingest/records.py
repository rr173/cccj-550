"""Shared WARC record helpers for the ingest system.

A *capture* is one HTTP exchange archived as a pair of WARC records built
with the ``warcio`` library: a ``request`` record and a ``response`` record.
Both records carry the capture identity -- capture station name and
station-local capture id -- in WARC extension headers, so every record in a
reviewer batch product can be attributed back to its original capture.

The identity headers are ordinary WARC extension headers; standard readers
that do not know them simply ignore them, so the products stay readable by
any WARC tool.
"""

import hashlib
import uuid
from io import BytesIO

from warcio.archiveiterator import ArchiveIterator
from warcio.exceptions import ArchiveLoadFailed
from warcio.statusandheaders import StatusAndHeaders, StatusAndHeadersParserException
from warcio.warcwriter import BufferWARCWriter

# WARC extension headers carrying the capture identity.
STATION_HEADER = 'X-Capture-Station'
CAPTURE_ID_HEADER = 'X-Capture-Id'

# Namespace for deterministic warcinfo record ids in batch products.
WARCINFO_NAMESPACE = uuid.UUID('6f1c9e3a-7c2a-4f6e-9f6d-2f0d9d3a0001')

# Defensive bound on a single submitted record.
MAX_RECORD_BYTES = 64 * 1024 * 1024


class RecordValidationError(ValueError):
    """Raised when submitted WARC records fail validation."""


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def _write_single_record(uri, record_type, raw_message, extra_headers):
    """Serialize one WARC record holding *raw_message*; return (bytes, record)."""
    writer = BufferWARCWriter(gzip=False)
    record = writer.create_warc_record(
        uri, record_type,
        payload=BytesIO(raw_message), length=len(raw_message),
        warc_headers_dict=extra_headers)
    writer.write_record(record)
    return writer.get_contents(), record


def build_capture_records(station, capture_id, uri, raw_request, raw_response):
    """Build the (request_record_bytes, response_record_bytes) pair for a capture.

    The request record points at the response record via WARC-Concurrent-To,
    tying the pair to the same HTTP capture.
    """
    identity = {STATION_HEADER: station, CAPTURE_ID_HEADER: capture_id}
    resp_bytes, resp_record = _write_single_record(uri, 'response', raw_response,
                                                   dict(identity))
    resp_id = resp_record.rec_headers.get_header('WARC-Record-ID')
    req_headers = dict(identity)
    req_headers['WARC-Concurrent-To'] = resp_id
    req_bytes, _ = _write_single_record(uri, 'request', raw_request, req_headers)
    return req_bytes, resp_bytes


def parse_single_record(data, check_digests=True):
    """Parse *data*, which must contain exactly one WARC record.

    Returns a dict with the record type, WARC headers, HTTP headers (if any)
    and the payload body.  Raises :class:`RecordValidationError` on any
    problem, including digest mismatches (i.e. the record cannot be replayed
    as-is).
    """
    if not data:
        raise RecordValidationError('empty record')
    if len(data) > MAX_RECORD_BYTES:
        raise RecordValidationError('record too large')

    parsed = []
    try:
        for record in ArchiveIterator(BytesIO(data), check_digests=check_digests):
            body = record.content_stream().read()
            digest_checker = record.digest_checker
            parsed.append({
                'rec_type': record.rec_type,
                'rec_headers': record.rec_headers,
                'http_headers': record.http_headers,
                'body': body,
                'digest_failed': bool(digest_checker and
                                      digest_checker.passed is False),
            })
    except (ArchiveLoadFailed, StatusAndHeadersParserException, EOFError,
            ValueError) as exc:
        raise RecordValidationError('unparseable WARC record: %s' % exc)

    if len(parsed) != 1:
        raise RecordValidationError(
            'expected exactly one WARC record, found %d' % len(parsed))
    return parsed[0]


def _check_http_complete(rec, label):
    """The record must hold a complete HTTP message (headers plus full body)."""
    http_headers = rec['http_headers']
    if http_headers is None:
        raise RecordValidationError('%s record carries no HTTP headers' % label)
    declared = http_headers.get_header('Content-Length')
    if declared is not None:
        try:
            declared = int(declared)
        except ValueError:
            raise RecordValidationError(
                '%s record has invalid HTTP Content-Length' % label)
        if declared != len(rec['body']):
            raise RecordValidationError(
                '%s record HTTP body is incomplete (declared %d, got %d)'
                % (label, declared, len(rec['body'])))


def validate_capture_records(station, capture_id, request_record, response_record):
    """Validate a submitted capture pair.

    Both records must parse, carry verified digests (replayable as-is),
    belong to the claimed capture identity, and be tied to each other.
    Returns the parsed records on success, raises RecordValidationError.
    """
    req = parse_single_record(request_record)
    resp = parse_single_record(response_record)

    if req['rec_type'] != 'request':
        raise RecordValidationError(
            'request record has WARC-Type %r' % req['rec_type'])
    if resp['rec_type'] != 'response':
        raise RecordValidationError(
            'response record has WARC-Type %r' % resp['rec_type'])

    for label, rec in (('request', req), ('response', resp)):
        if rec['digest_failed']:
            raise RecordValidationError('%s record digest mismatch' % label)
        _check_http_complete(rec, label)
        if rec['rec_headers'].get_header(STATION_HEADER) != station:
            raise RecordValidationError(
                '%s record station does not match submission' % label)
        if rec['rec_headers'].get_header(CAPTURE_ID_HEADER) != capture_id:
            raise RecordValidationError(
                '%s record capture id does not match submission' % label)

    req_uri = req['rec_headers'].get_header('WARC-Target-URI')
    resp_uri = resp['rec_headers'].get_header('WARC-Target-URI')
    if not req_uri or req_uri != resp_uri:
        raise RecordValidationError('request/response target URIs differ')

    concurrent = req['rec_headers'].get_header('WARC-Concurrent-To')
    resp_id = resp['rec_headers'].get_header('WARC-Record-ID')
    if not resp_id or concurrent != resp_id:
        raise RecordValidationError(
            'request record is not paired with the response record')

    return {'request': req, 'response': resp}


def make_warcinfo_record_bytes(batch_id, stations, capture_keys, created_at,
                               filename):
    """A deterministic warcinfo record describing a reviewer batch product."""
    fields = [
        ('software', 'warc-ingest/%s (warcio)' % _ingest_version()),
        ('isPartOf', batch_id),
        ('description', 'reviewer batch export'),
        ('stations', ' '.join(stations)),
        ('capture-count', str(len(capture_keys))),
    ]
    payload = b''.join(('%s: %s\r\n' % (name, value)).encode('utf-8')
                       for name, value in fields)
    record_id = '<urn:uuid:%s>' % uuid.uuid5(WARCINFO_NAMESPACE,
                                             'batch:' + batch_id)
    warc_headers = StatusAndHeaders('', [
        ('WARC-Type', 'warcinfo'),
        ('WARC-Record-ID', record_id),
        ('WARC-Date', created_at),
        ('WARC-Filename', filename),
    ], protocol='WARC/1.0')
    writer = BufferWARCWriter(gzip=False)
    record = writer.create_warc_record('', 'warcinfo',
                                       warc_headers=warc_headers,
                                       payload=BytesIO(payload),
                                       length=len(payload))
    writer.write_record(record)
    return writer.get_contents()


def build_batch_warc(batch, load_records):
    """Assemble the WARC product for a reviewer batch.

    *batch* is the frozen batch metadata dict; *load_records(key)* returns
    the stored ``(request_bytes, response_bytes)`` for a capture key.  The
    output is deterministic as long as the stored records are immutable, so
    re-fetching a batch yields byte-identical content.
    """
    capture_keys = batch['captures']
    parts = [make_warcinfo_record_bytes(batch['batch_id'], batch['stations'],
                                        capture_keys, batch['created_at'],
                                        batch['batch_id'] + '.warc')]
    for key in capture_keys:
        request_bytes, response_bytes = load_records(key)
        parts.append(request_bytes)
        parts.append(response_bytes)
    return b''.join(parts)


def _ingest_version():
    from warc_ingest import __version__
    return __version__
