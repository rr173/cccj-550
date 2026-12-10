"""Unit tests for warc_ingest.records."""

import subprocess
import sys
from io import BytesIO

import pytest

from warcio.archiveiterator import ArchiveIterator

from warc_ingest import records
from warc_ingest.client import (capture_messages, expected_http_parts,
                                record_http_parts)
from warc_ingest.records import (RecordValidationError, build_batch_warc,
                                 build_capture_records, parse_single_record,
                                 validate_capture_records)

STATION = 'station-a'
CID = '000001'


def make_pair(station=STATION, capture_id=CID):
    uri, raw_request, raw_response = capture_messages(station, capture_id)
    return build_capture_records(station, capture_id, uri,
                                 raw_request, raw_response)


def test_roundtrip_preserves_http_headers_and_body():
    req_bytes, resp_bytes = make_pair()
    req = parse_single_record(req_bytes)
    resp = parse_single_record(resp_bytes)

    exp_req, exp_resp = expected_http_parts(STATION, CID)
    assert record_http_parts(req_bytes) == exp_req
    assert record_http_parts(resp_bytes) == exp_resp

    # identity headers survive on both records
    for rec in (req, resp):
        assert rec['rec_headers'].get_header(records.STATION_HEADER) == STATION
        assert rec['rec_headers'].get_header(records.CAPTURE_ID_HEADER) == CID

    # the pair is linked
    assert (req['rec_headers'].get_header('WARC-Concurrent-To') ==
            resp['rec_headers'].get_header('WARC-Record-ID'))


def test_validate_accepts_good_pair():
    req_bytes, resp_bytes = make_pair()
    parsed = validate_capture_records(STATION, CID, req_bytes, resp_bytes)
    assert parsed['request']['rec_type'] == 'request'
    assert parsed['response']['rec_type'] == 'response'


def test_validate_rejects_wrong_identity():
    req_bytes, resp_bytes = make_pair()
    with pytest.raises(RecordValidationError):
        validate_capture_records('station-b', CID, req_bytes, resp_bytes)
    with pytest.raises(RecordValidationError):
        validate_capture_records(STATION, '999999', req_bytes, resp_bytes)


def test_validate_rejects_swapped_records():
    req_bytes, resp_bytes = make_pair()
    with pytest.raises(RecordValidationError):
        validate_capture_records(STATION, CID, resp_bytes, req_bytes)


def test_validate_rejects_tampered_record():
    req_bytes, resp_bytes = make_pair()
    bad = resp_bytes.replace(b'token', b'T0K3N', 1)
    assert bad != resp_bytes
    with pytest.raises(RecordValidationError):
        validate_capture_records(STATION, CID, req_bytes, bad)


def test_validate_rejects_garbage():
    _, resp_bytes = make_pair()
    with pytest.raises(RecordValidationError):
        validate_capture_records(STATION, CID, b'not a warc record',
                                 resp_bytes)


def test_validate_rejects_unpaired_records():
    uri, raw_request, raw_response = capture_messages(STATION, CID)
    req_bytes, _ = make_pair()
    # a response record from a *different* capture is not the pair
    _, other_resp = make_pair(STATION, '000002')
    with pytest.raises(RecordValidationError):
        validate_capture_records(STATION, CID, req_bytes, other_resp)


def test_parse_single_record_requires_exactly_one():
    req_bytes, resp_bytes = make_pair()
    with pytest.raises(RecordValidationError):
        parse_single_record(req_bytes + resp_bytes)


def test_warcinfo_record_is_deterministic():
    kwargs = dict(batch_id='batch-000001', stations=['station-a'],
                  capture_keys=['station-a/000001'],
                  created_at='2026-12-10T00:00:00Z', filename='batch-000001.warc')
    first = records.make_warcinfo_record_bytes(**kwargs)
    second = records.make_warcinfo_record_bytes(**kwargs)
    assert first == second
    (record,) = _read_all(first)
    assert record.rec_type == 'warcinfo'
    assert record.rec_headers.get_header('WARC-Filename') == 'batch-000001.warc'


def test_batch_warc_shape_and_standard_reader(tmp_path):
    req1, resp1 = make_pair('station-a', '000001')
    req2, resp2 = make_pair('station-b', '000001')
    stored = {'station-a/000001': (req1, resp1),
              'station-b/000001': (req2, resp2)}
    batch = {'batch_id': 'batch-000001',
             'stations': ['station-a', 'station-b'],
             'captures': ['station-a/000001', 'station-b/000001'],
             'created_at': '2026-12-10T00:00:00Z'}
    data = build_batch_warc(batch, stored.get)

    # deterministic rebuild
    assert build_batch_warc(batch, stored.get) == data

    found = _read_all(data)
    assert [r.rec_type for r in found] == [
        'warcinfo', 'request', 'response', 'request', 'response']

    # a standard reader opens it independently and digests verify
    path = tmp_path / 'batch.warc'
    path.write_bytes(data)
    proc = subprocess.run(
        [sys.executable, '-m', 'warcio.cli', 'check', str(path)],
        capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def _read_all(data):
    out = []
    for record in ArchiveIterator(BytesIO(data)):
        record.content_stream().read()
        out.append(record)
    return out
