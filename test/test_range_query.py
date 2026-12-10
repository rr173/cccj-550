# -*- coding: utf-8 -*-
"""Tests for segmented WARC body range-query material."""

from __future__ import annotations

import gzip
import os
import zlib

import pytest

from warcio.rangequery import (
    InvalidRangeError,
    PrepareQueryError,
    UnknownCaptureError,
    load_query_index,
    main as rangequery_main,
    prepare_query_data,
    query_range,
)


ROOT_ID = "<urn:uuid:test-range-root>"
CONT_ID = "<urn:uuid:test-range-cont-2>"
URI = "http://example.invalid/range"


def gzip_member(payload: bytes) -> bytes:
    compressor = zlib.compressobj(6, zlib.DEFLATED, 31)
    return compressor.compress(payload) + compressor.flush()


def warc_member(*, record_id: str, content: bytes,
                warc_type: str = "response",
                segment_number: int | None = None,
                origin_id: str | None = None,
                total_length: int | None = None,
                content_length: int | None = None) -> bytes:
    declared_length = len(content) if content_length is None else content_length
    lines = [
        "WARC/1.1",
        "WARC-Type: %s" % warc_type,
        "WARC-Record-ID: %s" % record_id,
        "WARC-Date: 2026-12-10T00:00:00Z",
        "WARC-Target-URI: %s" % URI,
        "Content-Type: application/http;msgtype=response",
        "Content-Length: %d" % declared_length,
    ]
    if segment_number is not None:
        lines.append("WARC-Segment-Number: %d" % segment_number)
    if origin_id is not None:
        lines.append("WARC-Segment-Origin-ID: %s" % origin_id)
    if total_length is not None:
        lines.append("WARC-Segment-Total-Length: %d" % total_length)
    header = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    return gzip_member(header + content + b"\r\n\r\n")


def chunked_http_wire(body: bytes, sizes: list[int]) -> bytes:
    assert sum(sizes) == len(body)
    wire = bytearray(
        b"HTTP/1.1 200 OK\r\n"
        b"Date: 2026-12-10T00:00:00Z\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
    )
    pos = 0
    for size in sizes:
        wire += ("%x\r\n" % size).encode("ascii")
        wire += body[pos:pos + size]
        wire += b"\r\n"
        pos += size
    wire += b"0\r\n\r\n"
    return bytes(wire)


def write_fragmented_archive(path: str, *, bad_final_marker: bool = False):
    body = bytes((i * 37 + i // 13) & 0xFF for i in range(4700))
    sizes = [100, 257, 1000, 3343]
    wire = chunked_http_wire(body, sizes)
    header_end = wire.find(b"\r\n\r\n") + 4
    if bad_final_marker:
        wire = wire[:-1]

    cuts = {0, header_end}
    cuts.update(range(header_end, len(wire), 17))
    cuts.update(range(header_end, min(header_end + 30, len(wire) + 1)))
    cuts.update(range(max(header_end, len(wire) - 20), len(wire) + 1))
    cuts = sorted(c for c in cuts if 0 <= c <= len(wire))
    segments = [wire[cuts[i]:cuts[i + 1]] for i in range(len(cuts) - 1)]

    members = []
    for number, segment in enumerate(segments, start=1):
        if number == 1:
            members.append(warc_member(
                record_id=ROOT_ID, content=segment, segment_number=1,
                total_length=len(wire)))
        else:
            total = len(wire) if number == len(segments) else None
            members.append(warc_member(
                record_id="%s-seg-%04d" % (ROOT_ID, number),
                content=segment, warc_type="continuation",
                segment_number=number, origin_id=ROOT_ID,
                total_length=total))

    with open(path, "wb") as handle:
        for member in members:
            handle.write(member)
    return body, len(segments)


@pytest.fixture()
def archive(tmp_path):
    path = tmp_path / "capture.warc.gz"
    body, segment_count = write_fragmented_archive(str(path))
    return path, body, segment_count


@pytest.fixture()
def query_material(tmp_path, archive):
    archive_path, _, _ = archive
    query_path = tmp_path / "body.wrq"
    summary = prepare_query_data(str(archive_path), str(query_path))
    return query_path, summary


def test_prepare_indexes_fragmented_capture(query_material, archive):
    query_path, summary = query_material
    archive_path, body, segment_count = archive
    index = load_query_index(str(query_path))

    assert summary["capture_count"] == 1
    assert summary["segment_count"] == segment_count
    assert len(index.captures) == 1
    capture = index.captures[0]
    assert capture.record_id == ROOT_ID
    assert capture.body_length == len(body)
    assert capture.segment_count == segment_count
    assert capture.total_length == sum(s.content_length for s in capture.segments)


def test_query_many_ranges_matches_original_body(query_material, archive):
    query_path, _ = query_material
    archive_path, body, _ = archive
    index = load_query_index(str(query_path))

    ranges = [(0, 0), (len(body), len(body)), (10, 10), (0, 1),
              (1000, 1008), (123, 4567), (4699, 4700)]
    for start, end in ranges:
        assert query_range(index, str(archive_path), ROOT_ID, start, end) == \
            body[start:end]

    # Exhaustive short intervals around the deliberately tiny segment cuts.
    for start in range(0, len(body), 31):
        end = min(len(body), start + 97)
        assert query_range(str(query_path), str(archive_path), ROOT_ID,
                           start, end) == body[start:end]


def test_invalid_ranges_and_unknown_ids(query_material, archive):
    query_path, _ = query_material
    archive_path, body, _ = archive

    with pytest.raises(UnknownCaptureError):
        query_range(str(query_path), str(archive_path), "<unknown>", 0, 1)

    continuation_id = "%s-seg-0002" % ROOT_ID
    with pytest.raises(UnknownCaptureError, match="首段"):
        query_range(str(query_path), str(archive_path), continuation_id, 0, 1)

    for start, end in [(-1, 10), (10, 9), (0, len(body) + 1),
                       (len(body) + 1, len(body) + 2)]:
        with pytest.raises(InvalidRangeError):
            query_range(str(query_path), str(archive_path), ROOT_ID,
                        start, end)


def test_cli_query_writes_exact_bytes(tmp_path, query_material, archive):
    query_path, _ = query_material
    archive_path, body, _ = archive
    output = tmp_path / "range.bin"

    exit_code = rangequery_main([
        "query", str(query_path), str(archive_path), ROOT_ID,
        "1000", "1008", "--output", str(output),
    ])
    assert exit_code == 0
    assert output.read_bytes() == body[1000:1008]

    empty_output = tmp_path / "empty.bin"
    exit_code = rangequery_main([
        "query", str(query_path), str(archive_path), ROOT_ID,
        "10", "10", "--output", str(empty_output),
    ])
    assert exit_code == 0
    assert empty_output.read_bytes() == b""


def test_malformed_final_marker_fails_then_valid_call_succeeds(tmp_path):
    bad_archive = tmp_path / "bad.warc.gz"
    write_fragmented_archive(str(bad_archive), bad_final_marker=True)
    bad_query = tmp_path / "bad.wrq"

    with pytest.raises(PrepareQueryError) as exc_info:
        prepare_query_data(str(bad_archive), str(bad_query))
    assert exc_info.value.capture_id == ROOT_ID
    assert exc_info.value.member_offset is not None
    assert not bad_query.exists()

    good_archive = tmp_path / "good.warc.gz"
    body, _ = write_fragmented_archive(str(good_archive))
    good_query = tmp_path / "good.wrq"
    prepare_query_data(str(good_archive), str(good_query))
    assert query_range(str(good_query), str(good_archive), ROOT_ID,
                       10, 20) == body[10:20]


def test_total_length_mismatch_reports_capture_and_offset(tmp_path):
    body = b"abcdefgh"
    wire = chunked_http_wire(body, [8])
    root = warc_member(record_id=ROOT_ID, content=wire[:20],
                      segment_number=1, total_length=len(wire))
    last = warc_member(
        record_id=CONT_ID, content=wire[20:], warc_type="continuation",
        segment_number=2, origin_id=ROOT_ID,
        total_length=len(wire[20:]) + len(wire[:20]) + 1)
    archive_path = tmp_path / "total.warc.gz"
    archive_path.write_bytes(root + last)
    query_path = tmp_path / "total.wrq"

    with pytest.raises(PrepareQueryError, match="WARC-Segment-Total-Length") \
            as exc_info:
        prepare_query_data(str(archive_path), str(query_path))
    assert exc_info.value.capture_id == ROOT_ID
    assert exc_info.value.member_offset == len(root)


def test_gzip_trailer_failure_reports_member_offset(tmp_path):
    wire = chunked_http_wire(b"abcdefgh", [8])
    member = bytearray(warc_member(
        record_id=ROOT_ID, content=wire, segment_number=1,
        total_length=len(wire)))
    member[-8] ^= 0xFF
    archive_path = tmp_path / "crc.warc.gz"
    archive_path.write_bytes(bytes(member))

    with pytest.raises(PrepareQueryError, match="gzip") as exc_info:
        prepare_query_data(str(archive_path), str(tmp_path / "crc.wrq"))
    assert exc_info.value.member_offset == 0
