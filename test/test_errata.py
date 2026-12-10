#!/usr/bin/env python
# -*- coding: utf-8 -*-

import base64
import gzip
import hashlib
import json

import pytest

from warcio.archiveiterator import WARCIterator
from warcio.errata import (
    ErrataArchiveError,
    ErrataError,
    apply_errata,
    canonical_record_id,
    normalize_errata,
    scan_archive,
)


# ---------------------------------------------------------------------------
# Fixture builders
# ---------------------------------------------------------------------------

UUID_1 = "<urn:uuid:11111111-1111-4111-8111-111111111111>"
UUID_2 = "<urn:uuid:22222222-2222-4222-8222-222222222222>"
UUID_3 = "<urn:uuid:33333333-3333-4333-8333-333333333333>"


def sha1_b32(data):
    return "sha1:" + base64.b32encode(hashlib.sha1(data).digest()).decode("ascii")


def make_http_raw(visit="first", body_length=8, *, status="200 OK",
                  content_type="text/plain; charset=utf-8", cl_override=None,
                  extra_headers=()):
    cl = body_length if cl_override is None else cl_override
    lines = [
        "HTTP/1.1 %s\r\n" % status,
        "Content-Type: %s\r\n" % content_type,
        "Content-Length: %d\r\n" % cl,
        "X-Visit: %s\r\n" % visit,
        "X-Custom-Header: keep-%s\r\n" % visit,
    ]
    lines.extend("%s: %s\r\n" % (name, value) for name, value in extra_headers)
    return "".join(lines).encode("utf-8") + b"\r\n"


def make_warc_member(rid, rec_type="response", target="http://example.com/price",
                     date="2024-01-01T00:00:00.000000Z", http_raw=None, body=b"",
                     reference=None, payload_digest_body=None, profile=None,
                     ref_target=None, ref_date=None, warc_cl_override=None,
                     payload_digest_override=None, block_digest_override=None,
                     extra_warc_headers=()):
    if http_raw is None:
        http_raw = make_http_raw(body_length=len(body))

    if rec_type == "response":
        payload_source = body
    else:
        payload_source = body if payload_digest_body is None else payload_digest_body

    payload_digest = payload_digest_override or sha1_b32(payload_source or b"")
    block_digest = block_digest_override or sha1_b32(http_raw + body)
    content_length = len(http_raw) + len(body)
    if warc_cl_override is not None:
        content_length = warc_cl_override

    headers = [
        ("WARC-Type", rec_type),
        ("WARC-Record-ID", rid),
        ("WARC-Target-URI", target),
        ("WARC-Date", date),
    ]
    if rec_type == "revisit":
        headers.append((
            "WARC-Profile",
            profile or "http://netpreserve.org/warc/1.1/revisit/identical-payload-digest",
        ))
        if reference is not None:
            headers.append(("WARC-Refers-To", reference))
        if ref_target is not None:
            headers.append(("WARC-Refers-To-Target-URI", ref_target))
        if ref_date is not None:
            headers.append(("WARC-Refers-To-Date", ref_date))
    headers.extend(extra_warc_headers)
    headers.extend([
        ("WARC-Payload-Digest", payload_digest),
        ("WARC-Block-Digest", block_digest),
        ("Content-Type", "application/http; msgtype=response"),
        ("Content-Length", str(content_length)),
    ])

    decompressed = b"WARC/1.1\r\n"
    for name, value in headers:
        decompressed += ("%s: %s\r\n" % (name, value)).encode("utf-8")
    decompressed += b"\r\n" + http_raw + body + b"\r\n\r\n"
    return gzip.compress(decompressed, compresslevel=9, mtime=0)


def write_members(path, members):
    with open(path, "wb") as handle:
        for member in members:
            handle.write(member)
    return path


def write_three_visits(path, body=b"price=19"):
    http0 = make_http_raw("first", len(body))
    http1 = make_http_raw("second", len(body))
    http2 = make_http_raw("third", len(body))
    members = [
        make_warc_member(UUID_1, "response", http_raw=http0, body=body,
                         date="2024-01-01T00:00:00.000000Z"),
        make_warc_member(
            UUID_2, "revisit", http_raw=http1, reference=UUID_1,
            payload_digest_body=body,
            date="2024-01-02T00:00:00.000000Z",
            ref_target="http://example.com/price",
            ref_date="2024-01-01T00:00:00.000000Z"),
        make_warc_member(
            UUID_3, "revisit", http_raw=http2, reference=UUID_1,
            payload_digest_body=body,
            date="2024-01-03T00:00:00.000000Z",
            ref_target="http://example.com/price",
            ref_date="2024-01-01T00:00:00.000000Z"),
    ]
    return write_members(path, members)


def read_rows(path):
    rows = []
    with open(path, "rb") as handle:
        iterator = WARCIterator(handle, check_digests=True)
        for record in iterator:
            body = b""
            if record.rec_type == "response":
                body = record.raw_stream.read()
            checker = record.digest_checker
            iterator.read_to_end()
            rows.append({
                "type": record.rec_type,
                "id": record.rec_headers.get_header("WARC-Record-ID"),
                "date": record.rec_headers.get_header("WARC-Date"),
                "target": record.rec_headers.get_header("WARC-Target-URI"),
                "visit": record.http_headers.get_header("X-Visit") if record.http_headers else None,
                "http_cl": record.http_headers.get_header("Content-Length") if record.http_headers else None,
                "body": body,
                "ref": record.rec_headers.get_header("WARC-Refers-To"),
                "profile": record.rec_headers.get_header("WARC-Profile"),
                "checker_passed": getattr(checker, "passed", None),
            })
        iterator.close()
    return rows


def bodies_by_response_id(rows):
    return {row["id"]: row["body"] for row in rows if row["type"] == "response"}


# ---------------------------------------------------------------------------
# Core behavior
# ---------------------------------------------------------------------------

def test_first_response_correction_makes_all_visits_independent(tmp_path):
    source = write_three_visits(tmp_path / "input.warc.gz")
    destination = tmp_path / "delivery.warc.gz"

    mapping = apply_errata(source, destination, {UUID_1: [(6, 8, b"21")]})

    assert set(mapping) == {UUID_1, UUID_2, UUID_3}
    assert len(set(mapping.values())) == 3

    rows = read_rows(destination)
    assert [row["type"] for row in rows] == ["response", "response", "response"]
    assert [row["body"] for row in rows] == [b"price=21", b"price=19", b"price=19"]
    assert [row["visit"] for row in rows] == ["first", "second", "third"]
    assert [row["http_cl"] for row in rows] == ["8", "8", "8"]
    assert [row["date"] for row in rows] == [
        "2024-01-01T00:00:00.000000Z",
        "2024-01-02T00:00:00.000000Z",
        "2024-01-03T00:00:00.000000Z",
    ]
    assert [row["target"] for row in rows] == [
        "http://example.com/price"] * 3
    assert all(row["checker_passed"] is True for row in rows)
    assert [row["id"] for row in rows] == [mapping[old] for old in (UUID_1, UUID_2, UUID_3)]

    # The strict library scanner also validates every generated digest and ref.
    scanned = scan_archive(destination)
    assert [record.old_id for record in scanned] == list(mapping.values())

    # Original archive is untouched and still has its original three captures.
    original_rows = read_rows(source)
    assert original_rows[0]["body"] == b"price=19"
    assert original_rows[1]["type"] == "revisit"
    assert original_rows[2]["type"] == "revisit"


def test_correct_revisit_keeps_other_revisit_reference(tmp_path):
    source = write_three_visits(tmp_path / "input.warc.gz")
    destination = tmp_path / "delivery.warc.gz"

    mapping = apply_errata(source, destination, {UUID_2: [(6, 8, b"20")]})
    rows = read_rows(destination)
    bodies = bodies_by_response_id(rows)

    assert rows[0]["type"] == "response"
    assert rows[0]["id"] == mapping[UUID_1]
    assert rows[0]["body"] == b"price=19"

    assert rows[1]["type"] == "response"
    assert rows[1]["id"] == mapping[UUID_2]
    assert rows[1]["visit"] == "second"
    assert rows[1]["body"] == b"price=20"
    assert rows[1]["http_cl"] == "8"

    assert rows[2]["type"] == "revisit"
    assert rows[2]["id"] == mapping[UUID_3]
    assert rows[2]["visit"] == "third"
    assert rows[2]["body"] == b""
    assert rows[2]["ref"] == mapping[UUID_1]
    assert rows[2]["profile"].endswith("/revisit/identical-payload-digest")
    # The untouched revisit replays the unchanged target body in the delivery.
    assert bodies[rows[2]["ref"]] == b"price=19"
    assert all(row["checker_passed"] is True for row in rows if row["type"] == "response")

    scanned = scan_archive(destination)
    assert scanned[2].rec_type == "revisit"
    assert scanned[2].ref_index == 0
    assert scanned[2].old_id == mapping[UUID_3]


def test_simultaneous_response_and_revisit_corrections_are_independent(tmp_path):
    body = b"0123456789abcdefghijklmnopqrstuvwxyz"  # 36 bytes
    source = write_three_visits(tmp_path / "big-small.warc.gz", body=body)
    destination = tmp_path / "delivery.warc.gz"

    mapping = apply_errata(source, destination, {
        UUID_1: [{"start": 0, "end": 2, "replacement": b"AA"}],
        UUID_2: [(20, 22, b"ZZ")],
    })
    rows = read_rows(destination)

    assert rows[0]["body"] == b"AA23456789abcdefghijklmnopqrstuvwxyz"
    assert rows[1]["body"] == body[:20] + b"ZZ" + body[22:]
    assert rows[2]["body"] == body
    assert [row["visit"] for row in rows] == ["first", "second", "third"]
    assert len(mapping) == 3


def test_length_changing_adjacent_patches_and_dict_spec(tmp_path):
    rid = "<urn:uuid:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa>"
    body = b"abcdefghij"
    source = write_members(tmp_path / "input.warc.gz", [
        make_warc_member(rid, http_raw=make_http_raw("one", len(body)), body=body)
    ])
    destination = tmp_path / "delivery.warc.gz"

    spec = {rid: [
        {"start": 0, "end": 3, "replacement": b"XY"},
        (3, 5, b"KL"),
        [5, 7, b"MN"],
    ]}
    mapping = apply_errata(source, destination, spec)
    rows = read_rows(destination)

    assert rows[0]["body"] == b"XYKLMNhij"
    assert rows[0]["http_cl"] == "9"
    assert rows[0]["id"] == mapping[rid]
    assert rows[0]["checker_passed"] is True
    scan_archive(destination)


def test_deletion_replacement_changes_length_to_zero_range_replacement(tmp_path):
    rid = "<urn:uuid:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb>"
    body = b"abcdefghij"
    source = write_members(tmp_path / "input.warc.gz", [
        make_warc_member(rid, http_raw=make_http_raw("one", len(body)), body=body)
    ])
    destination = tmp_path / "delivery.warc.gz"

    apply_errata(source, destination, {rid: [(2, 5, b"")]})
    rows = read_rows(destination)
    assert rows[0]["body"] == b"abfghij"
    assert rows[0]["http_cl"] == "7"


def test_normalize_errata_accepts_list_spec_with_record_id():
    patches = normalize_errata([
        {"record_id": UUID_1, "start": 1, "end": 2, "replacement": "x"},
        (UUID_2, 3, 4, b"y"),
    ])
    assert patches[canonical_record_id(UUID_1)][0].replacement == b"x"
    assert patches[canonical_record_id(UUID_2)][0].start == 3


# ---------------------------------------------------------------------------
# Specification and archive rejection
# ---------------------------------------------------------------------------

def test_unknown_record_id_reports_id(tmp_path):
    source = write_three_visits(tmp_path / "input.warc.gz")
    destination = tmp_path / "delivery.warc.gz"
    missing = "<urn:uuid:deadbeef-dead-4ead-beef-deadbeefdead>"

    with pytest.raises(ErrataError, match="no WARC-Record-ID found") as excinfo:
        apply_errata(source, destination, {missing: [(0, 1, b"x")]})
    assert missing in str(excinfo.value)
    assert not destination.exists()
    assert list(tmp_path.glob(".warcio-errata-*")) == []


@pytest.mark.parametrize("patches,message", [
    ([(0, 100, b"x")], "extends beyond"),
    ([(6, 6, b"x")], "half-open"),
    ([(-1, 2, b"x")], "half-open"),
    ([(0, 3, b"a"), (2, 4, b"b")], "overlap"),
    ([(5, 4, b"x")], "half-open"),
])
def test_invalid_ranges_are_rejected(tmp_path, patches, message):
    source = write_three_visits(tmp_path / "input.warc.gz")
    destination = tmp_path / "delivery.warc.gz"
    with pytest.raises(ErrataError, match=message):
        apply_errata(source, destination, {UUID_1: patches})
    assert not destination.exists()


def test_same_path_is_rejected(tmp_path):
    source = write_three_visits(tmp_path / "input.warc.gz")
    with pytest.raises(ErrataError, match="differ from the original"):
        apply_errata(source, source, {})


def test_existing_destination_is_not_modified_on_failure(tmp_path):
    source = write_three_visits(tmp_path / "input.warc.gz")
    destination = tmp_path / "existing-delivery.warc.gz"
    sentinel = b"do-not-touch-this-delivery\n" * 100
    destination.write_bytes(sentinel)

    with pytest.raises(ErrataError):
        apply_errata(source, destination, {
            "<urn:uuid:missing>": [(0, 1, b"x")]
        })

    assert destination.read_bytes() == sentinel
    assert list(tmp_path.glob(".warcio-errata-*")) == []


def test_same_process_can_process_valid_archive_after_failure(tmp_path):
    source = write_three_visits(tmp_path / "input.warc.gz")
    bad_dest = tmp_path / "bad.warc.gz"
    good_dest = tmp_path / "good.warc.gz"

    with pytest.raises(ErrataError):
        apply_errata(source, bad_dest, {"<urn:uuid:missing>": []})

    mapping = apply_errata(source, good_dest, {UUID_1: [(6, 8, b"21")]})
    assert good_dest.exists()
    assert len(mapping) == 3
    assert [row["body"] for row in read_rows(good_dest)] == [
        b"price=21", b"price=19", b"price=19"]


def test_truncated_last_gzip_trailer_is_rejected(tmp_path):
    source = write_three_visits(tmp_path / "input.warc.gz")
    raw = source.read_bytes()
    truncated = tmp_path / "truncated.warc.gz"
    # Remove the final 8-byte gzip CRC32/ISIZE trailer of the last member.
    truncated.write_bytes(raw[:-8])
    destination = tmp_path / "delivery.warc.gz"

    with pytest.raises(ErrataArchiveError, match="truncated gzip|trailer") as excinfo:
        apply_errata(truncated, destination, {})
    assert "member #3" in str(excinfo.value) or "offset" in str(excinfo.value)
    assert not destination.exists()


def test_corrupt_gzip_checksum_is_rejected(tmp_path):
    source = write_three_visits(tmp_path / "input.warc.gz")
    raw = bytearray(source.read_bytes())
    raw[-5] ^= 0xFF  # Corrupt a byte in the last gzip member's CRC trailer.
    bad = tmp_path / "bad-checksum.warc.gz"
    bad.write_bytes(bytes(raw))

    with pytest.raises(ErrataArchiveError, match="checksum|gzip"):
        apply_errata(bad, tmp_path / "delivery.warc.gz", {})


def test_missing_referenced_record_is_rejected(tmp_path):
    rid0 = UUID_1
    rid1 = UUID_2
    body = b"price=19"
    members = [
        make_warc_member(rid0, http_raw=make_http_raw("first", len(body)), body=body),
        make_warc_member(
            rid1, "revisit", http_raw=make_http_raw("second", len(body)),
            reference="<urn:uuid:does-not-exist>", payload_digest_body=body),
    ]
    source = write_members(tmp_path / "missing-ref.warc.gz", members)

    with pytest.raises(ErrataArchiveError, match="missing earlier WARC-Record-ID"):
        apply_errata(source, tmp_path / "out.warc.gz", {})


def test_response_payload_digest_mismatch_is_rejected(tmp_path):
    rid = UUID_1
    body = b"price=19"
    source = write_members(tmp_path / "digest-bad.warc.gz", [
        make_warc_member(
            rid, http_raw=make_http_raw("first", len(body)), body=body,
            payload_digest_override=sha1_b32(b"different-body")),
    ])
    with pytest.raises(ErrataArchiveError, match="WARC-Payload-Digest mismatch"):
        apply_errata(source, tmp_path / "out.warc.gz", {})


def test_revisit_digest_mismatch_is_rejected(tmp_path):
    body = b"price=19"
    members = [
        make_warc_member(UUID_1, http_raw=make_http_raw("first", len(body)), body=body),
        make_warc_member(
            UUID_2, "revisit", http_raw=make_http_raw("second", len(body)),
            reference=UUID_1, payload_digest_body=b"price=20"),
    ]
    source = write_members(tmp_path / "revisit-digest-bad.warc.gz", members)
    with pytest.raises(ErrataArchiveError, match="payload digest .* does not match"):
        apply_errata(source, tmp_path / "out.warc.gz", {})


def test_revisit_http_length_mismatch_is_rejected(tmp_path):
    body = b"price=19"  # length 8
    http_bad_cl = make_http_raw("second", len(body), cl_override=9)
    members = [
        make_warc_member(UUID_1, http_raw=make_http_raw("first", len(body)), body=body),
        make_warc_member(
            UUID_2, "revisit", http_raw=http_bad_cl, reference=UUID_1,
            payload_digest_body=body),
    ]
    source = write_members(tmp_path / "revisit-cl-bad.warc.gz", members)
    with pytest.raises(ErrataArchiveError, match="HTTP Content-Length 9 .* body length 8"):
        apply_errata(source, tmp_path / "out.warc.gz", {})


def test_warc_content_block_out_of_bounds_is_rejected(tmp_path):
    rid = UUID_1
    body = b"price=19"
    http = make_http_raw("first", len(body), cl_override=9000)
    source = write_members(tmp_path / "oob.warc.gz", [
        make_warc_member(
            rid, http_raw=http, body=body, warc_cl_override=9000 + len(http)),
    ])
    with pytest.raises(ErrataArchiveError, match="truncated|out of bounds|does not match"):
        apply_errata(source, tmp_path / "out.warc.gz", {})


def test_cli_json_entry(tmp_path, capsys):
    from warcio.cli import main as warcio_cli_main

    source = write_three_visits(tmp_path / "input.warc.gz")
    destination = tmp_path / "cli-delivery.warc.gz"
    spec = json.dumps({UUID_1: [{"start": 6, "end": 8, "replacement": "21"}]})
    exit_code = warcio_cli_main([
        "errata", str(source), str(destination), "--errata-json", spec])
    assert exit_code is None  # warcio.cli.main does not sys.exit for errata
    assert destination.exists()
    rows = read_rows(destination)
    assert rows[0]["body"] == b"price=21"
    captured = capsys.readouterr().out
    assert UUID_1 in captured
    assert UUID_2 in captured


def test_errata_cli_module_main(tmp_path, capsys):
    from warcio.errata import main as errata_main

    source = write_three_visits(tmp_path / "input.warc.gz")
    destination = tmp_path / "errata-cli-delivery.warc.gz"
    spec = json.dumps({UUID_1: [(6, 8, "21")]})
    assert errata_main([str(source), str(destination), "--errata-json", spec]) == 0
    assert read_rows(destination)[0]["body"] == b"price=21"
    assert UUID_1 in capsys.readouterr().out
