"""Streaming WARC archive errata entry point.

This module implements a small, strict WARC 1.1 rewrite for the archive
correction workflow described in the warcio errata task.  It supports:

* HTTP/1.x ``200`` ``response`` records with an identity HTTP body; and
* ``revisit`` records using the ``identical-payload-digest`` profile which
  refer, by ``WARC-Refers-To`` record id, to an earlier complete response.

Errata are addressed by the *original* ``WARC-Record-ID``.  Every byte range
is interpreted against the original body captured by that particular visit.
A correction applied to a revisit therefore never changes the body replayed
by another visit that happened to share the same underlying payload.

The implementation is streaming: neither the input nor an 112 MiB body is
loaded into memory.  The delivered file is first written to a temporary file
in the destination directory and atomically renamed only after the complete
input and the generated delivery have passed strict checks.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import stat
import tempfile
import uuid
import zlib
from collections import namedtuple
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

from .exceptions import ArchiveLoadFailed


# ---------------------------------------------------------------------------
# Public data types and errors
# ---------------------------------------------------------------------------

CHUNK_SIZE = 1024 * 1024
RAW_GZIP_CHUNK = 64 * 1024
WARC_VERSION = b"WARC/1.1"
REVISIT_PROFILE_SUFFIX = "/revisit/identical-payload-digest"

SHA1_B32_PREFIX = "sha1:"


class ErrataError(ArchiveLoadFailed, ValueError):
    """Base class for all errata entry failures."""

    def __init__(self, reason: str, *, record_id: Optional[str] = None,
                 member: Optional[int] = None, offset: Optional[int] = None):
        self.reason = str(reason)
        self.record_id = record_id
        self.member = member
        self.offset = offset

        location = []
        if member is not None:
            location.append("gzip member #%d" % (member + 1))
        if offset is not None:
            location.append("file offset %d" % offset)
        if record_id:
            location.append("WARC-Record-ID %s" % record_id)

        message = self.reason
        if location:
            message += " [" + ", ".join(location) + "]"
        super(ErrataError, self).__init__(message)


class ErrataSpecificationError(ErrataError):
    """The caller's errata specification is invalid."""


class ErrataArchiveError(ErrataError):
    """The WARC/gzip archive is malformed or fails an integrity check."""


class ErrataPatch(namedtuple("ErrataPatch", ("start", "end", "replacement"))):
    """A half-open byte range ``[start, end)`` and its replacement bytes."""

    __slots__ = ()

    def __new__(cls, start: int, end: int, replacement: bytes):
        start = _as_index(start, "patch start")
        end = _as_index(end, "patch end")
        replacement = _as_bytes(replacement, "patch replacement")
        return super(ErrataPatch, cls).__new__(cls, start, end, replacement)


class ErrataIDMap(dict):
    """Old record id -> new record id mapping with tolerant id lookup.

    Keys are the exact ``WARC-Record-ID`` header values from the input (for
    example ``<urn:uuid:...>``).  Lookup with the bare ``urn:uuid:...``
    form also works.
    """

    def __getitem__(self, key: Any) -> str:
        try:
            return super(ErrataIDMap, self).__getitem__(key)
        except KeyError:
            wanted = canonical_record_id(key)
            for old_id, new_id in self.items():
                if canonical_record_id(old_id) == wanted:
                    return new_id
            raise

    def get(self, key: Any, default: Optional[str] = None) -> Optional[str]:
        try:
            return self[key]
        except KeyError:
            return default

    def __contains__(self, key: Any) -> bool:
        try:
            self[key]
        except KeyError:
            return False
        return True


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def canonical_record_id(record_id: Any) -> str:
    """Return the comparable form of a WARC record id.

    ``<urn:uuid:abc>`` and ``urn:uuid:abc`` normalize to ``urn:uuid:abc``.
    """
    if record_id is None:
        return ""
    if not isinstance(record_id, str):
        record_id = str(record_id)
    value = record_id.strip()
    if len(value) >= 2 and value.startswith("<") and value.endswith(">"):
        value = value[1:-1].strip()
    return value


def make_warc_record_id() -> str:
    return "<urn:uuid:%s>" % uuid.uuid4()


def _as_index(value: Any, what: str) -> int:
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ErrataSpecificationError("%s must be an integer, got %r" % (what, value)) from exc


def _as_bytes(value: Any, what: str) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, memoryview):
        return value.tobytes()
    if isinstance(value, str):
        return value.encode("utf-8")
    try:
        return bytes(value)
    except TypeError as exc:
        raise ErrataSpecificationError("%s must be bytes-like, got %r" % (what, type(value))) from exc


def _eol_strip(line: bytes) -> bytes:
    if line.endswith(b"\r\n"):
        return line[:-2]
    if line.endswith(b"\n"):
        return line[:-1]
    return line


def _digest_b32(digest: bytes) -> str:
    return SHA1_B32_PREFIX + base64.b32encode(digest).decode("ascii")


def _parse_sha1_b32(declared: bytes, *, record_id: Optional[str] = None,
                    what: str = "SHA1 payload digest") -> bytes:
    try:
        text = declared.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ErrataArchiveError("%s is not ASCII: %r" % (what, declared),
                                 record_id=record_id) from exc

    algo, separator, encoded = text.partition(":")
    if separator != ":" or algo.lower() != "sha1" or not encoded:
        raise ErrataArchiveError(
            "%s must be sha1:<base32>, got %r" % (what, text),
            record_id=record_id)

    padding = "=" * ((8 - (len(encoded) % 8)) % 8)
    try:
        raw = base64.b32decode(encoded + padding, casefold=True)
    except Exception as exc:
        raise ErrataArchiveError("%s has invalid Base32 encoding: %r" % (what, text),
                                 record_id=record_id) from exc
    if len(raw) != hashlib.sha1().digest_size:
        raise ErrataArchiveError(
            "%s contains %d SHA-1 bytes, expected 20: %r" % (what, len(raw), text),
            record_id=record_id)
    return raw


def _check_sha1(hasher: hashlib._Hash, declared: bytes, *, record_id: str,
                what: str) -> bytes:
    actual = hasher.digest()
    expected = _parse_sha1_b32(declared, record_id=record_id, what=what)
    if not hmac.compare_digest(actual, expected):
        raise ErrataArchiveError(
            "%s mismatch for record %s: declared %s, computed %s" % (
                what, record_id, declared.decode("ascii", "replace"),
                _digest_b32(actual)),
            record_id=record_id)
    return actual


# ---------------------------------------------------------------------------
# Errata specification normalization
# ---------------------------------------------------------------------------

def _patch_from_mapping(item: Mapping[str, Any]) -> ErrataPatch:
    start = item.get("start", item.get("offset", item.get("begin")))
    end = item.get("end", item.get("stop", item.get("finish")))
    length = item.get("length", item.get("size", item.get("len")))
    if end is None and start is not None and length is not None:
        end = _as_index(start, "patch start") + _as_index(length, "patch length")

    replacement = item.get("replacement", item.get("replace"))
    if replacement is None:
        replacement = item.get("data", item.get("bytes", item.get("content", item.get("value"))))
    if replacement is None and "replacement_base64" in item:
        replacement = base64.b64decode(item["replacement_base64"])
    elif replacement is None and "replacement_b64" in item:
        replacement = base64.b64decode(item["replacement_b64"])
    elif replacement is None and "replacement_hex" in item:
        replacement = bytes.fromhex(item["replacement_hex"])

    rng = item.get("range")
    if rng is not None and (start is None or end is None):
        if isinstance(rng, Mapping):
            start = rng.get("start", rng.get("offset", rng.get("begin")))
            end = rng.get("end", rng.get("stop", rng.get("finish")))
            rng_length = rng.get("length", rng.get("size"))
            if end is None and start is not None and rng_length is not None:
                end = _as_index(start, "range start") + _as_index(rng_length, "range length")
        elif isinstance(rng, (tuple, list)) and len(rng) == 2:
            start, end = rng
        else:
            raise ErrataSpecificationError("invalid range in patch specification: %r" % (rng,))

    if start is None or end is None or replacement is None:
        raise ErrataSpecificationError(
            "each patch needs start, end and replacement; got %r" % (dict(item),))
    return ErrataPatch(start, end, replacement)


_PATCH_LIST_KEYS = ("ranges", "patches", "corrections", "items")


def _expand_record_spec(record_id: Any, value: Any, add_patch: Any) -> bool:
    """Expand a record-level ``{record_id, ranges: [...]}`` specification."""
    if isinstance(value, Mapping):
        for key in _PATCH_LIST_KEYS:
            nested = value.get(key)
            if isinstance(nested, (list, tuple)):
                for patch in nested:
                    add_patch(record_id, patch)
                return True
    return False


def _patch_from_object(item: Any) -> ErrataPatch:
    if isinstance(item, ErrataPatch):
        return item
    if isinstance(item, Mapping):
        return _patch_from_mapping(item)
    if hasattr(item, "start") and hasattr(item, "end"):
        replacement = getattr(item, "replacement", None)
        if replacement is None:
            replacement = getattr(item, "data", None)
        return ErrataPatch(getattr(item, "start"), getattr(item, "end"), replacement or b"")
    if isinstance(item, (tuple, list)):
        if len(item) == 3:
            return ErrataPatch(item[0], item[1], item[2])
        if len(item) == 2 and isinstance(item[0], (tuple, list)) and len(item[0]) == 2:
            return ErrataPatch(item[0][0], item[0][1], item[1])
    raise ErrataSpecificationError("unsupported patch specification: %r" % (item,))


def _requested_record_ids(errata: Any) -> List[Any]:
    """Return record ids as supplied by the caller, for readable errors."""
    if errata is None:
        return []
    if isinstance(errata, Mapping):
        return list(errata.keys())
    if isinstance(errata, (list, tuple)):
        result = []
        for item in errata:
            if isinstance(item, Mapping):
                result.append(item.get("record_id", item.get("id", item.get("warc_record_id"))))
            elif hasattr(item, "record_id"):
                result.append(getattr(item, "record_id"))
            elif isinstance(item, (tuple, list)) and len(item) == 4:
                result.append(item[0])
        return [rid for rid in result if rid is not None]
    return []


def normalize_errata(errata: Any) -> Dict[str, List[ErrataPatch]]:
    """Normalize the caller's errata to ``canonical id -> sorted patches``.

    Accepted forms include a mapping of record id to a patch or list of
    patches, and a list of patch mappings/objects/tuples carrying
    ``record_id``.  JSON-style replacement strings are UTF-8 encoded; binary
    callers should pass ``bytes`` or Base64 fields.
    """
    if errata is None:
        return {}

    normalized: Dict[str, List[ErrataPatch]] = {}

    def add(record_id: Any, patch: Any) -> None:
        canon = canonical_record_id(record_id)
        if not canon:
            raise ErrataSpecificationError("errata record id is empty")
        normalized.setdefault(canon, []).append(_patch_from_object(patch))

    if isinstance(errata, Mapping):
        for record_id, value in errata.items():
            # Preserve the id even when its patch list is empty; an unknown id
            # must still be reported instead of being treated as "no errata".
            normalized.setdefault(canonical_record_id(record_id), [])
            if _expand_record_spec(record_id, value, add):
                continue
            if isinstance(value, (list, tuple)) and not (
                    len(value) == 3 and isinstance(value[2], (bytes, bytearray, memoryview, str))):
                # A list of patches.  A three-tuple/list whose third element
                # is replacement bytes is itself one patch, not a patch list.
                for patch in value:
                    add(record_id, patch)
            else:
                add(record_id, value)
        return normalized

    if isinstance(errata, (list, tuple)):
        for item in errata:
            record_id = None
            if isinstance(item, Mapping):
                record_id = item.get("record_id", item.get("id", item.get("warc_record_id")))
            elif hasattr(item, "record_id"):
                record_id = getattr(item, "record_id")
            elif isinstance(item, (tuple, list)) and len(item) == 4:
                record_id, start, end, replacement = item
                add(record_id, (start, end, replacement))
                continue
            if record_id is None:
                raise ErrataSpecificationError(
                    "patch list items must include record_id; got %r" % (item,))
            if isinstance(item, Mapping) and _expand_record_spec(record_id, item, add):
                continue
            add(record_id, item)
        return normalized

    raise ErrataSpecificationError(
        "errata must be a mapping of WARC-Record-ID to patches or a list of patches; "
        "got %s" % type(errata).__name__)


def validate_patches(patches: Sequence[ErrataPatch], body_length: int,
                     record_id: str) -> List[ErrataPatch]:
    """Validate ranges against one capture's original body and sort them."""
    ordered = sorted(patches, key=lambda p: (p.start, p.end))
    previous_end: Optional[int] = None
    for position, patch in enumerate(ordered):
        if patch.start < 0 or patch.end <= patch.start:
            raise ErrataArchiveError(
                "errata range [%d, %d) for record %s is invalid: ranges must be "
                "zero-based half-open and contain at least one original byte" % (
                    patch.start, patch.end, record_id),
                record_id=record_id)
        if patch.end > body_length:
            raise ErrataArchiveError(
                "errata range [%d, %d) for record %s extends beyond the original "
                "capture body length %d" % (patch.start, patch.end, record_id, body_length),
                record_id=record_id)
        if previous_end is not None and patch.start < previous_end:
            raise ErrataArchiveError(
                "errata ranges for record %s overlap: previous range ends at %d and "
                "range [%d, %d) starts at %d" % (
                    record_id, previous_end, patch.start, patch.end, patch.start),
                record_id=record_id)
        previous_end = patch.end
    return ordered


# ---------------------------------------------------------------------------
# Strict streaming gzip member reader
# ---------------------------------------------------------------------------

class StrictGzipMember:
    """Read exactly one concatenated gzip member with bounded output buffers.

    The reader uses ``zlib`` with the gzip wrapper.  Unlike a naive
    ``decompress(chunk)`` call, output is limited per pump so a highly
    compressible 112 MiB member cannot materialize the whole body in one
    bytes object.
    """

    def __init__(self, fileobj: Any, index: int, start: int):
        self.f = fileobj
        self.index = index
        self.start = start
        self.decompressor = zlib.decompressobj(zlib.MAX_WBITS | 16)
        self._out = bytearray()
        self._input_tail = b""
        self._raw_read = 0
        self.eof = False
        self.member_end: Optional[int] = None

    def _error(self, message: str) -> None:
        raise ErrataArchiveError(
            message, member=self.index, offset=self.start)

    def location(self) -> str:
        return "gzip member #%d at byte offset %d" % (self.index + 1, self.start)

    def _mark_eof(self) -> None:
        self.eof = True
        unused = self.decompressor.unused_data or b""
        # Every raw byte read for this member is either consumed by zlib or
        # is the first byte(s) of a following member returned as unused.
        self.member_end = self.start + self._raw_read - len(unused)

    def _pump(self) -> None:
        while True:
            if self._input_tail:
                data = self._input_tail
                self._input_tail = b""
            else:
                data = self.f.read(RAW_GZIP_CHUNK)
                if not data:
                    if self.decompressor.eof:
                        self._mark_eof()
                        return
                    self._error(
                        "truncated gzip member: compressed stream or the 8-byte "
                        "CRC32/ISIZE trailer is incomplete")
                self._raw_read += len(data)

            try:
                piece = self.decompressor.decompress(data, CHUNK_SIZE)
            except zlib.error as exc:
                self._error("gzip decompression or checksum verification failed: %s" % exc)

            tail = self.decompressor.unconsumed_tail
            if tail:
                self._input_tail = tail
            if piece:
                self._out.extend(piece)

            if self.decompressor.eof:
                self._mark_eof()
                return
            if piece:
                return
            # No decompressed output yet; keep feeding the member.

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            parts = []
            while True:
                chunk = self.read(CHUNK_SIZE)
                if not chunk:
                    break
                parts.append(chunk)
            return b"".join(parts)
        if size == 0:
            return b""

        result = bytearray()
        while len(result) < size:
            if not self._out:
                if self.eof:
                    break
                self._pump()
            if not self._out:
                break
            take = min(size - len(result), len(self._out))
            result.extend(self._out[:take])
            del self._out[:take]
        return bytes(result)

    def readline(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        while b"\n" not in self._out:
            if self.eof:
                break
            self._pump()
        newline = self._out.find(b"\n")
        if newline < 0:
            line = bytes(self._out)
            self._out.clear()
            return line
        line = bytes(self._out[:newline + 1])
        del self._out[:newline + 1]
        return line

    def finish(self) -> None:
        """Drain all decompressed bytes and validate the gzip trailer."""
        while self.read(CHUNK_SIZE):
            pass
        if not self.eof:
            self._error("gzip member did not reach a valid end-of-stream/trailer")


# ---------------------------------------------------------------------------
# WARC/HTTP header parsing and archive scanning
# ---------------------------------------------------------------------------

HeaderLine = namedtuple("HeaderLine", ("name", "value", "raw"))
ParsedBlock = namedtuple("ParsedBlock", ("first", "lines", "raw"))


class RecordInfo:
    def __init__(self, index: int, old_id: str, canonical_id: str,
                 rec_type: str, member_start: int):
        self.index = index
        self.old_id = old_id
        self.canonical_id = canonical_id
        self.rec_type = rec_type
        self.member_start = member_start
        self.member_end = -1

        self.warc_first = b""
        self.warc_lines: List[HeaderLine] = []
        self.warc_raw = b""
        self.warc_length = -1
        self.warc_digest: Optional[bytes] = None
        self.block_digest: Optional[bytes] = None

        self.http_first = b""
        self.http_lines: List[HeaderLine] = []
        self.http_raw = b""
        self.http_cl: Optional[int] = None
        self.http_status: Optional[str] = None

        self.body_length = 0
        self.payload_digest_decl: Optional[bytes] = None
        self.payload_digest_raw: Optional[bytes] = None
        self.block_digest_raw: Optional[bytes] = None

        self.reference: Optional[bytes] = None
        self.ref_canonical: Optional[str] = None
        self.ref_index: Optional[int] = None
        self.profile: Optional[str] = None

        self.patches: List[ErrataPatch] = []
        self.new_id: Optional[str] = None


def _header_value(lines: Sequence[HeaderLine], name: bytes) -> Optional[bytes]:
    for line in lines:
        if line.name == name:
            return line.value
    return None


def _header_values(lines: Sequence[HeaderLine], name: bytes) -> List[bytes]:
    return [line.value for line in lines if line.name == name]


def _parse_header_line(line: bytes, context: str) -> HeaderLine:
    body = _eol_strip(line)
    if b":" not in body:
        raise ErrataArchiveError("malformed header line in %s: %r" % (context, line[:120]))
    name, value = body.split(b":", 1)
    return HeaderLine(name=name.strip().lower(), value=value.strip(), raw=line)


def _read_header_block(member: StrictGzipMember, first_line: bytes,
                       context: str) -> ParsedBlock:
    raw = bytearray(first_line)
    lines: List[HeaderLine] = []
    while True:
        line = member.readline()
        if not line:
            raise ErrataArchiveError("truncated %s header block" % context)
        raw.extend(line)
        if _eol_strip(line) == b"":
            break
        lines.append(_parse_header_line(line, context))
    return ParsedBlock(first=first_line, lines=lines, raw=bytes(raw))


def _parse_content_length(value: bytes, context: str, record_id: Optional[str]) -> int:
    text = value.decode("ascii", "replace").strip()
    if not re_full_digits(text):
        raise ErrataArchiveError(
            "%s has invalid Content-Length %r" % (context, text), record_id=record_id)
    return int(text)


def re_full_digits(text: str) -> bool:
    return bool(text) and all("0" <= ch <= "9" for ch in text)


_FORBIDDEN_HTTP_HEADERS = {
    b"transfer-encoding": "transfer encoding is not supported by this errata entry",
    b"content-md5": "HTTP body checksum fields dependent on the original body are not supported",
    b"digest": "HTTP digest fields dependent on the original body are not supported",
    b"want-digest": "HTTP digest negotiation fields are not supported",
}


def _check_http_headers(http_block: ParsedBlock, record_id: str) -> Tuple[int, str]:
    status_text = _eol_strip(http_block.first).decode("iso-8859-1", "replace")
    parts = status_text.split(" ")
    if len(parts) < 2 or not parts[0].startswith("HTTP/1.") or parts[1] != "200":
        raise ErrataArchiveError(
            "unsupported HTTP status line for record %s: %r (only HTTP/1.x 200 is supported)" % (
                record_id, status_text),
            record_id=record_id)

    cl_values = _header_values(http_block.lines, b"content-length")
    if len(cl_values) != 1:
        raise ErrataArchiveError(
            "record %s must have exactly one explicit HTTP Content-Length header, found %d" % (
                record_id, len(cl_values)),
            record_id=record_id)
    http_cl = _parse_content_length(cl_values[0], "HTTP Content-Length", record_id)
    if http_cl < 0:
        raise ErrataArchiveError("negative HTTP Content-Length for record %s" % record_id,
                                 record_id=record_id)

    for line in http_block.lines:
        if line.name in _FORBIDDEN_HTTP_HEADERS:
            raise ErrataArchiveError(
                "record %s: %s (header %s)" % (
                    record_id, _FORBIDDEN_HTTP_HEADERS[line.name],
                    line.name.decode("ascii", "replace")),
                record_id=record_id)
        if line.name == b"content-encoding" and line.value.lower() not in (b"", b"identity"):
            raise ErrataArchiveError(
                "record %s uses Content-Encoding: %s; errata ranges refer to the "
                "unencoded HTTP body and content coding is not supported" % (
                    record_id, line.value.decode("ascii", "replace")),
                record_id=record_id)

    return http_cl, status_text


def _scan_response_body(member: StrictGzipMember, info: RecordInfo) -> None:
    payload_hasher = hashlib.sha1()
    block_hasher = hashlib.sha1(info.http_raw)
    remaining = info.body_length
    while remaining > 0:
        chunk = member.read(min(CHUNK_SIZE, remaining))
        if not chunk:
            raise ErrataArchiveError(
                "complete response body for record %s is truncated: expected %d body bytes "
                "but the gzip/WARC stream ended early" % (info.old_id, info.body_length),
                record_id=info.old_id, member=info.index, offset=info.member_start)
        payload_hasher.update(chunk)
        block_hasher.update(chunk)
        remaining -= len(chunk)

    if info.payload_digest_decl is None:
        raise ErrataArchiveError("response record %s is missing WARC-Payload-Digest" % info.old_id,
                                 record_id=info.old_id)
    info.payload_digest_raw = _check_sha1(
        payload_hasher, info.payload_digest_decl, record_id=info.old_id,
        what="WARC-Payload-Digest")

    if info.block_digest is not None:
        info.block_digest_raw = _check_sha1(
            block_hasher, info.block_digest, record_id=info.old_id,
            what="WARC-Block-Digest")


def _scan_revisit_block_digest(info: RecordInfo) -> None:
    if info.block_digest is not None:
        hasher = hashlib.sha1(info.http_raw)
        info.block_digest_raw = _check_sha1(
            hasher, info.block_digest, record_id=info.old_id, what="WARC-Block-Digest")


def _parse_record(member: StrictGzipMember, index: int, start: int,
                  errata_map: Mapping[str, Sequence[ErrataPatch]],
                  id_index: Dict[str, RecordInfo]) -> RecordInfo:
    context = "gzip member #%d at offset %d" % (index + 1, start)

    warc_first = member.readline()
    if not warc_first:
        raise ErrataArchiveError("empty gzip member at %s; expected a WARC/1.1 record" % context,
                                 member=index, offset=start)
    if not warc_first.startswith(b"WARC/"):
        raise ErrataArchiveError(
            "invalid WARC status line at %s: %r; expected WARC/1.1" % (
                context, _eol_strip(warc_first)[:80]),
            member=index, offset=start)

    warc_block = _read_header_block(member, warc_first, "WARC")

    id_values = _header_values(warc_block.lines, b"warc-record-id")
    if len(id_values) != 1:
        raise ErrataArchiveError(
            "WARC record at %s must contain exactly one WARC-Record-ID, found %d" % (
                context, len(id_values)), member=index, offset=start)
    old_id = id_values[0].decode("utf-8", "replace").strip()
    canon_id = canonical_record_id(old_id)
    if not canon_id:
        raise ErrataArchiveError("WARC-Record-ID at %s is empty" % context,
                                 member=index, offset=start)
    if canon_id in id_index:
        raise ErrataArchiveError(
            "duplicate WARC-Record-ID %s at %s; archive ids must be unique" % (old_id, context),
            record_id=old_id, member=index, offset=start)

    rec_type_value = _header_value(warc_block.lines, b"warc-type")
    if rec_type_value is None:
        raise ErrataArchiveError("WARC record %s is missing WARC-Type" % old_id,
                                 record_id=old_id, member=index, offset=start)
    rec_type = rec_type_value.decode("ascii", "replace").strip()
    if rec_type not in ("response", "revisit"):
        raise ErrataArchiveError(
            "record %s has unsupported WARC-Type %r; this entry supports only HTTP 200 "
            "response and identical-payload-digest revisit records" % (old_id, rec_type),
            record_id=old_id, member=index, offset=start)

    warc_cl_values = _header_values(warc_block.lines, b"content-length")
    if len(warc_cl_values) != 1:
        raise ErrataArchiveError(
            "record %s must have exactly one WARC Content-Length, found %d" % (
                old_id, len(warc_cl_values)), record_id=old_id, member=index, offset=start)
    warc_length = _parse_content_length(warc_cl_values[0], "WARC Content-Length", old_id)

    info = RecordInfo(index, old_id, canon_id, rec_type, start)
    info.warc_first = warc_block.first
    info.warc_lines = warc_block.lines
    info.warc_raw = warc_block.raw
    info.warc_length = warc_length
    info.warc_digest = _header_value(warc_block.lines, b"warc-block-digest")
    info.block_digest = info.warc_digest
    info.payload_digest_decl = _header_value(warc_block.lines, b"warc-payload-digest")

    http_first = member.readline()
    if not http_first:
        raise ErrataArchiveError("record %s is missing its HTTP response status line" % old_id,
                                 record_id=old_id, member=index, offset=start)
    http_block = _read_header_block(member, http_first, "HTTP response")
    info.http_first = http_block.first
    info.http_lines = http_block.lines
    info.http_raw = http_block.raw
    info.http_cl, info.http_status = _check_http_headers(http_block, old_id)

    warc_content_consumed = len(info.http_raw)
    if warc_length < warc_content_consumed:
        raise ErrataArchiveError(
            "WARC Content-Length %d for record %s is smaller than its HTTP header block "
            "length %d; WARC content block is out of bounds" % (
                warc_length, old_id, warc_content_consumed),
            record_id=old_id, member=index, offset=start)

    if rec_type == "response":
        info.body_length = warc_length - warc_content_consumed
        if info.http_cl != info.body_length:
            raise ErrataArchiveError(
                "HTTP Content-Length %d for complete response record %s does not match its "
                "actual unencoded body length %d" % (
                    info.http_cl, old_id, info.body_length),
                record_id=old_id, member=index, offset=start)
        _scan_response_body(member, info)

    else:  # revisit
        extra = warc_length - warc_content_consumed
        if extra != 0:
            raise ErrataArchiveError(
                "revisit record %s contains %d bytes after its HTTP header block; an "
                "identical-payload revisit must contain only this visit's HTTP headers" % (
                    old_id, extra),
                record_id=old_id, member=index, offset=start)

        profile = _header_value(warc_block.lines, b"warc-profile")
        if profile is None:
            raise ErrataArchiveError("revisit record %s is missing WARC-Profile" % old_id,
                                     record_id=old_id, member=index, offset=start)
        info.profile = profile.decode("ascii", "replace").strip()
        if not info.profile.endswith(REVISIT_PROFILE_SUFFIX):
            raise ErrataArchiveError(
                "revisit record %s uses unsupported profile %r; expected %s" % (
                    old_id, info.profile, REVISIT_PROFILE_SUFFIX),
                record_id=old_id, member=index, offset=start)

        reference = _header_value(warc_block.lines, b"warc-refers-to")
        if reference is None:
            reference = _header_value(warc_block.lines, b"warc-refers-to-record-id")
        if reference is None:
            raise ErrataArchiveError(
                "revisit record %s has no WARC-Refers-To record id reference" % old_id,
                record_id=old_id, member=index, offset=start)
        info.reference = reference
        info.ref_canonical = canonical_record_id(reference.decode("utf-8", "replace"))
        target = id_index.get(info.ref_canonical)
        if target is None:
            raise ErrataArchiveError(
                "revisit record %s references missing earlier WARC-Record-ID %s" % (
                    old_id, reference.decode("utf-8", "replace")),
                record_id=old_id, member=index, offset=start)
        if target.rec_type != "response":
            raise ErrataArchiveError(
                "revisit record %s references %s which is a %s record, not a complete "
                "HTTP response" % (old_id, target.old_id, target.rec_type),
                record_id=old_id, member=index, offset=start)
        info.ref_index = target.index

        if info.payload_digest_decl is None:
            raise ErrataArchiveError("revisit record %s is missing WARC-Payload-Digest" % old_id,
                                     record_id=old_id)
        revisit_digest_raw = _parse_sha1_b32(
            info.payload_digest_decl, record_id=old_id, what="revisit WARC-Payload-Digest")
        if target.payload_digest_raw is None or not hmac.compare_digest(
                revisit_digest_raw, target.payload_digest_raw):
            raise ErrataArchiveError(
                "revisit record %s payload digest %s does not match referenced response %s "
                "body digest %s" % (
                    old_id, info.payload_digest_decl.decode("ascii", "replace"),
                    target.old_id, _digest_b32(target.payload_digest_raw or b"")),
                record_id=old_id, member=index, offset=start)

        if info.http_cl != target.body_length:
            raise ErrataArchiveError(
                "revisit record %s HTTP Content-Length %d does not match referenced response "
                "%s body length %d" % (
                    old_id, info.http_cl, target.old_id, target.body_length),
                record_id=old_id, member=index, offset=start)

        _scan_revisit_block_digest(info)

    patches = errata_map.get(canon_id, [])
    capture_length = info.body_length if rec_type == "response" else id_index[
        info.ref_canonical].body_length
    info.patches = validate_patches(patches, capture_length, old_id)

    id_index[canon_id] = info
    return info


def scan_archive(path: os.PathLike | str,
                 errata_map: Optional[Mapping[str, Sequence[ErrataPatch]]] = None
                 ) -> List[RecordInfo]:
    """Strictly scan and validate an archive, returning lightweight metadata."""
    errata_map = errata_map or {}
    records: List[RecordInfo] = []
    id_index: Dict[str, RecordInfo] = {}
    requested = set(errata_map.keys())

    with open(path, "rb", buffering=1 << 20) as fileobj:
        index = 0
        while True:
            start = fileobj.tell()
            magic = fileobj.read(2)
            if not magic:
                break
            if len(magic) != 2 or magic != b"\x1f\x8b":
                found = magic.hex() if magic else "<eof>"
                raise ErrataArchiveError(
                    "invalid gzip member at byte offset %d: expected magic bytes 1f8b, "
                    "found %s" % (start, found), offset=start)
            fileobj.seek(start)

            member = StrictGzipMember(fileobj, index, start)
            try:
                info = _parse_record(member, index, start, errata_map, id_index)
                member.finish()
                if member.member_end is not None:
                    fileobj.seek(member.member_end)
            except ErrataError:
                raise
            except Exception as exc:
                raise ErrataArchiveError(
                    "failed to parse gzip member #%d at offset %d: %s" % (
                        index + 1, start, exc), member=index, offset=start) from exc

            records.append(info)
            index += 1

    if not records:
        raise ErrataArchiveError("archive %r contains no WARC records" % os.fspath(path))

    missing = requested - set(id_index)
    if missing:
        missing_sorted = sorted(missing)
        error = ErrataError(
            "no WARC-Record-ID found for errata id(s): %s" % ", ".join(missing_sorted))
        error.missing_ids = missing_sorted  # type: ignore[attr-defined]
        raise error
    return records


# ---------------------------------------------------------------------------
# Header rewriting and streaming patch application
# ---------------------------------------------------------------------------

def _serialize_headers(first_raw: bytes, lines: Sequence[HeaderLine],
                       overrides: Mapping[bytes, Tuple[bytes, bytes]],
                       drop: Sequence[bytes] = (),
                       version: bytes = WARC_VERSION) -> bytes:
    """Serialize a WARC/HTTP header block with targeted replacements."""
    drop_set = {name.lower() for name in drop}
    out = bytearray()
    if first_raw.startswith(b"WARC/"):
        out.extend(version + b"\r\n")
    else:
        out.extend(_eol_strip(first_raw) + b"\r\n")

    replaced = set()
    for line in lines:
        name = line.name.lower()
        if name in drop_set:
            continue
        if name in overrides:
            canonical_name = overrides[name][0]
            value = overrides[name][1]
            out.extend(canonical_name + b": " + value + b"\r\n")
            replaced.add(name)
        else:
            out.extend(_eol_strip(line.raw) + b"\r\n")

    for name, (canonical_name, value) in overrides.items():
        if name not in replaced:
            out.extend(canonical_name + b": " + value + b"\r\n")

    out.extend(b"\r\n")
    return bytes(out)


def rewrite_http_content_length(http_first: bytes, http_lines: Sequence[HeaderLine],
                                new_length: int) -> bytes:
    overrides = {b"content-length": (b"Content-Length", str(new_length).encode("ascii"))}
    return _serialize_headers(http_first, http_lines, overrides)


def rewrite_warc_headers(info: RecordInfo, new_id: str,
                         overrides: Optional[Mapping[bytes, Tuple[bytes, bytes]]] = None,
                         drop: Sequence[bytes] = ()) -> bytes:
    base: Dict[bytes, Tuple[bytes, bytes]] = {
        b"warc-record-id": (b"WARC-Record-ID", new_id.encode("utf-8")),
    }
    if overrides:
        base.update(overrides)
    return _serialize_headers(info.warc_first, info.warc_lines, base, drop=drop,
                              version=WARC_VERSION)


class GzipMemberSink:
    """Write one WARC physical record as one independent gzip member."""

    def __init__(self, raw_file: Any, compresslevel: int = 9):
        self.raw_file = raw_file
        self.compressor = zlib.compressobj(
            compresslevel, zlib.DEFLATED, zlib.MAX_WBITS + 16)
        self.closed = False

    def write(self, data: bytes) -> int:
        if data:
            self.raw_file.write(self.compressor.compress(data))
        return len(data)

    def close(self) -> None:
        if not self.closed:
            self.raw_file.write(self.compressor.flush())
            self.closed = True

    def __enter__(self) -> "GzipMemberSink":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is None:
            self.close()


def open_body_member(source: Any, info: RecordInfo) -> StrictGzipMember:
    """Seek a fresh input handle to a record and parse its headers to body."""
    source.seek(info.member_start)
    member = StrictGzipMember(source, info.index, info.member_start)

    warc_first = member.readline()
    if not warc_first.startswith(b"WARC/"):
        raise ErrataArchiveError("could not reopen WARC record %s" % info.old_id,
                                 record_id=info.old_id)
    _read_header_block(member, warc_first, "WARC")

    http_first = member.readline()
    if not http_first:
        raise ErrataArchiveError("could not reopen HTTP headers for %s" % info.old_id,
                                 record_id=info.old_id)
    _read_header_block(member, http_first, "HTTP response")
    return member


def iter_patched_body(member: StrictGzipMember, body_length: int,
                      patches: Sequence[ErrataPatch]) -> Iterator[bytes]:
    """Yield the corrected body while reading the original in bounded chunks."""
    ordered = sorted(patches, key=lambda p: (p.start, p.end))
    position = 0

    def copy_range(length: int) -> Iterator[bytes]:
        nonlocal position
        remaining = length
        while remaining > 0:
            chunk = member.read(min(CHUNK_SIZE, remaining))
            if not chunk:
                raise ErrataArchiveError(
                    "unexpected end while applying errata to record body",
                    record_id=None, member=member.index, offset=member.start)
            yield chunk
            remaining -= len(chunk)
        position += length

    for patch in ordered:
        gap = patch.start - position
        if gap > 0:
            yield from copy_range(gap)
        yield patch.replacement
        skip = patch.end - patch.start
        if skip > 0:
            # Discard the original bytes replaced by this patch.
            remaining = skip
            while remaining > 0:
                chunk = member.read(min(CHUNK_SIZE, remaining))
                if not chunk:
                    raise ErrataArchiveError(
                        "unexpected end while skipping replaced bytes",
                        member=member.index, offset=member.start)
                remaining -= len(chunk)
        position = patch.end

    if position < body_length:
        yield from copy_range(body_length - position)


def patched_digests(member: StrictGzipMember, body_length: int,
                    patches: Sequence[ErrataPatch], http_prefix: bytes
                    ) -> Tuple[str, str]:
    payload_hasher = hashlib.sha1()
    block_hasher = hashlib.sha1(http_prefix)
    for chunk in iter_patched_body(member, body_length, patches):
        payload_hasher.update(chunk)
        block_hasher.update(chunk)
    return _digest_b32(payload_hasher.digest()), _digest_b32(block_hasher.digest())


def copy_body_to_sink(member: StrictGzipMember, body_length: int,
                      sink: GzipMemberSink) -> None:
    remaining = body_length
    while remaining > 0:
        chunk = member.read(min(CHUNK_SIZE, remaining))
        if not chunk:
            raise ErrataArchiveError("unexpected end while copying response body",
                                     member=member.index, offset=member.start)
        sink.write(chunk)
        remaining -= len(chunk)


# ---------------------------------------------------------------------------
# Delivery writing
# ---------------------------------------------------------------------------

_DROP_REVISIT_METADATA = (
    b"warc-profile",
    b"warc-refers-to",
    b"warc-refers-to-record-id",
    b"warc-refers-to-target-uri",
    b"warc-refers-to-date",
)


def _patch_length_delta(patches: Sequence[ErrataPatch]) -> int:
    return sum(len(p.replacement) - (p.end - p.start) for p in patches)


def _write_response_record(out_file: Any, source: Any, info: RecordInfo) -> None:
    if not info.patches:
        warc_headers = rewrite_warc_headers(info, info.new_id or make_warc_record_id())
        with GzipMemberSink(out_file) as gzip_sink:
            gzip_sink.write(warc_headers)
            gzip_sink.write(info.http_raw)
            member = open_body_member(source, info)
            try:
                copy_body_to_sink(member, info.body_length, gzip_sink)
            finally:
                # The member object owns no file; dropping it releases buffers.
                del member
            gzip_sink.write(b"\r\n\r\n")
        return

    new_body_length = info.body_length + _patch_length_delta(info.patches)
    http_out = rewrite_http_content_length(info.http_first, info.http_lines, new_body_length)

    digest_member = open_body_member(source, info)
    try:
        payload_digest, block_digest = patched_digests(
            digest_member, info.body_length, info.patches, http_out)
    finally:
        del digest_member

    warc_headers = rewrite_warc_headers(info, info.new_id or make_warc_record_id(), overrides={
        b"warc-type": (b"WARC-Type", b"response"),
        b"content-length": (b"Content-Length", str(len(http_out) + new_body_length).encode("ascii")),
        b"warc-payload-digest": (b"WARC-Payload-Digest", payload_digest.encode("ascii")),
        b"warc-block-digest": (b"WARC-Block-Digest", block_digest.encode("ascii")),
    })

    write_member = open_body_member(source, info)
    try:
        with GzipMemberSink(out_file) as gzip_sink:
            gzip_sink.write(warc_headers)
            gzip_sink.write(http_out)
            for chunk in iter_patched_body(write_member, info.body_length, info.patches):
                gzip_sink.write(chunk)
            gzip_sink.write(b"\r\n\r\n")
    finally:
        del write_member


def _write_preserved_revisit(out_file: Any, info: RecordInfo, target: RecordInfo) -> None:
    assert info.ref_canonical is not None
    assert target.new_id is not None
    overrides: Dict[bytes, Tuple[bytes, bytes]] = {}
    if _header_value(info.warc_lines, b"warc-refers-to") is not None:
        overrides[b"warc-refers-to"] = (b"WARC-Refers-To", target.new_id.encode("utf-8"))
    if _header_value(info.warc_lines, b"warc-refers-to-record-id") is not None:
        overrides[b"warc-refers-to-record-id"] = (
            b"WARC-Refers-To-Record-ID", target.new_id.encode("utf-8"))

    warc_headers = rewrite_warc_headers(
        info, info.new_id or make_warc_record_id(), overrides=overrides)
    with GzipMemberSink(out_file) as gzip_sink:
        gzip_sink.write(warc_headers)
        gzip_sink.write(info.http_raw)
        gzip_sink.write(b"\r\n\r\n")


def _write_materialized_revisit(out_file: Any, source: Any, info: RecordInfo,
                                target: RecordInfo) -> None:
    assert info.ref_canonical is not None

    if info.patches:
        new_body_length = target.body_length + _patch_length_delta(info.patches)
        http_out = rewrite_http_content_length(
            info.http_first, info.http_lines, new_body_length)

        digest_member = open_body_member(source, target)
        try:
            payload_digest, block_digest = patched_digests(
                digest_member, target.body_length, info.patches, http_out)
        finally:
            del digest_member
        body_patches = info.patches
    else:
        # This visit was not corrected, but its shared target access was.
        # It must still replay the ORIGINAL target body, so materialize it
        # as a standalone response instead of pointing at the corrected target.
        new_body_length = target.body_length
        http_out = info.http_raw
        digest_member = open_body_member(source, target)
        try:
            payload_digest, block_digest = patched_digests(
                digest_member, target.body_length, (), http_out)
        finally:
            del digest_member
        body_patches = ()

    warc_headers = rewrite_warc_headers(
        info, info.new_id or make_warc_record_id(), overrides={
            b"warc-type": (b"WARC-Type", b"response"),
            b"content-length": (
                b"Content-Length", str(len(http_out) + new_body_length).encode("ascii")),
            b"warc-payload-digest": (b"WARC-Payload-Digest", payload_digest.encode("ascii")),
            b"warc-block-digest": (b"WARC-Block-Digest", block_digest.encode("ascii")),
        }, drop=_DROP_REVISIT_METADATA)

    write_member = open_body_member(source, target)
    try:
        with GzipMemberSink(out_file) as gzip_sink:
            gzip_sink.write(warc_headers)
            gzip_sink.write(http_out)
            for chunk in iter_patched_body(write_member, target.body_length, body_patches):
                gzip_sink.write(chunk)
            gzip_sink.write(b"\r\n\r\n")
    finally:
        del write_member


def _check_distinct_paths(input_path: str, output_path: str) -> None:
    input_abs = os.path.abspath(os.fspath(input_path))
    output_abs = os.path.abspath(os.fspath(output_path))
    if input_abs == output_abs:
        raise ErrataSpecificationError(
            "delivery path must differ from the original archive path: %s" % input_abs)
    if os.path.exists(output_abs) and os.path.exists(input_abs):
        try:
            if os.path.samefile(input_abs, output_abs):
                raise ErrataSpecificationError(
                    "delivery path %s is the same file as input %s" % (output_abs, input_abs))
        except OSError:
            pass


def apply_errata(archive_path: os.PathLike | str,
                 output_path: os.PathLike | str,
                 errata: Any = None,
                 *,
                 verify_output: bool = True) -> ErrataIDMap:
    """Apply byte-range errata to a local WARC archive and write a new delivery.

    :param archive_path: original, read-only input WARC 1.1 gzip archive.
    :param output_path: destination path different from ``archive_path``.  A
        temporary file in the destination directory is atomically renamed
        here only after success.
    :param errata: mapping of original ``WARC-Record-ID`` to one patch or a
        list of ``(start, end, replacement)`` / mapping patches.  Patch ranges
        are zero-based half-open ranges in that visit's original body.
    :param verify_output: strictly re-scan the generated temporary delivery
        before publishing it.
    :return: :class:`ErrataIDMap` mapping every original record id to its new
        unique delivery record id.
    """
    input_path = os.fspath(archive_path)
    destination = os.fspath(output_path)
    _check_distinct_paths(input_path, destination)

    patches_by_id = normalize_errata(errata)
    # Scan and fully validate the original before creating the delivery temp.
    try:
        records = scan_archive(input_path, patches_by_id)
    except ErrataError as exc:
        missing_canonical = getattr(exc, "missing_ids", None)
        if missing_canonical:
            displayed = [
                str(rid) for rid in _requested_record_ids(errata)
                if canonical_record_id(rid) in set(missing_canonical)
            ]
            raise ErrataError(
                "no WARC-Record-ID found for errata id(s): %s" % (
                    ", ".join(displayed) if displayed else ", ".join(missing_canonical))) from exc
        raise

    destination_abs = os.path.abspath(destination)
    output_dir = os.path.dirname(destination_abs) or "."
    os.makedirs(output_dir, exist_ok=True)

    fd, temporary_name = tempfile.mkstemp(
        prefix=".warcio-errata-", suffix=".warc.gz.tmp", dir=output_dir)
    try:
        if os.path.exists(destination_abs):
            temporary_mode = stat.S_IMODE(os.stat(destination_abs).st_mode)
        else:
            current_umask = os.umask(0)
            os.umask(current_umask)
            temporary_mode = 0o666 & ~current_umask
        os.fchmod(fd, temporary_mode)
    except OSError:
        # mkstemp's 0600 mode is still safe; publication can proceed.
        pass
    output_file: Optional[Any] = None
    source: Optional[Any] = None
    committed = False
    id_map = ErrataIDMap()

    try:
        output_file = os.fdopen(fd, "wb", buffering=1 << 20)
        source = open(input_path, "rb", buffering=1 << 20)

        records_by_index = {record.index: record for record in records}
        for info in records:
            new_id = make_warc_record_id()
            info.new_id = new_id
            id_map[info.old_id] = new_id

            if info.rec_type == "response":
                _write_response_record(output_file, source, info)
            else:
                assert info.ref_index is not None
                target = records_by_index[info.ref_index]
                # Preserve a revisit reference only when its referenced output
                # response still contains exactly the original shared body.
                if not info.patches and not target.patches:
                    _write_preserved_revisit(output_file, info, target)
                else:
                    _write_materialized_revisit(output_file, source, info, target)

        output_file.flush()
        os.fsync(output_file.fileno())
        output_file.close()
        output_file = None

        if verify_output:
            verified = scan_archive(temporary_name, None)
            if len(verified) != len(records):
                raise ErrataArchiveError(
                    "generated delivery contains %d records but input contained %d" % (
                        len(verified), len(records)))
            expected_new_ids = list(id_map.values())
            actual_new_ids = [record.old_id for record in verified]
            if actual_new_ids != expected_new_ids:
                raise ErrataArchiveError(
                    "generated delivery record order/ids do not match the errata mapping")

        os.replace(temporary_name, destination_abs)
        committed = True
        return id_map

    except BaseException:
        # Never leave a partial delivery at the requested destination.  The
        # temporary file is removed; an existing destination is untouched
        # because os.replace has not run.
        if output_file is not None:
            try:
                output_file.close()
            except Exception:
                pass
        if not committed:
            try:
                os.unlink(temporary_name)
            except OSError:
                pass
        raise
    finally:
        if source is not None:
            try:
                source.close()
            except Exception:
                pass


# Verb-first aliases for callers that prefer those names.
apply_archive_errata = apply_errata
correct_warc_archive = apply_errata
rewrite_warc_with_errata = apply_errata


# ---------------------------------------------------------------------------
# CLI support
# ---------------------------------------------------------------------------

def load_errata_spec(path: Optional[str] = None, inline_json: Optional[str] = None) -> Dict[str, Any]:
    import json

    if path:
        with open(path, "r", encoding="utf-8") as handle:
            spec = json.load(handle)
    elif inline_json is not None:
        spec = json.loads(inline_json)
    else:
        return {}

    def convert_patch(item: Any) -> Any:
        if isinstance(item, dict):
            if "replacement" in item and isinstance(item["replacement"], str):
                item = dict(item)
                item["replacement"] = item["replacement"].encode("utf-8")
            for key in ("replacement_base64", "replacement_b64"):
                if key in item and isinstance(item[key], str):
                    item[key] = base64.b64decode(item[key])
            if "replacement_hex" in item and isinstance(item["replacement_hex"], str):
                item["replacement_hex"] = bytes.fromhex(item["replacement_hex"])
        return item

    if isinstance(spec, Mapping):
        return {key: [convert_patch(p) for p in value] if isinstance(value, list)
                else convert_patch(value) for key, value in spec.items()}
    if isinstance(spec, list):
        return [convert_patch(item) for item in spec]
    raise ErrataSpecificationError("errata JSON must be an object or list")


def main(argv: Optional[Sequence[str]] = None) -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(
        prog="warcio errata",
        description="Apply byte-range errata to a WARC 1.1 gzip archive and write a new delivery")
    parser.add_argument("input", help="original local WARC .warc.gz")
    parser.add_argument("output", help="new delivery path (must differ from input)")
    spec_group = parser.add_mutually_exclusive_group()
    spec_group.add_argument("--errata-file", help="JSON file containing the errata specification")
    spec_group.add_argument("--errata-json", help="inline JSON errata specification")
    parser.add_argument("--no-verify", action="store_true", help="skip strict re-scan of output")
    args = parser.parse_args(argv)

    errata = load_errata_spec(args.errata_file, args.errata_json)
    mapping = apply_errata(
        args.input, args.output, errata, verify_output=not args.no_verify)
    print(json.dumps(dict(mapping), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
