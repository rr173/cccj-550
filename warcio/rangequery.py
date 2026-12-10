"""Segmented WARC response body range-query index.

This module adds a small, saveable *query material* to warcio.  The preparation
pass reads a local WARC 1.1 gzip volume once, validates the segmented captures
and records a compact map from zero-based logical HTTP-body offsets (after
removing chunked transfer framing) to the gzip member / WARC content bytes that
contain them.

A later, separate process can open the query material and the unchanged original
archive and ask for one half-open ``[start, end)`` interval of the body belonging
to a first-segment ``WARC-Record-ID``.  Only the gzip members covering that
interval are read and decompressed.

The implementation uses only the Python standard library so the query entry can
also be invoked directly as ``python3 warcio/rangequery.py ...``.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import tempfile
import zlib
from bisect import bisect_right
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

# ---------------------------------------------------------------------------
# Format and constants
# ---------------------------------------------------------------------------

MAGIC = b"WARCRQ01"
FORMAT_NAME = "warcio.range-query"
FORMAT_VERSION = 1
_HEADER_LENGTH_STRUCT = struct.Struct(">Q")
HEADER_LENGTH_BYTES = _HEADER_LENGTH_STRUCT.size
TRAILER_LENGTH = 32
_CONTAINER_PREFIX_LENGTH = len(MAGIC) + HEADER_LENGTH_BYTES

# Preparation uses a generous streaming read size.  Query reads are bounded by
# the indexed gzip member lengths.
_SCAN_READ_CHUNK = 1 << 20

# The representative volume has WARC content blocks of at most 1 MiB.  The
# query-side reader asks for whole indexed members, which keeps the number of
# involved members small and makes the read accounting exact.
_MAX_HEADER_LINE = 1 << 20

_HEXDIGITS = frozenset(b"0123456789abcdefABCDEF")
_DECIMAL_RE = re.compile(r"[0-9]+\Z")
_RECORD_SEPARATOR = b"\r\n\r\n"
_WARC_VERSION = b"WARC/1.1\r\n"
_GZIP_MAGIC = b"\x1f\x8b"

RANGE_QUERY_BUDGET = 4 * 1024 * 1024


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class RangeQueryError(Exception):
    """Base class for all expected range-query failures."""


class PrepareQueryError(RangeQueryError):
    """The original WARC volume cannot be turned into query material."""

    def __init__(self, message: str, *, capture_id: Optional[str] = None,
                 member_offset: Optional[int] = None,
                 member_index: Optional[int] = None):
        super().__init__(message)
        self.capture_id = capture_id
        self.member_offset = member_offset
        self.member_index = member_index


class QueryDataError(RangeQueryError):
    """The saved query material is missing, truncated or inconsistent."""


class QueryArchiveError(RangeQueryError):
    """The unchanged original archive cannot supply an indexed interval."""

    def __init__(self, message: str, *, capture_id: Optional[str] = None,
                 member_offset: Optional[int] = None):
        super().__init__(message)
        self.capture_id = capture_id
        self.member_offset = member_offset


class UnknownCaptureError(RangeQueryError):
    """The supplied first-segment record ID is not present in the material."""


class InvalidRangeError(RangeQueryError):
    """The requested half-open interval is not a valid body range."""


# ---------------------------------------------------------------------------
# Index data model
# ---------------------------------------------------------------------------


@dataclass
class SegmentInfo:
    """One physical WARC segment (and therefore one gzip member)."""

    number: int
    record_id: str
    member_offset: int
    member_length: int
    member_sha256: str
    content_length: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "n": self.number,
            "id": self.record_id,
            "off": self.member_offset,
            "len": self.member_length,
            "sha256": self.member_sha256,
            "cl": self.content_length,
        }

    @classmethod
    def from_dict(cls, obj: Dict[str, Any], source_size: int) -> "SegmentInfo":
        try:
            seg = cls(
                number=int(obj["n"]),
                record_id=str(obj["id"]),
                member_offset=int(obj["off"]),
                member_length=int(obj["len"]),
                member_sha256=str(obj["sha256"]),
                content_length=int(obj["cl"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise QueryDataError("查询资料中的段索引非法：%s" % exc) from exc

        if seg.number < 1:
            raise QueryDataError("查询资料中的段号必须从 1 开始：%r" % seg.number)
        if seg.member_offset < 0 or seg.member_length <= 0:
            raise QueryDataError("查询资料中的 gzip 成员边界非法：%s" % seg.record_id)
        if source_size and seg.member_offset + seg.member_length > source_size:
            raise QueryDataError(
                "查询资料中的成员 %s 越过原卷长度 %d" % (seg.record_id, source_size))
        if seg.content_length < 0:
            raise QueryDataError("查询资料中的 WARC Content-Length 非法：%s"
                                 % seg.record_id)
        if not re.fullmatch(r"[0-9a-f]{64}", seg.member_sha256):
            raise QueryDataError("查询资料中的成员 SHA-256 非法：%s" % seg.record_id)
        return seg


@dataclass
class CaptureInfo:
    """One logical capture identified by its first-segment record ID."""

    record_id: str
    body_length: int
    total_length: int
    segment_count: int
    segments: List[SegmentInfo]
    # Each extent is [logical_start, logical_end, segment_number,
    # raw_start_in_warc_content, raw_end_in_warc_content].
    extents: List[List[int]]
    url: Optional[str] = None
    starts: List[int] = field(default_factory=list, repr=False)
    segments_by_number: Dict[int, SegmentInfo] = field(default_factory=dict,
                                                       repr=False)

    def __post_init__(self) -> None:
        self.starts = [int(e[0]) for e in self.extents]
        self.segments_by_number = {s.number: s for s in self.segments}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.record_id,
            "url": self.url,
            "body_length": self.body_length,
            "total_length": self.total_length,
            "segment_count": self.segment_count,
            "segments": [s.to_dict() for s in self.segments],
            "map": self.extents,
        }

    @classmethod
    def from_dict(cls, obj: Dict[str, Any], source_size: int) -> "CaptureInfo":
        try:
            record_id = str(obj["id"])
            body_length = int(obj["body_length"])
            total_length = int(obj["total_length"])
            segment_count = int(obj["segment_count"])
            segments = [SegmentInfo.from_dict(s, source_size)
                        for s in obj.get("segments", [])]
            raw_extents = obj.get("map", [])
        except (KeyError, TypeError, ValueError) as exc:
            raise QueryDataError("查询资料中的捕获索引非法：%s" % exc) from exc

        if body_length < 0 or total_length < 0 or segment_count < 1:
            raise QueryDataError("查询资料中的捕获长度/段数非法：%s" % record_id)
        if len(segments) != segment_count:
            raise QueryDataError("查询资料中段数与段列表不一致：%s" % record_id)

        numbers = [s.number for s in segments]
        if numbers != list(range(1, segment_count + 1)):
            raise QueryDataError(
                "查询资料中的段号不连续或重复：捕获 %s，段号 %r"
                % (record_id, numbers))

        extents: List[List[int]] = []
        previous_end = 0
        for index, item in enumerate(raw_extents):
            if not isinstance(item, (list, tuple)) or len(item) != 5:
                raise QueryDataError("查询资料中的正文映射项必须含五个整数：%s"
                                     % record_id)
            try:
                ls, le, seg_no, rs, re_ = (int(x) for x in item)
            except (TypeError, ValueError) as exc:
                raise QueryDataError("查询资料中的正文映射偏移非法：%s" % record_id)
            if le <= ls or rs < 0 or re_ <= rs:
                raise QueryDataError("查询资料中的正文映射区间为空或倒序：%s#%d"
                                     % (record_id, index))
            if ls != previous_end:
                raise QueryDataError(
                    "查询资料中的正文映射不连续：捕获 %s，期望逻辑偏移 %d，"
                    "实际 %d" % (record_id, previous_end, ls))
            seg = next((s for s in segments if s.number == seg_no), None)
            if seg is None:
                raise QueryDataError("查询资料中的映射引用了不存在的段号 %d：%s"
                                     % (seg_no, record_id))
            if re_ > seg.content_length:
                raise QueryDataError(
                    "查询资料中的原始映射越过段内容：捕获 %s 段 %d"
                    % (record_id, seg_no))
            extents.append([ls, le, seg_no, rs, re_])
            previous_end = le

        if extents and previous_end != body_length:
            raise QueryDataError(
                "查询资料中的正文映射终点 %d 与正文长度 %d 不一致：%s"
                % (previous_end, body_length, record_id))
        if not extents and body_length != 0:
            raise QueryDataError("查询资料缺少正文映射：%s" % record_id)

        return cls(
            record_id=record_id,
            body_length=body_length,
            total_length=total_length,
            segment_count=segment_count,
            segments=segments,
            extents=extents,
            url=(str(obj["url"]) if obj.get("url") is not None else None),
        )


@dataclass
class QueryIndex:
    source_name: str
    source_size: int
    source_sha256: Optional[str]
    created_utc: str
    captures: List[CaptureInfo]
    captures_by_id: Dict[str, CaptureInfo] = field(default_factory=dict,
                                                   repr=False)
    physical_ids: Dict[str, Tuple[str, int]] = field(default_factory=dict,
                                                    repr=False)
    path: Optional[str] = None

    def __post_init__(self) -> None:
        self.captures_by_id = {c.record_id: c for c in self.captures}
        for capture in self.captures:
            for segment in capture.segments:
                if segment.record_id in self.physical_ids:
                    raise QueryDataError(
                        "查询资料中物理记录 ID 重复：%s" % segment.record_id)
                self.physical_ids[segment.record_id] = (
                    capture.record_id, segment.number)

    def to_header(self) -> Dict[str, Any]:
        return {
            "tool": FORMAT_NAME,
            "format": "warc-range-query",
            "format_version": FORMAT_VERSION,
            "created_utc": self.created_utc,
            "source": {
                "name": self.source_name,
                "size": self.source_size,
                "sha256": self.source_sha256,
            },
            "captures": [c.to_dict() for c in self.captures],
        }


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_bytes(path: str, payload: bytes) -> None:
    directory = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".warcrq-tmp-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        try:
            dir_fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _read_all_bytes(path: str, stats: Optional[Dict[str, int]] = None) -> bytes:
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        raise QueryDataError("无法读取查询资料 %s：%s" % (path, exc)) from exc
    if stats is not None:
        stats["read_bytes"] = stats.get("read_bytes", 0) + len(data)
    return data


def _header_text(headers: Dict[bytes, bytes], name: bytes) -> Optional[str]:
    value = headers.get(name.lower())
    if value is None:
        return None
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        return value.decode("utf-8", "replace")


def _parse_decimal_header(headers: Dict[bytes, bytes], name: bytes,
                          context: str) -> Optional[int]:
    raw = headers.get(name.lower())
    if raw is None:
        return None
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise PrepareQueryError("%s：头 %s 不是 ASCII：%r"
                                 % (context, name.decode("ascii", "replace"), raw[:80])) from exc
    if not _DECIMAL_RE.fullmatch(text):
        raise PrepareQueryError("%s：头 %s 不是非负十进制整数：%r"
                                % (context, name.decode("ascii"), text))
    return int(text)


def _parse_warc_headers(payload: bytes, *, member_index: int,
                        member_offset: int) -> Tuple[Dict[bytes, bytes], int, str]:
    """Parse one decompressed gzip member's WARC header block.

    Returns ``(lower_case_headers, content_start_offset, record_id)``.
    """
    context = "第 %d 个 gzip 成员（文件偏移 %d）" % (member_index + 1,
                                                   member_offset)
    if not payload.startswith(_WARC_VERSION):
        raise PrepareQueryError(
            "%s：不是 WARC/1.1 记录（版本行缺失或不是 WARC/1.1）" % context,
            member_offset=member_offset, member_index=member_index)

    version_end = len(_WARC_VERSION)
    separator = payload.find(_RECORD_SEPARATOR, version_end)
    if separator < 0:
        raise PrepareQueryError("%s：WARC 头部缺少结束空行" % context,
                                member_offset=member_offset,
                                member_index=member_index)

    headers: Dict[bytes, bytes] = {}
    header_region = payload[version_end:separator]
    for line in header_region.split(b"\r\n"):
        if not line:
            continue
        name, sep, value = line.partition(b":")
        if not sep or not name:
            raise PrepareQueryError("%s：非法 WARC 头行 %r"
                                    % (context, line[:120]),
                                    member_offset=member_offset,
                                    member_index=member_index)
        headers[name.strip().lower()] = value.strip()

    record_id = _header_text(headers, b"WARC-Record-ID")
    if not record_id:
        raise PrepareQueryError("%s：缺少 WARC-Record-ID" % context,
                                member_offset=member_offset,
                                member_index=member_index)

    content_start = separator + len(_RECORD_SEPARATOR)
    return headers, content_start, record_id


# ---------------------------------------------------------------------------
# Strict incremental HTTP chunked-body map
# ---------------------------------------------------------------------------


class _ChunkFormatError(Exception):
    pass


class _ChunkMapBuilder:
    """Build logical-body -> segment-raw-offset extents for one capture.

    The parser is incremental because a chunk length line, chunk data or the
    final CRLF marker may be split across two WARC segment contents.
    """

    def __init__(self) -> None:
        self.extents: List[List[int]] = []
        self.body_length = 0
        self.state = "line"  # line | data | chunk_crlf | final_crlf | done
        self.line_buffer = b""
        self.remaining = 0
        self.cr_seen = False

    def feed(self, segment_number: int, data: bytes,
             raw_base: int = 0) -> None:
        pos = 0
        size = len(data)

        while pos < size and self.state != "done":
            if self.state == "line":
                newline = data.find(b"\n", pos)
                if newline < 0:
                    self.line_buffer += data[pos:]
                    if len(self.line_buffer) > _MAX_HEADER_LINE:
                        raise _ChunkFormatError(
                            "HTTP 块长度行超过 %d 字节仍未结束"
                            % _MAX_HEADER_LINE)
                    return

                line = self.line_buffer + data[pos:newline + 1]
                self.line_buffer = b""
                pos = newline + 1

                if len(line) < 2 or line[-2:] != b"\r\n":
                    raise _ChunkFormatError(
                        "HTTP 块长度行缺少 CRLF 结束符：%r" % line[:120])

                size_text = line[:-2]
                # The supported archive has no chunk extensions.  Accepting
                # and skipping an extension would be harmless for mapping, but
                # a malformed size token must never be interpreted loosely.
                if b";" in size_text:
                    raise _ChunkFormatError(
                        "不支持 HTTP 块扩展（本任务原卷保证无块扩展）：%r"
                        % line[:120])
                if not size_text or any(byte not in _HEXDIGITS
                                        for byte in size_text):
                    raise _ChunkFormatError(
                        "非法 HTTP 块长度（应为十六进制数）：%r" % line[:120])

                try:
                    chunk_size = int(size_text, 16)
                except ValueError as exc:
                    raise _ChunkFormatError(
                        "非法 HTTP 块长度：%r" % line[:120]) from exc

                if chunk_size == 0:
                    self.state = "final_crlf"
                    self.cr_seen = False
                else:
                    self.state = "data"
                    self.remaining = chunk_size

            elif self.state == "data":
                take = min(self.remaining, size - pos)
                if take <= 0:
                    raise _ChunkFormatError("块数据状态异常")
                raw_start = raw_base + pos
                raw_end = raw_base + pos + take
                self.extents.append([
                    self.body_length,
                    self.body_length + take,
                    segment_number,
                    raw_start,
                    raw_end,
                ])
                self.body_length += take
                self.remaining -= take
                pos += take

                if self.remaining == 0:
                    self.state = "chunk_crlf"
                    self.cr_seen = False

            elif self.state in ("chunk_crlf", "final_crlf"):
                if not self.cr_seen:
                    if data[pos] != 0x0D:  # CR
                        raise _ChunkFormatError(
                            "HTTP 分块数据后的终止标记残缺：期望 CR，实际 %r"
                            % bytes([data[pos]]))
                    self.cr_seen = True
                    pos += 1
                    if pos >= size:
                        return
                if data[pos] != 0x0A:  # LF
                    raise _ChunkFormatError(
                        "HTTP 分块终止标记残缺：期望 LF，实际 %r"
                        % bytes([data[pos]]))
                pos += 1
                self.cr_seen = False

                if self.state == "chunk_crlf":
                    self.state = "line"
                else:
                    self.state = "done"
                    if pos < size:
                        raise _ChunkFormatError(
                            "HTTP 结束标记之后仍有 %d 字节，本任务不支持尾部字段"
                            % (size - pos))

    def finish(self) -> None:
        if self.state == "done":
            return
        if self.state == "line":
            raise _ChunkFormatError(
                "HTTP 块长度行在归档结束时仍不完整：%r"
                % self.line_buffer[-120:])
        if self.state == "data":
            raise _ChunkFormatError(
                "HTTP 块数据在归档结束时仍缺 %d 字节" % self.remaining)
        if self.state in ("chunk_crlf", "final_crlf"):
            which = "最后结束标记" if self.state == "final_crlf" else "块终止 CRLF"
            raise _ChunkFormatError("%s只剩半截或缺失" % which)
        raise _ChunkFormatError("HTTP 分块流未正常结束（状态 %s）" % self.state)


def _parse_first_http_response(content: bytes, capture_id: str,
                               member_offset: int) -> int:
    """Validate the guaranteed first-segment HTTP response and return header end.

    The returned offset is relative to the WARC content block.
    """
    header_end = content.find(_RECORD_SEPARATOR)
    if header_end < 0:
        raise PrepareQueryError(
            "捕获 %s（首段成员文件偏移 %d）的 HTTP 响应头不完整，缺少空行"
            % (capture_id, member_offset),
            capture_id=capture_id, member_offset=member_offset)
    http_header_bytes = content[:header_end + len(_RECORD_SEPARATOR)]
    lines = http_header_bytes.split(b"\r\n")
    status_line = lines[0] if lines else b""
    parts = status_line.split(b" ", 2)
    if len(parts) < 2 or parts[0] != b"HTTP/1.1" or parts[1] != b"200":
        raise PrepareQueryError(
            "捕获 %s（首段成员文件偏移 %d）不是 HTTP/1.1 200 响应：%r"
            % (capture_id, member_offset, status_line[:120]),
            capture_id=capture_id, member_offset=member_offset)

    http_headers: Dict[bytes, bytes] = {}
    for line in lines[1:]:
        if not line:
            continue
        name, sep, value = line.partition(b":")
        if not sep:
            raise PrepareQueryError(
                "捕获 %s 的 HTTP 头行非法：%r" % (capture_id, line[:120]),
                capture_id=capture_id, member_offset=member_offset)
        http_headers[name.strip().lower()] = value.strip()

    te = http_headers.get(b"transfer-encoding")
    if te is None or b"chunked" not in te.lower().split(b","):
        raise PrepareQueryError(
            "捕获 %s 的响应未使用 Transfer-Encoding: chunked（实际 %r）"
            % (capture_id, te),
            capture_id=capture_id, member_offset=member_offset)
    if b"content-encoding" in http_headers:
        raise PrepareQueryError(
            "捕获 %s 含 Content-Encoding；本入口的区间仅按无内容编码的分块正文定义"
            % capture_id,
            capture_id=capture_id, member_offset=member_offset)

    return header_end + len(_RECORD_SEPARATOR)


# ---------------------------------------------------------------------------
# Preparation scan
# ---------------------------------------------------------------------------


@dataclass
class ScannedMember:
    index: int
    offset: int
    length: int
    sha256: str
    headers: Dict[bytes, bytes]
    content_start: int
    content: bytes
    content_length: int
    record_id: str


def _scan_gzip_members(archive_path: str) -> Tuple[List[ScannedMember], int, str]:
    try:
        handle = open(archive_path, "rb")
    except OSError as exc:
        raise PrepareQueryError("无法打开原卷 %s：%s" % (archive_path, exc)) from exc

    source_hasher = hashlib.sha256()
    try:
        source_size = os.fstat(handle.fileno()).st_size
        members: List[ScannedMember] = []
        member_index = 0

        while True:
            member_offset = handle.tell()
            magic = handle.read(2)
            if not magic:
                break
            if len(magic) != 2 or magic != _GZIP_MAGIC:
                raise PrepareQueryError(
                    "文件偏移 %d 处不是 gzip 成员起点（魔数为 %r）；成员边界或"
                    "成员间存在垃圾字节" % (member_offset, magic[:2]),
                    member_offset=member_offset, member_index=member_index)

            decompressor = zlib.decompressobj(31)
            raw_chunks: List[bytes] = [magic]
            raw_read = len(magic)
            output_parts: List[bytes] = []

            try:
                output_parts.append(decompressor.decompress(magic))
                while True:
                    chunk = handle.read(_SCAN_READ_CHUNK)
                    if not chunk:
                        if decompressor.eof:
                            break
                        raise PrepareQueryError(
                            "第 %d 个 gzip 成员（起始文件偏移 %d）被截断："
                            "缺少压缩流结尾或 8 字节 CRC32/ISIZE 校验尾"
                            % (member_index + 1, member_offset),
                            member_offset=member_offset,
                            member_index=member_index)

                    raw_chunks.append(chunk)
                    raw_read += len(chunk)
                    output_parts.append(decompressor.decompress(chunk))

                    if decompressor.eof:
                        decompressor.flush()
                        break
            except zlib.error as exc:
                raise PrepareQueryError(
                    "第 %d 个 gzip 成员（起始文件偏移 %d）gzip 解压或校验失败：%s"
                    % (member_index + 1, member_offset, exc),
                    member_offset=member_offset, member_index=member_index) from exc

            unused = decompressor.unused_data or b""
            member_length = raw_read - len(unused)
            if member_length <= 0 or member_length > raw_read:
                raise PrepareQueryError(
                    "第 %d 个 gzip 成员（起始文件偏移 %d）边界计算异常"
                    % (member_index + 1, member_offset),
                    member_offset=member_offset, member_index=member_index)

            raw_member = b"".join(raw_chunks)[:member_length]
            member_sha = hashlib.sha256(raw_member).hexdigest()
            source_hasher.update(raw_member)

            payload = b"".join(output_parts)
            headers, content_start, record_id = _parse_warc_headers(
                payload, member_index=member_index, member_offset=member_offset)

            content_length = _parse_decimal_header(
                headers, b"Content-Length",
                "记录 %s（第 %d 个 gzip 成员，文件偏移 %d）"
                % (record_id, member_index + 1, member_offset))
            if content_length is None:
                raise PrepareQueryError(
                    "记录 %s（成员文件偏移 %d）缺少 Content-Length"
                    % (record_id, member_offset),
                    capture_id=record_id, member_offset=member_offset,
                    member_index=member_index)

            content_end = content_start + content_length
            if content_end > len(payload):
                raise PrepareQueryError(
                    "捕获/记录 %s 的 WARC 内容块越过所在 gzip 成员："
                    "Content-Length=%d，内容起始于解压偏移 %d，成员解压负载仅 %d 字节；"
                    "成员文件偏移 %d"
                    % (record_id, content_length, content_start, len(payload),
                       member_offset),
                    capture_id=record_id, member_offset=member_offset,
                    member_index=member_index)

            trailing = payload[content_end:]
            if trailing and any(byte not in (0x0D, 0x0A) for byte in trailing):
                raise PrepareQueryError(
                    "记录 %s 的一个 gzip 成员中在 WARC 内容块后还有非记录结束符"
                    "字节；每个 gzip 成员必须恰好装一条 WARC 记录（成员偏移 %d）"
                    % (record_id, member_offset),
                    capture_id=record_id, member_offset=member_offset,
                    member_index=member_index)

            content = payload[content_start:content_end]
            members.append(ScannedMember(
                index=member_index,
                offset=member_offset,
                length=member_length,
                sha256=member_sha,
                headers=headers,
                content_start=content_start,
                content=content,
                content_length=content_length,
                record_id=record_id,
            ))

            # The buffered file may have read beyond this member.  Reposition
            # exactly at the next gzip member.
            handle.seek(member_offset + member_length)
            member_index += 1

        if not members:
            raise PrepareQueryError("原卷为空或不包含任何 gzip 成员：%s"
                                    % archive_path)
        return members, source_size, source_hasher.hexdigest()
    finally:
        handle.close()


def _context_for_member(member: ScannedMember) -> str:
    return "记录 %s（第 %d 个 gzip 成员，文件偏移 %d）" % (
        member.record_id, member.index + 1, member.offset)


def _build_capture_from_segments(root_id: str,
                                 ordered: Sequence[ScannedMember]) -> CaptureInfo:
    root = ordered[0]
    root_offset = root.offset
    http_end = _parse_first_http_response(root.content, root_id, root_offset)

    builder = _ChunkMapBuilder()
    for position, member in enumerate(ordered):
        segment_number = member.headers.get(b"warc-segment-number", b"")
        try:
            number = int(segment_number.decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            # Structural number validation normally happens earlier; keep a
            # defensive diagnostic here.
            raise PrepareQueryError(
                "捕获 %s 段号非法：%r（%s）"
                % (root_id, segment_number, _context_for_member(member)),
                capture_id=root_id, member_offset=member.offset)

        data = member.content
        raw_base = 0
        if position == 0:
            data = root.content[http_end:]
            raw_base = http_end

        try:
            builder.feed(number, data, raw_base=raw_base)
        except _ChunkFormatError as exc:
            raise PrepareQueryError(
                "捕获 %s 第 %d 段（物理记录 %s，gzip 成员文件偏移 %d）：%s"
                % (root_id, number, member.record_id, member.offset, exc),
                capture_id=root_id, member_offset=member.offset) from exc

    try:
        builder.finish()
    except _ChunkFormatError as exc:
        last = ordered[-1]
        raise PrepareQueryError(
            "捕获 %s 末段（物理记录 %s，gzip 成员文件偏移 %d）：%s"
            % (root_id, last.record_id, last.offset, exc),
            capture_id=root_id, member_offset=last.offset) from exc

    total_length = sum(m.content_length for m in ordered)
    segments = [
        SegmentInfo(
            number=int(m.headers[b"warc-segment-number"].decode("ascii")),
            record_id=m.record_id,
            member_offset=m.offset,
            member_length=m.length,
            member_sha256=m.sha256,
            content_length=m.content_length,
        )
        for m in ordered
    ]
    url = _header_text(root.headers, b"WARC-Target-URI")
    return CaptureInfo(
        record_id=root_id,
        body_length=builder.body_length,
        total_length=total_length,
        segment_count=len(ordered),
        segments=segments,
        extents=builder.extents,
        url=url,
    )


def build_query_index(archive_path: str) -> QueryIndex:
    """Scan and validate an original archive and build an in-memory index."""
    members, source_size, source_sha = _scan_gzip_members(archive_path)

    # Physical record IDs are globally unique in the stated representative.
    seen_record_ids: Dict[str, ScannedMember] = {}
    for member in members:
        if member.record_id in seen_record_ids:
            previous = seen_record_ids[member.record_id]
            raise PrepareQueryError(
                "WARC-Record-ID 重复：%s；出现于第 %d 个成员（偏移 %d）和"
                "第 %d 个成员（偏移 %d）"
                % (member.record_id, previous.index + 1, previous.offset,
                   member.index + 1, member.offset),
                capture_id=member.record_id, member_offset=member.offset)
        seen_record_ids[member.record_id] = member

    # group key is the first-segment record ID (which is also the Origin-ID).
    groups: Dict[str, List[ScannedMember]] = {}
    standalone_chunked: List[ScannedMember] = []

    for member in members:
        type_raw = member.headers.get(b"warc-type", b"").strip().lower()
        segment_raw = member.headers.get(b"warc-segment-number")

        if segment_raw is None:
            if type_raw == b"continuation":
                raise PrepareQueryError(
                    "WARC-Type=continuation 的记录缺少 WARC-Segment-Number：%s"
                    % _context_for_member(member),
                    capture_id=member.record_id, member_offset=member.offset)
            standalone_chunked.append(member)
            continue

        segment_number = _parse_decimal_header(
            member.headers, b"WARC-Segment-Number",
            _context_for_member(member))
        assert segment_number is not None
        if segment_number < 1:
            raise PrepareQueryError(
                "WARC-Segment-Number 必须从 1 开始：%d（%s）"
                % (segment_number, _context_for_member(member)),
                capture_id=member.record_id, member_offset=member.offset)

        if segment_number == 1:
            if type_raw != b"response":
                raise PrepareQueryError(
                    "首段记录 %s 的 WARC-Type 应为 response，实际为 %r（成员偏移 %d）"
                    % (member.record_id, type_raw.decode("ascii", "replace"),
                       member.offset),
                    capture_id=member.record_id, member_offset=member.offset)
            groups.setdefault(member.record_id, []).append(member)
            continue

        origin_id = _header_text(member.headers, b"WARC-Segment-Origin-ID")
        if not origin_id:
            raise PrepareQueryError(
                "第 %d 段记录 %s 缺少 WARC-Segment-Origin-ID（%s）"
                % (segment_number, member.record_id,
                   _context_for_member(member)),
                capture_id=member.record_id, member_offset=member.offset)
        if type_raw != b"continuation":
            raise PrepareQueryError(
                "指向捕获 %s 的第 %d 段记录 %s 的 WARC-Type 应为 continuation，"
                "实际为 %r（成员偏移 %d）"
                % (origin_id, segment_number, member.record_id,
                   type_raw.decode("ascii", "replace"), member.offset),
                capture_id=origin_id, member_offset=member.offset)
        groups.setdefault(origin_id, []).append(member)

    captures: List[CaptureInfo] = []

    for root_id, group_members in groups.items():
        by_number: Dict[int, ScannedMember] = {}
        for member in group_members:
            number = int(member.headers[b"warc-segment-number"])
            if number in by_number:
                first = by_number[number]
                raise PrepareQueryError(
                    "捕获 %s 的 WARC-Segment-Number %d 重复：记录 %s@成员偏移 %d "
                    "与记录 %s@成员偏移 %d"
                    % (root_id, number, first.record_id, first.offset,
                       member.record_id, member.offset),
                    capture_id=root_id, member_offset=member.offset)
            by_number[number] = member

        numbers = sorted(by_number)
        expected = list(range(1, len(numbers) + 1))
        if numbers != expected:
            missing = sorted(set(expected) - set(numbers))
            raise PrepareQueryError(
                "捕获 %s 的段号不连续：现有段号 %r，缺少段号 %r"
                % (root_id, numbers, missing),
                capture_id=root_id,
                member_offset=by_number[numbers[-1]].offset)
        if 1 not in by_number or by_number[1].record_id != root_id:
            raise PrepareQueryError(
                "捕获 %s 缺少以其 Record-ID 为标识的 WARC-Segment-Number=1 首段"
                % root_id, capture_id=root_id)

        ordered = [by_number[n] for n in numbers]
        last = ordered[-1]
        declared_total = _parse_decimal_header(
            last.headers, b"WARC-Segment-Total-Length",
            "捕获 %s 末段 %s" % (root_id, _context_for_member(last)))
        actual_total = sum(m.content_length for m in ordered)
        if declared_total is None:
            raise PrepareQueryError(
                "捕获 %s 末段（记录 %s，成员文件偏移 %d）缺少 "
                "WARC-Segment-Total-Length；所有 WARC 内容块长度之和为 %d"
                % (root_id, last.record_id, last.offset, actual_total),
                capture_id=root_id, member_offset=last.offset)
        if declared_total != actual_total:
            raise PrepareQueryError(
                "捕获 %s 末段 WARC-Segment-Total-Length=%d 与各段 WARC "
                "Content-Length 之和 %d 不一致（末段记录 %s，成员文件偏移 %d）"
                % (root_id, declared_total, actual_total, last.record_id,
                   last.offset),
                capture_id=root_id, member_offset=last.offset)

        captures.append(_build_capture_from_segments(root_id, ordered))

    # Also support an ordinary, unsegmented chunked response as a one-segment
    # capture.  This does not change the required segmented-archive behavior.
    for member in standalone_chunked:
        type_raw = member.headers.get(b"warc-type", b"").strip().lower()
        if type_raw != b"response":
            continue
        try:
            http_end = _parse_first_http_response(
                member.content, member.record_id, member.offset)
        except PrepareQueryError:
            # A normal response may use Content-Length or another encoding; it
            # is simply outside this chunked-body range index.
            continue

        builder = _ChunkMapBuilder()
        try:
            builder.feed(1, member.content[http_end:], raw_base=http_end)
            builder.finish()
        except _ChunkFormatError as exc:
            raise PrepareQueryError(
                "记录 %s（gzip 成员文件偏移 %d）的分块正文无效：%s"
                % (member.record_id, member.offset, exc),
                capture_id=member.record_id, member_offset=member.offset) from exc

        segment = SegmentInfo(
            number=1,
            record_id=member.record_id,
            member_offset=member.offset,
            member_length=member.length,
            member_sha256=member.sha256,
            content_length=member.content_length,
        )
        captures.append(CaptureInfo(
            record_id=member.record_id,
            body_length=builder.body_length,
            total_length=member.content_length,
            segment_count=1,
            segments=[segment],
            extents=builder.extents,
            url=_header_text(member.headers, b"WARC-Target-URI"),
        ))

    if not captures:
        raise PrepareQueryError(
            "原卷中没有可建立正文区间索引的分块响应捕获")

    return QueryIndex(
        source_name=os.path.basename(archive_path),
        source_size=source_size,
        source_sha256=source_sha,
        created_utc=_utc_now(),
        captures=captures,
    )


def serialize_query_index(index: QueryIndex) -> bytes:
    header_json = json.dumps(
        index.to_header(), ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    prefix = MAGIC + _HEADER_LENGTH_STRUCT.pack(len(header_json)) + header_json
    digest = hashlib.sha256(prefix).digest()
    return prefix + digest


def prepare_query_data(archive_path: str, query_path: str) -> Dict[str, Any]:
    """Validate ``archive_path`` and atomically write saveable query material.

    Raises :class:`PrepareQueryError` (or an OSError for output problems) when
    the volume is invalid.  An existing ``query_path`` is left untouched if
    preparation fails.
    """
    if os.path.abspath(archive_path) == os.path.abspath(query_path):
        raise PrepareQueryError("原卷与查询资料路径不能相同：%s" % query_path)

    index = build_query_index(archive_path)
    payload = serialize_query_index(index)
    _atomic_write_bytes(query_path, payload)

    body_bytes = sum(c.body_length for c in index.captures)
    segment_count = sum(c.segment_count for c in index.captures)
    return {
        "query_path": os.path.abspath(query_path),
        "query_size": len(payload),
        "archive_path": os.path.abspath(archive_path),
        "archive_size": index.source_size,
        "capture_count": len(index.captures),
        "segment_count": segment_count,
        "body_bytes": body_bytes,
    }


def load_query_index(query_path: str,
                     stats: Optional[Dict[str, int]] = None) -> QueryIndex:
    """Load and verify a query-material file."""
    raw = _read_all_bytes(query_path, stats)
    if len(raw) < _CONTAINER_PREFIX_LENGTH + TRAILER_LENGTH:
        raise QueryDataError(
            "查询资料已截断或不是 warcio range-query 文件：仅 %d 字节" % len(raw))
    if raw[:len(MAGIC)] != MAGIC:
        raise QueryDataError("查询资料魔数不符，不是本入口生成的查询资料")

    header_length = _HEADER_LENGTH_STRUCT.unpack_from(
        raw, len(MAGIC))[0]
    header_end = _CONTAINER_PREFIX_LENGTH + header_length
    expected_length = header_end + TRAILER_LENGTH
    if header_length == 0 or len(raw) != expected_length:
        if len(raw) < expected_length:
            raise QueryDataError(
                "查询资料已截断：头部声明 %d 字节，文件共 %d 字节"
                % (header_length, len(raw)))
        raise QueryDataError(
            "查询资料尾部有多余字节或结构长度不一致：实际 %d，应为 %d"
            % (len(raw), expected_length))

    expected_digest = raw[header_end:header_end + TRAILER_LENGTH]
    actual_digest = hashlib.sha256(raw[:header_end]).digest()
    if not hmac.compare_digest(expected_digest, actual_digest):
        raise QueryDataError("查询资料 SHA-256 校验失败：文件已损坏或被改动")

    try:
        header = json.loads(raw[_CONTAINER_PREFIX_LENGTH:header_end].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise QueryDataError("查询资料 JSON 头部无法解析：%s" % exc) from exc

    if header.get("format") != "warc-range-query" or \
            header.get("format_version") != FORMAT_VERSION:
        raise QueryDataError("查询资料格式或版本不受支持：%r"
                             % header.get("format"))
    source = header.get("source") or {}
    try:
        source_size = int(source.get("size", 0))
    except (TypeError, ValueError) as exc:
        raise QueryDataError("查询资料 source.size 非法") from exc

    try:
        captures = [CaptureInfo.from_dict(c, source_size)
                    for c in header.get("captures", [])]
    except QueryDataError:
        raise
    except Exception as exc:  # defensive: never leak an uncontrolled shape error
        raise QueryDataError("查询资料捕获索引无法解析：%s" % exc) from exc

    if not captures:
        raise QueryDataError("查询资料中没有捕获索引")

    return QueryIndex(
        source_name=str(source.get("name", "")),
        source_size=source_size,
        source_sha256=source.get("sha256"),
        created_utc=str(header.get("created_utc", "")),
        captures=captures,
        path=os.path.abspath(query_path),
    )


# ---------------------------------------------------------------------------
# Query
# ---------------------------------------------------------------------------


def validate_range(start: Any, end: Any, body_length: int) -> Tuple[int, int]:
    """Validate and normalize a zero-based half-open interval."""
    def coerce(value: Any, label: str) -> int:
        if isinstance(value, bool):
            raise InvalidRangeError("%s 必须是整数，不能是布尔值" % label)
        if isinstance(value, int):
            return value
        if isinstance(value, str) and _DECIMAL_RE.fullmatch(value.strip()):
            return int(value.strip())
        raise InvalidRangeError("%s 必须是非负十进制整数，实际为 %r"
                                % (label, value))

    start_i = coerce(start, "start")
    end_i = coerce(end, "end")

    if start_i < 0 or end_i < 0:
        raise InvalidRangeError(
            "区间偏移不能为负：start=%d, end=%d" % (start_i, end_i))
    if start_i > end_i:
        raise InvalidRangeError(
            "区间倒序：start=%d 大于 end=%d（区间为半开 [start,end)）"
            % (start_i, end_i))
    if end_i > body_length:
        raise InvalidRangeError(
            "区间越界：end=%d 超过去掉分块标记后的正文长度 %d；"
            "合法范围为 0 <= start <= end <= %d"
            % (end_i, body_length, body_length))
    return start_i, end_i


def _read_exact_at(fd: int, offset: int, length: int,
                   stats: Optional[Dict[str, int]]) -> bytes:
    chunks: List[bytes] = []
    remaining = length
    current = offset
    while remaining > 0:
        chunk = os.pread(fd, remaining, current)
        if not chunk:
            raise QueryArchiveError(
                "原卷在文件偏移 %d 处提前结束（还需 %d 字节）"
                % (current, remaining))
        chunks.append(chunk)
        if stats is not None:
            stats["read_bytes"] = stats.get("read_bytes", 0) + len(chunk)
        current += len(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_segment_content(archive_path: str, segment: SegmentInfo,
                          source_size: int,
                          stats: Optional[Dict[str, int]] = None) -> bytes:
    if segment.member_offset < 0 or segment.member_length <= 0:
        raise QueryDataError("段 %s 的成员边界非法" % segment.record_id)
    if source_size and segment.member_offset + segment.member_length > source_size:
        raise QueryArchiveError(
            "段 %s 的 gzip 成员超出查询资料记录的原卷大小" % segment.record_id,
            member_offset=segment.member_offset)

    try:
        fd = os.open(archive_path, os.O_RDONLY)
    except OSError as exc:
        raise QueryArchiveError("无法打开原卷 %s：%s" % (archive_path, exc)) from exc

    try:
        raw_member = _read_exact_at(
            fd, segment.member_offset, segment.member_length, stats)
    except OSError as exc:
        raise QueryArchiveError(
            "读取段 %s 的 gzip 成员（文件偏移 %d）失败：%s"
            % (segment.record_id, segment.member_offset, exc),
            member_offset=segment.member_offset) from exc
    finally:
        os.close(fd)

    actual_sha = hashlib.sha256(raw_member).hexdigest()
    if actual_sha != segment.member_sha256:
        raise QueryArchiveError(
            "原卷成员 %s（文件偏移 %d）的 SHA-256 与查询资料不一致；"
            "制备后原卷必须保持不变"
            % (segment.record_id, segment.member_offset),
            member_offset=segment.member_offset)

    decompressor = zlib.decompressobj(31)
    try:
        payload = decompressor.decompress(raw_member)
        decompressor.flush()
    except zlib.error as exc:
        raise QueryArchiveError(
            "段 %s 的 gzip 成员校验/解压失败（文件偏移 %d）：%s"
            % (segment.record_id, segment.member_offset, exc),
            member_offset=segment.member_offset) from exc

    if not decompressor.eof or decompressor.unused_data:
        raise QueryArchiveError(
            "段 %s 的 gzip 成员不是完整的单成员流（文件偏移 %d）"
            % (segment.record_id, segment.member_offset),
            member_offset=segment.member_offset)

    try:
        headers, content_start, record_id = _parse_warc_headers(
            payload, member_index=-1, member_offset=segment.member_offset)
    except PrepareQueryError as exc:
        raise QueryArchiveError(str(exc),
                                member_offset=segment.member_offset) from exc

    content_length = _parse_decimal_header(
        headers, b"Content-Length",
        "查询时段 %s" % segment.record_id)
    if content_length is None or content_length != segment.content_length:
        raise QueryArchiveError(
            "段 %s 的 WARC Content-Length 与查询资料不一致" % segment.record_id,
            member_offset=segment.member_offset)
    content_end = content_start + content_length
    if content_end > len(payload):
        raise QueryArchiveError(
            "段 %s 的 WARC 内容块越过解压成员边界" % segment.record_id,
            member_offset=segment.member_offset)
    if record_id != segment.record_id:
        raise QueryArchiveError(
            "段记录 ID 不一致：索引为 %s，原卷为 %s"
            % (segment.record_id, record_id),
            member_offset=segment.member_offset)

    return payload[content_start:content_end]


def query_range(query: Union[QueryIndex, str, os.PathLike],
                archive_path: str,
                record_id: str,
                start: Any,
                end: Any,
                *,
                io_stats: Optional[Dict[str, int]] = None) -> bytes:
    """Return the exact decoded body bytes for ``[start, end)``.

    ``query`` may be a :class:`QueryIndex` or a path to a saved query material
    file.  The range is zero-based and refers to body bytes after removal of
    HTTP chunked framing.  An empty valid range returns ``b""``.
    """
    if isinstance(query, (str, os.PathLike)):
        index = load_query_index(os.fspath(query), io_stats)
    elif isinstance(query, QueryIndex):
        index = query
    else:
        raise QueryDataError("query 必须是查询资料路径或 QueryIndex 对象")

    capture = index.captures_by_id.get(record_id)
    resolved_id = record_id
    if capture is None:
        # Librarians sometimes copy the UUID without the WARC angle brackets.
        stripped = record_id.strip()
        if stripped and not (stripped.startswith("<") and stripped.endswith(">")):
            bracketed = "<%s>" % stripped
            capture = index.captures_by_id.get(bracketed)
            if capture is not None:
                resolved_id = bracketed

    if capture is None:
        hint = index.physical_ids.get(record_id) or index.physical_ids.get(
            resolved_id)
        if hint is not None:
            root_id, segment_number = hint
            raise UnknownCaptureError(
                "%s 是一次捕获的第 %d 段物理记录，不是首段 ID；请使用首段 "
                "WARC-Record-ID %s 查询"
                % (record_id, segment_number, root_id))
        raise UnknownCaptureError(
            "查询资料中没有首段 WARC-Record-ID 为 %s 的捕获（资料共索引 %d 次"
            "捕获）" % (record_id, len(index.captures)))

    start_i, end_i = validate_range(start, end, capture.body_length)
    if start_i == end_i:
        return b""

    first_extent = bisect_right(capture.starts, start_i) - 1
    if first_extent < 0:
        # validate_range already guarantees start <= body_length and extents
        # cover the body; this is defensive.
        raise InvalidRangeError("区间起始 %d 不在正文映射内" % start_i)

    pieces: List[bytes] = []
    content_cache: Dict[int, bytes] = {}

    for extent in capture.extents[first_extent:]:
        logical_start, logical_end, segment_number, raw_start, raw_end = extent
        if logical_start >= end_i:
            break
        overlap_start = max(start_i, logical_start)
        overlap_end = min(end_i, logical_end)
        if overlap_start >= overlap_end:
            continue

        requested_raw_start = raw_start + (overlap_start - logical_start)
        requested_raw_end = raw_start + (overlap_end - logical_start)
        segment = capture.segments_by_number[segment_number]

        content = content_cache.get(segment_number)
        if content is None:
            content = _read_segment_content(
                archive_path, segment, index.source_size, io_stats)
            content_cache[segment_number] = content

        if requested_raw_start < 0 or requested_raw_end > len(content):
            raise QueryDataError(
                "查询映射越界：捕获 %s 段 %d 请求原始偏移 [%d,%d)，内容长度 %d"
                % (capture.record_id, segment_number,
                   requested_raw_start, requested_raw_end, len(content)))
        pieces.append(content[requested_raw_start:requested_raw_end])

    return b"".join(pieces)


def inspect_query_data(query_path: str) -> Dict[str, Any]:
    index = load_query_index(query_path)
    return {
        "query_path": os.path.abspath(query_path),
        "query_size": os.path.getsize(query_path),
        "source_name": index.source_name,
        "source_size": index.source_size,
        "source_sha256": index.source_sha256,
        "created_utc": index.created_utc,
        "capture_count": len(index.captures),
        "captures": [
            {
                "record_id": c.record_id,
                "url": c.url,
                "body_length": c.body_length,
                "total_length": c.total_length,
                "segment_count": c.segment_count,
                "segments": [
                    {"number": s.number, "record_id": s.record_id,
                     "member_offset": s.member_offset,
                     "member_length": s.member_length}
                    for s in c.segments
                ],
            }
            for c in index.captures
        ],
    }


# ---------------------------------------------------------------------------
# Compatibility aliases for callers that prefer shorter/older names.
# ---------------------------------------------------------------------------

RangeQueryIndex = QueryIndex
create_query_material = prepare_query_data
make_query_material = prepare_query_data
build_range_index = build_query_index
open_query_index = load_query_index
fetch_body_range = query_range
get_body_range = query_range
query_segment_range = query_range


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def _cmd_prepare(args: argparse.Namespace) -> int:
    summary = prepare_query_data(args.archive, args.query_data)
    print(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


def _cmd_query(args: argparse.Namespace) -> int:
    stats: Optional[Dict[str, int]] = {"read_bytes": 0} if args.io_report else None
    index = load_query_index(args.query_data, stats)
    data = query_range(
        index, args.archive, args.record_id, args.start, args.end,
        io_stats=stats)

    if args.output:
        try:
            with open(args.output, "wb") as handle:
                handle.write(data)
        except OSError as exc:
            raise RangeQueryError("无法写入输出文件 %s：%s" % (args.output, exc)) from exc
    else:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()

    if args.io_report and stats is not None:
        report = dict(stats)
        report["result_bytes"] = len(data)
        report["budget_bytes"] = RANGE_QUERY_BUDGET
        report["within_budget"] = stats.get("read_bytes", 0) <= RANGE_QUERY_BUDGET
        print(json.dumps(report, sort_keys=True), file=sys.stderr)
    return 0


def _cmd_info(args: argparse.Namespace) -> int:
    info = inspect_query_data(args.query_data)
    print(json.dumps(info, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="warcio.rangequery",
        description="Prepare a saveable segmented-WARC body range index and "
                    "query decoded body bytes by first-segment Record-ID.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    prepare = subparsers.add_parser(
        "prepare", aliases=["make", "index"],
        help="Validate the WARC volume and write query material")
    prepare.add_argument("archive", help="local original WARC 1.1 gzip volume")
    prepare.add_argument("query_data", help="output path for the query material")
    prepare.set_defaults(func=_cmd_prepare)

    query = subparsers.add_parser(
        "query", aliases=["fetch", "get", "range"],
        help="Fetch one zero-based half-open decoded body range")
    query.add_argument("query_data", help="query material produced by prepare")
    query.add_argument("archive", help="the same unchanged original WARC volume")
    query.add_argument("record_id",
                       help="first-segment WARC-Record-ID, e.g. <urn:uuid:...>")
    query.add_argument("start", type=int, help="zero-based inclusive start")
    query.add_argument("end", type=int, help="zero-based exclusive end")
    query.add_argument("--output", "-o", help="write bytes to this file instead of stdout")
    query.add_argument("--io-report", action="store_true",
                       help="print counted archive/query-material bytes to stderr")
    query.set_defaults(func=_cmd_query)

    info = subparsers.add_parser("info", help="show query-material summary")
    info.add_argument("query_data")
    info.set_defaults(func=_cmd_info)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except RangeQueryError as exc:
        print("错误：%s" % exc, file=sys.stderr)
        return 2
    except OSError as exc:
        print("错误：%s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
