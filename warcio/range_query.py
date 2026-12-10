"""Compatibility entry for ``warcio.range_query``.

The implementation lives in :mod:`warcio.rangequery`; this module re-exports
its public Python API so callers can use either module spelling.
"""

from __future__ import annotations

from warcio.rangequery import (
    FORMAT_VERSION,
    MAGIC,
    RANGE_QUERY_BUDGET,
    CaptureInfo,
    InvalidRangeError,
    PrepareQueryError,
    QueryArchiveError,
    QueryDataError,
    QueryIndex,
    RangeQueryError,
    SegmentInfo,
    UnknownCaptureError,
    build_parser,
    build_query_index,
    inspect_query_data,
    load_query_index,
    main,
    prepare_query_data,
    query_range,
    serialize_query_index,
    validate_range,
)

__all__ = [
    "FORMAT_VERSION",
    "MAGIC",
    "RANGE_QUERY_BUDGET",
    "CaptureInfo",
    "InvalidRangeError",
    "PrepareQueryError",
    "QueryArchiveError",
    "QueryDataError",
    "QueryIndex",
    "RangeQueryError",
    "SegmentInfo",
    "UnknownCaptureError",
    "build_parser",
    "build_query_index",
    "inspect_query_data",
    "load_query_index",
    "main",
    "prepare_query_data",
    "query_range",
    "serialize_query_index",
    "validate_range",
]
