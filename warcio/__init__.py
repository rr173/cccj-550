from warcio.statusandheaders import StatusAndHeaders
from warcio.archiveiterator import ArchiveIterator
from warcio.warcwriter import WARCWriter
from warcio.errata import (
    ErrataError,
    ErrataIDMap,
    ErrataPatch,
    ErrataSpecificationError,
    ErrataArchiveError,
    apply_errata,
)

__all__ = [
    'StatusAndHeaders',
    'ArchiveIterator',
    'WARCWriter',
    'apply_errata',
    'ErrataError',
    'ErrataSpecificationError',
    'ErrataArchiveError',
    'ErrataPatch',
    'ErrataIDMap',
]
