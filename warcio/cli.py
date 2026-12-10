import argparse
from argparse import ArgumentParser, RawTextHelpFormatter, REMAINDER

from warcio.indexer import Indexer
from warcio.checker import Checker
from warcio.extractor import Extractor
from warcio.recompressor import Recompressor
from warcio.errata import apply_errata, load_errata_spec
from warcio.rangequery import (
    RangeQueryError,
    load_query_index,
    prepare_query_data,
    query_range,
)


try:
    from importlib.metadata import version
except ImportError:
    import pkg_resources
    def version(package):
        return pkg_resources.get_distribution(package).version
import json
import sys


# ============================================================================
def main(args=None):
    parser = ArgumentParser(description='warcio utils',
                            formatter_class=RawTextHelpFormatter)

    parser.add_argument('-V', '--version', action='version', version=get_version())

    subparsers = parser.add_subparsers(dest='cmd')
    subparsers.required = True

    index = subparsers.add_parser('index', help='WARC/ARC Indexer')
    index.add_argument('inputs', nargs='*', help='input file(s); default is stdin')
    index.add_argument('-f', '--fields', default='offset,warc-type,warc-target-uri',
            help='fields to include in json output; supported values are "offset", '
                 '"length", "filename", "http:status", "http:{http-header}" '
                 '(arbitrary http header), and "{warc-header}" (arbitrary warc '
                 'record header)')
    index.add_argument('-o', '--output', help='output file; default is stdout')
    index.set_defaults(func=indexer)

    recompress = subparsers.add_parser('recompress', help='Recompress an existing WARC or ARC',
                                       description='Read an existing, possibly broken WARC ' +
                                                   'and correctly recompress it to fix any compression errors\n' +
                                                   'Also convert any ARC file to a standard compressed WARC file')
    recompress.add_argument('filename')
    recompress.add_argument('output')
    recompress.add_argument('-v', '--verbose', action='store_true')
    recompress.set_defaults(func=recompressor)

    extract = subparsers.add_parser('extract', help='Extract WARC/ARC Record')
    extract.add_argument('filename')
    extract.add_argument('offset')
    group = extract.add_mutually_exclusive_group()
    group.add_argument('--payload', action='store_true', help='output only record payload (after content and transfer decoding, if applicable)')
    group.add_argument('--headers', action='store_true', help='output only record headers (and http headers, if applicable)')

    extract.set_defaults(func=extractor)

    check = subparsers.add_parser('check', help='WARC digest checker')
    check.add_argument('inputs', nargs='+')
    check.add_argument('-v', '--verbose', action='store_true')
    check.set_defaults(func=checker)

    errata = subparsers.add_parser(
        'errata',
        help='Apply byte-range body errata and write an independent corrected WARC',
        description='Correct selected original WARC-Record-ID capture bodies. '
                    'Each range is a zero-based half-open byte range in that visit\'s '
                    'original body. The input archive is not modified; the destination '
                    'is published atomically after strict validation.')
    errata.add_argument('input', help='input WARC 1.1 gzip archive')
    errata.add_argument('output', help='new delivery WARC 1.1 gzip path (must differ)')
    errata_spec = errata.add_mutually_exclusive_group()
    errata_spec.add_argument('--errata-file', help='JSON errata specification file')
    errata_spec.add_argument('--errata-json', help='inline JSON errata specification')
    errata.add_argument('--no-verify', action='store_true',
                        help='do not strictly re-scan the temporary delivery before publish')
    errata.set_defaults(func=errata_cmd)

    range_prepare = subparsers.add_parser(
        'range-prepare',
        help='Prepare saveable query material for segmented chunked response bodies')
    range_prepare.add_argument('input', help='input WARC 1.1 gzip archive')
    range_prepare.add_argument('query_data', help='output query-material path')
    range_prepare.set_defaults(func=range_prepare_cmd)

    range_query = subparsers.add_parser(
        'range-query',
        help='Fetch a zero-based half-open decoded body range from segmented records')
    range_query.add_argument('query_data', help='query material created by range-prepare')
    range_query.add_argument('input', help='the same unchanged WARC 1.1 gzip archive')
    range_query.add_argument('record_id', help='first-segment WARC-Record-ID')
    range_query.add_argument('start', type=int, help='zero-based inclusive start')
    range_query.add_argument('end', type=int, help='zero-based exclusive end')
    range_query.add_argument('--output', '-o',
                            help='write result bytes to this file instead of stdout')
    range_query.set_defaults(func=range_query_cmd)

    rangequery_ns = subparsers.add_parser(
        'rangequery',
        help='Run the warcio.rangequery command (prepare/query/info)')
    rangequery_ns.add_argument('rangequery_args', nargs=REMAINDER,
                               help=argparse.SUPPRESS)
    rangequery_ns.set_defaults(func=rangequery_namespace_cmd)

    cmd = parser.parse_args(args=args)
    cmd.func(cmd)


# ============================================================================
def get_version():
    return '%(prog)s ' + version('warcio')


# ============================================================================
def indexer(cmd):
    inputs = cmd.inputs or ('-',)  # default to stdin
    _indexer = Indexer(cmd.fields, inputs, cmd.output)
    _indexer.process_all()


# ============================================================================
def checker(cmd):
    _checker = Checker(cmd)
    sys.exit(_checker.process_all())


# ============================================================================
def extractor(cmd):
    _extractor = Extractor(cmd.filename, cmd.offset)
    _extractor.extract(cmd.payload, cmd.headers)


# ============================================================================
def recompressor(cmd):
    _recompressor = Recompressor(cmd.filename, cmd.output, cmd.verbose)
    _recompressor.recompress()


# ============================================================================
def errata_cmd(cmd):
    import json

    errata = load_errata_spec(cmd.errata_file, cmd.errata_json)
    mapping = apply_errata(cmd.input, cmd.output, errata,
                           verify_output=not cmd.no_verify)
    print(json.dumps(dict(mapping), indent=2, sort_keys=True))


# ============================================================================
def range_prepare_cmd(cmd):
    try:
        summary = prepare_query_data(cmd.input, cmd.query_data)
    except RangeQueryError as exc:
        print('error: %s' % exc, file=sys.stderr)
        sys.exit(2)
    except OSError as exc:
        print('error: %s' % exc, file=sys.stderr)
        sys.exit(2)
    print(json.dumps(summary, indent=2, sort_keys=True))


# ============================================================================
def range_query_cmd(cmd):
    try:
        index = load_query_index(cmd.query_data)
        data = query_range(index, cmd.input, cmd.record_id,
                           cmd.start, cmd.end)
    except RangeQueryError as exc:
        print('error: %s' % exc, file=sys.stderr)
        sys.exit(2)

    if cmd.output:
        with open(cmd.output, 'wb') as output:
            output.write(data)
    else:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()


# ============================================================================
def rangequery_namespace_cmd(cmd):
    # Delegate to the self-contained rangequery argparse entry so that
    # ``warcio rangequery prepare ...`` and ``python -m warcio.rangequery ...``
    # share exactly the same interface and diagnostics.
    from warcio.rangequery import main as rangequery_main
    raise SystemExit(rangequery_main(cmd.rangequery_args))


# ============================================================================
if __name__ == "__main__":  #pragma: no cover
    main()

