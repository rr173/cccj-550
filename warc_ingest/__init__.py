"""WARC ingest system: online-switchable archive receipt for web captures.

Components
----------

- :mod:`warc_ingest.gateway` -- the stable entry point ("原入口").  Capture
  clients submit WARC request/response record pairs here, reviewers register
  and fetch batches here.  It confirms submissions into its own journal and
  mirrors them to the currently active archive service (old or new), so the
  backend can be switched online without disturbing clients.
- :mod:`warc_ingest.store` -- an archive store service.  The old and the new
  archive service run the same code with independent storage (and different
  on-disk layouts).
- :mod:`warc_ingest.client` -- a capture client ("采集端") that continuously
  submits captures and can replay/resend them for verification.
- :mod:`warc_ingest.records` -- shared WARC record building/parsing helpers
  on top of the ``warcio`` library.
"""

__version__ = '1.0.0'
