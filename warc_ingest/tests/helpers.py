"""Shared helpers for the ingest test-suite."""

import base64
import threading

from warc_ingest.client import capture_messages
from warc_ingest.gateway import Gateway, make_handler as make_gateway_handler
from warc_ingest.http_util import RestServer, call_json
from warc_ingest.records import build_capture_records
from warc_ingest.store import CaptureStore, StoreService
from warc_ingest.store import make_handler as make_store_handler


def build_payload(station, capture_id, tamper=False):
    uri, raw_request, raw_response = capture_messages(station, capture_id)
    if tamper:
        raw_response = raw_response.replace(b'token', b'T0K3N', 1)
    req, resp = build_capture_records(station, capture_id, uri,
                                      raw_request, raw_response)
    return {
        'station': station,
        'capture_id': capture_id,
        'request_record': base64.b64encode(req).decode('ascii'),
        'response_record': base64.b64encode(resp).decode('ascii'),
    }


def submit(url, station, capture_id, tamper=False):
    return call_json('POST', url + '/captures',
                     build_payload(station, capture_id, tamper=tamper))


class Cluster(object):
    """A gateway backed by an old and a new archive store, in-process."""

    def __init__(self, tmp_path):
        self.servers = []
        self.old_url = self._start_store(tmp_path, 'old', 'flat')
        self.new_url = self._start_store(tmp_path, 'new', 'split')
        self.gateway = Gateway(str(tmp_path / 'gateway'),
                               {'old': self.old_url, 'new': self.new_url},
                               initial_backend='old',
                               reconcile_interval=0.1, copy_delay=0.0,
                               switch_min_duration=0.0,
                               switch_confirm_timeout=10.0)
        server = RestServer(('127.0.0.1', 0), make_gateway_handler(self.gateway))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.servers.append(server)
        self.url = 'http://127.0.0.1:%d' % server.server_address[1]

    def _start_store(self, tmp_path, role, layout):
        store = CaptureStore(str(tmp_path / ('store-' + role)), layout=layout)
        service = StoreService(store, role)
        server = RestServer(('127.0.0.1', 0), make_store_handler(service))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.servers.append(server)
        return 'http://127.0.0.1:%d' % server.server_address[1]

    def stop(self):
        self.gateway.shutdown()
        for server in self.servers:
            server.shutdown()
            server.server_close()
