"""In-process integration tests for the gateway and the archive stores."""

import threading
import time

from warc_ingest.client import capture_messages
from warc_ingest.gateway import Gateway
from warc_ingest.http_util import call_json, call_raw
from warc_ingest.records import build_capture_records
from warc_ingest.tests.helpers import build_payload, submit

import base64


def test_submit_confirm_resend_conflict(cluster):
    url = cluster['url']
    payload = build_payload('station-a', '000001')
    status, confirm = call_json('POST', url + '/captures', payload)
    assert status == 200
    assert confirm['status'] == 'confirmed'
    assert confirm['capture_key'] == 'station-a/000001'

    # identical resend (same identity and same content bytes) returns the
    # original confirmation, byte for byte
    status, again = call_json('POST', url + '/captures', payload)
    assert status == 200
    assert again == confirm

    # same identity, different content -> conflict
    status, conflict = submit(url, 'station-a', '000001', tamper=True)
    assert status == 409
    assert 'error' in conflict

    # a different station may use the same station-local id
    status, other = submit(url, 'station-b', '000001')
    assert status == 200
    assert other['capture_key'] == 'station-b/000001'
    assert other['request_sha256'] != confirm['request_sha256']


def test_replay_returns_exact_records(cluster):
    url = cluster['url']
    submit(url, 'station-a', '000002')
    for kind in ('request', 'response'):
        status, data = call_raw('GET', '%s/captures/station-a/000002/%s'
                                % (url, kind))
        assert status == 200
        assert data.startswith(b'WARC/1.0\r\n')
    status, _ = call_raw('GET', url + '/captures/station-a/nope/request')
    assert status == 404


def test_submit_rejects_invalid_records(cluster):
    payload = {'station': 'station-a', 'capture_id': '1',
               'request_record': base64.b64encode(b'junk').decode(),
               'response_record': base64.b64encode(b'junk').decode()}
    status, obj = call_json('POST', cluster['url'] + '/captures', payload)
    assert status == 400
    assert 'error' in obj


def test_batch_freezes_consistent_cut(cluster):
    url = cluster['url']
    submit(url, 'station-a', '1')
    submit(url, 'station-b', '1')
    status, batch = call_json('POST', url + '/batches',
                              {'stations': ['station-a', 'station-b']})
    assert status == 201
    assert set(batch['captures']) == {'station-a/1', 'station-b/1'}

    # captures confirmed after registration must not enter the product
    submit(url, 'station-a', '2')
    status, data = call_raw('GET', url + '/batches/%s/warc'
                            % batch['batch_id'])
    assert status == 200
    status, again = call_raw('GET', url + '/batches/%s/warc'
                             % batch['batch_id'])
    assert again == data
    assert data.count(b'WARC/1.0\r\n') == 1 + 2 * 2  # warcinfo + 2 pairs
    assert b'station-a/2' not in data

    # a second registration over the same stations sees the new capture
    status, batch2 = call_json('POST', url + '/batches',
                               {'stations': ['station-a', 'station-b']})
    assert set(batch2['captures']) == {'station-a/1', 'station-b/1',
                                       'station-a/2'}

    # single-station batch only covers that station
    status, batch3 = call_json('POST', url + '/batches',
                               {'stations': ['station-b']})
    assert set(batch3['captures']) == {'station-b/1'}

    status, _ = call_json('POST', url + '/batches', {'stations': []})
    assert status == 400


def test_switch_migrates_and_keeps_replaying(cluster):
    url = cluster['url']
    for i in range(1, 4):
        submit(url, 'station-a', '%06d' % i)

    # old backend mirrors everything; new backend is empty
    _, old_keys = call_json('GET', cluster['old'] + '/keys')
    _, new_keys = call_json('GET', cluster['new'] + '/keys')
    assert len(old_keys['keys']) == 3
    assert new_keys['keys'] == []

    # submit during the switch so the post-switch confirmation wait holds
    stop = threading.Event()

    def keep_submitting():
        n = 4
        while not stop.is_set():
            submit(url, 'station-a', '%06d' % n)
            n += 1
            time.sleep(0.05)

    worker = threading.Thread(target=keep_submitting, daemon=True)
    worker.start()
    try:
        status, summary = call_json('POST', url + '/admin/switch',
                                    {'target': 'new'}, timeout=60)
    finally:
        stop.set()
        worker.join(timeout=5)
    assert status == 200, summary
    assert summary['status'] == 'switched'
    assert summary['migration_complete']
    assert summary['post_switch_confirmations'] >= 1

    # everything is on the new backend now
    _, new_keys = call_json('GET', cluster['new'] + '/keys')
    _, listing = call_json('GET', url + '/captures')
    assert set(new_keys['keys']) >= {c['capture_key']
                                     for c in listing['captures']}

    # a second switch request is a no-op
    status, again = call_json('POST', url + '/admin/switch',
                              {'target': 'new'})
    assert status == 200 and again['status'] == 'already-on-target'


def test_gateway_restart_keeps_confirmations(tmp_path):
    storage = str(tmp_path / 'gw')
    backends = {'old': 'http://127.0.0.1:1', 'new': 'http://127.0.0.1:2'}
    gw = Gateway(storage, backends, reconcile_interval=3600)
    # submit directly (no HTTP) to keep this test backend-free
    uri, raw_req, raw_resp = capture_messages('station-a', '1')
    req, resp = build_capture_records('station-a', '1', uri, raw_req, raw_resp)
    confirm = gw.submit('station-a', '1', req, resp)
    batch = gw.register_batch(['station-a'])
    warc_before = gw.get_batch_warc(batch['batch_id']).data
    gw.shutdown()

    gw2 = Gateway(storage, backends, reconcile_interval=3600)
    try:
        # resend returns the original confirmation after a restart
        again = gw2.submit('station-a', '1', req, resp)
        assert again == confirm
        assert gw2.get_record_bytes('station-a', '1', 'request') == req
        # a batch registered before the restart is fetched with the same
        # frozen scope and content afterwards
        fetched = gw2.get_batch(batch['batch_id'])
        assert fetched['captures'] == ['station-a/1']
        assert gw2.get_batch_warc(batch['batch_id']).data == warc_before
        # new batches keep their own sequence
        batch2 = gw2.register_batch(['station-a'])
        assert batch2['batch_id'] != batch['batch_id']
    finally:
        gw2.shutdown()
