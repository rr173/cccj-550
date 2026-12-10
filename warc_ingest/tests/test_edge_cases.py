"""Edge-case and robustness tests for the gateway HTTP API."""

import threading

from warc_ingest.http_util import call_json, call_raw
from warc_ingest.tests.helpers import build_payload


def test_malformed_requests_get_4xx(cluster):
    url = cluster['url']

    # missing fields
    status, obj = call_json('POST', url + '/captures', {'station': 's'})
    assert status == 400
    # invalid station / capture id
    payload = build_payload('station-a', '1')
    payload['station'] = 'bad name!'
    status, _ = call_json('POST', url + '/captures', payload)
    assert status == 400
    payload = build_payload('station-a', '1')
    payload['capture_id'] = ''
    status, _ = call_json('POST', url + '/captures', payload)
    assert status == 400
    # not base64
    payload = build_payload('station-a', '1')
    payload['request_record'] = '!!!not-base64!!!'
    status, _ = call_json('POST', url + '/captures', payload)
    assert status == 400
    # unknown batch
    status, _ = call_json('GET', url + '/batches/batch-999999')
    assert status == 404
    status, _ = call_raw('GET', url + '/batches/batch-999999/warc')
    assert status == 404
    # unknown route
    status, _ = call_json('GET', url + '/nope')
    assert status == 404
    # bad batch registrations
    status, _ = call_json('POST', url + '/batches', {'stations': []})
    assert status == 400
    status, _ = call_json('POST', url + '/batches',
                          {'stations': ['a', 'b', 'c']})
    assert status == 400
    status, _ = call_json('POST', url + '/batches',
                          {'stations': ['a', 'a']})
    assert status == 400
    # unknown switch target
    status, _ = call_json('POST', url + '/admin/switch', {'target': 'mars'})
    assert status == 400


def test_empty_batch_product_is_still_valid(cluster):
    url = cluster['url']
    status, batch = call_json('POST', url + '/batches',
                              {'stations': ['station-a']})
    assert status == 201
    assert batch['captures'] == []
    status, data = call_raw('GET', url + '/batches/%s/warc' % batch['batch_id'])
    assert status == 200
    assert data.startswith(b'WARC/1.0\r\n')  # just the warcinfo record
    assert b'WARC-Type: warcinfo' in data


def test_concurrent_submissions_same_identity(cluster):
    """Concurrent identical resends are all confirmed with one confirmation."""
    url = cluster['url']
    payload = build_payload('station-a', '000001')
    results = []

    def worker():
        results.append(call_json('POST', url + '/captures', payload))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert all(status == 200 for status, _ in results)
    confirmations = {tuple(sorted(obj.items())) for _, obj in results}
    assert len(confirmations) == 1  # everyone saw the original confirmation
    _, listing = call_json('GET', url + '/captures')
    assert listing['count'] == 1
