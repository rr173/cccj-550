"""End-to-end scenario driver, shared by the local-process and the Docker
compose end-to-end tests.

The scenario exercises the whole requirement chain:

1.  two independent capture clients submit continuously to the original
    entry point (the gateway), initially backed by the old archive service;
2.  the reviewer registers a first batch (without fetching it) while both
    stations have a confirmed capture using the same station-local id;
3.  the archive receipt is switched online from the old service to the new
    service (independent storage) while both stations keep submitting --
    legitimate submissions keep succeeding, and at least one submission sent
    after the switch began is confirmed before the switch returns;
4.  a second batch is registered during the switch, after at least one new
    capture has been confirmed;
5.  the old service and its storage are decommissioned; both stations can
    still replay and resend all of their confirmed captures;
6.  both batch products are fetched only now: each freezes exactly the
    captures confirmed at its registration time, with station attribution
    intact, readable by a standard reader, and re-fetchable unchanged.
"""

import hashlib
import json
import os
import tempfile
import time
from io import BytesIO

from warcio.archiveiterator import ArchiveIterator

from warc_ingest.client import capture_messages, expected_http_parts
from warc_ingest.http_util import HttpClientError, call_json, call_raw
from warc_ingest.records import (CAPTURE_ID_HEADER, STATION_HEADER,
                                 build_capture_records)


class ScenarioFailure(AssertionError):
    pass


def wait_until(predicate, description, timeout=30.0, interval=0.05):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise ScenarioFailure('timed out waiting for: %s' % description)


def parse_batch_product(data):
    """Parse a batch WARC product into (warcinfo list, captures dict)."""
    warcinfos = []
    captures = {}
    for record in ArchiveIterator(BytesIO(data)):
        body = record.content_stream().read()
        if record.rec_type == 'warcinfo':
            warcinfos.append(body)
            continue
        station = record.rec_headers.get_header(STATION_HEADER)
        capture_id = record.rec_headers.get_header(CAPTURE_ID_HEADER)
        key = '%s/%s' % (station, capture_id)
        entry = captures.setdefault(key, {})
        kind = record.rec_type
        if kind in entry:
            raise ScenarioFailure(
                'duplicate %s record for %s in batch product' % (kind, key))
        entry[kind] = {
            'record_id': record.rec_headers.get_header('WARC-Record-ID'),
            'concurrent_to':
                record.rec_headers.get_header('WARC-Concurrent-To'),
            'first_line': _first_line(record),
            'headers': list(record.http_headers.headers),
            'body': body,
        }
    return warcinfos, captures


def _first_line(record):
    http = record.http_headers
    if http.protocol:
        return http.protocol + ' ' + http.statusline
    return http.statusline


def check_batch_product(data, expected_keys, stations_content_check=True):
    """Assert a batch product contains exactly *expected_keys*, each as one
    complete, correctly attributed request/response pair."""
    warcinfos, captures = parse_batch_product(data)
    if len(warcinfos) != 1:
        raise ScenarioFailure('expected exactly one warcinfo record, got %d'
                              % len(warcinfos))
    expected = set(expected_keys)
    actual = set(captures.keys())
    if actual != expected:
        raise ScenarioFailure(
            'batch product capture set mismatch:\n  missing: %s\n  unexpected: %s'
            % (sorted(expected - actual), sorted(actual - expected)))
    for key, entry in captures.items():
        station, _, capture_id = key.partition('/')
        if 'request' not in entry or 'response' not in entry:
            raise ScenarioFailure('capture %s is not a complete pair' % key)
        if entry['request']['concurrent_to'] != entry['response']['record_id']:
            raise ScenarioFailure('capture %s pair is not linked' % key)
        # attribution + full HTTP headers and bodies of the original capture
        exp_req, exp_resp = expected_http_parts(station, capture_id)
        got_req = (entry['request']['first_line'],
                   entry['request']['headers'], entry['request']['body'])
        got_resp = (entry['response']['first_line'],
                    entry['response']['headers'], entry['response']['body'])
        if got_req != exp_req:
            raise ScenarioFailure('capture %s request content mismatch' % key)
        if got_resp != exp_resp:
            raise ScenarioFailure('capture %s response content mismatch' % key)
    return captures


def run_scenario(env):
    """Run the full scenario against the environment *env*.

    *env* provides: gateway_url, old_store_url, new_store_url, stations,
    client_log_events(station), client_sent_record(station, capture_id,
    kind), stop_old_service(), run_client_verify(station),
    warcio_check(path), and note(message).
    """
    note = getattr(env, 'note', None) or (lambda msg: None)
    station_a, station_b = env.stations
    summary = {}

    def gw(path):
        return env.gateway_url + path

    # -- 0. everything healthy, old backend active -------------------------
    note('phase 0: waiting for gateway and both archive services')
    wait_until(lambda: _status(gw('/health')) == 200, 'gateway healthy')
    wait_until(lambda: _status(env.old_store_url + '/health') == 200,
               'old archive healthy')
    wait_until(lambda: _status(env.new_store_url + '/health') == 200,
               'new archive healthy')
    _, state = call_json('GET', gw('/admin/state'))
    assert state['backend'] == 'old', state

    # -- 1. both stations confirm a capture with the same station-local id --
    note('phase 1: waiting for capture 000001 on both stations')
    for station in env.stations:
        wait_until(lambda s=station: _has_capture(env.gateway_url, s, '000001'),
                   'capture 000001 confirmed on %s' % station, timeout=60)

    # -- 2. reviewer registers batch 1 (and does NOT fetch it) -------------
    note('phase 2: registering batch 1 (no fetch)')
    status, batch1 = call_json('POST', gw('/batches'),
                               {'stations': list(env.stations),
                                'name': 'review-1'})
    assert status == 201, (status, batch1)
    c1 = set(batch1['captures'])
    assert '%s/000001' % station_a in c1, batch1
    assert '%s/000001' % station_b in c1, batch1
    note('batch 1 %s frozen with %d captures'
         % (batch1['batch_id'], len(c1)))

    # the old service mirrors everything so far
    wait_until(lambda: _backend_has(env.old_store_url, c1),
               'old archive mirrors batch-1 captures')

    # -- 2b. idempotency and conflict before the switch --------------------
    note('phase 2b: idempotent resend and conflict probe (pre-switch)')
    for station in env.stations:
        wait_until(lambda s=station: _sent_exists(env, s, '000001'),
                   'client %s journaled capture 000001' % station)
    _check_resend_and_conflict(env, station_a, '000001')

    # -- 3. switch online while both stations keep submitting --------------
    note('phase 3: switching online old -> new')
    switch_result = {}

    def do_switch():
        try:
            switch_result['call'] = call_json('POST', gw('/admin/switch'),
                                              {'target': 'new'}, timeout=180)
        except Exception as exc:  # noqa: BLE001 - reported via assertion
            switch_result['error'] = exc

    import threading
    switch_thread = threading.Thread(target=do_switch, daemon=True)
    switch_thread.start()

    # wait until the switch is actually in progress server-side
    wait_until(lambda: _switching(env.gateway_url), 'switch in progress', timeout=30)
    _, mid_state = call_json('GET', gw('/admin/state'))
    switch_started_ts = mid_state['switching']['started_ts']

    # both stations keep writing; wait for a capture confirmed *after* the
    # switch began, then register batch 2 while the switch is still running
    wait_until(
        lambda: _has_confirmation_after(env.gateway_url, switch_started_ts),
        'a new capture confirmed after the switch began', timeout=60)
    status, batch2 = call_json('POST', gw('/batches'),
                               {'stations': list(env.stations),
                                'name': 'review-2'})
    assert status == 201, (status, batch2)
    c2 = set(batch2['captures'])
    note('batch 2 %s frozen with %d captures (batch 1 had %d)'
         % (batch2['batch_id'], len(c2), len(c1)))

    switch_thread.join(timeout=180)
    assert not switch_thread.is_alive(), 'switch did not return'
    assert 'call' in switch_result, switch_result.get('error')
    status, switched = switch_result['call']
    assert status == 200, (status, switched)
    assert switched['status'] == 'switched', switched
    assert switched['previous'] == 'old' and switched['current'] == 'new'
    assert switched['migration_complete'], switched
    assert switched['post_switch_confirmations'] >= 1, switched
    note('switch returned: %s' % json.dumps(switched, sort_keys=True))

    # batch 2 was registered during the switch, froze a superset of batch 1,
    # and includes captures confirmed after the switch began
    assert batch2['created_ts'] > switch_started_ts
    assert batch2['created_ts'] < switched['finished_ts'], \
        'batch 2 must be registered while the switch is running'
    assert c2 >= c1, 'batch 2 must include batch-1 captures'
    new_in_c2 = c2 - c1
    assert new_in_c2, 'batch 2 must include captures confirmed after batch 1'

    # at least one submission sent after the switch began was confirmed
    # before the switch returned
    assert _submission_within(env, switch_started_ts,
                              switched['finished_ts']), (
        'no submission started after the switch began was confirmed before '
        'the switch returned')

    # no unexpected failures on either client so far
    _assert_clean_client_logs(env)

    # the new service (independent storage) now holds everything
    wait_until(lambda: _backend_has(env.new_store_url, c2),
               'new archive mirrors all captures', timeout=60)

    # -- 4. decommission the old service and its storage --------------------
    note('phase 4: decommissioning old service and its storage')
    env.stop_old_service()
    assert _status(env.old_store_url + '/health', timeout=3) is None, \
        'old archive service should be gone'
    wait_until(lambda: _status(gw('/health')) == 200, 'gateway still healthy')

    # -- 5. both stations replay and resend all confirmed captures ----------
    note('phase 5: stations replay and resend their confirmed captures')
    for station in env.stations:
        rc, output = env.run_client_verify(station)
        assert rc == 0, 'client verify failed for %s:\n%s' % (station, output)
        note('verify %s: %s' % (station, _last_line(output)))

    # driver-side replay spot check, including full HTTP headers and bodies
    for station in env.stations:
        _check_replay(env, station, '000001')

    # idempotency and conflict still enforced with the old service gone
    _check_resend_and_conflict(env, station_a, '000001')

    # -- 6. fetch both batch products only now ------------------------------
    note('phase 6: fetching batch products')
    products = {}
    for batch, frozen in ((batch1, c1), (batch2, c2)):
        status, data = call_raw('GET', gw('/batches/%s/warc'
                                          % batch['batch_id']), timeout=60)
        assert status == 200, status
        # re-fetching the same batch yields identical content
        status, again = call_raw('GET', gw('/batches/%s/warc'
                                           % batch['batch_id']), timeout=60)
        assert status == 200 and again == data, \
            're-fetched batch %s differs' % batch['batch_id']
        products[batch['batch_id']] = data
        check_batch_product(data, frozen)
        note('batch %s: %d captures, %d bytes, sha256 %s'
             % (batch['batch_id'], len(frozen), len(data),
                hashlib.sha256(data).hexdigest()[:16]))

    # batch 1 must not contain later records; batch 2 contains the new ones
    _, caps1 = parse_batch_product(products[batch1['batch_id']])
    _, caps2 = parse_batch_product(products[batch2['batch_id']])
    assert set(caps1) == c1 and not (set(caps1) & new_in_c2)
    assert new_in_c2 <= set(caps2)
    # the shared station-local id appears once per station, correctly
    # attributed, in both products
    for caps in (caps1, caps2):
        for station in env.stations:
            key = '%s/000001' % station
            if key not in caps:
                continue
            assert caps[key]['request']['headers'], key

    # the products open cleanly with a standard reader, independently of
    # every service
    for batch_id, data in products.items():
        with tempfile.NamedTemporaryFile(suffix='.warc', delete=False) as fh:
            fh.write(data)
            path = fh.name
        try:
            rc = env.warcio_check(path)
            assert rc == 0, 'warcio check failed for %s' % batch_id
        finally:
            os.unlink(path)

    # -- 7. final health of the whole run -----------------------------------
    _assert_clean_client_logs(env)
    for station in env.stations:
        events = env.client_log_events(station)
        confirmed = [e for e in events if e['event'] == 'confirmed']
        assert any(e['submit_end'] < switch_started_ts for e in confirmed), \
            '%s did not submit before the switch' % station
        assert any(e['submit_start'] > switched['finished_ts']
                   for e in confirmed), \
            '%s did not keep submitting after the switch' % station

    summary.update({
        'batch1': {'id': batch1['batch_id'], 'captures': len(c1)},
        'batch2': {'id': batch2['batch_id'], 'captures': len(c2)},
        'new_captures_in_batch2': sorted(new_in_c2),
        'switch': switched,
    })
    note('scenario complete: %s' % json.dumps(summary, default=str))
    return summary


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _status(url, timeout=5):
    try:
        req_status, _ = call_raw('GET', url, timeout=timeout)
        return req_status
    except HttpClientError:
        return None


def _has_capture(gateway_url, station, capture_id):
    status, _ = call_json('GET', '%s/captures/%s/%s'
                          % (gateway_url, station, capture_id))
    return status == 200


def _switching(gateway_url):
    status, state = call_json('GET', gateway_url + '/admin/state')
    return status == 200 and bool(state.get('switching'))


def _has_confirmation_after(gateway_url, ts):
    status, listing = call_json('GET', gateway_url + '/captures')
    if status != 200:
        return False
    return any(c['confirmed_ts'] > ts for c in listing['captures'])


def _backend_has(store_url, keys):
    try:
        status, obj = call_json('GET', store_url + '/keys', timeout=5)
    except HttpClientError:
        return False
    if status != 200:
        return False
    return set(keys) <= set(obj.get('keys', []))


def _submission_within(env, started_ts, finished_ts):
    for station in env.stations:
        for event in env.client_log_events(station):
            if (event.get('event') == 'confirmed' and
                    event['submit_start'] > started_ts and
                    event['submit_end'] < finished_ts):
                return True
    return False


def _assert_clean_client_logs(env):
    for station in env.stations:
        events = env.client_log_events(station)
        bad = [e for e in events if e['event'] in ('error', 'conflict')]
        assert not bad, '%s had unexpected failures: %s' % (station, bad[:3])


def _sent_exists(env, station, capture_id):
    try:
        env.client_sent_record(station, capture_id, 'request')
        env.client_sent_record(station, capture_id, 'response')
        return True
    except OSError:
        return False


def _check_resend_and_conflict(env, station, capture_id):
    """Same identity+content -> original confirmation; different -> 409."""
    req_bytes = env.client_sent_record(station, capture_id, 'request')
    resp_bytes = env.client_sent_record(station, capture_id, 'response')
    meta_status, meta = call_json(
        'GET', '%s/captures/%s/%s' % (env.gateway_url, station, capture_id))
    assert meta_status == 200, meta_status

    import base64
    payload = {
        'station': station,
        'capture_id': capture_id,
        'request_record': base64.b64encode(req_bytes).decode('ascii'),
        'response_record': base64.b64encode(resp_bytes).decode('ascii'),
    }
    status, obj = call_json('POST', env.gateway_url + '/captures', payload)
    assert status == 200, (status, obj)
    assert obj == meta['confirmation'], \
        'resend did not return the original confirmation'

    # same identity, different content -> conflict
    uri, raw_request, raw_response = capture_messages(station, capture_id)
    tampered = raw_response.replace(b'token', b'T0K3N', 1)
    assert tampered != raw_response
    bad_req, bad_resp = build_capture_records(station, capture_id, uri,
                                              raw_request, tampered)
    payload['request_record'] = base64.b64encode(bad_req).decode('ascii')
    payload['response_record'] = base64.b64encode(bad_resp).decode('ascii')
    status, obj = call_json('POST', env.gateway_url + '/captures', payload)
    assert status == 409, (status, obj)


def _check_replay(env, station, capture_id):
    for kind in ('request', 'response'):
        status, data = call_raw(
            'GET', '%s/captures/%s/%s/%s'
            % (env.gateway_url, station, capture_id, kind))
        assert status == 200, status
        sent = env.client_sent_record(station, capture_id, kind)
        assert data == sent, 'replayed %s of %s/%s differs' % (
            kind, station, capture_id)
    # parsed HTTP headers and bodies match the original capture exactly
    exp_req, exp_resp = expected_http_parts(station, capture_id)
    from warc_ingest.client import record_http_parts
    req_bytes = env.client_sent_record(station, capture_id, 'request')
    resp_bytes = env.client_sent_record(station, capture_id, 'response')
    assert record_http_parts(req_bytes) == exp_req
    assert record_http_parts(resp_bytes) == exp_resp


def _last_line(text):
    lines = [line for line in text.strip().splitlines() if line.strip()]
    return lines[-1] if lines else ''
