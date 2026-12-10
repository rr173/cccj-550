"""Full end-to-end scenario with every component as a separate process.

Mirrors the container deployment (see docker/): the old archive, the new
archive, the gateway and the two capture clients each run as their own
process with their own storage; "decommissioning the old service and its
storage" kills the process and deletes its storage directory.
"""

import json
import os
import shutil
import socket
import subprocess
import sys

import pytest

from warc_ingest import scenario
from warc_ingest.http_util import HttpClientError, call_json

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
STATIONS = ('station-a', 'station-b')


def free_port():
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class LocalEnv(object):
    def __init__(self, root):
        self.root = root
        self.stations = STATIONS
        self.ports = {'gateway': free_port(), 'old': free_port(),
                      'new': free_port()}
        self.gateway_url = 'http://127.0.0.1:%d' % self.ports['gateway']
        self.old_store_url = 'http://127.0.0.1:%d' % self.ports['old']
        self.new_store_url = 'http://127.0.0.1:%d' % self.ports['new']
        self.old_storage = os.path.join(root, 'old-storage')
        self.procs = {}
        self.logs = {}
        self.notes = []

    # -- lifecycle ---------------------------------------------------------

    def _spawn(self, name, argv):
        log_path = os.path.join(self.root, '%s.out.log' % name)
        fh = open(log_path, 'w')
        env = dict(os.environ)
        env['PYTHONPATH'] = REPO_ROOT + os.pathsep + env.get('PYTHONPATH', '')
        proc = subprocess.Popen([sys.executable] + argv, cwd=REPO_ROOT,
                                stdout=fh, stderr=subprocess.STDOUT, env=env)
        self.procs[name] = proc
        self.logs[name] = log_path

    def start(self):
        self._spawn('old-archive', [
            '-m', 'warc_ingest.store', '--port', str(self.ports['old']),
            '--storage', self.old_storage, '--role', 'old',
            '--layout', 'flat'])
        self._spawn('new-archive', [
            '-m', 'warc_ingest.store', '--port', str(self.ports['new']),
            '--storage', os.path.join(self.root, 'new-storage'),
            '--role', 'new', '--layout', 'split'])
        scenario.wait_until(
            lambda: self._ping(self.old_store_url) and
                    self._ping(self.new_store_url),
            'archive services healthy', timeout=30)
        self._spawn('gateway', [
            '-m', 'warc_ingest.gateway', '--port', str(self.ports['gateway']),
            '--storage', os.path.join(self.root, 'gateway-storage'),
            '--backend-old', self.old_store_url,
            '--backend-new', self.new_store_url,
            '--copy-delay', '0.02', '--switch-min-duration', '1.0'])
        scenario.wait_until(lambda: self._ping(self.gateway_url),
                            'gateway healthy', timeout=30)
        for station in self.stations:
            self._spawn('client-' + station, [
                '-m', 'warc_ingest.client', 'run', '--station', station,
                '--gateway', self.gateway_url,
                '--workdir', os.path.join(self.root, 'logs', station),
                '--interval', '0.2'])

    @staticmethod
    def _ping(url):
        try:
            status, _ = call_json('GET', url + '/health', timeout=2)
            return status == 200
        except HttpClientError:
            return False

    def stop_all(self):
        for name, proc in self.procs.items():
            if proc.poll() is None:
                proc.terminate()
        for name, proc in self.procs.items():
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)

    # -- scenario environment interface -------------------------------------

    def note(self, message):
        self.notes.append(message)
        print('[scenario] %s' % message, flush=True)

    def client_log_events(self, station):
        path = os.path.join(self.root, 'logs', station, 'log.jsonl')
        events = []
        try:
            with open(path) as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        events.append(json.loads(line))
        except OSError:
            pass
        return events

    def client_sent_record(self, station, capture_id, kind):
        path = os.path.join(self.root, 'logs', station, 'sent',
                            '%s.%s.warc' % (capture_id, kind))
        with open(path, 'rb') as fh:
            return fh.read()

    def stop_old_service(self):
        proc = self.procs['old-archive']
        proc.terminate()
        proc.wait(timeout=10)
        shutil.rmtree(self.old_storage)
        assert not os.path.exists(self.old_storage)

    def run_client_verify(self, station):
        env = dict(os.environ)
        env['PYTHONPATH'] = REPO_ROOT + os.pathsep + env.get('PYTHONPATH', '')
        proc = subprocess.run(
            [sys.executable, '-m', 'warc_ingest.client', 'verify',
             '--station', station, '--gateway', self.gateway_url,
             '--workdir', os.path.join(self.root, 'logs', station)],
            capture_output=True, text=True, cwd=REPO_ROOT, env=env,
            timeout=120)
        return proc.returncode, proc.stdout + proc.stderr

    def warcio_check(self, path):
        env = dict(os.environ)
        env['PYTHONPATH'] = REPO_ROOT + os.pathsep + env.get('PYTHONPATH', '')
        proc = subprocess.run(
            [sys.executable, '-m', 'warcio.cli', 'check', path],
            capture_output=True, text=True, cwd=REPO_ROOT, env=env,
            timeout=60)
        return proc.returncode


@pytest.fixture(scope='module')
def env(tmp_path_factory):
    environment = LocalEnv(str(tmp_path_factory.mktemp('ingest-e2e')))
    environment.start()
    yield environment
    environment.stop_all()


def test_full_ingest_switch_scenario(env):
    try:
        summary = scenario.run_scenario(env)
    except Exception:
        _dump_logs(env)
        raise
    assert summary['batch2']['captures'] > summary['batch1']['captures']
    assert summary['switch']['post_switch_confirmations'] >= 1


def _dump_logs(env):
    for name, path in env.logs.items():
        print('\n===== last lines of %s (%s) =====' % (name, path))
        try:
            with open(path) as fh:
                lines = fh.readlines()
            for line in lines[-30:]:
                print(line.rstrip())
        except OSError as exc:
            print('unavailable: %s' % exc)
