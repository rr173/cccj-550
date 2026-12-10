"""Full end-to-end scenario against the Docker compose deployment.

Runs the exact same scenario as the local-process test, but with the old
archive, the new archive, the gateway and both capture clients each running
in their own container (see docker/docker-compose.yml).  Skipped when no
Docker runtime is available.
"""

import json
import os
import shutil
import subprocess
import sys

import pytest

from warc_ingest import scenario
from warc_ingest.http_util import HttpClientError, call_json

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
COMPOSE_FILE = os.path.join(REPO_ROOT, 'docker', 'docker-compose.yml')
LOGS_DIR = os.path.join(REPO_ROOT, 'docker', 'logs')
STATIONS = ('station-a', 'station-b')

docker = pytest.mark.skipif(shutil.which('docker') is None,
                            reason='docker is not available')
pytestmark = docker


def compose_available():
    if shutil.which('docker') is None:
        return False
    proc = subprocess.run(['docker', 'compose', 'version'],
                          capture_output=True, timeout=30)
    return proc.returncode == 0


def run_compose(*args, check=True, timeout=600):
    cmd = ['docker', 'compose', '-f', COMPOSE_FILE] + list(args)
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=REPO_ROOT,
                          timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError('compose command failed: %s\n%s\n%s'
                           % (' '.join(cmd), proc.stdout, proc.stderr))
    return proc


class DockerEnv(object):
    gateway_url = 'http://127.0.0.1:18080'
    old_store_url = 'http://127.0.0.1:18081'
    new_store_url = 'http://127.0.0.1:18082'
    stations = STATIONS

    def note(self, message):
        print('[scenario] %s' % message, flush=True)

    # -- lifecycle ---------------------------------------------------------

    def start(self):
        shutil.rmtree(LOGS_DIR, ignore_errors=True)
        run_compose('up', '-d', '--build', timeout=900)
        scenario.wait_until(self._gateway_healthy, 'gateway healthy',
                            timeout=180, interval=1.0)

    def _gateway_healthy(self):
        try:
            status, _ = call_json('GET', self.gateway_url + '/health',
                                  timeout=3)
            return status == 200
        except HttpClientError:
            return False

    def stop(self):
        run_compose('down', '-v', '--remove-orphans', check=False)
        shutil.rmtree(LOGS_DIR, ignore_errors=True)

    # -- scenario environment interface -------------------------------------

    def client_log_events(self, station):
        events = []
        try:
            with open(os.path.join(LOGS_DIR, station, 'log.jsonl')) as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        events.append(json.loads(line))
        except OSError:
            pass
        return events

    def client_sent_record(self, station, capture_id, kind):
        path = os.path.join(LOGS_DIR, station, 'sent',
                            '%s.%s.warc' % (capture_id, kind))
        with open(path, 'rb') as fh:
            return fh.read()

    def stop_old_service(self):
        # decommission the old service *and* its storage
        run_compose('stop', 'old-archive')
        run_compose('rm', '-f', '-v', 'old-archive')
        proc = subprocess.run(
            ['docker', 'volume', 'rm', 'warc-ingest-e2e_old-data'],
            capture_output=True, text=True, timeout=60)
        assert proc.returncode == 0, proc.stderr

    def run_client_verify(self, station):
        proc = run_compose(
            'exec', '-T', 'client-' + station[-1],
            'python', '-m', 'warc_ingest.client', 'verify',
            '--station', station, '--gateway', 'http://gateway:8080',
            '--workdir', '/work', check=False, timeout=300)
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
def env():
    if not compose_available():
        pytest.skip('docker compose is not available')
    environment = DockerEnv()
    environment.start()
    yield environment
    environment.stop()


def test_full_ingest_switch_scenario_docker(env):
    summary = scenario.run_scenario(env)
    assert summary['batch2']['captures'] > summary['batch1']['captures']
    assert summary['switch']['post_switch_confirmations'] >= 1
