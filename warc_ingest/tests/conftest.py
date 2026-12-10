import os
import sys

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from warc_ingest.tests.helpers import Cluster  # noqa: E402


@pytest.fixture
def cluster(tmp_path):
    instance = Cluster(tmp_path)
    yield {'gateway': instance.gateway, 'url': instance.url,
           'old': instance.old_url, 'new': instance.new_url}
    instance.stop()
