import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
FIXTURES = Path(__file__).parent / "fixtures"


def read_fixture(name: str, binary: bool = False):
    p = FIXTURES / name
    return p.read_bytes() if binary else p.read_text("utf-8", errors="replace")


@pytest.fixture
def cvrf_json():
    return json.loads(read_fixture("cvrf-2025-Nov.trimmed.json"))


@pytest.fixture
def updates_json():
    return json.loads(read_fixture("updates.json"))


class FakeHttp:
    """Serves canned responses keyed by URL substring; records every request."""

    def __init__(self, routes):
        self.routes = routes  # list of (substring, status, headers, body-bytes)
        self.calls = []
        self.cache = None
        self.requests_made = 0

    def _find(self, method, url, data=None):
        from msrc_client.http import HttpError, HttpResponse
        self.calls.append((method, url, data))
        self.requests_made += 1
        for needle, status, headers, body in self.routes:
            if needle in url:
                if status >= 400:
                    raise HttpError(f"HTTP {status}", status=status, url=url, body=body)
                return HttpResponse(status=status, headers={k.lower(): v for k, v in headers.items()}, body=body, url=url)
        raise HttpError(f"no route for {url}", status=404, url=url)

    def get(self, url, params=None, **kw):
        if params:
            import urllib.parse
            url = url + ("&" if "?" in url else "?") + urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
        return self._find("GET", url)

    def head(self, url, **kw):
        return self._find("HEAD", url)

    def post(self, url, data, **kw):
        return self._find("POST", url, data)

    def stream(self, url, **kw):
        yield self._find("GET", url).body


@pytest.fixture
def fake_http_factory():
    return FakeHttp
