"""Phase 3 D7, PR-26: an HTTP client's request method picked by name with ``getattr``.

Wrappers around an HTTP client often send every request through one method:
``getattr(self._client, method)(url, **kwargs)``. The engine only knew ``client.get(url)`` written out, so the
wrapper's ``get(url)`` and ``post(url)`` were not SSRF sinks and a URL from the request went out unreported. Now
calling the result of ``getattr(client, name)`` on an HTTP client object is a request: with a literal name, that
method's URL argument; with a name not known statically, the first argument (as for get/post/put/...).

A literal name that is not a request method (``getattr(client, "close")()``) and ``getattr`` on other objects are
not sinks.

``before`` is what PR-25 reports, ``after`` the expected behaviour now. Run against PR-25 the "now" cases fail and
the others pass.
"""

import textwrap

import pytest

from redwall.scanner import ScanOptions, scan

HEAD = """import httpx
import requests
from flask import Flask, request

app = Flask(__name__)


class HttpClient:
    def __init__(self):
        self._client = httpx.Client()

    def call(self, method, url, **kwargs):
        return getattr(self._client, method)(url, **kwargs)

    def get(self, url, **kwargs):
        return self.call("get", url, **kwargs)


class Handlers:
    def ping(self, value):
        return value


@app.route('/a')
def view():
    u = request.args['u']
    session = requests.Session()
"""


def _app(body):
    return HEAD + textwrap.indent(textwrap.dedent(body).strip("\n"), "    ") + "\n    return 'ok'\n"


# id -> (view body, flagged before, flagged after); a flagged scenario has a high-confidence SSRF finding on each
# `# sink` line (a sink inside a helper is reported where the helper is called)
SCENARIOS = {
    "now: a wrapper sends the request through getattr(client, method)": (
        "HttpClient().get(u)  # sink", False, True),
    "now: getattr with a literal request method": (
        "getattr(session, 'post')(u, data={})  # sink\n"
        "getattr(session, 'request')('GET', u)  # sink", False, True),
    "still clean: not a request method, a fixed URL, another object": (
        "getattr(session, 'close')()\n"
        "getattr(session, 'get')('https://api.example.com/x')\n"
        "getattr(Handlers(), 'ping')(u)", False, False),
}


def _marked(code):
    return [i for i, line in enumerate(code.splitlines(), 1) if line.endswith("# sink")]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_getattr_client(tmp_path, name):
    body, before, after = SCENARIOS[name]
    code = _app(body)
    (tmp_path / "app.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted(f.line for f in result.findings if f.rule_id == "RW-PY-SSRF" and f.confidence == "high")
    assert got == (_marked(code) if after else []), (name, got, _marked(code))
