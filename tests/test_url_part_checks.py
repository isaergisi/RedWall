"""Phase 3 D7, PR-15: a check on one part of a parsed URL validates only that part.

``urlparse(u).scheme in {"http", "https"}`` was taken as an allow-list check of ``u`` itself and cleared it for
every sink: ``if is_http_url(url): client.get(url)`` had no SSRF finding, though the scheme says nothing about the
host the request goes to. Now:

- a scheme check (``in``, ``not in``, ``==``, ``!=``, also inside a project validator) clears nothing, but a host
  check or-ed with it (``if u.netloc not in HOSTS or u.scheme != "https": return``) still counts;
- an allow-listed host (``.hostname``, ``.netloc``) clears SSRF and open redirect only: the request or redirect
  stays on known servers, but the path and query are still the client's (``os.system("curl " + u)`` stays a
  finding);
- a check of the whole value (``u in ALLOWED_URLS``) is unchanged.

``before`` is what PR-14 reports, ``after`` the expected behaviour now. Run against PR-14 the "now" cases fail and
the others pass.
"""

import textwrap

import pytest

from redwall.scanner import ScanOptions, scan

HEAD = """import os
import requests
from urllib.parse import urlparse
from flask import Flask, abort, redirect, request

app = Flask(__name__)
ALLOWED_HOSTS = {"api.example.com"}
ALLOWED_URLS = {"https://api.example.com/v1"}


def is_http_url(u):
    return urlparse(u).scheme in {"http", "https"}


@app.route('/a')
def view():
    u = request.args['u']
"""


def _app(body):
    return HEAD + textwrap.indent(textwrap.dedent(body).strip("\n"), "    ") + "\n    return 'ok'\n"


# id -> (rule, view body, flagged before, flagged after); a flagged scenario has a high-confidence (user input)
# finding on each `# sink` line
SCENARIOS = {
    "now: a scheme allow-list": (
        "RW-PY-SSRF",
        "if urlparse(u).scheme in {'http', 'https'}:\n"
        "    requests.get(u)  # sink",
        False, True),
    "now: a scheme check in a project validator": (
        "RW-PY-SSRF",
        "if is_http_url(u):\n"
        "    requests.get(u)  # sink",
        False, True),
    "now: a scheme compared with == on a parsed URL": (
        "RW-PY-SSRF",
        "parsed = urlparse(u)\n"
        "if parsed.scheme.lower() != 'https':\n"
        "    abort(400)\n"
        "requests.get(u)  # sink",
        False, True),
    "now: an allowed host does not clean the URL for a shell command": (
        "RW-PY-CMDI",
        "if urlparse(u).hostname in ALLOWED_HOSTS:\n"
        "    os.system('curl ' + u)  # sink",
        False, True),
    "still clean: an allowed host for a request and a redirect": (
        "RW-PY-SSRF",
        "if urlparse(u).hostname in ALLOWED_HOSTS:\n"
        "    requests.get(u)\n"
        "if urlparse(u).netloc not in ALLOWED_HOSTS:\n"
        "    return redirect('/')\n"
        "requests.get(u)",
        False, False),
    "still clean: an allowed host or-ed with a scheme check": (
        "RW-PY-OPENREDIRECT",
        "url = urlparse(u)\n"
        "if url.netloc not in ['example.com'] or url.scheme != 'https':\n"
        "    return 'Invalid URL.'\n"
        "return redirect(u)",
        False, False),
    "still clean: the whole URL in an allow-list": (
        "RW-PY-SSRF",
        "if u in ALLOWED_URLS:\n"
        "    requests.get(u)",
        False, False),
}


def _marked(code):
    return [i for i, line in enumerate(code.splitlines(), 1) if line.endswith("# sink")]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_url_part_checks(tmp_path, name):
    rule, body, before, after = SCENARIOS[name]
    code = _app(body)
    (tmp_path / "app.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted(f.line for f in result.findings if f.rule_id == rule and f.confidence == "high")
    assert got == (_marked(code) if after else []), (name, got, _marked(code))
