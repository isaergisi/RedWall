"""Phase 3 D8, PR-30: only the request functions of ``requests``/``httpx`` are SSRF sinks.

Every ``requests.*``/``httpx.*`` call used to be one. ``httpx.URL(url)`` only parses a URL (validators call it
to read the host), ``httpx.Headers``/``httpx.Timeout`` build values and ``httpx.HTTPError(msg)`` is an exception:
none of them sends a request. ``requests.get``/``httpx.post``/``requests.request`` and ``requests.Request`` stay.

Run against PR-29 the "no longer" cases fail and the "still" cases pass.
"""

import textwrap
from pathlib import Path

import pytest

from redwall.scanner import ScanOptions, scan


def _ssrf(tmp_path: Path, code: str):
    (tmp_path / "app.py").write_text(textwrap.dedent(code))
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    return sorted(f.line for f in result.findings if f.rule_id == "RW-PY-SSRF")


_HEAD = """
import httpx
import requests
from flask import Flask, request

app = Flask(__name__)

@app.route("/x")
def view():
    url = request.args["url"]
"""


@pytest.mark.parametrize("call", [
    "httpx.URL(url)",
    "httpx.Headers({'x': url})",
    "httpx.QueryParams(url)",
    "httpx.HTTPError(url)",
    "requests.utils.quote(url)",
    "requests.exceptions.InvalidURL(url)",
])
def test_no_longer_ssrf_for_value_builders(tmp_path, call):
    assert _ssrf(tmp_path, _HEAD + f"    return str({call})\n") == []


@pytest.mark.parametrize("call", [
    "requests.get(url)",
    "httpx.post(url)",
    "requests.request('GET', url)",
    "httpx.stream('GET', url)",
    "requests.api.get(url)",
])
def test_still_ssrf_for_request_functions(tmp_path, call):
    assert _ssrf(tmp_path, _HEAD + f"    return str({call})\n") == [11]


def test_no_longer_validator_parse_is_a_sink(tmp_path):
    code = _HEAD + """    check(url)
    return "ok"

def check(u):
    parsed = httpx.URL(u)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(u)
"""
    assert _ssrf(tmp_path, code) == []
