"""Phase 3 D7, PR-22: each item of a ``with`` statement sees the names the items before it bind.

``async with aiohttp.ClientSession() as session, session.post(url) as resp:`` opens the client in the first item
and sends the request in the second. The engine checked every item's expression before binding any name, so
``session`` was unknown when ``session.post(url)`` was checked and the request was not an SSRF sink. Python
evaluates the items left to right, binding each ``as`` name before the next item; the engine now does the same.

``before`` is what PR-21 reports, ``after`` the expected behaviour now. Run against PR-21 the "now" cases fail and
the others pass.
"""

import textwrap

import pytest

from redwall.scanner import ScanOptions, scan

HEAD = """import aiohttp
import httpx
import requests
from flask import Flask, request

app = Flask(__name__)


async def post_callback(callback_url, payload):
    async with aiohttp.ClientSession() as session, session.post(callback_url, json=payload) as resp:
        return resp.status


@app.route('/a', methods=['POST'])
async def view():
    url = request.json['url']
"""


def _app(body):
    return HEAD + textwrap.indent(textwrap.dedent(body).strip("\n"), "    ") + "\n    return 'ok'\n"


# id -> (view body, flagged before, flagged after); a flagged scenario has a high-confidence SSRF finding on each
# `# sink` line (a sink inside a helper is reported where the helper is called)
SCENARIOS = {
    "now: the client opened in the first item, the request sent in the second": (
        "async with aiohttp.ClientSession() as session, session.get(url) as resp:  # sink\n"
        "    data = await resp.text()\n"
        "with httpx.Client() as client, client.stream('GET', url) as r:  # sink\n"
        "    r.read()", False, True),
    "now: a helper that sends the request in its second item": (
        "await post_callback(url, {})  # sink", False, True),
    "still: a client in a single item": (
        "with requests.Session() as s:\n"
        "    s.get(url)  # sink", True, True),
    "still clean: a fixed URL": (
        "async with aiohttp.ClientSession() as session, session.get('https://api.example.com/x') as resp:\n"
        "    data = await resp.text()", False, False),
}


def _marked(code):
    return [i for i, line in enumerate(code.splitlines(), 1) if line.endswith("# sink")]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_with_items(tmp_path, name):
    body, before, after = SCENARIOS[name]
    code = _app(body)
    (tmp_path / "app.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted(f.line for f in result.findings if f.rule_id == "RW-PY-SSRF" and f.confidence == "high")
    assert got == (_marked(code) if after else []), (name, got, _marked(code))

