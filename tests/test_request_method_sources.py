"""Phase 3 D7, PR-13: ``request.get_json()`` and ``request.get_data()`` return the client's data.

``request.json`` and ``request.data`` were sources, but the method forms Flask code uses as often were not: the
engine evaluated ``request.get_json()`` as a call on the ``request`` object, found no source in ``request`` itself
and gave an unknown value. ``open(request.get_json()["path"])`` had no finding, and ``os.system(request.get_data())``
only a low-confidence one (a command built from an unknown value). Now a method of ``request`` named
in ``REQUEST_ATTRS`` (``get_json``, ``get_data``, and ``json()``/``body()`` on a request object of any type) is a
source, the same way its attribute form is.

Calls on a source field are unchanged, and ``int(...)`` still cleans the value.

``before`` is what PR-12 reports, ``after`` the expected behaviour now. Run against PR-12 the "now" cases fail and
the others pass.
"""

import textwrap

import pytest

from redwall.scanner import ScanOptions, scan

HEAD = """import os
import subprocess
import flask
from flask import Flask, request

app = Flask(__name__)


@app.route('/a', methods=['POST'])
def view():
"""


def _app(body):
    return HEAD + textwrap.indent(textwrap.dedent(body).strip("\n"), "    ") + "\n    return 'ok'\n"


# id -> (rule, view body, flagged before, flagged after); a flagged scenario has a high-confidence (user input)
# finding on each `# sink` line
SCENARIOS = {
    "now: request.get_json()": (
        "RW-PY-PATH",
        "data = request.get_json()\n"
        "open(data['path'])  # sink\n"
        "open(request.get_json(silent=True).get('other'))  # sink",
        False, True),
    "now: request.get_data()": (
        "RW-PY-CMDI",
        "os.system(request.get_data().decode())  # sink\n"
        "body = request.get_data(as_text=True)\n"
        "subprocess.run(body, shell=True)  # sink",
        False, True),
    "now: flask.request.get_json()": (
        "RW-PY-PATH",
        "open(flask.request.get_json()['path'])  # sink",
        False, True),
    "still: the attribute forms": (
        "RW-PY-PATH",
        "open(request.json['path'])  # sink\n"
        "open(request.data.decode())  # sink",
        True, True),
    "still clean: a number from the JSON body and a key check": (
        "RW-PY-PATH",
        "n = int(request.get_json()['n'])\n"
        "open('/srv/%d.txt' % n)\n"
        "if 'path' in request.get_json():\n"
        "    open('/srv/fixed.txt')",
        False, False),
}


def _marked(code):
    return [i for i, line in enumerate(code.splitlines(), 1) if line.endswith("# sink")]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_request_method_sources(tmp_path, name):
    rule, body, before, after = SCENARIOS[name]
    code = _app(body)
    (tmp_path / "app.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted(f.line for f in result.findings if f.rule_id == rule and f.confidence == "high")
    assert got == (_marked(code) if after else []), (name, got, _marked(code))
