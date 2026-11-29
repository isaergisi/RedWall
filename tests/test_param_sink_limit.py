"""Phase 3 D7, PR-10: a helper's summary keeps a sink of every kind each parameter reaches.

A function summary records which parameters reach which sinks inside the function (and in the functions it
calls), so that a call with request data is reported. The summary keeps the first 16 sinks it finds. Before
PR-10 every later one was dropped: a helper whose parameter reaches many file operations lost a command sink
that came after them, on another parameter or on the same one, and ``open(p)`` after many existence checks.
Now the first 16 are kept as before and, past them (up to 48), a sink is still kept when it is the parameter's
first sink of that rule, or its first one with a real effect (not only an existence or metadata check).

A sink that receives the parameter unchanged (``subprocess.run(name, shell=True)``) is reported where the view
calls the helper; the others where the sink is.

``before`` is what PR-9 reports, ``after`` the expected behaviour now. Run against PR-9 the "now" cases fail
and the "unchanged" ones pass.
"""

import textwrap
from pathlib import Path

import pytest

from redwall.scanner import ScanOptions, scan

VIEW = """from flask import Flask, request
from helper import work

app = Flask(__name__)


@app.route('/x')
def view():
    path = request.args['p']
    name = request.args['n']
    work(path, name)
    return 'ok'
"""
CALL = ("app.py", 11, "RW-PY-CMDI")  # the work(path, name) line: where an unchanged parameter is reported
FIRST = 6  # line of the helper's first repeated statement


def _helper(n, stmt, tail=""):
    body = "".join(f"    {stmt.format(i=i)}\n" for i in range(n))
    return f"import os\nimport subprocess\n\n\ndef work(path, name):\n{body}{tail}"


def _lines(n, rule="RW-PY-PATH"):
    return [("helper.py", FIRST + i, rule) for i in range(n)]


REMOVE = "os.remove(os.path.join(path, 'f{i}'))"
EXISTS = "os.path.exists(os.path.join(path, 'f{i}'))"

# id -> (helper code, flagged before, flagged after)
SCENARIOS = {
    "now: a command sink on another parameter after 20 file operations": (
        _helper(20, REMOVE, "    subprocess.run(name, shell=True)\n"), _lines(16), _lines(16) + [CALL]),
    "now: a command sink on the same parameter after 20 file operations": (
        _helper(20, REMOVE, "    subprocess.run(path, shell=True)\n"), _lines(16), _lines(16) + [CALL]),
    "now: open() after 20 existence checks of the same parameter": (
        _helper(20, EXISTS, "    open(os.path.join(path, 'data'))\n"), _lines(16),
        _lines(16) + [("helper.py", FIRST + 20, "RW-PY-PATH")]),
    "unchanged: past 16, more file operations of the same parameter are not kept": (
        _helper(20, REMOVE), _lines(16), _lines(16)),
    "unchanged: past 16, more existence checks after a real effect are not kept": (
        _helper(20, REMOVE, "    os.path.exists(os.path.join(path, 'x'))\n"), _lines(16), _lines(16)),
    "unchanged: fewer than 16 sinks are all kept": (
        _helper(3, REMOVE, "    subprocess.run(name, shell=True)\n"), _lines(3) + [CALL], _lines(3) + [CALL]),
}


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_param_sink_limit(tmp_path, name):
    helper, before, after = SCENARIOS[name]
    (tmp_path / "app.py").write_text(VIEW)
    (tmp_path / "helper.py").write_text(textwrap.dedent(helper))
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted((f.path, f.line, f.rule_id) for f in result.findings if f.trace)
    assert got == sorted(after), f"{name}: expected {sorted(after)} (PR-9: {sorted(before)}), got {got}"
