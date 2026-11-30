"""Phase 3 D7, PR-29: when two entry points reach the same sink, the shorter trace is kept.

A sink inside a helper (``Engine.check()`` building SQL from a table name) can be reached from several views. Each
view gives a finding with the same rule on the same line, and the scanner keeps one of them. It kept the one with
the longest trace, so the finding was explained by the most roundabout path (in archery, a serializer hook several
calls away instead of the view that passes the request value straight in). It now keeps a finding with a trace
over one without, and of two traces the shorter one. Which findings are reported does not change.

Run against PR-28 the "now" case fails and the other passes.
"""

import textwrap

from redwall.scanner import ScanOptions, scan

ENGINE = """
import sqlite3


class Engine:
    def query(self, sql):
        return sqlite3.connect("db").execute(sql)

    def check(self, db_name, table):
        sql = "select engine from tables where db = '%s' and name = '%s'" % (db_name, table)
        return self.query(sql)  # sink
"""

DIRECT = """
from flask import Flask, request

from .engine import Engine

app = Flask(__name__)


@app.route('/check', methods=['POST'])
def check():
    Engine().check(request.form['db'], 't')  # direct
    return 'ok'
"""

LONG = """
from flask import request

from .engine import Engine


def _normalise(name):
    return name.strip()


def _submit(data):
    db = _normalise(data['db'])
    label = db + ''
    return Engine().check(label, 'w')


def submit():
    payload = request.get_json()
    _submit(payload)
    return 'ok'
"""


def _scan(tmp_path):
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    for name, code in (("engine.py", ENGINE), ("a_views.py", DIRECT), ("z_workflow.py", LONG)):
        (pkg / name).write_text(textwrap.dedent(code))
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    return result


def _line(code, mark):
    return next(i for i, line in enumerate(textwrap.dedent(code).splitlines(), 1) if line.endswith(mark))


def test_now_the_shorter_trace_is_kept(tmp_path):
    result = _scan(tmp_path)
    sink = [f for f in result.findings if f.rule_id == "RW-PY-SQLI" and f.path.endswith("engine.py")
            and f.line == _line(ENGINE, "# sink")]
    assert len(sink) == 1, [(f.path, f.line) for f in result.findings]
    source = sink[0].trace[0]
    assert (source.path or "").endswith("a_views.py") and source.line == _line(DIRECT, "# direct"), sink[0].trace


def test_still_one_finding_per_line_with_a_trace(tmp_path):
    result = _scan(tmp_path)
    keys = [(f.rule_id, f.path, f.line) for f in result.findings]
    assert len(keys) == len(set(keys))
    assert all(f.trace for f in result.findings if f.rule_id == "RW-PY-SQLI" and f.confidence == "high")
