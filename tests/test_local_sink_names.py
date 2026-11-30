"""Phase 3 D7, PR-27: a function defined in the project is not the library sink with the same bare name.

The knowledge base lists some sinks by their bare name too (``send_file``, ``text``), for code that imports them in a
way the engine cannot follow. A module that defines its own ``send_file(output, filename, content_type)`` (a helper
that wraps a ``BytesIO`` in a response) was taken for Flask's ``send_file(path)``: a buffer built from request
parameters became "a file path from user input". The project's own function wins now: what it does with its
arguments is in its summary, so a helper that does pass its argument to a real sink is still reported at the call.

``before`` is what PR-26 reports, ``after`` the expected behaviour now. Run against PR-26 the "now" cases fail and the
others pass.
"""

import textwrap

import pytest

from redwall.scanner import ScanOptions, scan

HEAD = """import io
import flask
from flask import Flask, request, Response

app = Flask(__name__)


def send_file(output, filename, content_type):
    resp = Response(output.getvalue(), mimetype=content_type)
    resp.headers["Content-Disposition"] = "attachment; filename=%s" % filename
    return resp


def text(q):
    return q.strip()


def open_report(path):
    return open(path)


@app.route('/export')
def export():
"""


def _app(body):
    return HEAD + textwrap.indent(textwrap.dedent(body).strip("\n"), "    ") + "\n    return 'ok'\n"


# id -> (rule, view body, flagged before, flagged after); a flagged scenario has a high-confidence finding on each
# `# sink` line
SCENARIOS = {
    "now clean: the module's own send_file() with a buffer": (
        "RW-PY-PATH",
        "params = request.args.to_dict()\n"
        "output = io.BytesIO(params['title'].encode())\n"
        "return send_file(output, params['title'] + '.html', 'text/html')",
        True, False),
    "now clean: the module's own text()": (
        "RW-PY-SQLI",
        "q = text(request.args['q'])",
        True, False),
    "still: Flask's send_file by its module name": (
        "RW-PY-PATH",
        "return flask.send_file(request.args['path'])  # sink",
        True, True),
    "still: a project helper that opens its argument": (
        "RW-PY-PATH",
        "open_report(request.args['path'])  # sink",
        True, True),
}


def _marked(code):
    return [i for i, line in enumerate(code.splitlines(), 1) if line.endswith("# sink")]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_local_sink_names(tmp_path, name):
    rule, body, before, after = SCENARIOS[name]
    code = _app(body)
    (tmp_path / "app.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted(f.line for f in result.findings if f.rule_id == rule and f.confidence == "high")
    if after:
        assert got == _marked(code), (name, got, _marked(code))
    else:
        assert got == [], (name, got)
