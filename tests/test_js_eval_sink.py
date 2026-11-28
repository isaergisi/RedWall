"""Phase 3 D6, PR-7: js2py runs JavaScript with access to Python, and a callee can be a conditional expression.

``js2py.eval_js(script)`` and ``js2py.eval_js6(script)`` execute the script inside the Python process; the
script can import Python modules (``pyimport os``), so a script built from request data is code execution
(CWE-94), like ``eval``. ``js2py.translate_js`` only translates and is not a sink.

``(js2py.eval_js6 if es6 else js2py.eval_js)(script)`` calls one of the two branches. The callee used to be
ignored because it has no name; now each branch the condition allows is checked as the callee.

``before`` is what PR-6 reports, ``after`` the expected behaviour now. Run against PR-6 the "now" cases fail
and the others pass.
"""

import textwrap
from pathlib import Path

import pytest

from redwall.scanner import ScanOptions, scan


def _write(root: Path, files: dict) -> None:
    for rel, code in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(code))


def _traced(tmp_path, files, rule):
    _write(tmp_path, files)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    return sorted((f.path, f.line) for f in result.findings if f.rule_id == rule and f.trace)


def _marked(files):
    return sorted((rel, i) for rel, code in files.items()
                  for i, line in enumerate(textwrap.dedent(code).splitlines(), 1) if line.endswith("# sink"))


def _view(body, top=""):
    body = textwrap.indent(textwrap.dedent(body).strip("\n"), "    ")
    return {"app.py": "import js2py\nfrom flask import Flask, request\n"
                      f"\n{top or '# nothing'}\n\napp = Flask(__name__)\n\n\n@app.route('/x', methods=['POST'])\n"
                      f"def view():\n    q = request.form['q']\n{body}\n"}


WRAPPER = '''import js2py


def run_js(script, es6=False):
    return (js2py.eval_js6 if es6 else js2py.eval_js)(script)
'''


# id -> (files, rule, flagged before, flagged after); a flagged scenario has a traced finding on each `# sink` line
SCENARIOS = {
    "now: js2py.eval_js with request data": (
        _view("return str(js2py.eval_js(q + ' f()'))  # sink"), "RW-PY-CODEI", False, True),
    "now: js2py.eval_js6 with request data": (
        _view("return str(js2py.eval_js6(f'{q}; f()'))  # sink"), "RW-PY-CODEI", False, True),
    "now: a conditional expression as the callee": (
        _view("return str((eval if q.startswith('1') else exec)(q))  # sink"),
        "RW-PY-CODEI", False, True),
    "now: a helper that picks eval_js or eval_js6 (in another module)": (
        {**_view("from jsutil import run_js\nreturn str(run_js(q + ' f()'))  # sink"), "jsutil.py": WRAPPER},
        "RW-PY-CODEI", False, True),
    "not flagged: a constant script": (
        _view("return str(js2py.eval_js('function f() { return 1 } f()') + q)"), "RW-PY-CODEI", False, False),
    "not flagged: js2py.translate_js only translates": (
        _view("return js2py.translate_js(q)"), "RW-PY-CODEI", False, False),
    "not flagged: a conditional callee whose branches are not sinks": (
        _view("return (str.upper if len(q) > 3 else str.lower)(q)"), "RW-PY-CODEI", False, False),
    "not flagged: a constant condition picks the branch that is not a sink": (
        _view("return str((eval if DEBUG else int)(q))", "DEBUG = False"), "RW-PY-CODEI", False, False),
}


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_js_eval(tmp_path, name):
    files, rule, before, after = SCENARIOS[name]
    marked = _marked(files)
    expected = marked if after else []
    if after:
        assert marked
    got = _traced(tmp_path, files, rule)
    assert got == expected, f"{name}: expected {expected} (PR-6: {marked if before else []}), got {got}"
