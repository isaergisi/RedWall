"""Phase 3 D7, PR-14: a name bound by ``:=`` (an assignment expression) carries the value's flow.

The engine evaluated ``(url := body.decode())`` as its value but did not bind ``url``: the condition saw the user
input, the code after it did not. ``if is_http_url(url := body.decode()): client.get(url)`` had no finding (an SSRF
in a model-serving framework had exactly this shape). The name is now bound in the enclosing scope, as Python does.

``before`` is what PR-13 reports, ``after`` the expected behaviour now. Run against PR-13 the "now" cases fail and
the others pass.
"""

import textwrap

import pytest

from redwall.scanner import ScanOptions, scan

HEAD = """import os
import re
import requests
from flask import Flask, request

app = Flask(__name__)


def is_http_url(u):
    return u.startswith("http")


@app.route('/a', methods=['POST'])
def view():
    body = request.get_data()
    q = request.args['q']
"""


def _app(body):
    return HEAD + textwrap.indent(textwrap.dedent(body).strip("\n"), "    ") + "\n    return 'ok'\n"


# id -> (rule, view body, flagged before, flagged after); a flagged scenario has a high-confidence (user input)
# finding on each `# sink` line
SCENARIOS = {
    "now: a name bound in an if condition, used in the branch": (
        "RW-PY-SSRF",
        "if is_http_url(url := body.decode('utf-8', 'ignore')):\n"
        "    requests.get(url)  # sink",
        False, True),
    "now: a name bound in a while condition and a regex match": (
        "RW-PY-PATH",
        "while (name := q.strip()):\n"
        "    open(name)  # sink\n"
        "    break\n"
        "if (m := re.match(r'(.+)', q)):\n"
        "    open(m.group(1))  # sink",
        False, True),
    "now: the name used after the statement that bound it": (
        "RW-PY-CMDI",
        "print(cmd := 'ls ' + q)\n"
        "os.system(cmd)  # sink",
        False, True),
    "still: the assignment expression passed to the sink itself": (
        "RW-PY-PATH",
        "open(p := q)  # sink",
        True, True),
    "still clean: a number or a constant bound with :=": (
        "RW-PY-PATH",
        "if (n := int(q)) > 0:\n"
        "    open('/srv/%d.txt' % n)\n"
        "if (fixed := '/srv/a.txt'):\n"
        "    open(fixed)",
        False, False),
}


def _marked(code):
    return [i for i, line in enumerate(code.splitlines(), 1) if line.endswith("# sink")]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_walrus(tmp_path, name):
    rule, body, before, after = SCENARIOS[name]
    code = _app(body)
    (tmp_path / "app.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted(f.line for f in result.findings if f.rule_id == rule and f.confidence == "high")
    assert got == (_marked(code) if after else []), (name, got, _marked(code))
