"""Phase 3 D7, PR-24: comparing one field of an object with fixed values does not validate the whole object.

``if payload.client_type == "sse": sse_client(url=payload.url)``: the check picks a branch by the request's type
field. The engine cleared every name in the condition, so ``payload`` counted as validated and ``payload.url`` was
clean in the branch: chainlit's MCP connect route had no finding for a URL or a command taken from the request body.

Now an equality or allow-list check (``==``, ``!=``, ``in``, ``not in`` against fixed values) of a field
(``payload.kind``, ``data["kind"]``, ``data.get("kind")``) does not validate the object it is read from. Checks of
the value itself are unchanged, and so are deny-list checks (``".." in data["path"]``) and checks of a URL part
(``parsed.hostname in HOSTS``), which are about the whole value.

Known cost: a field compared with fixed values and then used itself (``if data["lang"] in LANGS:
open(data["lang"] + ".json")``) is now a finding; the engine does not track fields one by one.

``before`` is what PR-23 reports, ``after`` the expected behaviour now. Run against PR-23 the "now" cases fail and
the others pass.
"""

import textwrap

import pytest

from redwall.scanner import ScanOptions, scan

HEAD = """import os
import requests
from urllib.parse import urlparse
from flask import Flask, abort, request

app = Flask(__name__)
BASE = "/srv/files"
HOSTS = {"api.example.com"}
LANGS = {"en", "tr"}


@app.route('/a', methods=['POST'])
def view():
    data = request.get_json()
"""


def _app(body):
    return HEAD + textwrap.indent(textwrap.dedent(body).strip("\n"), "    ") + "\n    return 'ok'\n"


# id -> (rule, view body, flagged before, flagged after); a flagged scenario has a high-confidence finding of
# ``rule`` on each `# sink` line
SCENARIOS = {
    "now: a type field picks the branch, another field is used": (
        "RW-PY-PATH",
        "if data['kind'] == 'file':\n"
        "    open(os.path.join(BASE, data['path']))  # sink\n"
        "if data.get('action') in ('read', 'show'):\n"
        "    open(os.path.join(BASE, data['name']))  # sink", False, True),
    "now: the type field checked with lower() before an early exit": (
        "RW-PY-SSRF",
        "if data['type'].lower() != 'remote':\n"
        "    abort(400)\n"
        "requests.get(data['url'])  # sink", False, True),
    "now (known cost): the checked field used itself": (
        "RW-PY-PATH",
        "if data['lang'] in LANGS:\n"
        "    open(os.path.join(BASE, data['lang'] + '.json'))  # sink", False, True),
    "still clean: the value itself checked": (
        "RW-PY-PATH",
        "name = data['name']\n"
        "if name in ('a.txt', 'b.txt'):\n"
        "    open(os.path.join(BASE, name))", False, False),
    "still clean: a deny-list check of a field": (
        "RW-PY-PATH",
        "if '..' in data['path']:\n"
        "    abort(400)\n"
        "open(os.path.join(BASE, data['path']))", False, False),
    "still clean: a host check on a parsed URL": (
        "RW-PY-SSRF",
        "parsed = urlparse(data['url'])\n"
        "if parsed.hostname not in HOSTS:\n"
        "    abort(400)\n"
        "requests.get(data['url'])", False, False),
}


def _marked(code):
    return [i for i, line in enumerate(code.splitlines(), 1) if line.endswith("# sink")]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_field_checks(tmp_path, name):
    rule, body, before, after = SCENARIOS[name]
    code = _app(body)
    (tmp_path / "app.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted(f.line for f in result.findings if f.rule_id == rule and f.confidence == "high")
    assert got == (_marked(code) if after else []), (name, got, _marked(code))
