"""Phase 3 D7, PR-21: ``Path.relative_to()`` on a resolved path is a containment check.

``full.relative_to(base)`` raises ``ValueError`` when ``full`` is not inside ``base``. Code written before
``is_relative_to()`` existed (Python 3.9) checks containment this way:

    full = (base / name).resolve()
    try:
        full.relative_to(base)
    except ValueError:
        continue

The engine recognised ``if not full.is_relative_to(base):`` but not this form, so the path stayed tainted after the
check. Now, once a ``relative_to()`` call on a resolved path has run, the path is clean for path sinks in the rest
of the block, the same way as after ``is_relative_to()``. The path must be resolved first (``resolve()``,
``realpath()``, ``abspath()``): ``base / "../x"`` passes a lexical ``relative_to()``. When the ``except`` branch
carries on, the code after the ``try`` statement still sees the unchecked path.

``before`` is what PR-20 reports, ``after`` the expected behaviour now. Run against PR-20 the "no longer" cases fail
and the others pass.
"""

import textwrap

import pytest

from redwall.scanner import ScanOptions, scan

HEAD = """import os
from pathlib import Path
from flask import Flask, abort, request

app = Flask(__name__)
BASE = Path("/srv/files")


@app.route('/f', methods=['POST'])
def view():
    name = request.args.get('name')
"""


def _app(body):
    return HEAD + textwrap.indent(textwrap.dedent(body).strip("\n"), "    ") + "\n    return 'ok'\n"


# id -> (view body, flagged before, flagged after); a flagged scenario has a high-confidence path finding on each
# `# sink` line
SCENARIOS = {
    "no longer: try/except ValueError around relative_to, then the upload is saved": (
        "upload = request.files['file']\n"
        "for folder in ('a', 'b'):\n"
        "    save_path = (BASE / folder / upload.filename).resolve(strict=False)\n"
        "    try:\n"
        "        save_path.relative_to(BASE)\n"
        "    except ValueError:\n"
        "        continue\n"
        "    upload.save(str(save_path))", True, False),
    "no longer: a relative_to statement on its own, then open": (
        "full = (BASE / name).resolve()\n"
        "full.relative_to(BASE)\n"
        "return open(full).read()", True, False),
    "no longer: the relative part used inside the try": (
        "full = Path(os.path.realpath(BASE / name))\n"
        "try:\n"
        "    rel = full.relative_to(BASE)\n"
        "    return open(BASE / rel).read()\n"
        "except ValueError:\n"
        "    abort(404)", True, False),
    "still: the path was not resolved first": (
        "full = BASE / name\n"
        "full.relative_to(BASE)\n"
        "return open(full).read()  # sink", True, True),
    "still: the except branch carries on": (
        "full = (BASE / name).resolve()\n"
        "try:\n"
        "    full.relative_to(BASE)\n"
        "except ValueError:\n"
        "    pass\n"
        "return open(full).read()  # sink", True, True),
    "still: the file is opened before the check": (
        "full = (BASE / name).resolve()\n"
        "data = open(full).read()  # sink\n"
        "full.relative_to(BASE)\n"
        "return data", True, True),
}


def _marked(code):
    return [i for i, line in enumerate(code.splitlines(), 1) if line.endswith("# sink")]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_relative_to_guard(tmp_path, name):
    body, before, after = SCENARIOS[name]
    code = _app(body)
    (tmp_path / "app.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted(f.line for f in result.findings if f.rule_id == "RW-PY-PATH" and f.confidence == "high")
    assert got == (_marked(code) if after else []), (name, got, _marked(code))
