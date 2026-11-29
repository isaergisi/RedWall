"""Phase 3 D7, PR-18: building a ``pathlib.Path`` is not a file-system access.

``pathlib.Path(x)`` and ``PurePath(x)`` were path sinks themselves. Building a path object reads, writes or lists
nothing: ``Path(name).suffix`` and ``Path(name).stem`` only look at the string, and when the path is used, the call
that uses it (``open(p)``, ``p.read_text()``, ``p.unlink()``, ``send_file(p)``) is reported anyway. A request value
put into ``Path()`` therefore gave a finding with no file access behind it, or a second finding for the same flow on
another line. Now only the file-system call is the sink; the path object still carries the request value to it.

Run against PR-17 the "no longer" cases fail (an extra finding where the path object is built) and the others pass.
"""

import textwrap

import pytest

from redwall.scanner import ScanOptions, scan

HEAD = """import os
import pathlib
from pathlib import Path, PurePath
from flask import Flask, abort, request, send_file

app = Flask(__name__)
BASE = Path("/srv/files")


@app.route('/f')
def view():
    name = request.args.get('name')
"""


def _app(body):
    return HEAD + textwrap.indent(textwrap.dedent(body).strip("\n"), "    ") + "\n    return 'ok'\n"


# id -> view body; the high-confidence path findings are exactly the `# sink` lines. Before, each "no longer"
# scenario also had one on the line that builds the path object.
SCENARIOS = {
    "no longer: only the name parts of the path are read": (
        "ext = Path(name).suffix.lower()\n"
        "if ext not in ('.png', '.jpg'):\n"
        "    abort(400)\n"
        "stem = pathlib.PurePath(name).stem"),
    "no longer: the path object is built on one line and opened on another": (
        "p = BASE / Path(name)\n"
        "return send_file(p)  # sink"),
    "still: a path object opened on the same line": (
        "data = open(Path(name)).read()  # sink\n"
        "text = Path(BASE, name).read_text()  # sink"),
    "still: methods and file functions on a path built from the request": (
        "p = BASE / name\n"
        "if p.exists():  # sink\n"
        "    p.unlink()  # sink\n"
        "os.remove(pathlib.Path(name).with_suffix('.bak'))  # sink"),
    "still clean: a fixed path": "Path('/srv/files/index.txt').read_text()",
}


def _marked(code):
    return [i for i, line in enumerate(code.splitlines(), 1) if line.endswith("# sink")]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_path_construction(tmp_path, name):
    code = _app(SCENARIOS[name])
    (tmp_path / "app.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted({f.line for f in result.findings if f.rule_id == "RW-PY-PATH" and f.confidence == "high"})
    assert got == _marked(code), (name, got, _marked(code))
