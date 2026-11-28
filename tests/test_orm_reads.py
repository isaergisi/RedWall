"""Phase 3 D6d, PR-5: an ORM read is not request data.

``Model.objects.filter(name=x).first()`` uses the request value to choose which row to read; the row's fields
come from the database. The result is "unknown": sinks that need request data (paths, URLs, SQL built from
input) no longer fire on it, sinks that also report unknown values (shell commands, eval) still do at lower
confidence. Writes (``create``, ``get_or_create``) and custom manager methods are not reads.

``before`` is what PR-4 (``313c293``) reports, ``after`` the expected behaviour now. Run against PR-4 the
"no longer" cases fail and the "still" cases pass.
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


def _findings(tmp_path, files, rule):
    _write(tmp_path, files)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    return [f for f in result.findings if f.rule_id == rule]


def _traced(tmp_path, files, rule):
    return sorted((f.path, f.line) for f in _findings(tmp_path, files, rule) if f.trace)


def _marked(files):
    return sorted((rel, i) for rel, code in files.items()
                  for i, line in enumerate(textwrap.dedent(code).splitlines(), 1) if line.endswith("# sink"))


MODELS = {"app/__init__.py": "", "app/models.py": "class Report:\n    objects = None\n    query = None\n\n\n"
                                                  "class Manager:\n    def search(self, q):\n        return q\n"}


def _view(body, extra=""):
    body = textwrap.indent(textwrap.dedent(body).strip("\n"), "    ")
    return {**MODELS, "app/views.py": "import os\nimport shutil\nfrom flask import Flask, request\n"
                                      "from django.shortcuts import get_object_or_404\n"
                                      f"from app.models import Report\n{extra}\napp = Flask(__name__)\n\n\n"
                                      f"@app.route('/x/<rid>')\ndef view(rid):\n{body}\n"}


# id -> (files, rule, flagged before, flagged after); a flagged scenario has a traced finding on each `# sink` line
SCENARIOS = {
    "no longer: a field of a Django row read by a request id": (
        _view("r = Report.objects.get(pk=rid)\nreturn open(r.path).read()  # sink"), "RW-PY-PATH", True, False),
    "no longer: a Flask-SQLAlchemy row (Model.query.filter_by(...).first())": (
        _view("r = Report.query.filter_by(id=rid).first()\nshutil.rmtree(r.logdir)  # sink"),
        "RW-PY-PATH", True, False),
    "no longer: a SQLAlchemy session.query(...) chain": (
        _view("r = db.session.query(Report).filter_by(id=rid).one()\nreturn open(r.path).read()  # sink",
              "from app import db"), "RW-PY-PATH", True, False),
    "no longer: session.get(Model, pk)": (
        _view("r = db.session.get(Report, rid)\nreturn open(r.path).read()  # sink", "from app import db"),
        "RW-PY-PATH", True, False),
    "no longer: get_object_or_404": (
        _view("r = get_object_or_404(Report, pk=rid)\nreturn open(r.path).read()  # sink"), "RW-PY-PATH", True, False),
    "no longer: .exists() on a queryset taken for a path": (
        _view("rows = Report.objects.filter(name=rid)\nif rows.exists():  # sink\n    return 'yes'"),
        "RW-PY-PATH", True, False),
    "still: the request value itself next to an ORM read": (
        _view("r = Report.objects.get(pk=rid)\nreturn open(os.path.join(r.root, rid)).read()  # sink"),
        "RW-PY-PATH", True, True),
    "still: a row created from request data (a write, not a read)": (
        _view("r = Report.objects.create(path=rid)\nreturn open(r.path).read()  # sink"), "RW-PY-PATH", True, True),
    "still: a custom manager method (followed into the project)": (
        _view("from app.models import Manager\nreturn open(Manager().search(rid)).read()  # sink"),
        "RW-PY-PATH", True, True),
}


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_orm_reads(tmp_path, name):
    files, rule, before, after = SCENARIOS[name]
    marked = _marked(files)
    assert marked
    expected = marked if after else []
    got = _traced(tmp_path, files, rule)
    assert got == expected, f"{name}: expected {expected} (PR-4: {marked if before else []}), got {got}"


def test_a_command_from_a_row_is_still_reported_as_unknown(tmp_path):
    """Stored data is not modelled: a shell command built from a row stays a finding, with lower confidence
    and no trace (PR-4: high confidence, traced to the URL)."""
    files = _view("r = Report.objects.get(pk=rid)\nos.system('tar xf ' + r.archive)  # sink")
    found = _findings(tmp_path, files, "RW-PY-CMDI")
    assert [(f.path, f.line, f.confidence.value, bool(f.trace)) for f in found] == \
        [(path, line, "medium", False) for path, line in _marked(files)]
