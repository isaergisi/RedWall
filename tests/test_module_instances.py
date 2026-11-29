"""Phase 3 D7, PR-17: a method of an object built at module level and imported elsewhere is followed.

calibre-web builds ``calibre_db = db.CalibreDB()`` in ``cps/__init__.py`` and the views import it with
``from . import calibre_db``. The engine did not know which class ``calibre_db`` holds, treated
``calibre_db.get_book(book_id)`` as an unknown call and passed the request value through to the result:
the book's path read from the database looked like request data (8 wrong path findings after PR-13). Now a
module-level name that every assignment in its module sets to an instance of one project class resolves to that
class, also where it is imported again, and its methods are followed like any other project method.

A name assigned more than one kind of value, or one shadowed by a local of the same name, is not resolved this way.

``before`` is what PR-16 reports, ``after`` the expected behaviour now. Run against PR-16 the "no longer" and "now"
cases fail and the others pass.
"""

import textwrap
from pathlib import Path

import pytest

from redwall.scanner import ScanOptions, scan

DB = """\
class Books:
    id = None
    path = None


class CalibreDB:
    def __init__(self):
        self.session = None

    def get_book(self, book_id):
        return self.session.query(Books).filter(Books.id == book_id).first()

    def cover_path(self, name):
        return "/srv/covers/" + name

    def delete_cover(self, name):
        os.remove("/srv/covers/" + name)  # sink-in-method


class Cache:
    def get_book(self, book_id):
        return book_id
"""


def _write(root: Path, files: dict) -> None:
    for rel, code in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(code))


def _package(body, init="from . import db\ncalibre_db = db.CalibreDB()\n", imports="from . import calibre_db"):
    body = textwrap.indent(textwrap.dedent(body).strip("\n"), "    ")
    return {"cps/__init__.py": init,
            "cps/db.py": "import os\n\n\n" + DB,
            "cps/views.py": f"import os\nfrom flask import Flask, request\n{imports}\n\napp = Flask(__name__)\n\n\n"
                            f"@app.route('/book')\ndef view():\n    book_id = request.args.get('id')\n{body}\n"
                            "    return 'ok'\n"}


def _marked(files, mark="# sink"):
    return sorted((rel, i) for rel, code in files.items()
                  for i, line in enumerate(textwrap.dedent(code).splitlines(), 1) if line.endswith(mark))


# id -> (files, rule, flagged before, flagged after); a flagged scenario has a high-confidence (user input)
# finding on each `# sink` line
SCENARIOS = {
    "no longer: a row read by an imported instance's method": (
        _package("book = calibre_db.get_book(book_id)\nos.remove(book.path)  # sink"),
        "RW-PY-PATH", True, False),
    "no longer: the same with the instance imported by name from its module": (
        _package("book = calibre_db.get_book(book_id)\nos.remove(book.path)  # sink",
                 imports="from cps import calibre_db"),
        "RW-PY-PATH", True, False),
    "no longer: an instance built from a class imported into the package": (
        _package("book = calibre_db.get_book(book_id)\nos.remove(book.path)  # sink",
                 init="from .db import CalibreDB\ncalibre_db = CalibreDB()\n"),
        "RW-PY-PATH", True, False),
    "still: a method that builds the path from its argument": (
        _package("os.remove(calibre_db.cover_path(book_id))  # sink"), "RW-PY-PATH", True, True),
    "still: a name assigned two kinds of value is not resolved": (
        _package("book = calibre_db.get_book(book_id)\nos.remove(book.path)  # sink",
                 init="from . import db\ncalibre_db = db.CalibreDB()\nif db:\n    calibre_db = object()\n"),
        "RW-PY-PATH", True, True),
    "still: a local of the same name is not the module's object": (
        _package("calibre_db = Cache()\nos.remove(calibre_db.get_book(book_id))  # sink",
                 imports="from . import calibre_db\nfrom .db import Cache"),
        "RW-PY-PATH", True, True),
}


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_module_instances(tmp_path, name):
    files, rule, before, after = SCENARIOS[name]
    _write(tmp_path, files)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted((f.path, f.line) for f in result.findings if f.rule_id == rule and f.confidence == "high")
    assert got == (_marked(files) if after else []), (name, got, _marked(files))


def test_method_sink_reached_through_imported_instance(tmp_path):
    """``calibre_db.delete_cover(book_id)``: the request value reaches the sink inside the method (now)."""
    files = _package("calibre_db.delete_cover(book_id)")
    _write(tmp_path, files)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted((f.path, f.line) for f in result.findings if f.rule_id == "RW-PY-PATH" and f.confidence == "high")
    assert got == _marked(files, "# sink-in-method"), got
