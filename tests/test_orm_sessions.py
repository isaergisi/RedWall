"""Phase 3 D7, PR-28: more ways to read a row by a request value are ORM reads.

A row read with the request value as its key comes from the database, not from the request (phase 3 D6d); only a
session named ``...session`` and ``Model.objects``/``Model.query`` chains were recognised. Three common forms were
not, and the row's stored file path or name came out as "user input":

- a session under another name given a model class: ``with get_db() as db: db.get(File, file_id)``,
  ``db.query(File).filter(...).first()``;
- Django's async query methods: ``await Conversation.objects.filter(id=pk).afirst()``;
- a query kept in a variable and refined later: ``query = Model.objects.filter(user=u)`` then
  ``await query.filter(id=pk).afirst()``.

Values that come from the request itself are unchanged, and so is ``dict.get()``.

``before`` is what PR-27 reports, ``after`` the expected behaviour now. Run against PR-27 the "now" cases fail and the
others pass.
"""

import textwrap

import pytest

from redwall.scanner import ScanOptions, scan

HEAD = """from fastapi import FastAPI
from fastapi.responses import FileResponse
from sqlalchemy import Column, String
from sqlalchemy.orm import declarative_base

from .db import get_db

Base = declarative_base()
app = FastAPI()


class File(Base):
    __tablename__ = "file"
    id = Column(String, primary_key=True)
    path = Column(String)


class Conversation:
    objects = None


@app.get("/files/{file_id}")
async def content(file_id: str, name: str = ""):
"""


def _app(body):
    return HEAD + textwrap.indent(textwrap.dedent(body).strip("\n"), "    ") + "\n    return 'ok'\n"


# id -> (view body, flagged before, flagged after); a flagged scenario has a high-confidence path finding on each
# `# sink` line
SCENARIOS = {
    "now clean: db.get(Model, pk) on a session with another name": (
        "with get_db() as db:\n"
        "    row = db.get(File, file_id)\n"
        "return FileResponse(row.path)",
        True, False),
    "now clean: db.query(Model) chain": (
        "with get_db() as db:\n"
        "    row = db.query(File).filter_by(id=file_id).first()\n"
        "open(row.path)",
        True, False),
    "now clean: Django async afirst() and a query kept in a variable": (
        "conv = await Conversation.objects.filter(id=file_id).afirst()\n"
        "open(conv.path)\n"
        "query = Conversation.objects.filter(owner=name)\n"
        "other = await query.filter(id=file_id).afirst()\n"
        "open(other.path)",
        True, False),
    "still: the request value itself and dict.get()": (
        "with get_db() as db:\n"
        "    row = db.get(File, file_id)\n"
        "open(file_id)  # sink\n"
        "paths = {'a': name}\n"
        "open(paths.get('a'))  # sink",
        True, True),
}


def _marked(code):
    return [i for i, line in enumerate(code.splitlines(), 1) if line.endswith("# sink")]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_orm_sessions(tmp_path, name):
    body, before, after = SCENARIOS[name]
    code = _app(body)
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("")
    (tmp_path / "pkg" / "db.py").write_text("def get_db():\n    return None\n")
    (tmp_path / "pkg" / "app.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted(f.line for f in result.findings if f.rule_id == "RW-PY-PATH" and f.confidence == "high")
    assert got == (_marked(code) if after else []), (name, got, _marked(code))
