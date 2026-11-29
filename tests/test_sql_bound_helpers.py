"""Phase 3 D7, PR-12: what a helper's return value is safe for, per parameter; SQLAlchemy ``contains()``.

PR-11 made the values given to SQLAlchemy operators (``col.in_(x)``, ``col.like(q)``) bound parameters. Two gaps
were left, each of which turned the same queries back into findings:

- A helper ``def like_contains(column, value): return column.like("%" + value + "%")`` was summarised as "returns
  its parameters, safe for nothing": the walk marks every parameter at once, and the column (SQL text) and the
  value (a bound parameter) were joined into one flow. The summary now says what the return value is safe for per
  parameter. This holds for every sink kind: ``"ls " + shlex.quote(a) + " " + b`` is safe for the shell when only
  ``a`` comes from the request.
- ``col.contains(q)`` is a SQLAlchemy operator too. On a pandas column (``df.name.str.contains(q)``) it returns a
  mask, so marking its argument safe for SQL hides nothing; the object it is called on keeps its flow. ``match``
  stays out (``re.match(p, q).group(1)`` returns part of ``q``).

``before`` is what PR-11 reports, ``after`` the expected behaviour now. Run against PR-11 the "no longer" cases
fail and the "still" ones pass.
"""

import textwrap

import pytest

from redwall.scanner import ScanOptions, scan

HEAD = """import os
import re
import shlex
from flask import Flask, request
from sqlalchemy import func, literal_column, or_, select, text
from models import Tool, db

app = Flask(__name__)


def like_contains(column, value):
    return column.like("%" + value + "%", escape="\\\\")


def column_like(name, value):
    return literal_column(name).like(value)


def ls_command(path, flags):
    return "ls " + shlex.quote(path) + " " + flags


@app.route('/a')
def view():
    q = request.args['q']
    teams = request.args.getlist('t')
"""


def _app(body):
    return HEAD + textwrap.indent(textwrap.dedent(body).strip("\n"), "    ") + "\n    return 'ok'\n"


# id -> (view body, flagged before, flagged after); a flagged scenario has a finding of `rule` on each `# sink` line
SCENARIOS = {
    "no longer: a helper that passes the value to like()": (
        "RW-PY-SQLI",
        "db.session.execute(select(Tool).where(like_contains(func.lower(Tool.name), q)))  # sink",
        True, False),
    "no longer: the helper's result among other conditions": (
        "RW-PY-SQLI",
        "db.session.execute(select(Tool).where(or_(like_contains(Tool.owner, q), Tool.team_id.in_(teams))))  # sink",
        True, False),
    "no longer: contains() on a column": (
        "RW-PY-SQLI",
        "db.session.execute(select(Tool).where(Tool.name.contains(q)))  # sink",
        True, False),
    "no longer: a helper that quotes one argument for the shell, called with that argument only": (
        "RW-PY-CMDI",
        "os.system(ls_command(q, '-l'))  # sink",
        True, False),
    "still: the same helper with request data in the argument it does not quote": (
        "RW-PY-CMDI",
        "os.system(ls_command('/srv', q))  # sink",
        True, True),
    "still: a helper whose column is SQL text built from request data": (
        "RW-PY-SQLI",
        "db.session.execute(select(Tool).where(column_like(q, 'a%')))  # sink",
        True, True),
    "still: text() and a match() group": (
        "RW-PY-SQLI",
        "db.session.execute(text('select * from tool where name = ' + q))  # sink\n"
        "m = re.match(r'(\\w+)', q)\n"
        "db.session.execute(text('select ' + m.group(1)))  # sink",
        True, True),
    "still: startswith() does not clean the string it is called on": (
        "RW-PY-SQLI",
        "if q.startswith('a'):\n"
        "    db.session.execute(f\"select * from tool where name = '{q}'\")  # sink",
        True, True),
}


def _marked(code):
    return [i for i, line in enumerate(code.splitlines(), 1) if line.endswith("# sink")]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_sql_bound_helpers(tmp_path, name):
    rule, body, before, after = SCENARIOS[name]
    code = _app(body)
    (tmp_path / "app.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted(f.line for f in result.findings if f.rule_id == rule)
    marked = _marked(code)
    assert got == (marked if after else []), (name, got, marked)
