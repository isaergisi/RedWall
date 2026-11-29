"""Phase 3 D7, PR-11: values given to SQLAlchemy column operators are bound parameters, not SQL text.

``Tool.team_id.in_(teams)``, ``Tool.name.ilike(f"%{q}%")``, ``col.like(term)``, ``col.between(a, b)``,
``func.lower(q)``, ``literal(q)`` and ``bindparam("q", q)`` build a statement in which the value is sent apart
from the SQL text: request data there cannot change the query. Before this PR the engine treated the statement
as a string built from request data and reported a high-confidence SQL injection at ``execute()``.
``text(...)``, ``literal_column(...)``, a string given to ``filter()`` and a query string are SQL text and stay
findings.

``before`` is what PR-10 reports, ``after`` the expected behaviour now. Run against PR-10 the "no longer" cases
fail and the "still" ones pass.
"""

import textwrap

import pytest

from redwall.scanner import ScanOptions, scan

HEAD = """from flask import Flask, request
from sqlalchemy import between, bindparam, func, literal, literal_column, or_, select, text
from models import Tool, db

app = Flask(__name__)


@app.route('/a')
def view():
    teams = request.args.getlist('t')
    q = request.args['q']
"""


def _app(body):
    return HEAD + textwrap.indent(textwrap.dedent(body).strip("\n"), "    ") + "\n    return 'ok'\n"


# id -> (view body, flagged before, flagged after); a flagged scenario has a SQL finding on each `# sink` line
SCENARIOS = {
    "no longer: in_() and notin_()": (
        "db.session.execute(select(Tool).where(Tool.team_id.in_(teams)))  # sink\n"
        "db.session.execute(select(Tool).where(Tool.team_id.notin_(teams)))  # sink", True, False),
    "no longer: like() and ilike() with a pattern built from request data": (
        "db.session.execute(select(Tool).where(Tool.name.ilike(f'%{q}%')))  # sink\n"
        "term = '%' + q + '%'\n"
        "db.session.execute(select(Tool).where(or_(Tool.name.like(term), Tool.owner.like(term))))  # sink",
        True, False),
    "no longer: conditions collected in a list": (
        "conds = [Tool.team_id.in_(teams)]\n"
        "conds.append(Tool.name.ilike(q))\n"
        "db.session.execute(select(Tool).where(conds[0], conds[1]))  # sink", True, False),
    "no longer: session.query().filter() with between()": (
        "db.session.query(Tool).filter(Tool.created.between(q, q)).all()\n"
        "db.session.execute(select(Tool).where(Tool.created.between(q, q)))  # sink", True, False),
    "no longer: func.lower(), literal() and bindparam()": (
        "db.session.execute(select(Tool).where(func.lower(Tool.name) == func.lower(q)))\n"
        "db.session.execute(select(literal(q)))  # sink\n"
        "db.session.execute(select(Tool).where(Tool.name == bindparam('n', q)))", True, False),
    "still: text() with request data": (
        "db.session.execute(text(f\"select * from tool where name = '{q}'\"))  # sink\n"
        "db.session.execute(select(Tool).where(text('name = ' + q)))  # sink", True, True),
    "still: literal_column() and a query string": (
        "db.session.execute(select(literal_column(q)))  # sink\n"
        "db.session.execute(f\"select * from tool where name = '{q}'\")  # sink", True, True),
    "still: an operator called on SQL text built from request data": (
        "db.session.execute(select(Tool).where(literal_column(q).in_(teams)))  # sink\n"
        "db.session.execute(select(Tool).where(text(q).like('a%')))  # sink", True, True),
}


def _marked(code):
    return [i for i, line in enumerate(code.splitlines(), 1) if line.endswith("# sink")]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_sqlalchemy_bound(tmp_path, name):
    body, before, after = SCENARIOS[name]
    code = _app(body)
    (tmp_path / "app.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted(f.line for f in result.findings if f.rule_id == "RW-PY-SQLI")
    marked = _marked(code)
    assert marked
    expected = marked if after else []
    assert got == expected, f"{name}: expected {expected} (PR-10: {marked if before else []}), got {got}"
