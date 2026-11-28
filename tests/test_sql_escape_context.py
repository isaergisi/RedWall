"""Phase 3 D6e, PR-8: SQL escaping counts only inside quotes, and sanitizers also clear unknown values.

``MySQLdb.escape_string(x)`` (also PyMySQL's ``escape_string`` and ``connection.escape_string``) escapes the
characters that could end a quoted string literal. The value is safe for SQL only where the query puts it
between quotes: ``f"... where name = '{escaped}'"``. Unquoted (``f"use {escaped}"``, ``f"DROP USER {escaped}"``)
or inside backticks it is still injectable and stays a finding. The context is checked where the string is
built: f-strings, ``+``, ``%`` and ``str.format``.

A sanitizer also clears a value that is not known to be user input, and a string built from constants and
cleared parts stays cleared: ``"ls " + shlex.quote(name)`` is no longer a medium-confidence command finding.

``before`` is what PR-7 reports, ``after`` the expected behaviour now. Run against PR-7 the "no longer" cases
fail and the "still" cases pass.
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


def _hits(tmp_path, files, rule):
    _write(tmp_path, files)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    return sorted((f.path, f.line) for f in result.findings if f.rule_id == rule)


def _marked(files):
    return sorted((rel, i) for rel, code in files.items()
                  for i, line in enumerate(textwrap.dedent(code).splitlines(), 1) if line.endswith("# sink"))


def _view(body):
    body = textwrap.indent(textwrap.dedent(body).strip("\n"), "    ")
    return {"app.py": "import os\nimport shlex\n\nimport MySQLdb\nimport pymysql\nfrom flask import Flask, request\n"
                      "\napp = Flask(__name__)\n\n\n@app.route('/x')\ndef view():\n    q = request.args['q']\n"
                      "    e = MySQLdb.escape_string(q).decode('utf-8')\n    cur = db.cursor()\n"
                      f"{body}\n    return 'ok'\n"}


def _helper(body):
    body = textwrap.indent(textwrap.dedent(body).strip("\n"), "    ")
    return {"app.py": f"import os\nimport shlex\n\nimport MySQLdb\n\n\ndef helper(cur, name):\n{body}\n"}


# id -> (files, rule, flagged before, flagged after); a flagged scenario has a finding on each `# sink` line
SCENARIOS = {
    "no longer: an escaped value inside quotes in an f-string": (
        _view("cur.execute(f\"select 1 from t where name = '{e}'\")  # sink"), "RW-PY-SQLI", True, False),
    "no longer: inside quotes with %, a % tuple and str.format": (
        _view("cur.execute(\"select 1 from t where a = '%s'\" % e)  # sink\n"
              "cur.execute(\"select 1 from t where a = '%s' and b = \\\"%s\\\"\" % (e, e))  # sink\n"
              "cur.execute(\"select 1 from t where a = '{}' and b = '{x}'\".format(e, x=e))  # sink"),
        "RW-PY-SQLI", True, False),
    "no longer: inside quotes with + concatenation": (
        _view("cur.execute(\"select 1 from t where a = '\" + e + \"' limit 1\")  # sink"), "RW-PY-SQLI", True, False),
    "no longer: PyMySQL and connection.escape_string": (
        _view("p = pymysql.converters.escape_string(q)\nc = db.escape_string(q)\n"
              "cur.execute(f\"select 1 from t where a = '{p}' and b = '{c}'\")  # sink"), "RW-PY-SQLI", True, False),
    "no longer: an escaped parameter (not known user input) inside quotes": (
        _helper("e = MySQLdb.escape_string(name).decode()\ncur.execute(\"select 1 from t where a = '%s'\" % e)  # sink"),
        "RW-PY-SQLI", True, False),
    "no longer: a shell-quoted parameter in a built command": (
        _helper("os.system('ls -l ' + shlex.quote(name))  # sink"), "RW-PY-CMDI", True, False),
    "no longer: a parameter shell-quoted on both branches": (
        _helper("if name.endswith('/'):\n    arg = shlex.quote(name[:-1])\nelse:\n    arg = shlex.quote(name)\n"
                "os.system('ls -l ' + arg)  # sink"), "RW-PY-CMDI", True, False),
    "still: a parameter shell-quoted on one branch only": (
        _helper("arg = name\nif name.endswith('/'):\n    arg = shlex.quote(name)\nos.system('ls -l ' + arg)  # sink"),
        "RW-PY-CMDI", True, True),
    "still: an escaped value without quotes (use, DROP USER, backticks)": (
        _view("cur.execute(f'use {e}')  # sink\ncur.execute(f'DROP USER {e};')  # sink\n"
              "cur.execute(f'select 1 from `{e}`')  # sink"), "RW-PY-SQLI", True, True),
    "still: one quoted escaped value next to an unescaped one": (
        _view("cur.execute(f\"select 1 from t where a = '{e}' and b = {q}\")  # sink"), "RW-PY-SQLI", True, True),
    "still: the same escaped value used once in quotes and once without": (
        _view("cur.execute(\"select '{0}' from t where a = {0}\".format(e))  # sink"), "RW-PY-SQLI", True, True),
    "still: a quote before the value that closes an earlier literal": (
        _view("cur.execute(f\"select 1 where a = 'x'{e}'y'\")  # sink"), "RW-PY-SQLI", True, True),
    "still: repr() conversion and an unquoted % field": (
        _view("cur.execute(f\"select 1 from t where a = {e!r}\")  # sink\n"
              "cur.execute(\"select 1 from t where a = %s\" % e)  # sink"), "RW-PY-SQLI", True, True),
    "still: a quote glued to the escaped value moves it out of the literal": (
        _view("v = \"'\" + e\ncur.execute(f\"select 1 from t where a = '{v}'\")  # sink"), "RW-PY-SQLI", True, True),
    "still: user input in quotes without escaping": (
        _view("cur.execute(f\"select 1 from t where a = '{q}'\")  # sink"), "RW-PY-SQLI", True, True),
}


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_sql_escape_context(tmp_path, name):
    files, rule, before, after = SCENARIOS[name]
    marked = _marked(files)
    assert marked
    expected = marked if after else []
    got = _hits(tmp_path, files, rule)
    assert got == expected, f"{name}: expected {expected} (PR-7: {marked if before else []}), got {got}"
