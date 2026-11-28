"""Phase 3 D6, PR-2: findings that are one flow reaching several sinks are grouped, nothing else changes.

Two findings are grouped only when they have the same rule, impact class and confidence, sit in the same
function, and their traces are identical up to the sink (the same value took the same path). Grouping never
changes a finding's score, priority or rank and never removes one; it links the findings and reports how
many items there are when each group counts once.

``before`` is what PR-1 (``22c2954``) gives: every finding on its own, no group. ``after`` is the expected
behaviour now. Run against the PR-1 code, the scenarios that expect a group fail and the ones that expect
none pass: the "never grouped" cases document behaviour that must not change.
"""

import json
import textwrap
from pathlib import Path

import pytest

from redwall.models import Confidence, Finding, Severity, TraceStep
from redwall.reporters import render
from redwall.scanner import ScanOptions, scan
from redwall.triage import prioritize, scoring


def _write(root: Path, files: dict) -> None:
    for rel, code in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(code))


def _result(tmp_path, files, lang="en"):
    _write(tmp_path, files)
    raw = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not raw.errors, raw.errors
    n = len(raw.findings)
    out = prioritize(raw, lang=lang)
    assert len(out.findings) == n  # triage never adds or drops a finding
    return out


def _view(imp, body):
    """A Flask view: the source is on line 9 and ``body`` starts on line 10 when ``imp`` is one line."""
    body = textwrap.indent(textwrap.dedent(body).strip("\n"), "    ")
    return (f"from flask import Flask, request\n{imp}\n\napp = Flask(__name__)\n\n\n@app.route('/x')\n"
            f"def view():\n    value = request.args['v']\n{body}\n")


def _groups(findings):
    """{(rule, line) of the head: sorted (rule, line) of every member}, and the lines left alone."""
    by_group = {}
    for f in findings:
        if f.trace and getattr(f.triage, "group", None) is not None:  # PR-1 has no groups
            by_group.setdefault(f.triage.group, []).append(f)
    out = {}
    for members in by_group.values():
        head = min(members, key=lambda f: f.triage.rank)
        out[(head.path, head.line)] = sorted((f.path, f.line) for f in members)
    return out


# One value, one path, several sinks of the same kind in one function.
SAME_FLOW = {"app.py": _view("import os", """
    path = os.path.join('/srv', value)
    with open(path, 'wb') as fh:
        fh.write(b'x')
    with open(path, 'rb') as fh:
        data = fh.read()
    os.remove(path)
    return data
""")}
# The same, inside a helper the view calls once: the sinks are reported in the helper.
HELPER = {
    "pkg/__init__.py": "",
    "pkg/store.py": "import os\n\ndef replace(name, data):\n    path = os.path.join('/srv', name)\n"
                    "    with open(path, 'wb') as fh:\n        fh.write(data)\n    os.remove(path)\n",
    "pkg/views.py": _view("from pkg.store import replace", "replace(value, b'x')"),
}

# id -> (files, groups before, groups after); a group is {(path, head line): [(path, line) of each member]}
SCENARIOS = {
    "one value reaches open('wb'), open('rb') and os.remove() in the view": (
        SAME_FLOW, {}, {("app.py", 11): [("app.py", 11), ("app.py", 13), ("app.py", 15)]}),
    "one value reaches open() and os.remove() inside a helper": (
        HELPER, {}, {("pkg/store.py", 5): [("pkg/store.py", 5), ("pkg/store.py", 7)]}),
    "never grouped: an existence check and opening the same path (different impact)": (
        {"app.py": _view("import os", """
            path = os.path.join('/srv', value)
            if os.path.exists(path):
                return open(path).read()
        """)}, {}, {}),
    "never grouped: two values from different request fields in one function": (
        {"app.py": _view("import sqlite3", """
            cur = sqlite3.connect('x.db').cursor()
            cur.execute("use [%s]" % value)
            cur.execute("SELECT * FROM t WHERE c = '%s'" % request.args['q'])
        """)}, {}, {}),
    "never grouped: two values derived from one field (different steps)": (
        {"app.py": _view("import os", """
            first = os.path.join('/srv', value)
            second = os.path.join('/tmp', value)
            open(first).read()
            open(second).read()
        """)}, {}, {}),
    "never grouped: one value into two helpers (sinks in different functions)": (
        {"io_a.py": "def read_a(name):\n    return open('/srv/' + name).read()\n",
         "io_b.py": "def read_b(name):\n    return open('/tmp/' + name).read()\n",
         "app.py": _view("from io_a import read_a\nfrom io_b import read_b",
                         "return read_a(value) + read_b(value)")}, {}, {}),
    "never grouped: one value into a command and a file (different rules)": (
        {"app.py": _view("import os", """
            os.system('echo ' + value)
            return open(value).read()
        """)}, {}, {}),
    "never grouped: a thin wrapper called twice (different calls)": (
        {"run.py": "import os\n\ndef run(cmd):\n    os.system(cmd)\n",
         "app.py": _view("from run import run", "run('ping ' + value)\nrun('host ' + value)")}, {}, {}),
}


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_groups(tmp_path, name):
    files, before, after = SCENARIOS[name]
    findings = _result(tmp_path, files).findings
    assert len([f for f in findings if f.trace]) >= 2  # each scenario has several traced findings
    got = _groups(findings)
    assert got == after, f"{name}: expected {after} (PR-1 gave {before}), got {got}"


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_grouping_changes_no_score_priority_or_rank(tmp_path, monkeypatch, name):
    from redwall.triage import grouping
    files = SCENARIOS[name][0]
    grouped = {(f.path, f.line, f.rule_id): (f.triage.score, f.triage.tier, f.triage.rank, f.status)
               for f in _result(tmp_path / "a", files).findings}
    monkeypatch.setattr(grouping, "assign_groups", lambda findings: [])
    alone = {(f.path, f.line, f.rule_id): (f.triage.score, f.triage.tier, f.triage.rank, f.status)
             for f in _result(tmp_path / "b", files).findings}
    assert grouped == alone


def test_members_point_to_the_head_and_to_each_other(tmp_path):
    findings = [f for f in _result(tmp_path, SAME_FLOW).findings if f.trace]
    members = sorted((f for f in findings if f.triage.group), key=lambda f: f.triage.rank)
    assert [f.line for f in members] == [11, 13, 15]
    head = members[0]
    assert all(f.triage.group == head.fingerprint for f in members)
    for f in members:
        assert sorted(f.triage.related) == sorted(g.fingerprint for g in members if g is not f)
    assert {f.triage.tier for f in members} == {"P1"}


def test_summary_counts_each_group_once(tmp_path):
    result = _result(tmp_path, {**SAME_FLOW, "other.py": _view("import os", "os.system('echo ' + value)")})
    s = result.grouping_summary()
    assert (s["findings"], s["items"], s["groups"], s["grouped_findings"]) == (4, 2, 1, 3)
    assert s["items_by_priority"] == {"P1": 2, "P2": 0, "P3": 0, "P4": 0}
    assert result.counts_by_tier()["P1"] == 4  # the findings themselves keep their priority


def test_why_open_names_the_other_sinks(tmp_path):
    findings = sorted((f for f in _result(tmp_path / "en", SAME_FLOW).findings if f.triage.group),
                      key=lambda f: f.triage.rank)
    head, member = findings[0], findings[1]
    assert ("The same input takes the same path to 2 more sink(s) in this function: `open()` at line 13, "
            "`os.remove()` at line 15.") in head.triage.why_open[1]
    assert "fixing one sink does not fix the others" in head.triage.why_open[1]
    assert member.triage.why_open[1].startswith("Same flow as the finding at line 11 (`open()`)")
    tr = sorted((f for f in _result(tmp_path / "tr", SAME_FLOW, lang="tr").findings if f.triage.group),
                key=lambda f: f.triage.rank)
    assert "13. satırdaki `open()`, 15. satırdaki `os.remove()`" in tr[0].triage.why_open[1]
    assert tr[1].triage.why_open[1].startswith("11. satırdaki bulguyla (`open()`) aynı akış")


def test_reports_carry_the_group(tmp_path):
    result = _result(tmp_path, {**SAME_FLOW, "other.py": _view("import os", "os.system('echo ' + value)")})
    doc = json.loads(render(result, "json"))
    assert doc["summary"]["grouping"]["items"] == 2 and doc["summary"]["by_priority"]["P1"] == 4
    rows = {f["path"]: f for f in doc["findings"] if f["path"] == "other.py"}
    assert "group" not in rows["other.py"]["triage"]  # a finding outside a group looks as before
    grouped = [f for f in doc["findings"] if f["triage"].get("group")]
    assert len(grouped) == 3 and all(len(f["triage"]["related"]) == 2 for f in grouped)

    sarif = json.loads(render(result, "sarif"))
    props = [r["properties"] for r in sarif["runs"][0]["results"]]
    assert sum(1 for p in props if "group" in p) == 3

    text = render(result, "text", lang="en")
    assert ("1 group(s) link 3 findings where one flow reaches several sinks in a function; each finding keeps "
            "its own priority. Counting each group once: 2 items to review (2 P1).") in text
    assert "1 grup, bir akışın bir fonksiyonda birden çok sink'e ulaştığı 3 bulguyu" in render(result, "markdown",
                                                                                               lang="tr")


def _finding(confidence=Confidence.HIGH, steps=3, line=12):
    trace = [TraceStep(9, "user input enters via `request.args`", path="app.py", kind="source")]
    trace += [TraceStep(10 + i, f"stored in `v{i}`", path="app.py", kind="propagation") for i in range(steps - 2)]
    trace.append(TraceStep(line, "reaches sink `open()`", path="app.py", kind="sink"))
    return Finding(rule_id="RW-PY-PATH", title="t", message="m", severity=Severity.HIGH, confidence=confidence,
                   path="app.py", line=line, cwe="CWE-22", engine="python-ast", function="view", trace=trace,
                   context={"sink": "open()", "flow": "tainted"})


def test_group_key_needs_the_same_confidence_and_a_full_trace():
    from redwall.triage import grouping
    assert grouping.group_key(_finding(line=12)) == grouping.group_key(_finding(line=14))
    assert grouping.group_key(_finding(Confidence.HIGH)) != grouping.group_key(_finding(Confidence.MEDIUM))
    no_trace = _finding()
    no_trace.trace = []
    assert grouping.group_key(no_trace) is None
    # A trace at the engine's limit may have been shortened in the middle: two different flows could look alike.
    from redwall.engines.python_ast import _MAX_TRACE
    assert grouping.group_key(_finding(steps=_MAX_TRACE - 1)) is not None
    assert grouping.group_key(_finding(steps=_MAX_TRACE)) is None


def test_score_is_identical_inside_a_group(tmp_path):
    """Same rule, impact class, confidence, source and file: the score terms are the same for every member."""
    findings = [f for f in _result(tmp_path, SAME_FLOW).findings if f.triage.group]
    assert len({scoring.score(f).total for f in findings}) == 1
