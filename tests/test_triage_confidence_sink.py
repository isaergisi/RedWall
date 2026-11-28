"""Phase 3 D6, PR-1: the score uses the engine's confidence in a traced flow and the strength of a path sink.

Each scenario is a small project scanned by the real engine and then prioritised. ``before`` is what the
D5 code (``fe82915``) gives for the same finding, ``after`` is the expected behaviour now:

* a flow traced through a call resolved to a *candidate* definition (several possible overrides, or a
  method found by name) has medium confidence; its evidence is 15 points instead of 30;
* a path sink that only tests existence or reads metadata (``os.path.exists()``, ``Path.is_file()``,
  ``os.stat()`` ...) has its own impact class, 20 points instead of 40.

Scenarios marked ``same`` document behaviour that must not change: an exactly resolved flow into a sink
that opens, lists, writes or deletes keeps its score and tier. Run against the D5 code, the ``same``
scenarios pass and the others fail with the ``before`` values.

Scoring only orders findings: every scenario also checks that the number of findings does not change.
"""

import textwrap
from pathlib import Path

import pytest

from redwall.models import Confidence
from redwall.scanner import ScanOptions, scan
from redwall.triage import prioritize, scoring


def _write(root: Path, files: dict) -> None:
    for rel, code in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(code))


def _triaged(tmp_path, files, lang="en"):
    _write(tmp_path, files)
    raw = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not raw.errors, raw.errors
    n = len(raw.findings)
    out = prioritize(raw, lang=lang)
    assert len(out.findings) == n  # triage never adds or drops a finding
    return out.findings


def _view(imp, body):
    """A Flask view: the source is on line 9 and ``body`` starts on line 10 when ``imp`` is one line."""
    body = textwrap.indent(textwrap.dedent(body).strip("\n"), "    ")
    return (f"from flask import Flask, request\n{imp}\n\napp = Flask(__name__)\n\n\n@app.route('/x')\n"
            f"def view():\n    value = request.args['v']\n{body}\n")


def _overrides(sink_import, sink_line):
    """``self.handle()`` has two candidate targets; only the subclass override reaches the sink (line 14)."""
    return textwrap.dedent(f"""
        {sink_import}
        from flask import request

        class Base:
            def handle(self, arg):
                return arg

            def post(self):
                return self.handle(request.args["a"])

        class Worker(Base):
            def handle(self, arg):
                {sink_line}
    """)


# id -> (files, (path, line, rule), expected confidence, before (score, tier), after (score, tier))
SCENARIOS = {
    # --- must not change: exactly resolved flows into sinks with a real effect -------------------------
    "same: open() in a helper, exact call": (
        {"pkg/__init__.py": "",
         "pkg/store.py": "import os\n\ndef read(name):\n    with open(os.path.join('/srv', name)) as fh:\n"
                         "        return fh.read()\n",
         "pkg/views.py": _view("from pkg.store import read", "return read(value)")},
        ("pkg/store.py", 4, "RW-PY-PATH"), Confidence.HIGH, (85, "P1"), (85, "P1")),
    "same: os.remove() in the view": (
        {"app.py": _view("import os", "os.remove(os.path.join('/srv', value))")},
        ("app.py", 10, "RW-PY-PATH"), Confidence.HIGH, (85, "P1"), (85, "P1")),
    "same: os.listdir() lists names, not only existence": (
        {"app.py": _view("import os", "return {'f': os.listdir(os.path.join('/srv', value))}")},
        ("app.py", 10, "RW-PY-PATH"), Confidence.HIGH, (85, "P1"), (85, "P1")),
    "same: requests.get() in the view": (
        {"app.py": _view("import requests", "return requests.get(value).text")},
        ("app.py", 10, "RW-PY-SSRF"), Confidence.HIGH, (83, "P1"), (83, "P1")),
    "same: thin os.system() wrapper, exact call": (
        {"run.py": "import os\n\ndef run(cmd):\n    os.system(cmd)\n",
         "app.py": _view("from run import run", "run('ping ' + value)")},
        ("app.py", 10, "RW-PY-CMDI"), Confidence.HIGH, (95, "P1"), (95, "P1")),

    # --- confidence: a candidate call halves the evidence -------------------------------------------
    "candidate: open() behind an override": (
        {"svc.py": _overrides("import os", "return open(arg).read()")},
        ("svc.py", 10, "RW-PY-PATH"), Confidence.MEDIUM, (85, "P1"), (70, "P2")),
    "candidate: requests.get() behind an override": (
        {"svc.py": _overrides("import requests", "return requests.get(arg).text")},
        ("svc.py", 10, "RW-PY-SSRF"), Confidence.MEDIUM, (83, "P1"), (68, "P2")),
    "candidate: SQL built inside an override": (
        {"svc.py": _overrides("import sqlite3",
                              "return sqlite3.connect('x').execute(\"SELECT * FROM t WHERE n = '\" + arg + \"'\")")},
        ("svc.py", 14, "RW-PY-SQLI"), Confidence.MEDIUM, (87, "P1"), (72, "P2")),
    "candidate: os.system() behind an override stays P1": (
        {"svc.py": _overrides("import os", "os.system(arg)")},
        ("svc.py", 10, "RW-PY-CMDI"), Confidence.MEDIUM, (95, "P1"), (80, "P1")),

    # --- sink strength: existence and metadata checks --------------------------------------------------
    "metadata: os.path.exists() in the view": (
        {"app.py": _view("import os", "return {'ok': os.path.exists(os.path.join('/srv', value))}")},
        ("app.py", 10, "RW-PY-PATH"), Confidence.HIGH, (85, "P1"), (65, "P2")),
    "metadata: os.path.isdir() in a helper, exact call": (
        {"pkg/__init__.py": "",
         "pkg/fs.py": "import os\n\ndef is_folder(name):\n    return os.path.isdir(os.path.join('/srv', name))\n",
         "pkg/views.py": _view("from pkg.fs import is_folder", "return {'d': is_folder(value)}")},
        ("pkg/fs.py", 4, "RW-PY-PATH"), Confidence.HIGH, (85, "P1"), (65, "P2")),
    "metadata: Path.is_file() on a request path": (
        {"app.py": _view("from pathlib import Path", "return {'ok': Path('/srv', value).is_file()}")},
        ("app.py", 10, "RW-PY-PATH"), Confidence.HIGH, (85, "P1"), (65, "P2")),
    "metadata: os.stat() in the view": (
        {"app.py": _view("import os", "return {'n': os.stat(os.path.join('/srv', value)).st_size}")},
        ("app.py", 10, "RW-PY-PATH"), Confidence.HIGH, (85, "P1"), (65, "P2")),
    "metadata and candidate: os.path.exists() behind an override": (
        {"svc.py": _overrides("import os", "return os.path.exists(arg)")},
        ("svc.py", 10, "RW-PY-PATH"), Confidence.MEDIUM, (85, "P1"), (50, "P3")),
}


def _find(findings, path, line, rule):
    hits = [f for f in findings if (f.path, f.line, f.rule_id) == (path, line, rule) and f.trace]
    assert len(hits) == 1, [(f.path, f.line, f.rule_id, f.confidence.value) for f in findings]
    return hits[0]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_score_and_tier(tmp_path, name):
    files, where, confidence, before, after = SCENARIOS[name]
    f = _find(_triaged(tmp_path, files), *where)
    assert f.confidence is confidence  # the engine's verdict is untouched; only the ranking uses it
    got = (f.triage.score, f.triage.tier)
    assert got == after, f"{name}: expected {after} (D5 gave {before}), got {got}"


def test_metadata_check_ranks_below_opening_the_same_path(tmp_path):
    body = """
        path = os.path.join('/srv', value)
        if os.path.exists(path):
            with open(path) as fh:
                return fh.read()
        return ''
    """
    findings = _triaged(tmp_path, {"app.py": _view("import os", body)})
    exists = _find(findings, "app.py", 11, "RW-PY-PATH")
    opened = _find(findings, "app.py", 12, "RW-PY-PATH")
    # D5: both 85 / P1. Now the open() keeps P1 and the existence check is still listed, below it.
    assert (opened.triage.score, opened.triage.tier) == (85, "P1")
    assert (exists.triage.score, exists.triage.tier) == (65, "P2")
    assert opened.triage.rank < exists.triage.rank


STORE = """
    import os

    def replace(path, data):
        if os.path.exists(path):
            os.remove(path)
        with open(path, "w") as fh:
            fh.write(data)

    def save(name, data):
        replace(name, data)
"""


@pytest.mark.parametrize("call", ["replace(value, 'x')", "save(value, 'x')"])
def test_call_site_finding_names_the_strongest_sink_in_the_helper(tmp_path, call):
    """A helper that checks existence and then deletes and writes the same parameter is reported once, at the
    call. D5 recorded the first sink it met (``os.path.exists()``): with the metadata rule alone that would
    rank a delete-and-write flow as file-existence information. The call now carries the sink with the real
    effect, so its score stays 85 / P1. ``save()`` checks the same through a two-level chain."""
    findings = _triaged(tmp_path, {"store.py": STORE,
                                   "app.py": _view("from store import replace, save", call)})
    f = _find(findings, "app.py", 10, "RW-PY-PATH")
    assert f.context["sink"] == "os.remove()", f.context["sink"]  # D5: "os.path.exists()"
    assert f.confidence is Confidence.HIGH
    assert (f.triage.score, f.triage.tier) == (85, "P1")
    assert not any("only checks whether" in x for x in f.triage.why_open)


def test_candidate_flow_ranks_below_the_same_flow_resolved_exactly(tmp_path):
    exact = {"svc.py": textwrap.dedent("""
        import os
        from flask import request

        class Worker:
            def handle(self, arg):
                return open(arg).read()

            def post(self):
                return self.handle(request.args["a"])
    """)}
    sure = _find(_triaged(tmp_path / "a", exact), "svc.py", 10, "RW-PY-PATH")
    maybe = _find(_triaged(tmp_path / "b", {"svc.py": _overrides("import os", "return open(arg).read()")}),
                  "svc.py", 10, "RW-PY-PATH")
    assert sure.confidence is Confidence.HIGH and maybe.confidence is Confidence.MEDIUM
    assert sure.triage.score - maybe.triage.score == 15


def test_factors_and_why_open_name_both_reasons(tmp_path):
    files = {"svc.py": _overrides("import os", "return os.path.exists(arg)")}
    f = _find(_triaged(tmp_path / "en", files), "svc.py", 10, "RW-PY-PATH")
    factors = {x.key: (x.points, x.reason) for x in f.triage.factors}
    assert factors["impact"][0] == 20 and "whether a file exists" in factors["impact"][1]
    assert factors["evidence"][0] == 15 and "not certain" in factors["evidence"][1]
    text = " ".join(f.triage.why_open)
    assert "User input enters at line 10 via `request.args`" in text  # the trace is still explained
    assert "could reach more than one definition (method svc.Base.handle)" in text
    assert "`Worker.handle()`" in text and "medium confidence" in text
    assert "`os.path.exists()` only checks whether the path exists" in text

    tr = _find(_triaged(tmp_path / "tr", files, lang="tr"), "svc.py", 10, "RW-PY-PATH")
    tr_text = " ".join(tr.triage.why_open)
    assert "birden fazla tanıma gidebilir" in tr_text and "dosya varlığı bilgisi" in tr_text
    assert any("var olup olmadığını" in x.reason for x in tr.triage.factors)


def test_exact_flow_explanation_is_unchanged(tmp_path):
    files = SCENARIOS["same: open() in a helper, exact call"][0]
    f = _find(_triaged(tmp_path, files), "pkg/store.py", 4, "RW-PY-PATH")
    reasons = {x.key: x.reason for x in f.triage.factors}
    assert reasons["evidence"] == "evidence: user input traced to the sink"
    assert reasons["impact"] == "impact: an attacker could read or change data the application can reach"
    text = " ".join(f.triage.why_open)
    assert "more than one definition" not in text and "only checks whether" not in text


def test_metadata_sink_list_is_part_of_the_path_sinks():
    from redwall.engines import python_kb as kb
    assert kb.PATH_METADATA_FUNCS <= kb.PATH_FUNCS and kb.PATH_METADATA_METHODS <= kb.PATH_METHODS
    # Calls that open, list, write, move or delete are not metadata checks.
    for strong in ("open", "os.remove", "os.listdir", "shutil.rmtree", "send_file", "pathlib.Path"):
        assert strong not in kb.PATH_METADATA_FUNCS
    for strong in ("open", "read_text", "unlink", "iterdir", "glob"):
        assert strong not in kb.PATH_METADATA_METHODS
    assert scoring.PATH_METADATA_IMPACT[0] < 40  # below the other path sinks
