"""Phase 3 D6, PR-1: the score uses the engine's confidence in a traced flow and the strength of a path sink.

Each scenario is a small project scanned by the real engine and then prioritised. ``before`` is what the
D5 code (``fe82915``) gives for the same finding, ``after`` is the expected behaviour now, both as
(confidence, score, tier):

* a call matched to a project method by its *name only* (the object's type is unknown) may not reach that
  method at all: a flow through it has medium confidence and its evidence is 15 points instead of 30;
* several candidates known from the object's *type* (the classes a factory returns, the overrides of
  ``self.m()``) are real runtime targets: the flow keeps high confidence and full evidence. D5 gave these
  medium confidence only because there was more than one candidate;
* a path sink that only tests existence or reads metadata (``os.path.exists()``, ``Path.is_file()``,
  ``os.stat()`` ...) has its own impact class, 20 points instead of 40.

Scenarios marked ``same`` document behaviour that must not change: an exactly resolved flow into a sink
that opens, lists, writes or deletes keeps its confidence, score and tier. Run against the D5 code, the
``same`` scenarios pass and the others fail with the ``before`` values.

Scoring only orders findings: every scenario also checks that the number of findings does not change.
"""

import textwrap
from pathlib import Path

import pytest

from redwall.models import Confidence
from redwall.scanner import ScanOptions, scan
from redwall.triage import prioritize, scoring

H, M = Confidence.HIGH, Confidence.MEDIUM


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
    """Type-based candidates: ``self.handle()`` (line 10) can run Base.handle or the Worker override; only the
    override reaches the sink (line 14)."""
    return {"svc.py": textwrap.dedent(f"""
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
    """)}


def _by_name(sink_import, sink_line):
    """Name match: ``obj`` has no known type, so ``obj.handle()`` (app.py:5) is matched to Worker.handle by its
    name only. The sink is on worker.py:5."""
    return {
        "worker.py": f"{sink_import}\n\nclass Worker:\n    def handle(self, arg):\n        {sink_line}\n",
        "app.py": "from flask import request\n\n\ndef dispatch(obj):\n    return obj.handle(request.args['a'])\n",
    }


FACTORY = {
    "eng.py": ("import sqlite3\n\n\nclass Base:\n    def tables(self, db):\n        return []\n\n\n"
               "class Mssql(Base):\n    def tables(self, db):\n"
               "        return sqlite3.connect('x').execute('use [{}];'.format(db))\n\n\n"
               "class Mysql(Base):\n    def tables(self, db):\n        return []\n\n\n"
               "def get_engine(kind):\n    if kind == 'mssql':\n        return Mssql()\n    return Mysql()\n"),
    "app.py": _view("from eng import get_engine", "return {'t': get_engine(request.args['k']).tables(value)}"),
}
SQL_LINE = "return sqlite3.connect('x').execute(\"SELECT * FROM t WHERE n = '\" + arg + \"'\")"


# id -> (files, (path, line, rule), before (confidence, score, tier), after (confidence, score, tier))
SCENARIOS = {
    # --- must not change: exactly resolved flows into sinks with a real effect -------------------------
    "same: open() in a helper, exact call": (
        {"pkg/__init__.py": "",
         "pkg/store.py": "import os\n\ndef read(name):\n    with open(os.path.join('/srv', name)) as fh:\n"
                         "        return fh.read()\n",
         "pkg/views.py": _view("from pkg.store import read", "return read(value)")},
        ("pkg/store.py", 4, "RW-PY-PATH"), (H, 85, "P1"), (H, 85, "P1")),
    "same: os.remove() in the view": (
        {"app.py": _view("import os", "os.remove(os.path.join('/srv', value))")},
        ("app.py", 10, "RW-PY-PATH"), (H, 85, "P1"), (H, 85, "P1")),
    "same: os.listdir() lists names, not only existence": (
        {"app.py": _view("import os", "return {'f': os.listdir(os.path.join('/srv', value))}")},
        ("app.py", 10, "RW-PY-PATH"), (H, 85, "P1"), (H, 85, "P1")),
    "same: requests.get() in the view": (
        {"app.py": _view("import requests", "return requests.get(value).text")},
        ("app.py", 10, "RW-PY-SSRF"), (H, 83, "P1"), (H, 83, "P1")),
    "same: thin os.system() wrapper, exact call": (
        {"run.py": "import os\n\ndef run(cmd):\n    os.system(cmd)\n",
         "app.py": _view("from run import run", "run('ping ' + value)")},
        ("app.py", 10, "RW-PY-CMDI"), (H, 95, "P1"), (H, 95, "P1")),

    # --- type-based candidates are runtime targets: high confidence, full evidence ----------------------
    "dispatch: open() in an override": (
        _overrides("import os", "return open(arg).read()"),
        ("svc.py", 10, "RW-PY-PATH"), (M, 85, "P1"), (H, 85, "P1")),
    "dispatch: requests.get() in an override": (
        _overrides("import requests", "return requests.get(arg).text"),
        ("svc.py", 10, "RW-PY-SSRF"), (M, 83, "P1"), (H, 83, "P1")),
    "dispatch: SQL built inside an override": (
        _overrides("import sqlite3", SQL_LINE),
        ("svc.py", 14, "RW-PY-SQLI"), (M, 87, "P1"), (H, 87, "P1")),
    "dispatch: os.system() in an override": (
        _overrides("import os", "os.system(arg)"),
        ("svc.py", 10, "RW-PY-CMDI"), (M, 95, "P1"), (H, 95, "P1")),
    "dispatch: SQL in one of the classes a factory returns": (
        FACTORY, ("eng.py", 11, "RW-PY-SQLI"), (M, 87, "P1"), (H, 87, "P1")),

    # --- a method matched by name only: medium confidence, half the evidence ----------------------------
    "name match: open()": (
        _by_name("import os", "return open(arg).read()"),
        ("app.py", 5, "RW-PY-PATH"), (M, 85, "P1"), (M, 70, "P2")),
    "name match: requests.get()": (
        _by_name("import requests", "return requests.get(arg).text"),
        ("app.py", 5, "RW-PY-SSRF"), (M, 83, "P1"), (M, 68, "P2")),
    "name match: SQL built inside the method": (
        _by_name("import sqlite3", SQL_LINE),
        ("worker.py", 5, "RW-PY-SQLI"), (M, 87, "P1"), (M, 72, "P2")),
    "name match: os.system() stays P1": (
        _by_name("import os", "os.system(arg)"),
        ("app.py", 5, "RW-PY-CMDI"), (M, 95, "P1"), (M, 80, "P1")),

    # --- sink strength: existence and metadata checks --------------------------------------------------
    "metadata: os.path.exists() in the view": (
        {"app.py": _view("import os", "return {'ok': os.path.exists(os.path.join('/srv', value))}")},
        ("app.py", 10, "RW-PY-PATH"), (H, 85, "P1"), (H, 65, "P2")),
    "metadata: os.path.isdir() in a helper, exact call": (
        {"pkg/__init__.py": "",
         "pkg/fs.py": "import os\n\ndef is_folder(name):\n    return os.path.isdir(os.path.join('/srv', name))\n",
         "pkg/views.py": _view("from pkg.fs import is_folder", "return {'d': is_folder(value)}")},
        ("pkg/fs.py", 4, "RW-PY-PATH"), (H, 85, "P1"), (H, 65, "P2")),
    "metadata: Path.is_file() on a request path": (
        {"app.py": _view("from pathlib import Path", "return {'ok': Path('/srv', value).is_file()}")},
        ("app.py", 10, "RW-PY-PATH"), (H, 85, "P1"), (H, 65, "P2")),
    "metadata: os.stat() in the view": (
        {"app.py": _view("import os", "return {'n': os.stat(os.path.join('/srv', value)).st_size}")},
        ("app.py", 10, "RW-PY-PATH"), (H, 85, "P1"), (H, 65, "P2")),
    "metadata and dispatch: os.path.exists() in an override": (
        _overrides("import os", "return os.path.exists(arg)"),
        ("svc.py", 10, "RW-PY-PATH"), (M, 85, "P1"), (H, 65, "P2")),
    "metadata and name match: os.path.exists()": (
        _by_name("import os", "return os.path.exists(arg)"),
        ("app.py", 5, "RW-PY-PATH"), (M, 85, "P1"), (M, 50, "P3")),
}


def _find(findings, path, line, rule):
    hits = [f for f in findings if (f.path, f.line, f.rule_id) == (path, line, rule) and f.trace]
    assert len(hits) == 1, [(f.path, f.line, f.rule_id, f.confidence.value) for f in findings]
    return hits[0]


def _show(v):
    return (v[0].value, v[1], v[2])


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_confidence_score_and_tier(tmp_path, name):
    files, where, before, after = SCENARIOS[name]
    f = _find(_triaged(tmp_path, files), *where)
    got = (f.confidence, f.triage.score, f.triage.tier)
    assert got == after, f"{name}: expected {_show(after)} (D5 gave {_show(before)}), got {_show(got)}"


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


def test_target_kind_decides_the_evidence(tmp_path):
    """The same open() flow with an exactly known target, two type-based candidates, and a name match."""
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
    typed = _find(_triaged(tmp_path / "b", _overrides("import os", "return open(arg).read()")),
                  "svc.py", 10, "RW-PY-PATH")
    named = _find(_triaged(tmp_path / "c", _by_name("import os", "return open(arg).read()")), "app.py", 5,
                  "RW-PY-PATH")
    assert (sure.context["via"]["exact"], typed.context["via"]["exact"]) == (True, False)
    assert (typed.context["via"]["by_name"], named.context["via"]["by_name"]) == (False, True)
    assert sure.confidence is typed.confidence is Confidence.HIGH and named.confidence is Confidence.MEDIUM
    assert sure.triage.score == typed.triage.score == named.triage.score + 15


RELAY = {
    "worker.py": "import os\n\nclass Worker:\n    def handle(self, arg):\n        os.system(arg)\n",
    # `load()` comes from a library RedWall does not see: the type of `obj` is unknown.
    "relay.py": "from plugins import load\n\ndef relay(value):\n    obj = load()\n    return obj.handle(value)\n",
    "app.py": _view("from relay import relay", "return relay(value)"),
}
TYPED_RELAY = {
    "worker.py": RELAY["worker.py"],
    "relay.py": "from worker import Worker\n\ndef relay(value):\n    return Worker().handle(value)\n",
    "app.py": _view("from relay import relay", "return relay(value)"),
}
# The same parameter goes to the sink through a call matched by name and through a call with a known target.
BOTH_RELAY = {
    "worker.py": RELAY["worker.py"],
    "relay.py": "from plugins import load\nfrom worker import Worker\n\ndef relay(value):\n    obj = load()\n"
                "    obj.handle(value)\n    Worker().handle(value)\n",
    "app.py": _view("from relay import relay", "return relay(value)"),
}


def test_name_match_inside_a_helper_carries_through_the_chain(tmp_path):
    """view -> relay() (exact) -> obj.handle() matched by name -> os.system(). One uncertain hop is enough."""
    f = _find(_triaged(tmp_path / "a", RELAY), "app.py", 10, "RW-PY-CMDI")
    assert f.confidence is Confidence.MEDIUM and f.context["via"]["by_name"] is True
    assert (f.triage.score, f.triage.tier) == (80, "P1")
    # The explanation names the call that was matched by name (relay.py:5), not the exact call in the view.
    assert f.context["via"]["call"] == "app.py:10" and f.context["via"]["hop"]["call"] == "relay.py:5"
    text = " ".join(f.triage.why_open)
    assert ("The call at relay.py:5 was matched to `Worker.handle()` by method name only (any method named handle)"
            in text) and "The call at app.py:10" not in text
    # The same chain with a known type in the helper is a sure flow.
    g = _find(_triaged(tmp_path / "b", TYPED_RELAY), "app.py", 10, "RW-PY-CMDI")
    assert g.confidence is Confidence.HIGH and g.context["via"]["by_name"] is False
    assert (g.triage.score, g.triage.tier) == (95, "P1")
    assert g.context["via"]["hop"] is None


def test_a_flow_with_a_known_target_wins_over_the_same_flow_matched_by_name(tmp_path):
    """relay() passes the parameter to obj.handle() (matched by name) and to Worker().handle() (known target).
    The flow exists whichever object `obj` is, so the finding is high confidence. Before this change the call
    that came first decided: medium confidence, 80."""
    f = _find(_triaged(tmp_path, BOTH_RELAY), "app.py", 10, "RW-PY-CMDI")
    assert f.confidence is Confidence.HIGH and f.context["via"]["by_name"] is False
    assert (f.triage.score, f.triage.tier) == (95, "P1")


def test_factors_and_why_open_name_both_reasons(tmp_path):
    files = _by_name("import os", "return os.path.exists(arg)")
    f = _find(_triaged(tmp_path / "en", files), "app.py", 5, "RW-PY-PATH")
    factors = {x.key: (x.points, x.reason) for x in f.triage.factors}
    assert factors["impact"][0] == 20 and "whether a file exists" in factors["impact"][1]
    assert factors["evidence"][0] == 15 and "by name only" in factors["evidence"][1]
    text = " ".join(f.triage.why_open)
    assert "User input enters at line 5 via `request.args`" in text  # the trace is still explained
    assert "was matched to `Worker.handle()` by method name only (any method named handle)" in text
    assert "medium confidence" in text and "several definitions" not in text
    assert "`os.path.exists()` only checks whether the path exists" in text

    tr = _find(_triaged(tmp_path / "tr", files, lang="tr"), "app.py", 5, "RW-PY-PATH")
    tr_text = " ".join(tr.triage.why_open)
    assert "yalnızca metot adıyla eşlendi" in tr_text and "dosya varlığı bilgisi" in tr_text
    assert any("var olup olmadığını" in x.reason for x in tr.triage.factors)


def test_dispatch_is_explained_without_a_confidence_penalty(tmp_path):
    f = _find(_triaged(tmp_path / "en", FACTORY), "eng.py", 11, "RW-PY-SQLI")
    reasons = {x.key: (x.points, x.reason) for x in f.triage.factors}
    assert reasons["evidence"] == (30, "evidence: user input traced to the sink")
    text = " ".join(f.triage.why_open)
    assert "can reach several definitions depending on the object's class at run time" in text
    assert "(method eng.Mssql/eng.Mysql.tables)" in text and "`Mssql.tables()`" in text
    assert "medium confidence" not in text and "by method name only" not in text
    tr = _find(_triaged(tmp_path / "tr", FACTORY, lang="tr"), "eng.py", 11, "RW-PY-SQLI")
    assert any("çalışma anındaki sınıfına göre" in x for x in tr.triage.why_open)


def test_exact_flow_explanation_is_unchanged(tmp_path):
    files = SCENARIOS["same: open() in a helper, exact call"][0]
    f = _find(_triaged(tmp_path, files), "pkg/store.py", 4, "RW-PY-PATH")
    reasons = {x.key: x.reason for x in f.triage.factors}
    assert reasons["evidence"] == "evidence: user input traced to the sink"
    assert reasons["impact"] == "impact: an attacker could read or change data the application can reach"
    text = " ".join(f.triage.why_open)
    assert "several definitions" not in text and "by method name only" not in text
    assert "only checks whether" not in text


def test_metadata_sink_list_is_part_of_the_path_sinks():
    from redwall.engines import python_kb as kb
    assert kb.PATH_METADATA_FUNCS <= kb.PATH_FUNCS and kb.PATH_METADATA_METHODS <= kb.PATH_METHODS
    # Calls that open, list, write, move or delete are not metadata checks.
    for strong in ("open", "os.remove", "os.listdir", "shutil.rmtree", "send_file", "pathlib.Path"):
        assert strong not in kb.PATH_METADATA_FUNCS
    for strong in ("open", "read_text", "unlink", "iterdir", "glob"):
        assert strong not in kb.PATH_METADATA_METHODS
    assert scoring.PATH_METADATA_IMPACT[0] < 40  # below the other path sinks
