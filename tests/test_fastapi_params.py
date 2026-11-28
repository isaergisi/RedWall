"""Phase 3 D6c, PR-3: FastAPI route parameters are request data only when they can carry text.

FastAPI converts every route parameter to its annotated type before the view runs (a request that does not
convert gets a 422). A parameter typed ``int``, ``UUID``, an ``Enum`` or a ``Literal`` cannot carry an injection
payload. ``Request`` is the framework's object: its query, headers, cookies and body are input, but
``request.app`` and ``request.state`` are the server's. A ``Depends(...)`` parameter holds what the dependency
returns (a database session, the logged-in user), not a parameter of the request.

``before`` is what PR-2 (``83d5fb3``) reports, ``after`` the expected behaviour now. Run against PR-2 the
"no longer" cases fail and the "still" cases pass: those document behaviour that must not change.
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
    return sorted((f.path, f.line) for f in result.findings if f.rule_id == rule and f.trace)


def _marked(files):
    """The lines marked ``# sink``."""
    return sorted((rel, i) for rel, code in files.items()
                  for i, line in enumerate(textwrap.dedent(code).splitlines(), 1) if line.endswith("# sink"))


def _api(params, body, imports=""):
    """A FastAPI view."""
    body = textwrap.indent(textwrap.dedent(body).strip("\n"), "    ")
    return ("import sqlite3\nimport uuid\nfrom enum import Enum\nfrom typing import Annotated, List, Literal, Optional\n"
            "\nimport requests\nfrom fastapi import Depends, FastAPI, Query, Request, UploadFile\n"
            f"{imports or '# no extra imports'}\napp = FastAPI()\n\n@app.get('/x')\nasync def view({params}):\n{body}\n")


SQL = "sqlite3.connect('x.db').execute(f\"SELECT * FROM t WHERE c = '{v}'\")  # sink"

# id -> (files, rule, flagged before, flagged after); a flagged scenario has a finding on each `# sink` line
SCENARIOS = {
    "no longer: an int parameter in SQL": (
        {"app.py": _api("v: int", SQL)}, "RW-PY-SQLI", True, False),
    "no longer: Optional[int], int | None, Annotated[int, Query()] and List[int]": (
        {"app.py": _api("a: Optional[int] = None, b: int | None = None, c: Annotated[int, Query(gt=0)] = 1, "
                        "d: List[int] = Query([])",
                        "v = f'{a}{b}{c}{d}'\n" + SQL)}, "RW-PY-SQLI", True, False),
    "no longer: a UUID, a Literal and an Enum": (
        {"app.py": _api("a: uuid.UUID, b: Literal['asc', 'desc'], c: 'Kind'",
                        "v = f'{a}{b}{c}'\n" + SQL,
                        "class Kind(str, Enum):\n    BOOK = 'book'\n    FILM = 'film'")},
        "RW-PY-SQLI", True, False),
    "no longer: request.app.state (the server's configuration) as a URL": (
        {"app.py": _api("request: Request", "return requests.get(request.app.state.config.WEBHOOK_URL)  # sink")},
        "RW-PY-SSRF", True, False),
    "no longer: the user a Depends() returns": (
        {"app.py": _api("user=Depends(current_user)", "v = user.name\n" + SQL,
                        "def current_user():\n    return None")}, "RW-PY-SQLI", True, False),
    "no longer: a Depends() behind a type alias defined in another module": (
        {"deps.py": "from typing import Annotated\nfrom fastapi import Depends\n\n\ndef current_user():\n"
                    "    return None\n\n\nCurrentUser = Annotated[object, Depends(current_user)]\n",
         "app.py": _api("user: CurrentUser", "v = user.name\n" + SQL, "from deps import CurrentUser")},
        "RW-PY-SQLI", True, False),
    "still: a str parameter in SQL": (
        {"app.py": _api("v: str", SQL)}, "RW-PY-SQLI", True, True),
    "still: an unannotated parameter": (
        {"app.py": _api("v", SQL)}, "RW-PY-SQLI", True, True),
    "still: Optional[str] and List[str]": (
        {"app.py": _api("a: Optional[str] = None, b: List[str] = Query([])", "v = f'{a}{b}'\n" + SQL)},
        "RW-PY-SQLI", True, True),
    "still: a field of a request body model": (
        {"app.py": _api("item: 'Item'", "v = item.name\n" + SQL,
                        "from pydantic import BaseModel\nclass Item(BaseModel):\n    name: str")},
        "RW-PY-SQLI", True, True),
    "still: the name of an uploaded file": (
        {"app.py": _api("file: UploadFile", "return open('/srv/' + file.filename, 'wb')  # sink")},
        "RW-PY-PATH", True, True),
    "still: request.query_params on a Request named req": (
        {"app.py": _api("req: Request", "return requests.get(req.query_params['url'])  # sink")},
        "RW-PY-SSRF", True, True),
    "still: the body of a Request": (
        {"app.py": _api("request: Request", "data = await request.json()\nreturn requests.get(data['url'])  # sink")},
        "RW-PY-SSRF", True, True),
    "still: a Flask view annotated int (Flask does not convert)": (
        {"app.py": "import sqlite3\nfrom flask import Flask\n\napp = Flask(__name__)\n\n\n@app.route('/x/<v>')\n"
                   "def view(v: int):\n    " + SQL + "\n"}, "RW-PY-SQLI", True, True),
}


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_fastapi_parameters(tmp_path, name):
    files, rule, before, after = SCENARIOS[name]
    marked = _marked(files)
    assert marked
    expected = marked if after else []
    got = _hits(tmp_path, files, rule)
    assert got == expected, f"{name}: expected {expected} (PR-2: {marked if before else []}), got {got}"


def test_the_request_field_is_named_in_the_trace(tmp_path):
    _write(tmp_path, {"app.py": _api("req: Request", "return requests.get(req.headers['x-target'])")})
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    (f,) = [f for f in result.findings if f.rule_id == "RW-PY-SSRF"]
    assert f.trace[0].note == "user input enters via `request.headers`"


def test_a_depends_parameter_keeps_its_class(tmp_path):
    """``service: Store = Depends(get_store)`` is an instance of Store: its methods resolve (they did not while
    the parameter was taken for request data), and the request data passed to them is still followed."""
    _write(tmp_path, {
        "store.py": "class Store:\n    def read(self, name):\n        return open('/srv/' + name).read()\n",
        "app.py": _api("name: str, service: Store = Depends(get_store)", "return service.read(name)",
                       "from store import Store\ndef get_store():\n    return Store()"),
    })
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    hits = [(f.path, f.line, f.confidence.value) for f in result.findings if f.rule_id == "RW-PY-PATH" and f.trace]
    assert hits == [("store.py", 3, "high")]
