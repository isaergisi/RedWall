"""Phase 3 D7a, PR-9: requests made through HTTP client objects are SSRF sinks.

``requests.Session()``, ``httpx.Client()``, ``httpx.AsyncClient()``, ``aiohttp.ClientSession()`` (and urllib3,
urllib openers, tornado's clients) send a request to the URL given to their request methods, like the module
functions ``requests.get(url)``. The client is recognised where it is created (a variable, ``with ... as``, a
chained call), in a parameter annotated with its type, and in ``self.attr`` when every assignment of that
attribute creates a client. ``requests.request(method, url)`` takes the URL as its second argument.

A client created with a fixed ``base_url`` sends ``"/items/" + x`` to that server whatever ``x`` is: not SSRF.
A full URL from the request still is (an absolute URL replaces the base).

A helper reached with request data is reported where the view calls it, as for every other sink.

``before`` is what PR-8 reports, ``after`` the expected behaviour now. Run against PR-8 the "now" and
"no longer" cases fail and the others pass. (PR-8 read the method of ``requests.request(method, url)`` as the
URL.)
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


def _traced(tmp_path, files, rule):
    _write(tmp_path, files)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    return sorted((f.path, f.line) for f in result.findings if f.rule_id == rule and f.trace)


def _marked(files):
    return sorted((rel, i) for rel, code in files.items()
                  for i, line in enumerate(textwrap.dedent(code).splitlines(), 1) if line.endswith("# sink"))


def _view(body, top=""):
    body = textwrap.indent(textwrap.dedent(body).strip("\n"), "    ")
    return {"app.py": "import aiohttp\nimport httpx\nimport requests\nfrom flask import Flask, request\n"
                      f"\n{top or '# nothing'}\n\napp = Flask(__name__)\n\n\n@app.route('/x')\n"
                      f"async def view():\n    url = request.args['url']\n    q = request.args['q']\n{body}\n"
                      "    return 'ok'\n"}


CLIENT_CLASS = '''import httpx


class Fetcher:
    def __init__(self):
        self._client = httpx.Client(timeout=10)

    def fetch(self, url):
        return self._client.get(url).text
'''

TYPED_HELPER = '''import httpx


async def fetch(client: httpx.AsyncClient, url: str):
    return await client.get(url)
'''

# id -> (files, rule, flagged before, flagged after); a flagged scenario has a traced finding on each `# sink` line
SCENARIOS = {
    "now: requests.Session() in a variable": (
        _view("s = requests.Session()\ns.get(url)  # sink"), "RW-PY-SSRF", False, True),
    "now: aiohttp.ClientSession in async with": (
        _view("async with aiohttp.ClientSession() as session:\n"
              "    async with session.get(url) as r:  # sink\n        pass\n"
              "    await session.post(url, json={})  # sink"), "RW-PY-SSRF", False, True),
    "now: httpx.AsyncClient in async with": (
        _view("async with httpx.AsyncClient() as client:\n    await client.get(url)  # sink"), "RW-PY-SSRF", False, True),
    "now: client.request(method, url) and a chained client": (
        _view("httpx.Client().request('GET', url)  # sink\n"
              "requests.Session().request(method='POST', url=url)  # sink"), "RW-PY-SSRF", False, True),
    "now: requests.request(method, url) takes the URL second": (
        _view("requests.request('GET', url)  # sink"), "RW-PY-SSRF", False, True),
    "now: self._client created in __init__ (another module)": (
        {**_view("Fetcher().fetch(url)  # sink", "from fetcher import Fetcher"), "fetcher.py": CLIENT_CLASS},
        "RW-PY-SSRF", False, True),
    "now: a parameter annotated as httpx.AsyncClient (another module)": (
        {**_view("async with httpx.AsyncClient() as c:\n    await fetch(c, url)  # sink", "from helper import fetch"),
         "helper.py": TYPED_HELPER}, "RW-PY-SSRF", False, True),
    "now: a full URL sent by a client with a base_url": (
        _view("async with httpx.AsyncClient(base_url='https://api.example.com') as c:\n    await c.get(url)  # sink"),
        "RW-PY-SSRF", False, True),
    "not flagged: a constant URL": (
        _view("requests.Session().get('https://api.example.com/v1/ping')"), "RW-PY-SSRF", False, False),
    "not flagged: a fixed path sent by a client with a base_url": (
        _view("async with httpx.AsyncClient(base_url='https://api.example.com') as c:\n"
              "    await c.get('/items/' + q)\n    await c.get(f'/users/{q}/orders')"), "RW-PY-SSRF", False, False),
    "not flagged: a fixed server written in the URL": (
        _view("s = requests.Session()\ns.get('https://api.example.com/items/' + q)"), "RW-PY-SSRF", False, False),
    "not flagged: get() on an object that is not an HTTP client": (
        _view("cache = {}\ncache.get(url)\nclass Store:\n    def get(self, key):\n        return key\nStore().get(url)"),
        "RW-PY-SSRF", False, False),
    "no longer: requests.request with a user-chosen method and a constant URL": (
        _view("requests.request(q, 'https://api.example.com/v1/ping')"), "RW-PY-SSRF", True, False),
}


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_ssrf_http_clients(tmp_path, name):
    files, rule, before, after = SCENARIOS[name]
    marked = _marked(files)
    expected = marked if after else []
    if after:
        assert marked
    got = _traced(tmp_path, files, rule)
    assert got == expected, f"{name}: expected {expected} (PR-8: {marked if before else []}), got {got}"
