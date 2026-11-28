"""Phase 3 D6f, PR-6: request data appended to a URL whose scheme and host are written in the code is not SSRF.

SSRF means the user chooses the server the application talks to. ``"https://api.example.com/items/" + q``
lets the user change the path, not the server, so it is no longer reported as SSRF; the value is still
request data for every other sink. The fixed part must end with ``/``, ``?`` or ``#`` after the host:
``"https://api.example.com" + q`` is still SSRF (``q = ".evil.com"`` or ``"@evil.com"``).

The constant part is also found behind ``str.format`` (``"{0}/items/{1}".format(BASE_URL, q)``) and in a class
attribute that is the same constant everywhere (``self.BASE_URL``), which this PR teaches the engine.

``before`` is what PR-5 (``583cf1d``) reports, ``after`` the expected behaviour now. Run against PR-5 the
"no longer" cases fail and the "still" cases pass.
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


def _view(body, top=""):
    body = textwrap.indent(textwrap.dedent(body).strip("\n"), "    ")
    return {"app.py": "import os\nimport subprocess\n\nimport requests\nfrom flask import Flask, request\n"
                      f"\n{top or '# nothing'}\n\napp = Flask(__name__)\n\n\n@app.route('/x')\ndef view():\n"
                      f"    q = request.args['q']\n{body}\n"}


CLIENT_URL = '''class Client:
    BASE_URL = "https://api.example.com/v3"

    def items(self, q):
        return requests.get("{0}/items/{1}".format(self.BASE_URL, q))  # sink
'''
CLIENT_CMD = '''class Client:
    CMD = "uptime"

    def status(self):
        return os.system(self.CMD)  # sink
'''

# id -> (files, rule, flagged before, flagged after); a flagged scenario has a finding on each `# sink` line
SCENARIOS = {
    "no longer: a fixed origin and a path": (
        _view("return requests.get('https://api.example.com/items/' + q)  # sink"), "RW-PY-SSRF", True, False),
    "no longer: an f-string with a fixed origin": (
        _view("return requests.get(f'https://api.example.com/v1/{q}?full=1')  # sink"), "RW-PY-SSRF", True, False),
    "no longer: str.format and % with a fixed origin": (
        _view("requests.get('https://api.example.com/v1/{}'.format(q))  # sink\n"
              "requests.get('https://api.example.com/v1/%s' % q)  # sink"), "RW-PY-SSRF", True, False),
    "no longer: a module constant as the base": (
        _view("return requests.get(BASE + q + '/details')  # sink", "BASE = 'https://api.example.com/'"),
        "RW-PY-SSRF", True, False),
    "no longer: str.format with a class constant (self.BASE_URL)": (
        _view("return Client().items(q)", CLIENT_URL), "RW-PY-SSRF", True, False),
    "no longer: a shell command that is a class constant": (
        _view("return Client().status()", CLIENT_CMD), "RW-PY-CMDI", True, False),
    "still: the user picks the host": (
        _view("requests.get('https://' + q)  # sink\nrequests.get(f'https://{q}/status')  # sink\n"
              "requests.get('https://{}/status'.format(q))  # sink"), "RW-PY-SSRF", True, True),
    "still: no separator after the host (q = '.evil.com')": (
        _view("requests.get('https://api.example.com' + q)  # sink\n"
              "requests.get('{}{}'.format('https://api.example.com', q))  # sink"), "RW-PY-SSRF", True, True),
    "still: urljoin with request data (an absolute URL replaces the host)": (
        _view("from urllib.parse import urljoin\nreturn requests.get(urljoin('https://api.example.com/v1/', q))  # sink"),
        "RW-PY-SSRF", True, True),
    "still: the user gives the whole URL": (
        _view("return requests.get(q + '/status')  # sink"), "RW-PY-SSRF", True, True),
    "still: a class attribute that a method reassigns is not a constant": (
        _view("c = Client()\nc.BASE_URL = q\nreturn requests.get(c.BASE_URL + '/items')  # sink",
              "class Client:\n    BASE_URL = 'https://api.example.com/'\n\n    def use(self, url):\n"
              "        self.BASE_URL = url\n"), "RW-PY-SSRF", True, True),
    "still: the same URL in a shell command": (
        _view("url = 'https://api.example.com/' + q\nsubprocess.run('curl ' + url, shell=True)  # sink"),
        "RW-PY-CMDI", True, True),
}


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_fixed_origin(tmp_path, name):
    files, rule, before, after = SCENARIOS[name]
    marked = _marked(files)
    assert marked
    expected = marked if after else []
    got = _hits(tmp_path, files, rule)
    assert got == expected, f"{name}: expected {expected} (PR-5: {marked if before else []}), got {got}"
