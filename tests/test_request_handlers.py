"""Phase 3 D7, PR-20: request handler classes (``http.server`` and Tornado).

A server built on ``http.server`` reads the request from its handler object: ``self.path``, ``self.headers`` and
``self.rfile`` in ``do_GET``/``do_POST`` of a class derived from ``BaseHTTPRequestHandler`` (or
``SimpleHTTPRequestHandler``). Tornado handlers read fields with ``self.get_argument("q")`` and receive the groups
of the URL pattern as parameters of ``get(self, slug)``. None of these were sources, so a dashboard that joins
``self.path`` to its directory and opens the file had no finding.

Now they are, in classes derived from those bases (directly or through project classes). ``get_secure_cookie``
is signed by the server and stays clean; the same names on another class are not request data.

``before`` is what PR-19 reports, ``after`` the expected behaviour now. Run against PR-19 the "now" cases fail and
the others pass.
"""

import textwrap

import pytest

from redwall.scanner import ScanOptions, scan

HTTP_SERVER = """import os
from http.server import BaseHTTPRequestHandler, SimpleHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path("/srv/dashboard")
TABS = {"/goals": "goals.html"}
"""

TORNADO = """import os
import tornado.web

ROOT = "/srv/files"
"""

# id -> (rule, module code, flagged before, flagged after); a flagged scenario has a high-confidence finding of
# ``rule`` on each `# sink` line (a sink inside a method of the same class is reported where the method is called)
SCENARIOS = {
    "now: self.path of an http.server handler": ("RW-PY-PATH", HTTP_SERVER + """
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlparse(self.path).path
        with open(os.path.join(ROOT, path.lstrip("/"))) as f:  # sink
            self.wfile.write(f.read().encode())
""", False, True),
    "now: a handler derived through a project class, the file read in a helper method": ("RW-PY-PATH", HTTP_SERVER + """
class BaseHandler(SimpleHTTPRequestHandler):
    def _serve_file(self, file_path):
        self.wfile.write(file_path.read_bytes())


class DashboardHandler(BaseHandler):
    def do_GET(self):
        path = urlparse(self.path).path
        if path.startswith("/agents/"):
            self._serve_file(ROOT / path[len("/agents/"):] / "dashboard.html")  # sink
""", False, True),
    "now: the request body and headers": ("RW-PY-CMDI", HTTP_SERVER + """
class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers["Content-Length"])
        body = self.rfile.read(length)
        os.system(body.decode())  # sink
        os.system("echo " + self.headers.get("X-Name"))  # sink
""", False, True),
    "now: Tornado arguments and URL groups": ("RW-PY-PATH", TORNADO + """
class FileHandler(tornado.web.RequestHandler):
    def get(self, folder, *rest):
        open(os.path.join(ROOT, folder, self.get_argument("name")))  # sink
        open(os.path.join(ROOT, *rest))  # sink
        open(os.path.join(ROOT, self.get_query_argument("other")))  # sink
""", False, True),
    "still clean: an allow-listed path, a signed cookie, another class": ("RW-PY-PATH", HTTP_SERVER + TORNADO + """
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlparse(self.path).path
        if path in TABS:
            open(os.path.join(ROOT, TABS[path]))


class UserHandler(tornado.web.RequestHandler):
    def get(self):
        user = self.get_secure_cookie("user")
        open(os.path.join(ROOT, user.decode()))


class Report:
    def __init__(self, path):
        self.path = path

    def do_GET(self):
        open(os.path.join(ROOT, self.path))
""", False, False),
}


def _marked(code):
    return [i for i, line in enumerate(code.splitlines(), 1) if line.endswith("# sink")]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_request_handlers(tmp_path, name):
    rule, code, before, after = SCENARIOS[name]
    (tmp_path / "server.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted(f.line for f in result.findings if f.rule_id == rule and f.confidence == "high")
    assert got == (_marked(code) if after else []), (name, got, _marked(code))
