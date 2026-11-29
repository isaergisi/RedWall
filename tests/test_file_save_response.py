"""Phase 3 D7, PR-19: saving an upload to a path and sending the file at a path are path sinks.

Two common ways a request value reaches the file system were not sinks:

- ``upload.save(path)``: Flask/werkzeug and Quart ``FileStorage`` write the uploaded file to ``path``. A path built
  from the upload's own ``filename`` (``os.path.join(UPLOAD_DIR, file.filename)``) writes anywhere with ``../``.
  Only ``save()`` on a value that comes from the request (the upload object) is the sink: ``model.save()``,
  ``form.save()`` or Django's ``default_storage.save(name, content)`` and ``FieldFile.save(name, content)`` (which
  reject a name with ``..``) are not, even on a model looked up by a request value.
- Responses that send the file at a path: Starlette/FastAPI and aiohttp ``FileResponse(path)``, Quart
  ``send_file``, Sanic ``response.file``, CherryPy ``serve_file``. Flask ``send_file`` already was one.

``secure_filename()`` still cleans the name, and a name the server makes up is not user input.

``before`` is what PR-18 reports, ``after`` the expected behaviour now. Run against PR-18 the "now" cases fail and
the others pass.
"""

import textwrap

import pytest

from redwall.scanner import ScanOptions, scan

FLASK = """import os
import uuid
from flask import Flask, request
from werkzeug.utils import secure_filename
from django.core.files.storage import default_storage

app = Flask(__name__)
UPLOAD_DIR = "/srv/uploads"


@app.route('/upload', methods=['POST'])
def upload():
    f = request.files['file']
"""

QUART = """import os
from quart import Quart, request

app = Quart(__name__)
ATTACH_DIR = "/srv/attachments"


@app.route('/upload', methods=['POST'])
async def upload():
    files = await request.files
    file = files['file']
"""

FASTAPI = """from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import FileResponse
from starlette.responses import FileResponse as StarletteFileResponse

app = FastAPI()
HOME = Path("/srv/home")


@app.get('/home/{file_path:path}')
def home(file_path: str):
"""

CHERRYPY = """import os
import cherrypy
from cherrypy.lib.static import serve_file

ROOT = "/srv/static"


class Static:
    @cherrypy.expose
    def index(self, name):
"""


def _app(head, body):
    last = head.rstrip("\n").splitlines()[-1]
    pad = " " * (len(last) - len(last.lstrip()) + (4 if last.endswith(":") else 0))  # the view's body
    return head + textwrap.indent(textwrap.dedent(body).strip("\n"), pad) + f"\n{pad}return 'ok'\n"


# id -> (app head, body, flagged before, flagged after); a flagged scenario has a high-confidence path finding on
# each `# sink` line
SCENARIOS = {
    "now: a Flask upload saved under its own filename": (
        FLASK, "f.save(os.path.join(UPLOAD_DIR, f.filename))  # sink\n"
               "f.save(dst=UPLOAD_DIR + '/' + request.form['name'])  # sink", False, True),
    "now: a Quart upload saved with await": (
        QUART, "path = os.path.join(ATTACH_DIR, file.filename)\n"
               "await file.save(path)  # sink", False, True),
    "now: FastAPI and Starlette FileResponse": (
        FASTAPI, "if file_path.endswith('.css'):\n"
                 "    return StarletteFileResponse(path=HOME / file_path)  # sink\n"
                 "return FileResponse(HOME / file_path)  # sink", False, True),
    "now: CherryPy serve_file": (
        CHERRYPY, "return serve_file(os.path.join(ROOT, name))  # sink", False, True),
    "still clean: secure_filename and a name the server makes up": (
        FLASK, "f.save(os.path.join(UPLOAD_DIR, secure_filename(f.filename)))\n"
               "f.save(os.path.join(UPLOAD_DIR, str(uuid.uuid4())))", False, False),
    "still clean: save() of something that is not the upload": (
        FLASK, "default_storage.save(request.form['name'], f)\n"
               "report = make_report()\n"
               "report.save(request.form['name'])", False, False),
    "still clean: Django FieldFile.save(name, content) on a model looked up by a request value": (
        FLASK, "doc, _ = Document.objects.get_or_create(pk=request.form['id'])\n"
               "doc.file.save(request.form['name'], ContentFile(f.read()))\n"
               "doc.file.save(name=request.form['name'], content=ContentFile(f.read()))", False, False),
    "still clean: a fixed file": (
        FASTAPI, "return FileResponse(HOME / 'index.html')", False, False),
}


def _marked(code):
    return [i for i, line in enumerate(code.splitlines(), 1) if line.endswith("# sink")]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_file_save_response(tmp_path, name):
    head, body, before, after = SCENARIOS[name]
    code = _app(head, body)
    (tmp_path / "app.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted(f.line for f in result.findings if f.rule_id == "RW-PY-PATH" and f.confidence == "high")
    assert got == (_marked(code) if after else []), (name, got, _marked(code))
