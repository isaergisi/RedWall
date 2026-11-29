"""Phase 3 D7, PR-16: request data of more web frameworks is a source.

- bottle: ``request.forms``, ``request.query`` and ``request.params`` (also aiohttp's ``request.query``, Pyramid's
  and CherryPy's ``request.params``) and aiohttp's ``request.match_info`` (the URL's path parameters).
- bottle routes declared with the module functions (``@route('/x/<name>')``, ``@get``, ``@post`` ...); a
  ``<name:int>`` or ``<name:float>`` parameter is a number.
- CherryPy: the parameters of a method exposed with ``@cherrypy.expose`` (query and form fields, path segments).
- The ``*args`` and ``**kwargs`` of a route (CherryPy passes the path segments in ``*args``), unless every URL
  variable the route declares is a number or a named parameter; a call that unpacks them
  (``os.path.join(root, *segments)``) carries their elements.
- A parameter typed as a Starlette/FastAPI ``Request`` outside a route: its body, query, headers and form are
  the client's, wherever the request object is passed.

``before`` is what PR-15 reports, ``after`` the expected behaviour now. Run against PR-15 the "now" cases fail
and the "not flagged" ones pass.
"""

import textwrap
from pathlib import Path

import pytest

from redwall.scanner import ScanOptions, scan


def _traced(tmp_path, files):
    for rel, code in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(code))
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    return sorted((f.path, f.line) for f in result.findings if f.trace)


def _marked(files):
    return sorted((rel, i) for rel, code in files.items()
                  for i, line in enumerate(textwrap.dedent(code).splitlines(), 1) if line.endswith("# sink"))


BOTTLE_FORMS = """
import os
import bottle

app = bottle.Bottle()


@app.post('/run')
def run():
    name = bottle.request.forms.get('scriptPath')
    return open(os.path.join('/srv/scripts', name)).read()  # sink
"""

BOTTLE_QUERY_PARAMS = """
import os
from bottle import Bottle, request

app = Bottle()


@app.get('/a')
def a():
    os.system('ping ' + request.query.host)  # sink
    os.system('ping ' + request.params['host'])  # sink
    return 'ok'
"""

BOTTLE_MODULE_ROUTE = """
import os
from bottle import route, post


@route('/files/<name>')
def show(name):
    return open(os.path.join('/srv', name)).read()  # sink


@post('/items/<item_id:int>')
def item(item_id):
    return open(os.path.join('/srv', str(item_id))).read()
"""

AIOHTTP = """
import os
import requests
from aiohttp import web


async def fetch(request):
    requests.get(request.query['url'])  # sink
    return web.Response(text=open(os.path.join('/srv', request.match_info['name'])).read())  # sink


app = web.Application()
app.router.add_get('/fetch/{name}', fetch)
"""

CHERRYPY = """
import os
import cherrypy


class Root:
    @cherrypy.expose
    def show(self, path):
        return open(os.path.join('/srv', path)).read()  # sink

    @cherrypy.expose()
    def default(self, *segments, **params):
        open(os.path.join('/srv', *segments))  # sink
        return open(os.path.join('/srv', params['name'])).read()  # sink

    @cherrypy.expose
    def search(self):
        return open(os.path.join('/srv', cherrypy.request.params['q'])).read()  # sink

    def helper(self, path):
        return open(os.path.join('/srv', path)).read()
"""

FLASK_VARARGS = """
import os
from flask import Flask

app = Flask(__name__)


@app.route('/f/<path:p>')
def f(*args, **kwargs):
    parts = ['static', 'index.html']
    open(os.path.join('/srv', *parts))
    return open(os.path.join('/srv', kwargs['p'])).read()  # sink
"""

FLASK_TYPED_KWARGS = """
import os
from flask import Flask, make_response

app = Flask(__name__)


@app.route('/obj/<int:gid>/<int:sid>/', methods=['DELETE'])
def delete(**kwargs):
    return make_response(str(kwargs))


@app.route('/file/<int:gid>/<name>')
def file(gid, **kwargs):
    return open(os.path.join('/srv', kwargs['name'])).read()  # sink
"""

STARLETTE_HELPER = """
import pickle
from starlette.requests import Request


async def parse_request(req: Request):
    body = await req.body()
    return pickle.loads(body)  # sink


async def app_state(req: Request):
    return pickle.loads(req.app.state.blob)
"""

# id -> (files, flagged before, flagged after); a flagged scenario has a traced finding on each `# sink` line
SCENARIOS = {
    "now: bottle request.forms": ({"app.py": BOTTLE_FORMS}, False, True),
    "now: bottle request.query and request.params": ({"app.py": BOTTLE_QUERY_PARAMS}, False, True),
    "now: bottle route declared with route() (an int parameter is a number)": (
        {"app.py": BOTTLE_MODULE_ROUTE}, False, True),
    "now: aiohttp request.query and request.match_info": ({"app.py": AIOHTTP}, False, True),
    "now: CherryPy exposed methods, *args, **kwargs and request.params": ({"app.py": CHERRYPY}, False, True),
    "now: **kwargs of a Flask route (a constant list unpacked is not)": ({"app.py": FLASK_VARARGS}, False, True),
    "now: **kwargs holding a text URL variable (not when every variable is a number)": (
        {"app.py": FLASK_TYPED_KWARGS}, False, True),
    "now: a Starlette Request parameter outside a route": ({"app.py": STARLETTE_HELPER}, False, True),
}


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_framework_inputs(tmp_path, name):
    files, before, after = SCENARIOS[name]
    marked = _marked(files)
    assert marked
    got = _traced(tmp_path, files)
    assert got == (marked if after else []), f"{name}: expected {marked if after else []} " \
                                             f"(PR-15: {marked if before else []}), got {got}"
