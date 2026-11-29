"""Phase 3 D7, PR-23: cloudpickle and the MCP SDK clients are sinks.

- ``cloudpickle.loads()`` is pickle's loader (it runs code embedded in the data) but was not a deserialization sink.
- The MCP SDK's network clients (``sse_client(url)``, ``streamablehttp_client(url)``, ``websocket_client(url)``)
  connect to the server at ``url``: a URL from the request is SSRF, like ``httpx.get(url)``.
- ``StdioServerParameters(command, args)`` describes a local process the stdio client starts. Launchers such as
  ``npx`` and ``uvx`` take the code to run from the arguments, so a command or arguments from the request are
  command injection.

``before`` is what PR-22 reports, ``after`` the expected behaviour now. Run against PR-22 the "now" cases fail and
the others pass.
"""

import textwrap

import pytest

from redwall.scanner import ScanOptions, scan

HEAD = """import base64
import pickle
import shlex
import cloudpickle
from flask import Flask, request
from mcp import StdioServerParameters
from mcp.client.sse import sse_client
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamablehttp_client

app = Flask(__name__)


@app.route('/a', methods=['POST'])
async def view():
    body = request.json
"""


def _app(body):
    return HEAD + textwrap.indent(textwrap.dedent(body).strip("\n"), "    ") + "\n    return 'ok'\n"


# id -> (rule, view body, flagged before, flagged after); a flagged scenario has a high-confidence finding of
# ``rule`` on each `# sink` line
SCENARIOS = {
    "now: cloudpickle.loads of a form value": (
        "RW-PY-DESER",
        "args = cloudpickle.loads(base64.b64decode(request.form['value']))  # sink", False, True),
    "now: an MCP network client on a URL from the request": (
        "RW-PY-SSRF",
        "async with sse_client(url=body['url']) as transport:  # sink\n"
        "    pass\n"
        "async with streamablehttp_client(body['url'], headers={}) as transport:  # sink\n"
        "    pass", False, True),
    "now: an MCP stdio server started from the request": (
        "RW-PY-CMDI",
        "params = StdioServerParameters(command='npx', args=shlex.split(body['args']))  # sink\n"
        "other = StdioServerParameters(command=body['command'], args=[])  # sink\n"
        "async with stdio_client(params) as transport:\n"
        "    pass", False, True),
    "still: pickle.loads": (
        "RW-PY-DESER",
        "data = pickle.loads(request.get_data())  # sink", True, True),
    "still clean: a fixed MCP server and URL": (
        "RW-PY-CMDI",
        "params = StdioServerParameters(command='npx', args=['-y', '@modelcontextprotocol/server-everything'])\n"
        "async with sse_client(url='https://mcp.example.com/sse') as transport:\n"
        "    pass", False, False),
}


def _marked(code):
    return [i for i, line in enumerate(code.splitlines(), 1) if line.endswith("# sink")]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_library_sinks(tmp_path, name):
    rule, body, before, after = SCENARIOS[name]
    code = _app(body)
    (tmp_path / "app.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted(f.line for f in result.findings if f.rule_id == rule and f.confidence == "high")
    assert got == (_marked(code) if after else []), (name, got, _marked(code))
