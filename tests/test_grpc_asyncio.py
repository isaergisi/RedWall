"""Phase 3 D6, PR-4: gRPC servicer requests are network input; asyncio subprocess calls are command sinks.

* A method of a class derived from a generated ``...Servicer`` base, with the generated signature
  ``(self, request, context)``, is called by the gRPC server with a message from the network.
* ``asyncio.create_subprocess_shell(cmd)`` runs ``cmd`` through the shell, like ``os.system``.
  ``asyncio.create_subprocess_exec(program, *args)`` does not use a shell: it is a finding only when the
  arguments start a shell with ``-c`` and a command from user input, or when user input picks the program.

``before`` is what PR-3 (``a7ba5dd``) reports, ``after`` the expected behaviour now. Run against PR-3 the
"now" cases fail and the "never" cases pass.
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


STUB = {"rpc/__init__.py": "", "rpc/files_pb2_grpc.py": "class FilesServicer:\n    def Read(self, request, context):\n"
                                                          "        raise NotImplementedError\n"}


def _servicer(body, base="files_pb2_grpc.FilesServicer", extra=""):
    body = textwrap.indent(textwrap.dedent(body).strip("\n"), "    ")
    return {**STUB, "rpc/server.py": f"import os\n\nfrom rpc import files_pb2_grpc\n\n{extra}\nclass Files({base}):\n{body}\n"}


def _flask(body):
    body = textwrap.indent(textwrap.dedent(body).strip("\n"), "    ")
    return {"app.py": "import asyncio\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n"
                      f"@app.route('/x')\nasync def view():\n    cmd = request.args['c']\n{body}\n"}


# id -> (files, rule, flagged before, flagged after); a flagged scenario has a traced finding on each `# sink` line
SCENARIOS = {
    "now: a field of a gRPC request opens a file": (
        _servicer("def Read(self, request, context):\n    return open(request.path).read()  # sink"),
        "RW-PY-PATH", False, True),
    "now: a streaming call (request_iterator)": (
        _servicer("def Upload(self, request_iterator, context):\n    for chunk in request_iterator:\n"
                  "        open(chunk.name, 'wb')  # sink"), "RW-PY-PATH", False, True),
    "now: the servicer base comes through a project class": (
        _servicer("def Read(self, request, context):\n    return open(request.path).read()  # sink", base="Base",
                  extra="class Base(files_pb2_grpc.FilesServicer):\n    pass\n\n"), "RW-PY-PATH", False, True),
    "now: asyncio.create_subprocess_shell(cmd)": (
        _flask("await asyncio.create_subprocess_shell('ls ' + cmd)  # sink"), "RW-PY-CMDI", False, True),
    "now: asyncio.create_subprocess_exec('sh', '-c', cmd)": (
        _flask("await asyncio.create_subprocess_exec('sh', '-c', cmd)  # sink"), "RW-PY-CMDI", False, True),
    "now: asyncio.create_subprocess_exec(*['bash', '-c', cmd])": (
        _flask("argv = ['bash', '-c', cmd]\nawait asyncio.create_subprocess_exec(*argv)  # sink"),
        "RW-PY-CMDI", False, True),
    "now: asyncio.create_subprocess_exec(cmd) runs the program the user picked": (
        _flask("await asyncio.create_subprocess_exec(cmd, '--version')  # sink"), "RW-PY-CMDI", False, True),
    "never: (self, request, context) in a class that is not a servicer": (
        {"rpc/__init__.py": "", "rpc/server.py": "class Files:\n    def Read(self, request, context):\n"
                                                 "        return open(request.path).read()  # sink\n"},
        "RW-PY-PATH", False, False),
    "never: a helper method of a servicer with another signature": (
        _servicer("def _read(self, path):\n    return open(path).read()  # sink"), "RW-PY-PATH", False, False),
    "never: asyncio.create_subprocess_exec with a fixed program and no shell": (
        _flask("await asyncio.create_subprocess_exec('convert', '--', cmd)  # sink"), "RW-PY-CMDI", False, False),
}


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_grpc_and_asyncio(tmp_path, name):
    files, rule, before, after = SCENARIOS[name]
    marked = _marked(files)
    assert marked
    expected = marked if after else []
    got = _traced(tmp_path, files, rule)
    assert got == expected, f"{name}: expected {expected} (PR-3: {marked if before else []}), got {got}"


def test_grpc_source_is_remote_exposure(tmp_path):
    """The trace names the gRPC request, and triage counts it as data from the network."""
    from redwall.triage import prioritize
    _write(tmp_path, _servicer("def Read(self, request, context):\n    return open(request.path).read()  # sink"))
    result = prioritize(scan(tmp_path, options=ScanOptions(engines=["python-ast"])))
    (f,) = [f for f in result.findings if f.rule_id == "RW-PY-PATH"]
    assert f.trace[0].note == "user input enters via the gRPC request `request`"
    assert any(x.key == "exposure" and x.points == 15 for x in f.triage.factors)
    assert f.triage.tier == "P1"


def test_asyncio_process_is_not_text(tmp_path):
    """The Process object returned by create_subprocess_* does not carry the command's taint."""
    _write(tmp_path, _flask("proc = await asyncio.create_subprocess_exec('ls', cmd)\nopen(proc.pid)"))
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not [f for f in result.findings if f.rule_id == "RW-PY-PATH"]
