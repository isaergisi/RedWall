"""Phase 3 D8, PR-32: a project function that raises unless its argument passed a check is a validator.

``_validate_url(url)`` is called for its effect: it raises on a bad URL and returns normally otherwise. What the
function established about a parameter at every normal exit (falling off the end, any ``return``) holds for the
argument after the call, also as ``x = check(x)`` and inside ``try: check(x) except E: return``. A ``return False``
path counts as a normal exit: a caller that ignores the result goes on with an unchecked value. A function that
cannot raise is not such a validator, and a check that establishes nothing (a scheme check) clears nothing.

Run against PR-31 the "no longer" cases fail and the "still" cases pass.
"""

import textwrap
from pathlib import Path

from redwall.scanner import ScanOptions, scan

_HELPERS = """
from urllib.parse import urlparse

ALLOWED_HOSTS = {"api.example.com"}

class BadURL(Exception):
    pass

def check_host(u):
    if urlparse(u).hostname not in ALLOWED_HOSTS:
        raise BadURL(u)

def check_host_returning(u):
    host = urlparse(u).hostname
    if host not in ALLOWED_HOSTS:
        raise BadURL(u)
    return u

def check_scheme(u):
    if urlparse(u).scheme not in ("http", "https"):
        raise BadURL(u)

def check_soft(u):
    if urlparse(u).hostname not in ALLOWED_HOSTS:
        return False
    if not u:
        raise BadURL(u)
    return True

def log_only(u):
    if urlparse(u).hostname not in ALLOWED_HOSTS:
        print("unexpected host", u)
"""


def _ssrf(tmp_path: Path, body: str):
    (tmp_path / "checks.py").write_text(textwrap.dedent(_HELPERS))
    code = textwrap.dedent("""
    import requests
    from flask import Flask, abort, request
    from checks import BadURL, check_host, check_host_returning, check_scheme, check_soft, log_only

    app = Flask(__name__)

    @app.route("/x")
    def view():
        url = request.args["url"]
    """) + textwrap.indent(textwrap.dedent(body), "    ")
    (tmp_path / "app.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    return [f.snippet.strip() for f in result.findings if f.rule_id == "RW-PY-SSRF" and f.path == "app.py"]


def test_no_longer_statement_call(tmp_path):
    assert _ssrf(tmp_path, """
        check_host(url)
        return requests.get(url).text
    """) == []


def test_no_longer_assigned_result(tmp_path):
    assert _ssrf(tmp_path, """
        url = check_host_returning(url)
        return requests.get(url).text
    """) == []


def test_no_longer_inside_try(tmp_path):
    assert _ssrf(tmp_path, """
        try:
            check_host(url)
        except BadURL:
            abort(400)
        return requests.get(url).text
    """) == []


def test_still_scheme_only_check(tmp_path):
    assert _ssrf(tmp_path, """
        check_scheme(url)
        return requests.get(url).text
    """) == ["return requests.get(url).text"]


def test_still_return_false_path(tmp_path):
    assert _ssrf(tmp_path, """
        check_soft(url)
        return requests.get(url).text
    """) == ["return requests.get(url).text"]


def test_still_function_that_does_not_raise(tmp_path):
    assert _ssrf(tmp_path, """
        log_only(url)
        return requests.get(url).text
    """) == ["return requests.get(url).text"]


def test_still_exception_swallowed(tmp_path):
    assert _ssrf(tmp_path, """
        try:
            check_host(url)
        except BadURL:
            pass
        return requests.get(url).text
    """) == ["return requests.get(url).text"]


def test_still_used_before_the_check(tmp_path):
    assert _ssrf(tmp_path, """
        text = requests.get(url).text
        check_host(url)
        return text
    """) == ["text = requests.get(url).text"]
