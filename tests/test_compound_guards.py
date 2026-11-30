"""Phase 3 D8, PR-31: a check inside an ``and``/``or`` with a part RedWall does not know still counts.

``if is_http_url(url) and is_safe_url(url):`` used to be "not a check" because ``is_http_url`` is not one. When an
``and`` is true every part is true, so the recognised part clears the value in the body. Its false side (the
``else``) only says that some part failed: nothing is cleared there. ``or`` is the mirror image:
``if not a(x) or not is_safe_url(x): return`` clears ``x`` after the ``if``. Project validators count inside a
compound test too.

Run against PR-30 the "no longer" cases fail and the "still" cases pass.
"""

import textwrap
from pathlib import Path

from redwall.scanner import ScanOptions, scan


def _ssrf(tmp_path: Path, body: str, extra: str = ""):
    code = textwrap.dedent("""
    import requests
    from flask import Flask, request

    app = Flask(__name__)

    def is_http_url(u):
        return u.startswith(("http://", "https://"))
    """) + textwrap.dedent(extra) + textwrap.dedent("""
    @app.route("/x")
    def view():
        url = request.args["url"]
    """) + textwrap.indent(textwrap.dedent(body), "    ")
    (tmp_path / "app.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    return [f.snippet.strip() for f in result.findings if f.rule_id == "RW-PY-SSRF"]


def test_no_longer_and_with_unknown_part(tmp_path):
    assert _ssrf(tmp_path, """
        if is_http_url(url) and is_safe_url(url):
            return requests.get(url).text
        return ""
    """) == []


def test_no_longer_or_reject_with_unknown_part(tmp_path):
    assert _ssrf(tmp_path, """
        if not is_http_url(url) or not is_safe_url(url):
            return ""
        return requests.get(url).text
    """) == []


def test_no_longer_project_validator_inside_and(tmp_path):
    extra = """
    ALLOWED = {"api.example.com"}

    def host_ok(u):
        if u not in ALLOWED:
            return False
        return True
    """
    assert _ssrf(tmp_path, """
        if url and host_ok(url):
            return requests.get(url).text
        return ""
    """, extra) == []


def test_still_else_side_of_and(tmp_path):
    assert _ssrf(tmp_path, """
        if is_http_url(url) and is_safe_url(url):
            return ""
        return requests.get(url).text
    """) == ["return requests.get(url).text"]


def test_still_or_true_side(tmp_path):
    assert _ssrf(tmp_path, """
        if is_http_url(url) or is_safe_url(url):
            return requests.get(url).text
        return ""
    """) == ["return requests.get(url).text"]


def test_still_and_without_any_check(tmp_path):
    assert _ssrf(tmp_path, """
        if url and is_http_url(url):
            return requests.get(url).text
        return ""
    """) == ["return requests.get(url).text"]


def test_still_check_on_one_value_of_a_request_parameter(tmp_path):
    """Django's ``request`` is a parameter: a check on ``kind`` must not clear ``name``, which was read from the
    same object. PR-29 already lost the plain ``if kind == "x":`` case; PR-31 would have lost the compound one."""
    (tmp_path / "views.py").write_text(textwrap.dedent("""
    import os
    from django.http import HttpResponse

    def plain(request):
        kind = request.GET.get("kind")
        name = request.GET.get("name")
        if kind == "x":
            os.system("ls " + name)
        return HttpResponse("")

    def compound(request):
        kind = request.GET.get("kind")
        name = request.GET.get("name")
        if kind == "x" and name:
            os.system("ls " + name)
        return HttpResponse("")
    """))
    (tmp_path / "urls.py").write_text(textwrap.dedent("""
    from django.urls import path
    from views import compound, plain
    urlpatterns = [path("a", plain), path("b", compound)]
    """))
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    assert sorted(f.line for f in result.findings if f.rule_id == "RW-PY-CMDI") == [9, 16]
