"""Phase 3 D8, PR-33: a check on the class of the address a host resolves to is an SSRF guard.

``if ipaddress.ip_address(a).is_private: raise`` (also ``is_loopback``, ``is_link_local``, ``is_reserved``...,
``or``-ed together) rejects a request to an internal address; ``is_global`` is the accepting form. The check is
on a value derived from the URL's host (``urlparse(url).hostname`` -> ``socket.getaddrinfo`` -> ``ip_address``),
so it clears the URL for SSRF only, like a host allow-list. ``getaddrinfo()`` returns at least one address or
raises, so a check on every address in a loop over its result holds after the loop. A predicate that returns True
for a rejected value (``if _is_private_ip(host): abort()``) is a validator with the inverted sense.

Run against PR-32 the "no longer" cases fail and the "still" cases pass.
"""

import textwrap
from pathlib import Path

from redwall.scanner import ScanOptions, scan

_HEAD = """
import ipaddress
import os
import socket
from urllib.parse import urlparse

import requests
from flask import Flask, abort, request

app = Flask(__name__)

def is_private_host(host):
    try:
        for info in socket.getaddrinfo(host, None):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                return True
    except socket.gaierror:
        return True
    return False

def validate_url(url):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("scheme")
    addrs = socket.getaddrinfo(parsed.hostname, None)
    for info in addrs:
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise ValueError("internal address")

def first_address_only(url):
    for info in os.listdir(url):
        if ipaddress.ip_address(info).is_private:
            raise ValueError("internal address")
"""


def _ssrf(tmp_path: Path, body: str):
    code = textwrap.dedent(_HEAD) + textwrap.dedent("""
    @app.route("/x")
    def view():
        url = request.args["url"]
    """) + textwrap.indent(textwrap.dedent(body), "    ")
    (tmp_path / "app.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    return [f.snippet.strip() for f in result.findings if f.rule_id == "RW-PY-SSRF"]


def test_no_longer_inverted_predicate(tmp_path):
    assert _ssrf(tmp_path, """
        if is_private_host(urlparse(url).hostname):
            abort(400)
        return requests.get(url).text
    """) == []


def test_no_longer_raising_validator_with_is_global(tmp_path):
    assert _ssrf(tmp_path, """
        validate_url(url)
        return requests.get(url).text
    """) == []


def test_no_longer_inline_check(tmp_path):
    assert _ssrf(tmp_path, """
        ip = ipaddress.ip_address(socket.gethostbyname(urlparse(url).hostname))
        if ip.is_private or ip.is_loopback:
            abort(400)
        return requests.get(url).text
    """) == []


def test_still_true_side_of_inverted_predicate(tmp_path):
    assert _ssrf(tmp_path, """
        if not is_private_host(urlparse(url).hostname):
            abort(400)
        return requests.get(url).text
    """) == ["return requests.get(url).text"]


def test_still_loop_that_may_not_run(tmp_path):
    assert _ssrf(tmp_path, """
        first_address_only(url)
        return requests.get(url).text
    """) == ["return requests.get(url).text"]


def test_still_not_a_guard_for_other_kinds(tmp_path):
    code = """
        ip = ipaddress.ip_address(socket.gethostbyname(url))
        if ip.is_private:
            abort(400)
        return open(url).read()
    """
    body = textwrap.dedent(_HEAD) + textwrap.dedent("""
    @app.route("/x")
    def view():
        url = request.args["url"]
    """) + textwrap.indent(textwrap.dedent(code), "    ")
    (tmp_path / "app.py").write_text(body)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert [f.rule_id for f in result.findings if f.rule_id == "RW-PY-PATH"] == ["RW-PY-PATH"]
