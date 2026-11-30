"""Phase 3 D7, PR-25: the data DRF passes to a serializer's hooks is the client's.

Django REST framework calls a serializer's ``create(validated_data)``, ``update(instance, validated_data)``,
``validate(attrs)``, ``validate_<field>(value)`` and ``to_internal_value(data)`` with the request's data. The fields
are checked for type, but a ``CharField`` or ``URLField`` is still text the client chose. No project code calls these
methods, so the engine saw ``validated_data`` as an unknown parameter: a serializer that downloads each URL in the
request had no finding. Now that parameter, and ``self.initial_data`` / ``self.validated_data``, are request data in
classes derived from a DRF serializer (also written with a type argument, ``ModelSerializer[Ticket]``).

``update``'s ``instance`` is the stored object and stays unknown; the same method names on another class are not
request data.

``before`` is what PR-24 reports, ``after`` the expected behaviour now. Run against PR-24 the "now" cases fail and
the others pass.
"""

import textwrap

import pytest

from redwall.scanner import ScanOptions, scan

HEAD = """import os
import httpx
from rest_framework import serializers

BASE = "/srv/files"


class Ticket:
    pass
"""

# id -> (rule, module code, flagged before, flagged after); a flagged scenario has a high-confidence finding of
# ``rule`` on each `# sink` line
SCENARIOS = {
    "now: create() downloads the URLs in the request": ("RW-PY-SSRF", HEAD + """

class TicketSerializer(serializers.ModelSerializer[Ticket]):
    def create(self, validated_data):
        for url in validated_data["attachments"].split(","):
            httpx.get(url)  # sink
        return Ticket()
""", False, True),
    "now: validate_<field>, validate and update": ("RW-PY-PATH", HEAD + """

class FileSerializer(serializers.Serializer):
    def validate_name(self, value):
        if not os.path.exists(os.path.join(BASE, value)):  # sink
            raise serializers.ValidationError("missing")
        return value

    def validate(self, attrs):
        open(os.path.join(BASE, attrs["other"]))  # sink
        return attrs

    def update(self, instance, validated_data):
        open(instance.path)
        os.remove(os.path.join(BASE, validated_data["old"]))  # sink
        return instance

    def save_raw(self):
        open(os.path.join(BASE, self.initial_data["raw"]))  # sink
""", False, True),
    "still clean: the same method names on another class": ("RW-PY-PATH", HEAD + """

class Store:
    def create(self, validated_data):
        open(os.path.join(BASE, validated_data["name"]))

    def validate(self, attrs):
        return attrs
""", False, False),
}


def _marked(code):
    return [i for i, line in enumerate(code.splitlines(), 1) if line.endswith("# sink")]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_drf_serializers(tmp_path, name):
    rule, code, before, after = SCENARIOS[name]
    (tmp_path / "serializers.py").write_text(code)
    result = scan(tmp_path, options=ScanOptions(engines=["python-ast"]))
    assert not result.errors, result.errors
    got = sorted(f.line for f in result.findings if f.rule_id == rule and f.confidence == "high")
    assert got == (_marked(code) if after else []), (name, got, _marked(code))
