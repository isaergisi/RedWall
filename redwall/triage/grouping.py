"""Phase 3 D6 PR-2: group the findings that are one flow reaching several sinks.

Two open findings go into the same group only when every one of these holds:

* the same rule, the same impact class (``scoring.Score.impact_class``) and the same confidence;
* the same file and the same enclosing function at the sink;
* identical traces up to the sink: the same source, the same steps and the same calls.

That is one value taking one path to several sinks of the same kind in one function, for example
``open(path, "wb")``, ``open(path, "rb")`` and ``os.remove(path)`` on the same request parameter. Findings
from different rules, impact classes, confidence levels, functions, sources or paths are never grouped, and
neither are findings without a trace. A trace at the engine's length limit may have been shortened in the
middle, so it is not grouped either.

Grouping changes no finding's score, priority, rank or status and removes nothing: every finding is still
listed with its own priority. The group only records which findings belong together (``Triage.group``,
``Triage.related``), so a reader can review them at once and does not take the fix of one sink for the fix
of the others.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Dict, List, Optional, Tuple

from ..engines.python_ast import _MAX_TRACE
from ..models import Finding
from . import scoring


def group_key(f: Finding) -> Optional[Tuple]:
    """What a finding must share with another to be grouped with it, or None when it is never grouped."""
    trace = f.trace
    if len(trace) < 2 or len(trace) >= _MAX_TRACE:
        return None
    if trace[0].kind != "source" or trace[-1].kind != "sink":
        return None
    path = tuple((s.path or f.path, s.line, s.kind, s.note) for s in trace[:-1])
    return (f.rule_id, scoring.score(f).impact_class, f.confidence.value, f.path, f.function or "", path)


def ref(f: Finding) -> str:
    """How a group refers to a finding: its fingerprint (stable across runs)."""
    return f.fingerprint or f"{f.rule_id}:{f.path}:{f.line}:{f.column}"


def assign_groups(findings: List[Finding]) -> List[List[Finding]]:
    """Fill ``Triage.group`` and ``Triage.related`` on triaged, ranked findings. Returns the groups of two or
    more, each ordered by rank (the first is the head: the finding the others refer to)."""
    by_key: Dict[Tuple, List[Finding]] = defaultdict(list)
    for f in findings:
        if f.triage is None:
            continue
        key = group_key(f)
        if key is not None:
            by_key[key].append(f)
    groups = []
    for members in by_key.values():
        if len(members) < 2:
            continue
        members.sort(key=lambda f: f.triage.rank)  # type: ignore[union-attr]
        head = ref(members[0])
        for f in members:
            f.triage.group = head  # type: ignore[union-attr]
            f.triage.related = [ref(g) for g in members if g is not f]  # type: ignore[union-attr]
        groups.append(members)
    groups.sort(key=lambda g: g[0].triage.rank)  # type: ignore[union-attr]
    return groups
