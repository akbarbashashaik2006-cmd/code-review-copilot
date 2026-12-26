"""Tests for reading the LLM's answer. Offline: no Ollama call is made."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from models import Category, Severity
from review_agent import ReviewAgent


def _parse(raw: str):
    return ReviewAgent()._parse_findings(raw, "a.py", {1, 2, 3})


def test_uppercase_labels_are_kept():
    # llama3.2 often answers "CRITICAL" / "SECURITY"; those findings used to be dropped silently
    found = _parse('{"findings": [{"line": 2, "severity": "CRITICAL", "category": "SECURITY", "message": "SQL injection"}]}')
    assert [(f.line, f.severity, f.category) for f in found] == [(2, Severity.CRITICAL, Category.SECURITY)]


def test_json_inside_a_markdown_fence_is_read():
    found = _parse('```json\n{"findings": [{"line": 1, "severity": "minor", "category": "style", "message": "x"}]}\n```')
    assert len(found) == 1


def test_one_bad_finding_does_not_lose_the_others():
    found = _parse('{"findings": [{"line": "?"}, {"line": 3, "severity": "major", "category": "bug", "message": "y"}]}')
    assert [f.line for f in found] == [3]
