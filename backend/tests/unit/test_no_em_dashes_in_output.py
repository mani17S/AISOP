"""The owner's rule: no em or en dashes in text people read. Guards the files that write reports and API titles."""

import ast
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[2] / "app"


@pytest.mark.parametrize("relative", [
    "main.py",
    "services/case_service.py",
    "modules/ai/reporting/synthesizer.py",
    "modules/correlation/report.py",
])
def test_output_strings_have_no_em_or_en_dashes(relative):
    tree = ast.parse((APP / relative).read_text(encoding="utf-8"))
    docstrings = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
    found = [
        (n.lineno, n.value[:60]) for n in ast.walk(tree)
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docstrings
        and ("—" in n.value or "–" in n.value)
    ]
    assert found == []
