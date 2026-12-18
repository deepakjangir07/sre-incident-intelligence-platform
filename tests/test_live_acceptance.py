"""Acceptance gate: the black-box QA harness against a real uvicorn process over HTTP (about 20 s).

Skip with:  python -m pytest -m "not live"
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.live
def test_black_box_acceptance_run(tmp_path):
    report = tmp_path / "qa.json"
    proc = subprocess.run([sys.executable, "scripts/qa_live.py", "--dashboard", "--report", str(report)], cwd=ROOT,
                          capture_output=True, text=True, timeout=600)
    results = json.loads(report.read_text()) if report.exists() else []
    failed = [f"[{r['group']}] {r['check']}: {r['detail']}" for r in results if not r["ok"]]
    assert proc.returncode == 0 and results and not failed, "\n".join(failed) or proc.stdout[-3000:] + proc.stderr[-3000:]
    assert any("OpenAPI operations exercised" in r["check"] and r["ok"] for r in results)
