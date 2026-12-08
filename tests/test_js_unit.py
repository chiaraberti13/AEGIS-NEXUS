"""Runs the pure-JS unit tests (node --test) so geometry/clustering regressions fail the Python suite."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

TESTS = sorted((Path(__file__).resolve().parent / "js").glob("*.test.mjs"))


@pytest.mark.skipif(shutil.which("node") is None, reason="node not available")
@pytest.mark.parametrize("path", TESTS, ids=lambda p: p.name)
def test_node_unit(path):
    result = subprocess.run(["node", "--test", str(path)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
