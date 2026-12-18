"""Frontend ES-module boundary invariants (Cycle I, ADR 0003).

After the app.js -> ES-module split, the static frontend has a deliberate
star shape that keeps it cycle-free:

- `core.js` is a leaf: it imports no other local module.
- each self-contained view module (`map.js`, `health.js`, …) imports ONLY from
  `core.js` — never from `app.js` and never from another view module.
- `app.js` is the entry/orchestrator: it may import `core.js` and the view
  modules, and it is the only module allowed to.

These tests fail if a future change reintroduces a cross-module dependency that
would create an import cycle (e.g. a view importing app.js, or two views
importing each other), so the modular boundary cannot silently regress.
`i18n.js` is a classic `window.AEGIS_I18N` global, not an ES module, so it is
excluded from the ES-import graph.
"""

from __future__ import annotations

import re
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "src" / "aegis_nexus" / "static"
ENTRY = "app.js"
LEAF = "core.js"
NON_ESM = {"i18n.js"}  # window global, not an ES module

_LOCAL_IMPORT = re.compile(r'from\s+"\./([A-Za-z0-9_]+\.js)"')


def _local_imports(path: Path) -> set[str]:
    return set(_LOCAL_IMPORT.findall(path.read_text(encoding="utf-8")))


def _modules() -> dict[str, Path]:
    return {p.name: p for p in STATIC.glob("*.js") if p.name not in NON_ESM}


def test_core_is_a_leaf_module():
    core = STATIC / LEAF
    assert _local_imports(core) == set(), (
        f"{LEAF} must not import any local module (it is the shared leaf)"
    )


def _pure_leaf_libraries() -> set[str]:
    """Modules with no local imports other than core.js's own role: pure helpers/data
    (e.g. `mapgeo.js`, `worldmap.js`). Importing one cannot create a cycle."""
    return {
        name for name, p in _modules().items()
        if name not in {ENTRY, LEAF} and not _local_imports(p)
    }


def test_view_modules_import_only_core_or_pure_leaf_libraries():
    modules = _modules()
    leaves = _pure_leaf_libraries()
    views = {name: p for name, p in modules.items() if name not in {ENTRY, LEAF} | leaves}
    offenders = {
        name: sorted(imports - {LEAF} - leaves)
        for name, p in views.items()
        if (imports := _local_imports(p)) - {LEAF} - leaves
    }
    assert offenders == {}, (
        "view modules may import only core.js or pure leaf libraries that import nothing "
        f"local (anything else risks an import cycle): {offenders}"
    )


def test_entry_imports_resolve_to_existing_modules():
    modules = _modules()
    app_imports = _local_imports(STATIC / ENTRY)
    missing = sorted(name for name in app_imports if name not in modules)
    assert missing == [], f"{ENTRY} imports modules that do not exist: {missing}"
    # app.js is expected to compose core + the view modules.
    assert LEAF in app_imports, f"{ENTRY} should import the shared {LEAF}"


def test_live_ui_workflow_without_browser():
    """Exercise the production JS state transitions even without Chromium."""
    import shutil
    import subprocess

    import pytest

    if shutil.which("node") is None:
        pytest.skip("Node.js is not available")
    script = Path(__file__).parent / "browser" / "live_logic.cjs"
    result = subprocess.run(["node", str(script)], capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stdout + result.stderr
