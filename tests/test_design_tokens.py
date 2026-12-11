"""Guard for the design-token layer of styles.css (ROADMAP UX-07).

Tokens live in the first ``:root`` rule. A literal that equals a token value
must use ``var(--token)`` instead; the number of remaining hex literals may
only decrease (ratchet), never grow.
"""

from __future__ import annotations

import re
from pathlib import Path

CSS = Path(__file__).resolve().parents[1] / "src/aegis_nexus/static/styles.css"
REQUIRED = {
    "--bg", "--panel", "--line", "--text", "--muted", "--focus",
    "--surface-input", "--surface-raised", "--text-subtle", "--text-strong",
    "--line-control", "--radius", "--radius-pill",
    "--fs-xs", "--fs-sm", "--fs-md", "--space-3",
    "--kind-default", "--kind-mitre", "--kind-cve", "--kind-ioc", "--kind-credential",
    "--kind-command", "--kind-intel", "--line-card", "--ok-text", "--ok-border", "--bad-text",
    "--warn-text", "--warn-border", "--peak",
}
# Ratchet: lower these when residual literals are tokenised, never raise them.
MAX_HEX_LITERALS = 91
MAX_UNIQUE_HEX = 91


def _split() -> tuple[str, str]:
    css = CSS.read_text(encoding="utf-8")
    end = css.index("}")
    return css[:end], css[end:]


def _tokens(root: str) -> dict[str, str]:
    return {m.group(1): m.group(2) for m in re.finditer(r"(--[\w-]+):\s*([^;}]+)", root)}


def test_required_tokens_defined() -> None:
    root, _ = _split()
    assert REQUIRED <= set(_tokens(root))


def test_no_literal_duplicates_a_colour_token() -> None:
    root, body = _split()
    colours = {
        v.strip().lower(): k
        for k, v in _tokens(root).items()
        if re.fullmatch(r"#[0-9a-fA-F]{3,8}", v.strip())
    }
    found = {
        m.group(0).lower()
        for m in re.finditer(r"#[0-9a-fA-F]{3,8}(?![0-9a-fA-F])", body)
    }
    dup = {lit: colours[lit] for lit in found if lit in colours}
    assert not dup, f"use var(--token) instead of literals: {dup}"


def test_no_literal_duplicates_scale_tokens() -> None:
    root, body = _split()
    toks = _tokens(root)
    checks = {"border-radius": "--radius", "font-size": "--fs", "gap": "--space"}
    for prop, prefix in checks.items():
        values = {v.strip() for k, v in toks.items() if k.startswith(prefix)}
        for m in re.finditer(rf"(?<![\w-]){prop}:\s*([\d.]+px)(?=[;}}\s])", body):
            assert m.group(1) not in values, f"{prop}:{m.group(1)} should use a token"


def test_hex_literal_ratchet() -> None:
    _, body = _split()
    lits = [m.group(0).lower() for m in re.finditer(r"#[0-9a-fA-F]{3,8}(?![0-9a-fA-F])", body)]
    assert len(lits) <= MAX_HEX_LITERALS
    assert len(set(lits)) <= MAX_UNIQUE_HEX


def test_no_hex_literal_is_repeated() -> None:
    """A colour used twice must be a token; only one-off component values may stay literal."""
    _, body = _split()
    counts: dict[str, int] = {}
    for m in re.finditer(r"#[0-9a-fA-F]{3,8}(?![0-9a-fA-F])", body):
        counts[m.group(0).lower()] = counts.get(m.group(0).lower(), 0) + 1
    repeated = {lit: n for lit, n in counts.items() if n > 1}
    assert not repeated, f"repeated literals must become tokens: {repeated}"


def test_every_referenced_token_is_defined() -> None:
    """An undefined var(--x) silently falls back in the browser; catch it here."""
    css = CSS.read_text(encoding="utf-8")
    defined = set(re.findall(r"(--[\w-]+)\s*:", css))
    used = set(re.findall(r"var\((--[\w-]+)", css))
    assert not (used - defined), f"undefined tokens: {sorted(used - defined)}"
