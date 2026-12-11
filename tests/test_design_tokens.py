"""Guard for the design-token layer of styles.css (ROADMAP UX-07).

All design values live in the first ``:root`` rule. Outside it, the covered
properties must reference tokens: colours (hex, rgb/rgba/hsl/hsla), shadows,
animation durations, font sizes, radii, spacing (padding, margin, gap) and
z-index. Layout geometry (width, height, offsets, grid tracks, line height,
letter spacing) is deliberately not tokenised.
"""

from __future__ import annotations

import re
from pathlib import Path

CSS = Path(__file__).resolve().parents[1] / "src/aegis_nexus/static/styles.css"
REQUIRED = {
    "--bg", "--panel", "--line", "--text", "--muted", "--focus",
    "--surface-input", "--surface-raised", "--text-subtle", "--text-strong",
    "--line-control", "--radius", "--radius-pill", "--radius-round",
    "--fs-xs", "--fs-sm", "--fs-md", "--sp-4", "--sp-8", "--z-modal",
    "--kind-default", "--kind-mitre", "--kind-cve", "--kind-ioc", "--kind-credential",
    "--kind-command", "--kind-intel", "--line-card", "--ok-text", "--ok-border", "--bad-text",
    "--warn-text", "--warn-border", "--peak",
}
COLOUR = re.compile(r"#[0-9a-fA-F]{3,8}(?![0-9a-fA-F])|\b(?:rgba?|hsla?)\([^)]*\)")


def _split() -> tuple[str, str]:
    css = CSS.read_text(encoding="utf-8")
    end = css.index("}")
    return css[:end], css[end:]


def _declarations(body: str):
    for rule in re.finditer(r"([^{}]+)\{([^{}]*)\}", body):
        if rule.group(1).strip().startswith("@"):
            continue
        for decl in re.finditer(r"(?:^|;)\s*([a-z-]+)\s*:([^;]*)", rule.group(2)):
            yield rule.group(1).strip(), decl.group(1), decl.group(2).strip()


def test_required_tokens_defined() -> None:
    root, _ = _split()
    assert REQUIRED <= set(re.findall(r"(--[\w-]+)\s*:", root))


def test_no_colour_literal_outside_root() -> None:
    _, body = _split()
    found = [(sel[:40], prop, v) for sel, prop, v in _declarations(body) if COLOUR.search(v)]
    assert not found, f"use a colour token instead of a literal: {found[:5]}"


def test_no_px_literal_in_tokenised_properties() -> None:
    _, body = _split()
    px = re.compile(r"(?<![\w.-])\d+(?:\.\d+)?px")
    scoped = re.compile(r"font-size|border-radius|padding[\w-]*|margin[\w-]*|gap|row-gap|column-gap")
    bad = []
    for sel, prop, v in _declarations(body):
        if scoped.fullmatch(prop) and px.search(v) and "calc(" not in v and not v.lstrip().startswith("-"):
            bad.append((sel[:40], prop, v))
        if prop == "font" and re.match(r"\s*(?:\w+\s+)?\d+(?:\.\d+)?px", v):
            bad.append((sel[:40], prop, v))
    # negative margins (e.g. the visually-hidden idiom) are intentionally literal
    bad = [b for b in bad if not re.search(r"(?<![\w.-])-\d+px", b[2])]
    assert not bad, f"use a scale token instead of px literals: {bad[:5]}"


def test_no_literal_shadow_zindex_or_duration() -> None:
    _, body = _split()
    bad = []
    for sel, prop, v in _declarations(body):
        if prop == "box-shadow" and v != "none" and not re.fullmatch(r"var\(--[\w-]+\)", v):
            bad.append((sel[:40], prop, v))
        if prop == "z-index" and not v.startswith("var("):
            bad.append((sel[:40], prop, v))
        if prop in ("animation", "transition") and re.search(r"(?<![\w.-])\d+(?:\.\d+)?m?s(?![\w-])", v):
            bad.append((sel[:40], prop, v))
    assert not bad, f"use shadow/z-index/motion tokens: {bad[:5]}"


def test_every_referenced_token_is_defined() -> None:
    """An undefined var(--x) silently falls back in the browser; catch it here."""
    css = CSS.read_text(encoding="utf-8")
    defined = set(re.findall(r"(--[\w-]+)\s*:", css))
    used = set(re.findall(r"var\((--[\w-]+)", css))
    assert not (used - defined), f"undefined tokens: {sorted(used - defined)}"


def test_no_unused_token() -> None:
    """Every token is referenced at least once (no dead design values)."""
    css = CSS.read_text(encoding="utf-8")
    root, _ = _split()
    defined = set(re.findall(r"(--[\w-]+)\s*:", root))
    used = set(re.findall(r"var\((--[\w-]+)", css))
    assert not (defined - used), f"unused tokens: {sorted(defined - used)}"
