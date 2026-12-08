#!/usr/bin/env python3
"""Build the offline base map used by the Attack Map from Natural Earth data.

Input : ``countries-110m.json`` from the ``world-atlas`` npm package (a TopoJSON
        redistribution of Natural Earth 1:110m admin-0, public domain).
Output: ``src/aegis_nexus/static/worldmap.js`` - an ES module exporting
        equirectangular SVG path data (land fill, country borders, graticule)
        in the shared 1000 x 395 map coordinate system, so the console draws a
        real world map with no tile server, no external request and no library.

Usage:
    npm pack world-atlas@2.0.2 && tar xzf world-atlas-2.0.2.tgz
    python scripts/build_world_map.py package/countries-110m.json

The projection constants below MUST match ``static/mapgeo.js``.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

WIDTH = 1000.0
LON_SPAN = 360.0
LAT_MAX = 84.0
LAT_MIN = -58.0  # Antarctica omitted: no honeypot origin is expected there
SCALE = WIDTH / LON_SPAN
HEIGHT = round((LAT_MAX - LAT_MIN) * SCALE, 1)
ANTARCTICA_ID = "010"
OUT = Path(__file__).resolve().parent.parent / "src" / "aegis_nexus" / "static" / "worldmap.js"


def project(lon: float, lat: float) -> tuple[float, float]:
    return (lon + 180.0) * SCALE, (LAT_MAX - max(LAT_MIN, min(LAT_MAX, lat))) * SCALE


def decode_arcs(topo: dict) -> list[list[tuple[float, float]]]:
    sx, sy = topo["transform"]["scale"]
    tx, ty = topo["transform"]["translate"]
    arcs = []
    for arc in topo["arcs"]:
        x = y = 0
        pts = []
        for dx, dy in arc:
            x += dx
            y += dy
            pts.append(project(x * sx + tx, y * sy + ty))
        arcs.append(pts)
    return arcs


def arc_points(arcs, index: int):
    return arcs[index] if index >= 0 else list(reversed(arcs[~index]))


def fmt(points, close: bool) -> str:
    out, last = [], None
    for i, (x, y) in enumerate(points):
        cur = (round(x, 1), round(y, 1))
        if cur == last:
            continue
        out.append(("M" if i == 0 else "L") + f"{cur[0]:g} {cur[1]:g}")
        last = cur
    return "".join(out) + ("Z" if close else "")


def fmt_open(points) -> str:
    """Open polyline; a jump across the antimeridian starts a new sub-path (no streak)."""
    out, last, prev = [], None, None
    for x, y in points:
        cur = (round(x, 1), round(y, 1))
        if cur == last:
            continue
        jump = prev is not None and abs(cur[0] - prev[0]) > WIDTH / 2
        out.append(("M" if prev is None or jump else "L") + f"{cur[0]:g} {cur[1]:g}")
        last = prev = cur
    return "".join(out)


def clip_x(points, bound: float, keep_below: bool):
    """Sutherland-Hodgman clip of a closed ring against the vertical line x = bound."""
    def inside(p):
        return p[0] <= bound if keep_below else p[0] >= bound

    result = []
    for i, cur in enumerate(points):
        prev = points[i - 1]
        if inside(cur):
            if not inside(prev):
                result.append(cross(prev, cur, bound))
            result.append(cur)
        elif inside(prev):
            result.append(cross(prev, cur, bound))
    return result


def cross(a, b, bound):
    t = (bound - a[0]) / (b[0] - a[0])
    return (bound, a[1] + t * (b[1] - a[1]))


def ring_parts(points):
    """Split a ring crossing the antimeridian into rings inside [0, WIDTH]."""
    if not any(abs(points[i][0] - points[i - 1][0]) > WIDTH / 2 for i in range(len(points))):
        return [points]
    unwrapped = [points[0]]
    offset = 0.0
    for prev, cur in zip(points, points[1:], strict=False):
        dx = cur[0] - prev[0]
        if dx > WIDTH / 2:
            offset -= WIDTH
        elif dx < -WIDTH / 2:
            offset += WIDTH
        unwrapped.append((cur[0] + offset, cur[1]))
    # The ring is now continuous but may span beyond [0, WIDTH]: draw it and its wrapped copy.
    parts = []
    for shift in (0.0, WIDTH, -WIDTH):
        moved = [(x + shift, y) for x, y in unwrapped]
        part = clip_x(clip_x(moved, WIDTH, True), 0.0, False)
        if len(part) >= 3:
            parts.append(part)
    return parts


def main(src: str) -> None:
    topo = json.loads(Path(src).read_text(encoding="utf-8"))
    arcs = decode_arcs(topo)
    usage = [0] * len(arcs)
    land_parts: list[str] = []
    geoms = topo["objects"]["countries"]["geometries"]
    for geom in geoms:
        if str(geom.get("id")) == ANTARCTICA_ID:
            continue
        polys = geom["arcs"] if geom["type"] == "MultiPolygon" else [geom["arcs"]]
        for poly in polys:
            for ring in poly:
                for idx in ring:
                    usage[idx if idx >= 0 else ~idx] += 1
                pts: list[tuple[float, float]] = []
                for idx in ring:
                    seg = arc_points(arcs, idx)
                    pts.extend(seg if not pts else seg[1:])
                for part in ring_parts(pts):
                    land_parts.append(fmt(part, True))
    # Arcs shared by two country rings are land borders; single-use arcs are coast.
    border_parts = [fmt_open(arcs[i]) for i, n in enumerate(usage) if n >= 2]
    grat = []
    for lon in range(-150, 181, 30):
        x, _ = project(lon, 0)
        grat.append(f"M{x:g} 0V{HEIGHT:g}")
    for lat in range(-30, 90, 30):
        _, y = project(0, lat)
        grat.append(f"M0 {y:g}H{WIDTH:g}")
    js = (
        "// GENERATED by scripts/build_world_map.py - do not edit by hand.\n"
        "// Source: Natural Earth 1:110m admin-0 (public domain) via world-atlas 2.0.2 (ISC).\n"
        "// Equirectangular, lon -180..180, lat 84..-58, viewBox 0 0 %g %g.\n"
        "export const WORLD_WIDTH = %g;\nexport const WORLD_HEIGHT = %g;\n"
        "export const WORLD_LAND = %s;\nexport const WORLD_BORDERS = %s;\n"
        "export const WORLD_GRATICULE = %s;\n"
        % (WIDTH, HEIGHT, WIDTH, HEIGHT, json.dumps("".join(land_parts)),
           json.dumps("".join(border_parts)), json.dumps("".join(grat)))
    )
    OUT.write_text(js, encoding="utf-8")
    print(f"wrote {OUT} ({len(js)} bytes, {len(land_parts)} rings, {len(border_parts)} border arcs)")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
