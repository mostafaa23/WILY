"""Self-contained HTML report for human review (Jinja2 template in
report/templates/base.html.j2).

A single static .html file (no external CSS/JS, no network) that a tester
can open in any browser. Findings are shown highest-risk first (the order
the pipeline already produced - accepted verbatim, like
``json_report``'s ``preserve_order``) and the table is sortable/filterable
by severity, category and asset client-side.

Evidence is redacted by default (the same ``sanitize_evidence_dict``
policy the JSON writer uses); pass ``redact=False`` (wired to the CLI's
``--show-leak``) only for a controlled demo.
"""

from __future__ import annotations

import datetime as _dt
import math as _math
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from wily.evidence.sanitize import sanitize_evidence_dict
from wily.risk.scoring import compute_risk_score

_TEMPLATE_DIR = Path(__file__).parent / "templates"
_TEMPLATE_NAME = "base.html.j2"

# Highest first - mirrors the console summary ordering.
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_RANK_TO_SEV = {v: k for k, v in _SEVERITY_ORDER.items()}

# Severity palette (kept in sync with the colours used in base.html.j2).
_SEV_COLORS = {
    "critical": "#ff5d63",
    "high": "#ff9f45",
    "medium": "#ffcf4d",
    "low": "#43d6a0",
    "info": "#5aa8ff",
}

# Donut / chart geometry (matches the SVG viewBoxes in the template).
_DONUT_R = 58
_CHART_W, _CHART_H, _CHART_PAD, _CHART_MAX = 600, 188, 6, 10.0


def _environment() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(_TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "htm", "xml", "j2"]),
    )


def _evidence_lines(evidence: dict) -> list[tuple[str, str]]:
    """Flatten an evidence dict into (key, value) string pairs for display.

    Autoescaping in the template handles HTML-safety; here we only turn
    non-string values into a readable string.
    """
    lines: list[tuple[str, str]] = []
    for key, value in (evidence or {}).items():
        if isinstance(value, (dict, list)):
            import json as _json

            text = _json.dumps(value, ensure_ascii=False, sort_keys=True)
        else:
            text = str(value)
        lines.append((str(key), text))
    return lines


def _rows(findings: list, redact: bool) -> list[dict]:
    rows: list[dict] = []
    for f in findings:
        risk = getattr(f, "risk_score", None)
        if risk is None:
            risk = compute_risk_score(f.severity, f.confidence)
        evidence = dict(f.evidence or {})
        if redact:
            evidence = sanitize_evidence_dict(evidence)
        rows.append(
            {
                "asset": str(f.asset),
                "category": f.category,
                "severity": f.severity,
                "severity_rank": _SEVERITY_ORDER.get(f.severity, 99),
                "confidence": f.confidence,
                "risk_score": round(float(risk), 2),
                "discovery_source": f.discovery_source,
                "remediation": f.remediation,
                "scanned_at": getattr(f, "scanned_at", None),
                "evidence": _evidence_lines(evidence),
            }
        )
    return rows


def _build_summary(rows: list[dict]) -> dict:
    """Pre-compute every dashboard aggregate in Python so the report renders
    its stats, donut and risk chart as static HTML/SVG - no client-side
    JavaScript required (works in PDF export, email and sandboxed viewers).
    """
    total = len(rows)
    counts: dict[str, int] = {}
    cats: dict[str, int] = {}
    assets: dict[str, dict] = {}
    risks: list[float] = []
    for r in rows:
        counts[r["severity"]] = counts.get(r["severity"], 0) + 1
        cats[r["category"]] = cats.get(r["category"], 0) + 1
        risks.append(float(r["risk_score"]))
        a = r["asset"]
        slot = assets.setdefault(a, {"n": 0, "rank": 99})
        slot["n"] += 1
        slot["rank"] = min(slot["rank"], r["severity_rank"])

    # Donut segments (stroke-dasharray / offset pre-computed on the circle).
    circ = 2 * _math.pi * _DONUT_R
    donut: list[dict] = []
    legend: list[dict] = []
    offset = 0.0
    for sev in sorted(counts, key=lambda s: _SEVERITY_ORDER.get(s, 99)):
        n = counts[sev]
        frac = n / total if total else 0
        length = frac * circ
        donut.append(
            {
                "color": _SEV_COLORS.get(sev, "#8793a6"),
                "dash": f"{length:.2f} {circ - length:.2f}",
                "offset": f"{-offset:.2f}",
            }
        )
        legend.append(
            {
                "sev": sev,
                "color": _SEV_COLORS.get(sev, "#8793a6"),
                "count": n,
                "pct": round(frac * 100),
            }
        )
        offset += length

    # Risk area chart (findings ranked high -> low).
    series = sorted(risks, reverse=True)
    n = len(series)
    span = _CHART_W - 2 * _CHART_PAD
    step = span / (n - 1) if n > 1 else 0
    pts = [
        (
            _CHART_PAD + i * step,
            _CHART_H - _CHART_PAD - (min(v, _CHART_MAX) / _CHART_MAX) * (_CHART_H - 2 * _CHART_PAD),
        )
        for i, v in enumerate(series)
    ]
    chart_points = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
    if pts:
        last_x = _CHART_PAD + (n - 1) * step
        chart_area = (
            f"M{_CHART_PAD:.1f},{_CHART_H - _CHART_PAD:.1f} "
            + " ".join(f"L{x:.1f},{y:.1f}" for x, y in pts)
            + f" L{last_x:.1f},{_CHART_H - _CHART_PAD:.1f} Z"
        )
    else:
        chart_area = ""
    chart_grid = [
        {
            "y": round(_CHART_H - _CHART_PAD - (g / _CHART_MAX) * (_CHART_H - 2 * _CHART_PAD), 1),
            "label": ("%g" % g),
        }
        for g in (0, 2.5, 5, 7.5, 10)
    ]

    # Top lists.
    top_categories = sorted(cats.items(), key=lambda kv: kv[1], reverse=True)[:6]
    cat_max = top_categories[0][1] if top_categories else 1
    top_categories = [
        {"name": k, "count": v, "pct": round(v / cat_max * 100)} for k, v in top_categories
    ]
    top_assets_raw = sorted(assets.items(), key=lambda kv: kv[1]["n"], reverse=True)[:5]
    top_assets = [
        {
            "asset": a,
            "count": d["n"],
            "sev": _RANK_TO_SEV.get(d["rank"], "info"),
        }
        for a, d in top_assets_raw
    ]

    return {
        "total": total,
        "critical": counts.get("critical", 0),
        "top_risk": max(risks) if risks else 0.0,
        "asset_count": len(assets),
        "category_count": len(cats),
        "donut": donut,
        "legend": legend,
        "chart_points": chart_points,
        "chart_area": chart_area,
        "chart_grid": chart_grid,
        "top_categories": top_categories,
        "top_assets": top_assets,
    }


def export_html(
    findings: list,
    output_path: Path,
    redact: bool = True,
    preserve_order: bool = False,
) -> Path:
    """Render ``findings`` to a self-contained HTML report at ``output_path``.

    Findings are accepted in the given order (the ranked order from the
    pipeline) when ``preserve_order`` is True; otherwise they are sorted by
    severity then risk_score, highest first. Evidence is redacted by default.
    """
    output_path = Path(output_path)
    rows = _rows(findings, redact)

    if not preserve_order:
        rows.sort(key=lambda r: (r["severity_rank"], -r["risk_score"]))

    severity_counts: dict[str, int] = {}
    for r in rows:
        severity_counts[r["severity"]] = severity_counts.get(r["severity"], 0) + 1
    # Ordered highest-severity first for a stable summary display.
    ordered_counts = [
        (sev, severity_counts[sev])
        for sev in sorted(severity_counts, key=lambda s: _SEVERITY_ORDER.get(s, 99))
    ]

    env = _environment()
    template = env.get_template(_TEMPLATE_NAME)
    html = template.render(
        findings=rows,
        count=len(rows),
        severity_counts=ordered_counts,
        summary=_build_summary(rows),
        redacted=redact,
        generated_at=_dt.datetime.now(_dt.UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
    )
    output_path.write_text(html, encoding="utf-8")
    return output_path
