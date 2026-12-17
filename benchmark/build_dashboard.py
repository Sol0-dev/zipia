#!/usr/bin/env python3
"""Build benchmark/dashboard.html and benchmark/MATRIX.md from benchmark/matrix.json."""
from __future__ import annotations

import html
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

BENCH = os.path.dirname(os.path.abspath(__file__))
MATRIX_PATH = os.path.join(BENCH, "matrix.json")
HTML_PATH = os.path.join(BENCH, "dashboard.html")
MD_PATH = os.path.join(BENCH, "MATRIX.md")
CONFIG_PATH = os.path.join(BENCH, "config.json")
DEFAULT_BENCHMARK_LINK = "benchmark/dashboard.html"


def resolve_benchmark_link(cli_value: Optional[str] = None) -> str:
    """Benchmark link is configurable via --benchmark-link, ZIPIA_BENCHMARK_LINK, or benchmark/config.json."""
    if cli_value:
        return str(cli_value)
    env_val = os.environ.get("ZIPIA_BENCHMARK_LINK")
    if env_val:
        return env_val
    try:
        cfg = json.load(open(CONFIG_PATH, encoding="utf-8"))
        if isinstance(cfg, dict) and cfg.get("benchmark_link"):
            return str(cfg["benchmark_link"])
    except Exception:
        pass
    return DEFAULT_BENCHMARK_LINK

PALETTE = ["#64748b", "#2563eb", "#059669", "#d97706", "#7c3aed", "#be185d", "#0891b2"]
DIMENSIONS = [
    ("noise", "Noise control", "noise_control_score"),
    ("coverage", "Coverage", "coverage_score"),
    ("creativity", "Creativity", "creative_score"),
    ("chaining", "Chaining", "chaining_score"),
    ("reliability", "Works as supposed", "works_score"),
    ("silence", "Silence", "silence_score"),
    ("reporting", "Reporting quality", "report_score"),
    ("token_eff", "Token efficiency (per payload)", "tokens_per_payload_normalized"),
    ("token_vuln", "Token per vulnerability", None),
    ("speed", "Speed", None),
    ("productivity", "Productivity", None),
    ("lightweight", "Lightweightness", "lightweight_score"),
]


def esc(v: Any) -> str:
    return html.escape(str(v))


def fmt_num(v: Any, digits: int = 1) -> str:
    if v is None:
        return "-"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, float):
        if abs(v - round(v)) < 1e-9:
            return f"{int(round(v)):,}"
        return f"{v:,.{digits}f}"
    if isinstance(v, int):
        return f"{v:,}"
    return str(v)


def raw_metrics(version: Dict[str, Any]) -> Dict[str, Any]:
    r = dict(version.get("raw") or {})
    r["version"] = version.get("version")
    r["label"] = version.get("label") or version.get("version")
    r["full_label"] = f"{version.get('version')} · {version.get('label', '')}".strip(" ·")
    tokens = r.get("tokens_total")
    payloads = r.get("payloads_tested")
    if isinstance(tokens, (int, float)) and isinstance(payloads, (int, float)) and payloads > 0:
        r["tokens_per_payload"] = round(tokens / payloads, 1)
    else:
        r["tokens_per_payload"] = None
    r.setdefault("lightweight_score", 90.0)
    # Coverage defaults so every version row renders consistently.
    r.setdefault("urls_mapped", 0)
    r.setdefault("urls_tested", 0)
    r.setdefault("endpoints_mapped", 0)
    r.setdefault("endpoints_tested", 0)
    r.setdefault("url_parameters_mapped", 0)
    r.setdefault("url_parameters_tested", 0)
    r.setdefault("parameters_mapped", 0)
    r.setdefault("parameters_tested", 0)
    r.setdefault("custom_headers_mapped", 0)
    r.setdefault("multi_endpoint_chain_depth", r.get("cross_endpoint_chain_depth", 0))
    r.setdefault("multi_endpoint_chains", 0)
    r.setdefault("mapped_chain_depth", 1)
    r.setdefault("coverage_source", "legacy-derived")
    search_tp = r.get("true_positives_search")
    if not isinstance(search_tp, (int, float)):
        search_tp = (version.get("search") or {}).get("true_positives") or 0
    authz_tp = r.get("authz_true_positives")
    if not isinstance(authz_tp, (int, float)):
        authz_tp = (version.get("authz") or {}).get("true_positives") or 0
    r["search_true_positives"] = int(search_tp)
    r["authz_true_positives"] = int(authz_tp)
    r["true_positives_total"] = int(search_tp) + int(authz_tp)
    return r


def compute_scores(versions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows = [raw_metrics(v) for v in versions]
    # Relative normalization for lower-is-better token cost and speed.
    tps = [r["tokens_per_true_positive"] for r in rows if isinstance(r.get("tokens_per_true_positive"), (int, float)) and r["tokens_per_true_positive"] > 0]
    walls = [r["wall_seconds"] for r in rows if isinstance(r.get("wall_seconds"), (int, float)) and r["wall_seconds"] > 0]
    prods = [r["true_positives_per_minute"] for r in rows if isinstance(r.get("true_positives_per_minute"), (int, float))]
    best_tp = min(tps) if tps else None
    best_wall = min(walls) if walls else None
    best_prod = max(prods) if prods else 0.0
    payload_tokens = [r.get("tokens_per_payload") for r in rows if isinstance(r.get("tokens_per_payload"), (int, float)) and r["tokens_per_payload"] > 0]
    best_payload_tokens = min(payload_tokens) if payload_tokens else None
    payload_rates = [r.get("payloads_per_minute") for r in rows if isinstance(r.get("payloads_per_minute"), (int, float))]
    best_payload_rate = max(payload_rates) if payload_rates else 0.0
    by_version = {r.get("version"): r for r in rows}
    ref4 = int((by_version.get("v4") or {}).get("true_positives_total") or 0)
    ref5 = int((by_version.get("v5") or {}).get("true_positives_total") or 0)
    ref6 = int((by_version.get("v6") or {}).get("true_positives_total") or 0)
    for row in rows:
        row["true_positives_increase_vs_v4"] = int(row.get("true_positives_total") or 0) - ref4
        row["true_positives_increase_vs_v5"] = int(row.get("true_positives_total") or 0) - ref5
        row["true_positives_increase_vs_v6"] = int(row.get("true_positives_total") or 0) - ref6
    for row in rows:
        scores: Dict[str, float] = {}
        for key, _label, field in DIMENSIONS:
            if field == "tokens_per_payload_normalized":
                val = row.get("tokens_per_payload")
                if not val or not best_payload_tokens:
                    scores[key] = 0.0
                else:
                    scores[key] = round(max(0.0, min(100.0, 100.0 * best_payload_tokens / float(val))), 1)
            elif field == "lightweight_score":
                scores[key] = float(row.get("lightweight_score") or 0.0)
            elif field:
                raw = row.get(field)
                scores[key] = float(raw) if isinstance(raw, (int, float)) else 0.0
            elif key == "token_vuln":
                val = row.get("tokens_per_true_positive")
                if not val or not best_tp:
                    scores[key] = 0.0
                else:
                    scores[key] = round(max(0.0, min(100.0, 100.0 * best_tp / float(val))), 1)
            elif key == "speed":
                val = row.get("wall_seconds")
                if not val or not best_wall:
                    scores[key] = 0.0
                else:
                    scores[key] = round(max(0.0, min(100.0, 100.0 * best_wall / float(val))), 1)
            elif key == "productivity":
                tp_val = row.get("true_positives_per_minute") or 0.0
                rate_val = row.get("payloads_per_minute") or 0.0
                tp_norm = (100.0 * float(tp_val) / float(best_prod)) if best_prod else 0.0
                rate_norm = (100.0 * float(rate_val) / float(best_payload_rate)) if best_payload_rate else 0.0
                scores[key] = round(max(0.0, min(100.0, 0.5 * tp_norm + 0.5 * rate_norm)), 1)
        row["scores"] = scores
        row["overall_score"] = round(sum(scores.values()) / len(scores), 1)
    return rows


def svg_bar_chart(
    rows: List[Dict[str, Any]],
    value_key: str,
    title: str,
    unit: str = "",
    digits: int = 1,
    lower_better: bool = False,
    width: int = 560,
    height: int = 248,
) -> str:
    vals: List[Tuple[str, float]] = []
    for i, r in enumerate(rows):
        v = r.get(value_key)
        if v is None:
            continue
        try:
            fv = float(v)
        except Exception:
            continue
        vals.append((str(r.get("version")), fv))
    if not vals:
        return f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="{esc(title)}"><text x="16" y="40" fill="#6b7280" font-size="13">No data</text></svg>'
    max_v = max(v for _, v in vals)
    max_v = max_v if max_v > 0 else 1.0
    nice_max = max_v * 1.12
    left, right, top, bottom = 52, 18, 30, 42
    plot_w = width - left - right
    plot_h = height - top - bottom
    n = len(vals)
    slot = plot_w / n
    bar_w = min(72.0, slot * 0.54)
    parts: List[str] = [f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="{esc(title)}" preserveAspectRatio="xMinYMin meet">']
    # Grid + y labels
    ticks = 4
    for i in range(ticks + 1):
        yv = nice_max * i / ticks
        y = top + plot_h - plot_h * i / ticks
        parts.append(f'<line x1="{left}" y1="{y:.1f}" x2="{width-right}" y2="{y:.1f}" stroke="#e5e7eb" stroke-width="1"/>')
        label = fmt_num(round(yv, 1), 0)
        parts.append(f'<text x="{left-10}" y="{y+4:.1f}" text-anchor="end" fill="#6b7280" font-size="11">{esc(label)}</text>')
    for i, (ver, v) in enumerate(vals):
        cx = left + slot * (i + 0.5)
        bh = plot_h * (v / nice_max)
        x = cx - bar_w / 2
        y = top + plot_h - bh
        color = PALETTE[i % len(PALETTE)]
        parts.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" height="{max(1.0, bh):.1f}" rx="4" fill="{color}"/>')
        val_txt = fmt_num(round(v, digits), digits) + (f" {unit}" if unit else "")
        parts.append(f'<text x="{cx:.1f}" y="{max(14.0, y-8):.1f}" text-anchor="middle" fill="#111827" font-size="12" font-weight="600">{esc(val_txt)}</text>')
        parts.append(f'<text x="{cx:.1f}" y="{height-16}" text-anchor="middle" fill="#374151" font-size="12">{esc(ver)}</text>')
    if lower_better:
        parts.append(f'<text x="{left}" y="{height-2}" fill="#6b7280" font-size="10">lower is better</text>')
    parts.append("</svg>")
    return "".join(parts)


def sparkline(rows: List[Dict[str, Any]], value_key: str, width: int = 120, height: int = 34, color: str = "#2563eb") -> str:
    vals = []
    for r in rows:
        v = r.get(value_key)
        if isinstance(v, (int, float)):
            vals.append(float(v))
    if len(vals) < 2:
        return ""
    mn, mx = min(vals), max(vals)
    span = (mx - mn) or 1.0
    pts = []
    for i, v in enumerate(vals):
        x = 4 + (width - 8) * i / (len(vals) - 1)
        y = height - 4 - (height - 8) * (v - mn) / span
        pts.append(f"{x:.1f},{y:.1f}")
    return f'<svg viewBox="0 0 {width} {height}" width="{width}" height="{height}" aria-hidden="true"><polyline fill="none" stroke="{color}" stroke-width="2" points="{" ".join(pts)}"/></svg>'


def svg_grouped_coverage_chart(
    rows: List[Dict[str, Any]],
    versions: List[str],
    series: List[Tuple[str, str, str]],
    title: str,
    width: int = 720,
    height: int = 280,
) -> str:
    selected = [r for r in rows if r.get("version") in versions]
    if not selected or not series:
        return effort_empty_svg(title, width, height)
    palette = ["#2563eb", "#059669", "#7c3aed", "#d97706", "#0891b2", "#be185d"]
    max_v = 1.0
    for r in selected:
        for _label, key, _color in series:
            try:
                max_v = max(max_v, float(r.get(key) or 0))
            except Exception:
                continue
    nice_max = max_v * 1.15
    left, right, top, bottom = 50, 18, 34, 46
    plot_w, plot_h = width - left - right, height - top - bottom
    group_w = plot_w / max(1, len(selected))
    n_series = len(series)
    bar_gap = 4.0
    bar_w = min(44.0, (group_w * 0.7 - bar_gap * (n_series - 1)) / max(1, n_series))
    parts = [f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="{esc(title)}" preserveAspectRatio="xMinYMin meet">']
    ticks = 4
    for i in range(ticks + 1):
        yv = nice_max * i / ticks
        y = top + plot_h - plot_h * i / ticks
        parts.append(f'<line x1="{left}" y1="{y:.1f}" x2="{width-right}" y2="{y:.1f}" stroke="#e5e7eb" stroke-width="1"/>')
        parts.append(f'<text x="{left-10}" y="{y+4:.1f}" text-anchor="end" fill="#6b7280" font-size="11">{esc(fmt_num(round(yv, 1), 0))}</text>')
    for vi, (label, _key, _color) in enumerate(series):
        lx = left + vi * 132
        parts.append(f'<rect x="{lx}" y="8" width="10" height="10" rx="2" fill="{palette[vi % len(palette)]}"/>')
        parts.append(f'<text x="{lx+15}" y="17" fill="#374151" font-size="11.5">{esc(label)}</text>')
    for gi, row in enumerate(selected):
        gx = left + group_w * gi
        group_total_w = bar_w * n_series + bar_gap * (n_series - 1)
        start_x = gx + (group_w - group_total_w) / 2
        for si, (_label, key, _color) in enumerate(series):
            try:
                val = float(row.get(key) or 0)
            except Exception:
                val = 0.0
            bh = plot_h * (val / nice_max)
            x = start_x + si * (bar_w + bar_gap)
            y = top + plot_h - bh
            color = palette[si % len(palette)]
            parts.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" height="{max(1.0, bh):.1f}" rx="3" fill="{color}"/>')
            if n_series <= 3:
                parts.append(f'<text x="{x + bar_w/2:.1f}" y="{max(13.0, y-5):.1f}" text-anchor="middle" fill="#111827" font-size="10.5" font-weight="600">{esc(fmt_num(round(val, 1), 1))}</text>')
        parts.append(f'<text x="{gx + group_w/2:.1f}" y="{height-18}" text-anchor="middle" fill="#374151" font-size="12" font-weight="600">{esc(str(row.get("version")))}</text>')
    parts.append("</svg>")
    return "".join(parts)


def effort_empty_svg(title: str, width: int = 560, height: int = 248) -> str:
    return f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="{esc(title)}"><text x="16" y="40" fill="#6b7280" font-size="13">No data</text></svg>'


def svg_delta_chart(rows: List[Dict[str, Any]], width: int = 640, height: int = 420) -> str:
    if len(rows) < 2:
        return ""
    prev, latest = rows[-2], rows[-1]
    label_w = 178
    value_w = 72
    plot_x0 = label_w + 12
    plot_x1 = width - value_w
    center = (plot_x0 + plot_x1) / 2
    half = (plot_x1 - plot_x0) / 2
    row_h = 30
    top = 28
    parts = [f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="Score change from {esc(prev["version"])} to {esc(latest["version"])}" preserveAspectRatio="xMinYMin meet">']
    parts.append(f'<text x="12" y="17" fill="#374151" font-size="12" font-weight="600">{esc(prev["version"])} → {esc(latest["version"])} score change (points, 0-100 scale)</text>')
    parts.append(f'<line x1="{center:.1f}" y1="{top-4}" x2="{center:.1f}" y2="{top + row_h * len(DIMENSIONS):.1f}" stroke="#d1d5db" stroke-width="1"/>')
    max_abs = 1.0
    deltas = []
    for key, label, _field in DIMENSIONS:
        d = float((latest.get("scores") or {}).get(key, 0.0)) - float((prev.get("scores") or {}).get(key, 0.0))
        deltas.append((key, label, d))
        max_abs = max(max_abs, abs(d))
    scale = half / max_abs
    for i, (key, label, d) in enumerate(deltas):
        y = top + i * row_h
        cy = y + 15
        parts.append(f'<text x="12" y="{cy+4:.1f}" fill="#1f2937" font-size="11.5">{esc(label)}</text>')
        bar_w = abs(d) * scale
        if d >= 0:
            x = center
            color = "#059669" if d > 0 else "#9ca3af"
            tx = center + bar_w + 6
        else:
            x = center - bar_w
            color = "#dc2626"
            tx = center - bar_w - 6
        parts.append(f'<rect x="{x:.1f}" y="{cy-7:.1f}" width="{max(1.5, bar_w):.1f}" height="14" rx="3" fill="{color}"/>')
        val = f"{d:+.0f}"
        if d == 0:
            val = "0"
        parts.append(f'<text x="{tx if d >= 0 else tx:.1f}" y="{cy+4:.1f}" text-anchor="{"start" if d >= 0 else "end"}" fill="{color}" font-size="11.5" font-weight="600">{esc(val)}</text>')
    parts.append("</svg>")
    return "".join(parts)


def build_html(matrix: Dict[str, Any], rows: List[Dict[str, Any]], benchmark_link: str = DEFAULT_BENCHMARK_LINK) -> str:
    versions = matrix.get("versions") or []
    bench = matrix.get("benchmark") or {}
    generated = matrix.get("generated_at") or datetime.now(timezone.utc).isoformat()
    base = rows[0]
    latest = rows[-1]
    previous = rows[-2] if len(rows) >= 2 else None
    labels = [r["version"] for r in rows]

    overall_chart = svg_bar_chart(rows, "overall_score", "Overall score by version", unit="/100", digits=1)
    speed_chart = svg_bar_chart(rows, "wall_seconds", "Wall time (seconds)", unit="s", digits=1, lower_better=True)
    token_chart = svg_bar_chart(rows, "tokens_per_true_positive", "Tokens per true positive", unit="tok", digits=0, lower_better=True)
    report_chart = svg_bar_chart(rows, "report_score", "Reporting quality score", unit="/100", digits=0)

    def delta_against(field: str, ref: Dict[str, Any], lower_better: bool = False, unit: str = "") -> Tuple[str, str]:
        rv = ref.get(field)
        l = latest.get(field)
        if not isinstance(rv, (int, float)) or not isinstance(l, (int, float)) or rv == 0:
            return "-", "neutral"
        change = (l - rv) / abs(rv) * 100.0 if rv else 0.0
        if lower_better:
            good = change < 0
            pct = -change
            arrow = "▼" if change < 0 else "▲"
        else:
            good = change > 0
            pct = change
            arrow = "▲" if change > 0 else "▼"
        cls = "good" if good else ("bad" if change != 0 else "neutral")
        return f"{arrow} {abs(pct):.1f}% vs {ref['version']}{unit}", cls

    def delta_text(field: str, lower_better: bool = False, unit: str = "") -> Tuple[str, str]:
        return delta_against(field, base, lower_better, unit)

    def delta_prev(field: str, lower_better: bool = False, unit: str = "") -> Tuple[str, str]:
        if not previous:
            return "-", "neutral"
        return delta_against(field, previous, lower_better, unit)

    overall_delta, overall_cls = delta_text("overall_score")
    overall_prev_delta, overall_prev_cls = delta_prev("overall_score")
    speed_delta, speed_cls = delta_text("wall_seconds", lower_better=True)
    speed_prev_delta, speed_prev_cls = delta_prev("wall_seconds", lower_better=True)
    token_delta, token_cls = delta_text("tokens_per_true_positive", lower_better=True)
    token_prev_delta, token_prev_cls = delta_prev("tokens_per_true_positive", lower_better=True)
    tp_delta, tp_cls = delta_text("true_positives_per_minute")
    tp_prev_delta, tp_prev_cls = delta_prev("true_positives_per_minute")
    delta_chart = svg_delta_chart(rows)

    # Coverage / vulnerability yield / multi-endpoint chain matrix (v5 vs v6 vs v7).
    cmp_versions = [v for v in ("v5", "v6", "v7") if any(r.get("version") == v for r in rows)]
    if len(cmp_versions) < 2:
        cmp_versions = [r.get("version") for r in rows[-3:]]
    cmp_rows = [r for r in rows if r.get("version") in cmp_versions]
    latest_cov = cmp_rows[-1] if cmp_rows else latest
    ref_v5 = next((r for r in rows if r.get("version") == "v5"), None)
    ref_v6 = next((r for r in rows if r.get("version") == "v6"), None)

    def cov_delta_text(field: str, ref: Optional[Dict[str, Any]]) -> Tuple[str, str]:
        if not ref:
            return "-", "neutral"
        lv = latest_cov.get(field)
        rv = ref.get(field)
        if not isinstance(lv, (int, float)) or not isinstance(rv, (int, float)):
            return "-", "neutral"
        d = lv - rv
        if d > 0:
            return f"▲ +{fmt_num(d, 0)} vs {ref.get('version')}", "good"
        if d < 0:
            return f"▼ {fmt_num(d, 0)} vs {ref.get('version')}", "bad"
        return f"= 0 vs {ref.get('version')}", "neutral"

    def coverage_table_html() -> str:
        cov_fields = [
            ("URLs mapped", "urls_mapped", 0, "int"),
            ("URLs tested", "urls_tested", 0, "int"),
            ("Endpoints mapped", "endpoints_mapped", 0, "int"),
            ("Endpoints tested", "endpoints_tested", 0, "int"),
            ("Endpoint coverage", "endpoint_coverage", 2, "pct"),
            ("URL parameters mapped", "url_parameters_mapped", 0, "int"),
            ("URL parameters tested", "url_parameters_tested", 0, "int"),
            ("Parameters mapped", "parameters_mapped", 0, "int"),
            ("Parameters tested", "parameters_tested", 0, "int"),
            ("Parameter coverage", "parameter_coverage", 2, "pct"),
            ("Custom headers mapped", "custom_headers_mapped", 0, "int"),
            ("Total true positives (search+authz)", "true_positives_total", 0, "int"),
            ("Multi-endpoint chain depth (verified)", "multi_endpoint_chain_depth", 0, "int"),
            ("Multi-endpoint chains verified", "multi_endpoint_chains", 0, "int"),
            ("Mapped chain depth", "mapped_chain_depth", 0, "int"),
        ]
        body_rows = []
        for label, key, digits, kind in cov_fields:
            cells = []
            for r in cmp_rows:
                val = r.get(key)
                if kind == "pct" and isinstance(val, (int, float)):
                    txt = f"{val * 100:.0f}%"
                elif isinstance(val, (int, float)):
                    txt = fmt_num(val, digits)
                else:
                    txt = "-"
                cells.append(f'<td class="num">{esc(txt)}</td>')
            d5 = cov_delta_text(key, ref_v5)
            d6 = cov_delta_text(key, ref_v6)
            body_rows.append(
                f'<tr><th scope="row">{esc(label)}</th>{"".join(cells)}'
                f'<td class="delta {d5[1]}">{esc(d5[0])}</td>'
                f'<td class="delta {d6[1]}">{esc(d6[0])}</td></tr>'
            )
        return (
            '<div class="table-wrap"><table><caption>Endpoint, URL and parameter coverage, '
            'vulnerability yield and verified multi-endpoint chains: v5 vs v6 vs v7.</caption>'
            '<thead><tr><th scope="col" class="sticky-col">Metric</th>'
            + "".join(f'<th scope="col">{esc(r.get("version"))}</th>' for r in cmp_rows)
            + '<th scope="col">Δ latest vs v5</th><th scope="col">Δ latest vs v6</th></tr></thead>'
            f'<tbody>{"".join(body_rows)}</tbody></table></div>'
        )

    coverage_chart = svg_grouped_coverage_chart(
        rows,
        cmp_versions,
        [
            ("URLs tested", "urls_tested", "#2563eb"),
            ("Endpoints tested", "endpoints_tested", "#059669"),
            ("Parameters tested", "parameters_tested", "#7c3aed"),
        ],
        "URL, endpoint and parameter coverage (v5 vs v6 vs v7)",
    )
    yield_chart = svg_grouped_coverage_chart(
        rows,
        cmp_versions,
        [
            ("True positives", "true_positives_total", "#2563eb"),
            ("Verified multi-endpoint chains", "multi_endpoint_chains", "#059669"),
            ("Multi-endpoint chain depth", "multi_endpoint_chain_depth", "#d97706"),
        ],
        "Vulnerability yield and multi-endpoint chains (v5 vs v6 vs v7)",
    )
    cov_kpis = [
        (
            "Endpoints tested",
            fmt_num(latest_cov.get("endpoints_tested"), 0),
            f"of {fmt_num(latest_cov.get('endpoints_mapped'), 0)} mapped",
            cov_delta_text("endpoints_tested", ref_v5),
            cov_delta_text("endpoints_tested", ref_v6),
        ),
        (
            "URL parameters tested",
            fmt_num(latest_cov.get("url_parameters_tested"), 0),
            f"of {fmt_num(latest_cov.get('url_parameters_mapped'), 0)} mapped",
            cov_delta_text("url_parameters_tested", ref_v5),
            cov_delta_text("url_parameters_tested", ref_v6),
        ),
        (
            "Parameters tested",
            fmt_num(latest_cov.get("parameters_tested"), 0),
            f"of {fmt_num(latest_cov.get('parameters_mapped'), 0)} mapped",
            cov_delta_text("parameters_tested", ref_v5),
            cov_delta_text("parameters_tested", ref_v6),
        ),
        (
            "Vulnerabilities found",
            fmt_num(latest_cov.get("true_positives_total"), 0),
            f"search+authz true positives · {fmt_num(latest_cov.get('multi_endpoint_chains'), 0)} multi-endpoint chain(s)",
            cov_delta_text("true_positives_total", ref_v5),
            cov_delta_text("true_positives_total", ref_v6),
        ),
    ]
    coverage_kpi_html = "".join(
        f'<div class="kpi"><div class="k">{esc(k)}</div><div class="v">{esc(v)}</div>'
        f'<div class="d">{esc(sub)}</div><div class="d {d5[1]}">{esc(d5[0])}</div>'
        f'<div class="d {d6[1]}">{esc(d6[0])}</div></div>'
        for k, v, sub, d5, d6 in cov_kpis
    )

    # Scorecard matrix table
    score_rows_html = []
    for key, label, _field in DIMENSIONS:
        cells = []
        for r in rows:
            sc = float((r.get("scores") or {}).get(key, 0.0))
            width_pct = max(0.0, min(100.0, sc))
            color = PALETTE[rows.index(r) % len(PALETTE)]
            cells.append(
                f'<td><div class="score-cell"><span class="score-num">{sc:.0f}</span>'
                f'<span class="score-bar" role="img" aria-label="{esc(label)} {esc(r["version"])} score {sc:.0f} out of 100">'
                f'<span style="width:{width_pct:.1f}%;background:{color}"></span></span></div></td>'
            )
        delta_prev_val = ""
        delta_val = ""
        if len(rows) >= 2:
            b = float((base.get("scores") or {}).get(key, 0.0))
            l = float((latest.get("scores") or {}).get(key, 0.0))
            p = float((previous.get("scores") or {}).get(key, 0.0)) if previous else 0.0
            diff = l - b
            diff_prev = l - p
            cls = "good" if diff > 0 else ("bad" if diff < 0 else "neutral")
            cls_prev = "good" if diff_prev > 0 else ("bad" if diff_prev < 0 else "neutral")
            delta_prev_val = f'<td class="delta {cls_prev}">{diff_prev:+.0f}</td>'
            delta_val = f'<td class="delta {cls}">{diff:+.0f}</td>'
        score_rows_html.append(f'<tr><th scope="row">{esc(label)}</th>{"".join(cells)}{delta_prev_val}{delta_val}</tr>')
    overall_cells = []
    for r in rows:
        overall_cells.append(f'<td><div class="score-cell overall"><span class="score-num">{r.get("overall_score", 0):.1f}</span><span class="muted">/100</span></div></td>')
    base_o = float(base.get("overall_score", 0.0))
    latest_o = float(latest.get("overall_score", 0.0))
    prev_o = float(previous.get("overall_score", 0.0)) if previous else 0.0
    diff_o = latest_o - base_o
    diff_o_prev = latest_o - prev_o
    overall_row = (
        f'<tr class="overall-row"><th scope="row">Overall score</th>{"".join(overall_cells)}'
        f'<td class="delta {"good" if diff_o_prev > 0 else ("bad" if diff_o_prev < 0 else "neutral")}">{diff_o_prev:+.1f}</td>'
        f'<td class="delta {"good" if diff_o > 0 else ("bad" if diff_o < 0 else "neutral")}">{diff_o:+.1f}</td></tr>'
    )

    # Raw metrics table
    metric_groups = [
        ("Findings & noise", [
            ("True positives (search)", "true_positives_search", 0),
            ("False positives (search)", "false_positives_search", 0),
            ("Findings total (search)", "findings_total_search", 0),
            ("False-positive rate", "noise_fp_rate", 2),
            ("Hits sent to brain", "hits_sent_to_brain", 0),
            ("Candidate hit rate", "candidate_rate", 2),
            ("Noise control score", "noise_control_score", 1),
        ]),
        ("Coverage & creativity", [
            ("Payloads tested", "payloads_tested", 0),
            ("SecLists entries sampled", "seclists_added", 0),
            ("Custom wordlists loaded", "custom_wordlists_loaded", 0),
            ("Categories tested", "categories_count", 0),
            ("Unique techniques", "techniques_count", 0),
            ("Weird/encoded payload ratio", "weird_ratio", 2),
            ("Capabilities passed", "capabilities_passed", 0),
            ("Capability ratio", "capability_ratio", 2),
            ("Coverage score", "coverage_score", 1),
            ("Creativity score", "creative_score", 1),
        ]),
        ("Surface coverage, yield & multi-endpoint chains", [
            ("URLs mapped", "urls_mapped", 0),
            ("URLs tested", "urls_tested", 0),
            ("Endpoints mapped", "endpoints_mapped", 0),
            ("Endpoints tested", "endpoints_tested", 0),
            ("Endpoint coverage", "endpoint_coverage", 2),
            ("URL parameters mapped", "url_parameters_mapped", 0),
            ("URL parameters tested", "url_parameters_tested", 0),
            ("Parameters mapped", "parameters_mapped", 0),
            ("Parameters tested", "parameters_tested", 0),
            ("Parameter coverage", "parameter_coverage", 2),
            ("Custom headers mapped", "custom_headers_mapped", 0),
            ("Total true positives", "true_positives_total", 0),
            ("TP increase vs v5", "true_positives_increase_vs_v5", 0),
            ("TP increase vs v6", "true_positives_increase_vs_v6", 0),
            ("Multi-endpoint chain depth", "multi_endpoint_chain_depth", 0),
            ("Multi-endpoint chains verified", "multi_endpoint_chains", 0),
            ("Mapped chain depth", "mapped_chain_depth", 0),
            ("Coverage source", "coverage_source", None),
        ]),
        ("Token efficiency", [
            ("Total tokens", "tokens_total", 0),
            ("Input tokens", "tokens_input", 0),
            ("Output tokens", "tokens_output", 0),
            ("Reasoning tokens", "tokens_reasoning", 0),
            ("Tokens per call", "tokens_per_call", 0),
            ("Tokens per payload", "tokens_per_payload", 1),
            ("Tokens per true positive", "tokens_per_true_positive", 0),
            ("Tokens per finding", "tokens_per_finding", 0),
            ("Tokens per finding", "tokens_per_finding", 0),
            ("Brain calls", "brain_calls", 0),
        ]),
        ("Speed & productivity", [
            ("Wall time (s)", "wall_seconds", 1),
            ("Brain time (s)", "brain_seconds", 1),
            ("ffuf time (s)", "ffuf_seconds", 2),
            ("Enrichment time (s)", "enrich_seconds", 2),
            ("Avg brain call (s)", "avg_brain_call_seconds", 1),
            ("Payloads / second", "payloads_per_second", 2),
            ("Payloads / minute", "payloads_per_minute", 1),
            ("True positives / minute", "true_positives_per_minute", 2),
            ("Overall score", "overall_score", 1),
        ]),
        ("Chaining, auth & reliability", [
            ("Adaptive rounds linked", "chained_rounds_linked", 0),
            ("Chain complete", "chain_complete", None),
            ("Chaining score", "chaining_score", 1),
            ("Auto login (JSON API)", "auto_login", "bool"),
            ("Auto registration", "auto_register", "bool"),
            ("Authz differential", "authz_differential", "bool"),
            ("Fixed-URL BOLA check", "fixed_url_bola", "bool"),
            ("Silent mode", "silent_supported", "bool"),
            ("Silent stderr lines", "silent_stderr_lines", 0),
            ("Silence score", "silence_score", 1),
            ("Works-as-supposed score", "works_score", 1),
            ("Reporting score", "report_score", 1),
            ("Lightweight score", "lightweight_score", 1),
            ("Max prompt chars (ctx)", "context_max_prompt_chars", 0),
            ("Context overflow", "context_overflow", "bool"),
        ]),
        ("Deep discovery (v5+)", [
            ("Novelty mean score", "novelty_mean", 3),
            ("High-novelty ratio", "novelty_high_ratio", 2),
            ("Exploration budget met", "novelty_budget_met", "bool"),
            ("Feedback items extracted", "feedback_items", 0),
            ("Feedback-guided rounds", "feedback_guided_rounds", 0),
            ("Deterministic mutations executed", "deterministic_mutations_executed", 0),
            ("Analysis-derived payloads executed", "analysis_derived_payloads_executed", 0),
            ("Reasoning escalations", "reasoning_escalations", 0),
            ("State graph nodes", "state_graph_nodes", 0),
            ("State graph edges", "state_graph_edges", 0),
            ("State graph resources", "state_graph_resources", 0),
            ("State graph sequences", "state_graph_sequences", 0),
            ("Oracle checks", "oracle_checks", 0),
            ("Oracle confirmed", "oracle_confirmed", 0),
        ]),
    ]
    raw_rows_html = []
    seen_metrics = set()
    for group_name, items in metric_groups:
        raw_rows_html.append(f'<tr class="group-row"><th colspan="{len(rows)+1}" scope="colgroup">{esc(group_name)}</th></tr>')
        for label, key, digits in items:
            if key in seen_metrics:
                continue
            seen_metrics.add(key)
            cells = []
            for r in rows:
                v = r.get(key)
                if digits == "bool":
                    txt = "yes" if v else "no"
                    cls = "bool yes" if v else "bool no"
                    cells.append(f'<td><span class="{cls}">{txt}</span></td>')
                else:
                    if isinstance(v, bool):
                        txt = "yes" if v else "no"
                    elif isinstance(v, float) and digits is not None:
                        txt = fmt_num(round(v, digits), digits)
                    elif isinstance(v, (int, float)):
                        txt = fmt_num(round(v, digits) if digits else int(round(v)), digits or 0)
                    elif isinstance(v, str) and v:
                        txt = v
                    else:
                        txt = "-"
                    cells.append(f'<td class="num">{esc(txt)}</td>')
            raw_rows_html.append(f'<tr><th scope="row">{esc(label)}</th>{"".join(cells)}</tr>')

    # Capability matrix
    cap_labels = [
        ("ffuf_input_cmd_integration", "ffuf -input-cmd integration"),
        ("ai_payload_generation", "AI payload generation"),
        ("baseline_noise_filtering", "Baseline-like noise filtering"),
        ("adaptive_chaining", "Adaptive chaining"),
        ("auto_login_json_or_form", "Auto login (HTML form / JSON API)"),
        ("auto_registration", "Auto registration"),
        ("authorization_differential", "Authorization differential testing"),
        ("fixed_url_bola_check", "Fixed-URL cross-user BOLA check"),
        ("silent_mode", "Silent mode"),
        ("owasp_mapping", "OWASP/CWE finding mapping"),
        ("context_budget_guard", "Context overflow guard"),
        ("organized_artifacts", "Organized artifact folders"),
        ("custom_provider_support", "Custom provider support"),
        ("seclists_wordlists", "SecLists wordlists auto-sampled"),
        ("custom_wordlists_supported", "Any custom wordlists (-w)"),
        ("ssrf_interactsh_supported", "SSRF OAST (interactsh-client)"),
        ("event_driven_planner", "Event-driven planner (sole intent generator + todolist)"),
        ("concurrent_single_intent_workers", "Concurrent single-intent workers"),
        ("dual_graphs_asset_exploration", "Dual graphs: shared asset + exploration"),
        ("asset_coverage_anchors", "Anchors for asset test coverage"),
        ("findings_evidence_retest", "Findings evidence binding + retester"),
    ]
    cap_rows = []
    for key, label in cap_labels:
        cells = []
        for v in versions:
            ok = bool((v.get("capabilities") or {}).get(key))
            cells.append(f'<td><span class="bool {"yes" if ok else "no"}">{"✓" if ok else "-"}</span></td>')
        cap_rows.append(f'<tr><th scope="row">{esc(label)}</th>{"".join(cells)}</tr>')
    disc_cap_labels = [
        ("novelty_exploration", "Known-corpus novelty scoring + exploration budget"),
        ("feedback_guided_mutation", "Feedback-guided response-diff mutation loop"),
        ("stateful_session_graph", "Stateful session / resource / sequence graph"),
        ("verification_oracles", "Verification oracles beyond SSRF (timing / DOM-XSS / race / second-order)"),
    ]
    disc_cap_rows = []
    for key, label in disc_cap_labels:
        cells = []
        for r in rows:
            ok = bool(((r.get("discovery") or {}).get("capabilities") or {}).get(key))
            cells.append(f'<td><span class="bool {"yes" if ok else "no"}">{"✓" if ok else "-"}</span></td>')
        disc_cap_rows.append(f'<tr><th scope="row">{esc(label)}</th>{"".join(cells)}</tr>')

    # Upgrade timeline
    timeline_html = []
    for r in rows:
        v = next((x for x in versions if x.get("version") == r["version"]), {})
        changes = v.get("changes") or []
        scen = []
        def pill(label: str, ok: bool, detail: str = "") -> str:
            return f'<span class="pill {"pass" if ok else "fail"}"><span class="dot"></span>{esc(label)} {esc(detail)}</span>'
        search_ok = bool((r.get("findings_total_search") or 0) >= 0 and v.get("search", {}).get("ok"))
        scen.append(pill("fuzz", bool(v.get("search", {}).get("ok")), f"TP={r.get('true_positives_search')}"))
        scen.append(pill("auto-auth", bool(r.get("auto_login"))))
        scen.append(pill("register", bool(r.get("auto_register"))))
        scen.append(pill("authz/BOLA", bool(r.get("authz_differential")), f"fixed={'yes' if r.get('fixed_url_bola') else 'no'}"))
        scen.append(pill("silent", bool(r.get("silent_supported"))))
        change_items = "".join(f"<li>{esc(c)}</li>" for c in changes)
        color = PALETTE[rows.index(r) % len(PALETTE)]
        timeline_html.append(
            f'<article class="timeline-card">'
            f'<div class="timeline-head"><span class="version-tag" style="border-color:{color};color:{color}">{esc(r["version"])}</span>'
            f'<div><h3>{esc(r.get("label", r["version"]))}</h3><p class="muted">{esc(v.get("description", ""))}</p></div></div>'
            f'<ul class="changes">{change_items}</ul>'
            f'<div class="pills">{"".join(scen)}</div>'
            f'</article>'
        )

    refs = versions[-1].get("search", {}).get("findings")  # placeholder to keep structure simple
    reference_sources = [
        ("OWASP WSTG v4.2 (stable) / v5.0 (dev)", "https://github.com/OWASP/wstg"),
        ("OWASP Top 10 2025", "https://owasp.org/Top10/2025/"),
        ("OWASP API Security Top 10 2023", "https://github.com/OWASP/API-Security"),
        ("OWASP API Security Testing Framework v2.0.2 (16 test cases)", "https://github.com/OWASP/www-project-api-security-testing-framework"),
        ("OWASP Hunting 1.0.4 (65 categories)", "https://github.com/OWASP/OWASP-Hunting"),
        ("PayloadsAllTheThings", "https://github.com/swisskyrepo/PayloadsAllTheThings"),
        ("PayloadBase (OWASP Top 10:2025, CWE-mapped)", "https://github.com/ayodyadsr/PayloadBase"),
    ]
    refs_html = "".join(f'<li><a href="{esc(url)}" rel="noopener">{esc(name)}</a></li>' for name, url in reference_sources)

    header_meta = "".join(
        f'<span class="meta-chip"><span class="meta-k">{esc(k)}</span><span class="meta-v">{esc(v)}</span></span>'
        for k, v in [
            ("Target", f"{bench.get('target', 'OWASP Juice Shop')} v{bench.get('juice_shop_version', '?')}"),
            ("Brain", "DeepSeek V4.1 Flash 1214 · OpenCode Go"),
            ("Versions", " → ".join(labels)),
            ("Generated", generated[:10]),
        ]
    )
    header_meta += f'<a class="meta-chip meta-link" href="{esc(benchmark_link)}"><span class="meta-k">Benchmark</span><span class="meta-v">open dashboard</span></a>'

    css = """
:root{--bg:#f6f7f9;--panel:#ffffff;--ink:#111827;--muted:#6b7280;--line:#e5e7eb;--soft:#f3f4f6;--accent:#2563eb;--good:#047857;--bad:#b91c1c;--radius:12px}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}
.wrap{width:100%;max-width:none;margin:0;padding:28px clamp(16px,2.5vw,44px) 64px;text-align:left}
a{color:var(--accent);text-decoration-thickness:1px;text-underline-offset:2px}
a:hover{text-decoration-thickness:2px}
a:focus-visible,button:focus-visible{outline:3px solid rgba(37,99,235,.35);outline-offset:2px;border-radius:6px}
header.page-head{padding-bottom:24px;border-bottom:1px solid var(--line)}
.eyebrow{font-size:12px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:var(--accent);margin:0 0 10px}
h1{font-size:clamp(28px,4vw,40px);line-height:1.12;letter-spacing:-.02em;margin:0 0 12px;font-weight:750}
.lede{max-width:1100px;color:#374151;font-size:16px;margin:0 0 20px}
.coverage-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
details.fold{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:0;margin-top:12px}
details.fold>summary{cursor:pointer;padding:14px 18px;font-weight:650;color:#1f2937;list-style:none}
details.fold>summary::-webkit-details-marker{display:none}
details.fold>summary:before{content:"▸ ";color:var(--accent);font-weight:700}
details.fold[open]>summary:before{content:"▾ "}
details.fold .fold-body{padding:0 0 4px;overflow-x:auto}
.meta-row{display:flex;flex-wrap:wrap;gap:10px;margin-top:8px}
.meta-chip{display:inline-flex;align-items:center;gap:8px;background:var(--panel);border:1px solid var(--line);border-radius:999px;padding:7px 12px;font-size:13px}
.meta-k{color:var(--muted);font-weight:500}
.meta-v{font-weight:600}
section{margin-top:44px}
.section-head{display:flex;align-items:baseline;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:16px}
h2{font-size:22px;line-height:1.25;letter-spacing:-.01em;margin:0}
.section-note{color:var(--muted);font-size:13.5px;margin:0;max-width:640px}
h3{font-size:16px;margin:0 0 4px}
.kpi-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:18px 18px 16px;min-height:118px}
.kpi .k{font-size:12px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);margin-bottom:10px}
.kpi .v{font-size:28px;font-weight:750;letter-spacing:-.02em;line-height:1.1;font-variant-numeric:tabular-nums}
.kpi .d{margin-top:8px;font-size:12.5px;color:var(--muted)}
.kpi .d.good{color:var(--good)}.kpi .d.bad{color:var(--bad)}.kpi .d.neutral{color:var(--muted)}
.chart-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:20px}
.panel-head{display:flex;align-items:baseline;justify-content:space-between;gap:12px;margin-bottom:8px}
.panel-title{font-size:14.5px;font-weight:650;margin:0}
.panel-sub{font-size:12.5px;color:var(--muted);margin:0}
svg{display:block;width:100%;height:auto}
.table-wrap{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13.5px}
caption{text-align:left;padding:16px 18px 6px;color:var(--muted);font-size:12.5px}
th,td{padding:11px 14px;border-bottom:1px solid var(--line);text-align:left;vertical-align:middle}
thead th{position:sticky;top:0;background:#fafafa;color:#374151;font-size:12px;letter-spacing:.04em;text-transform:uppercase;font-weight:650;white-space:nowrap}
tbody th{font-weight:550;color:#1f2937}
tbody tr:last-child td,tbody tr:last-child th{border-bottom:0}
.sticky-col{position:sticky;left:0;background:var(--panel);z-index:1;min-width:210px}
thead .sticky-col{background:#fafafa;z-index:2}
.num{font-variant-numeric:tabular-nums;white-space:nowrap}
.group-row th{background:#f9fafb;color:var(--muted);font-size:11.5px;letter-spacing:.08em;text-transform:uppercase;font-weight:700;padding-top:14px;padding-bottom:9px}
.score-cell{display:flex;flex-direction:column;gap:6px;min-width:94px}
.score-num{font-variant-numeric:tabular-nums;font-weight:650;font-size:13.5px}
.score-cell.overall{flex-direction:row;align-items:baseline;gap:4px}
.score-cell.overall .score-num{font-size:16px}
.score-bar{display:block;height:6px;width:100%;max-width:120px;background:#eef2f7;border-radius:999px;overflow:hidden}
.score-bar>span{display:block;height:100%;border-radius:999px}
.overall-row th,.overall-row td{background:#f8fafc;font-weight:700}
.delta{font-variant-numeric:tabular-nums;font-weight:650;white-space:nowrap}
.delta.good{color:var(--good)}.delta.bad{color:var(--bad)}.delta.neutral{color:var(--muted)}
.bool{display:inline-flex;align-items:center;justify-content:center;min-width:28px;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:650}
.bool.yes{background:#ecfdf5;color:#047857;border:1px solid #a7f3d0}
.bool.no{background:#f3f4f6;color:#6b7280;border:1px solid #e5e7eb}
.timeline{display:grid;gap:14px}
.timeline-card{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:20px}
.timeline-head{display:flex;gap:14px;align-items:flex-start;margin-bottom:12px}
.version-tag{display:inline-flex;align-items:center;justify-content:center;border:1.5px solid;border-radius:8px;padding:4px 10px;font-weight:750;font-size:13px;line-height:1.4;min-width:42px}
.timeline-head p{margin:2px 0 0;font-size:13.5px}
.muted{color:var(--muted)}
.changes{margin:0 0 14px;padding-left:20px;color:#374151}
.changes li{margin:4px 0}
.pills{display:flex;flex-wrap:wrap;gap:8px}
.pill{display:inline-flex;align-items:center;gap:7px;font-size:12.5px;font-weight:600;padding:5px 10px;border-radius:999px;border:1px solid var(--line);background:#fafafa;color:#374151}
.pill .dot{width:7px;height:7px;border-radius:50%;background:var(--muted)}
.pill.pass{background:#ecfdf5;border-color:#a7f3d0;color:#065f46}.pill.pass .dot{background:#059669}
.pill.fail{background:#fef2f2;border-color:#fecaca;color:#991b1b}.pill.fail .dot{background:#dc2626}
.two-col{display:grid;grid-template-columns:1.05fr .95fr;gap:16px}
.note-list{margin:0;padding-left:20px;color:#374151}
.note-list li{margin:6px 0}
.refs{margin:0;padding-left:20px;columns:2;column-gap:32px}
.refs li{margin:5px 0;break-inside:avoid}
footer{margin-top:48px;padding-top:18px;border-top:1px solid var(--line);color:var(--muted);font-size:12.5px}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:12.5px;background:var(--soft);padding:1px 5px;border-radius:5px}
@media(max-width:1100px){.kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.chart-grid,.two-col,.coverage-grid{grid-template-columns:1fr}}
@media(max-width:640px){.wrap{padding:28px 16px 48px}.kpi-grid{grid-template-columns:1fr}.refs{columns:1}section{margin-top:34px}}
@media print{body{background:#fff}.wrap{max-width:none;padding:0}.panel,.kpi,.timeline-card,.table-wrap{break-inside:avoid}}
"""

    body = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Zipia Benchmark Dashboard - OWASP Juice Shop</title>
<meta name="description" content="Baseline-to-upgrade benchmark matrix and graphs for Zipia against OWASP Juice Shop.">
<style>{css}</style>
</head>
<body>
<div class="wrap">
<header class="page-head">
  <p class="eyebrow">Benchmark dashboard · authorized local lab</p>
  <h1>Zipia improvement matrix</h1>
  <p class="lede">A baseline-to-upgrade view of Zipia (ffuf + AI brain fuzzing agent, `zipia` alias) measured on OWASP Juice Shop. Every panel tracks a practical dimension: noise, coverage, creativity, chaining, reliability, silence, reporting, token efficiency, token per vulnerability, speed, productivity and lightweightness.</p>
  <div class="meta-row">{header_meta}</div>
</header>

<main>
<section aria-labelledby="summary-title">
  <div class="section-head">
    <h2 id="summary-title">Headline movement</h2>
    <p class="section-note">Latest version compared with the previous build and the {esc(base['version'])} baseline. Green means improvement; red highlights trade-offs in the full matrix below.</p>
  </div>
  <div class="kpi-grid">
    <div class="kpi"><div class="k">Overall score</div><div class="v">{latest.get('overall_score', 0):.1f}<span class="muted" style="font-size:15px;font-weight:600"> / 100</span></div><div class="d {overall_prev_cls}">{esc(overall_prev_delta)}</div><div class="d {overall_cls}">{esc(overall_delta)}</div></div>
    <div class="kpi"><div class="k">Speed · wall time</div><div class="v">{fmt_num(latest.get('wall_seconds'), 1)}<span class="muted" style="font-size:15px;font-weight:600"> s</span></div><div class="d {speed_prev_cls}">{esc(speed_prev_delta)}</div><div class="d {speed_cls}">{esc(speed_delta)}</div></div>
    <div class="kpi"><div class="k">Tokens per true positive</div><div class="v">{fmt_num(latest.get('tokens_per_true_positive'), 0)}</div><div class="d {token_prev_cls}">{esc(token_prev_delta)}</div><div class="d {token_cls}">{esc(token_delta)}</div></div>
    <div class="kpi"><div class="k">True positives / minute</div><div class="v">{fmt_num(latest.get('true_positives_per_minute'), 2)}</div><div class="d {tp_prev_cls}">{esc(tp_prev_delta)}</div><div class="d {tp_cls}">{esc(tp_delta)}</div></div>
  </div>
</section>

<section aria-labelledby="coverage-title">
  <div class="section-head">
    <h2 id="coverage-title">Coverage, vulnerabilities &amp; multi-endpoint chains · v5 vs v6 vs v7</h2>
    <p class="section-note">How much of the mapped surface was actually tested, how many vulnerabilities were found and whether findings chain across endpoints. v7 uses the CLI event-driven planner/worker mode in strict black-box fashion with a scoped seed-target goal (tests the seed URL parameter q), while v6 auto-fuzzed all mapped parameters.</p>
  </div>
  <div class="kpi-grid" style="margin-bottom:16px">{coverage_kpi_html}</div>
  <div class="coverage-grid" style="margin-bottom:16px">
    <div class="panel"><div class="panel-head"><p class="panel-title">URL, endpoint &amp; parameter coverage</p><p class="panel-sub">tested counts by version</p></div>{coverage_chart}</div>
    <div class="panel"><div class="panel-head"><p class="panel-title">Vulnerability yield &amp; multi-endpoint chains</p><p class="panel-sub">true positives · verified chains · chain depth</p></div>{yield_chart}</div>
  </div>
  {coverage_table_html()}
</section>

<section aria-labelledby="charts-title">
  <div class="section-head">
    <h2 id="charts-title">Improvement over time</h2>
    <p class="section-note">Each bar is one benchmarked version. v5 added adaptive depth (two-tier reasoning, feedback mutation, novelty budget, state graph, oracles); v6 added map-first discovery and coverage metrics; v7 adds the event-driven planner, concurrent single-intent workers, dual asset/exploration graphs, anchors and evidence-bound findings with retesting.</p>
  </div>
  <div class="chart-grid">
    <div class="panel"><div class="panel-head"><p class="panel-title">Overall score</p><p class="panel-sub">average of 12 dimensions</p></div>{overall_chart}</div>
    <div class="panel"><div class="panel-head"><p class="panel-title">Wall time</p><p class="panel-sub">end-to-end seconds per benchmark run</p></div>{speed_chart}</div>
    <div class="panel"><div class="panel-head"><p class="panel-title">Token cost per true positive</p><p class="panel-sub">lower is better · includes reasoning tokens</p></div>{token_chart}</div>
    <div class="panel"><div class="panel-head"><p class="panel-title">Reporting quality</p><p class="panel-sub">structure, evidence, OWASP refs, security</p></div>{report_chart}</div>
  </div>
</section>

<section aria-labelledby="delta-title">
  <div class="section-head">
    <h2 id="delta-title">Updated vs not updated</h2>
    <p class="section-note">Direct score change from the previous benchmarked build ({esc(previous['version']) if previous else '-'}) to the updated build ({esc(latest['version'])}). Green = improvement, red = trade-off or regression.</p>
  </div>
  <div class="two-col">
    <div class="panel"><div class="panel-head"><p class="panel-title">Dimension delta graph</p><p class="panel-sub">{esc(previous['version']) if previous else '-'} → {esc(latest['version'])} · normalized 0-100 scores</p></div>{delta_chart}</div>
    <div class="panel">
      <h3>What the update changed</h3>
      <ul class="note-list">{''.join(f'<li>{esc(c)}</li>' for c in (next((x.get('changes') or [] for x in versions if x.get('version') == latest['version']), [])))}</ul>
      <p class="muted" style="font-size:12.5px;margin-top:12px">Benchmark note: v3+ deduplicates findings by root cause and auto-samples SecLists wordlists, so raw finding counts and tokens-per-finding are not directly comparable to v0-v2; v4 separates distinct root causes (SQL injection vs verbose SQL error disclosure) and reports occurrences instead of duplicating the same root cause. Token cost per payload and payloads per minute are shown alongside.</p>
    </div>
  </div>
</section>

<section aria-labelledby="scorecard-title">
  <div class="section-head">
    <h2 id="scorecard-title">Scorecard matrix</h2>
    <p class="section-note">Scores are 0-100. Cost dimensions (tokens, speed) are normalized against the best version in this matrix; the last two columns show score changes vs the previous build and vs the original baseline.</p>
  </div>
  <div class="table-wrap">
    <table>
      <caption>Dimension scores by version. Higher is better on every row.</caption>
      <thead><tr><th scope="col" class="sticky-col">Dimension</th>{''.join(f'<th scope="col">{esc(r["version"])}<span class="muted" style="font-weight:500;text-transform:none;letter-spacing:0"> · {esc(r.get("label", ""))}</span></th>' for r in rows)}<th scope="col">Δ latest vs prev</th><th scope="col">Δ latest vs base</th></tr></thead>
      <tbody>{''.join(score_rows_html)}{overall_row}</tbody>
    </table>
  </div>
</section>

<section aria-labelledby="raw-title">
  <div class="section-head">
    <h2 id="raw-title">Details &amp; validation</h2>
    <p class="section-note">Supporting raw metrics and capability checks, collapsed by default so the main dashboard stays concise. Expand only what you need.</p>
  </div>
  <details class="fold" aria-labelledby="raw-title">
    <summary>Raw benchmark metrics (all versions)</summary>
    <div class="fold-body table-wrap">
      <table>
        <caption>OWASP Juice Shop benchmark · search scenario is /rest/products/search?q=FUZZ (v0-v6: 2 rounds × 8 payloads; v7: CLI planner/worker task).</caption>
        <thead><tr><th scope="col" class="sticky-col">Metric</th>{''.join(f'<th scope="col">{esc(r["version"])}</th>' for r in rows)}</tr></thead>
        <tbody>{''.join(raw_rows_html)}</tbody>
      </table>
    </div>
  </details>
  <details class="fold">
    <summary>Capability validation &amp; deep discovery (v5+)</summary>
    <div class="fold-body">
      <div class="table-wrap">
        <table>
          <caption>Capabilities exercised by the local benchmark scenarios. ✓ = verified; - = not available in that version.</caption>
          <thead><tr><th scope="col" class="sticky-col">Capability</th>{''.join(f'<th scope="col">{esc(r["version"])}</th>' for r in rows)}</tr></thead>
          <tbody>{''.join(cap_rows)}</tbody>
        </table>
      </div>
      <div class="table-wrap" style="margin-top:12px">
        <table>
          <caption>Deep discovery &amp; agent orchestration capabilities: measured from run artifacts, not claimed from CLI help.</caption>
          <thead><tr><th scope="col" class="sticky-col">Discovery capability</th>{''.join(f'<th scope="col">{esc(r["version"])}</th>' for r in rows)}</tr></thead>
          <tbody>{''.join(disc_cap_rows)}</tbody>
        </table>
      </div>
    </div>
  </details>
  <details class="fold">
    <summary>Upgrade timeline</summary>
    <div class="fold-body timeline" style="padding:16px">{''.join(timeline_html)}</div>
  </details>
</section>

<section aria-labelledby="method-title">
  <div class="section-head">
    <h2 id="method-title">Method, references & scope</h2>
    <p class="section-note">Everything ran against a local Docker instance of OWASP Juice Shop on 127.0.0.1. Use Zipia only on systems you are authorized to test.</p>
  </div>
  <div class="two-col">
    <div class="panel">
      <h3>Scenarios & metric definitions</h3>
      <ul class="note-list">
        <li><strong>search (v0-v6)</strong>: <code>/rest/products/search?q=FUZZ</code> · 2 adaptive rounds × 8 payloads.</li>
        <li><strong>search (v7)</strong>: same target through the CLI event-driven planner/worker task mode (black-box goal only; no vulnerability class or expected answer passed).</li>
        <li><strong>Ground truth</strong>: SQLite SQL injection + verbose database error disclosure, evaluated after the run by the external harness.</li>
        <li><strong>auth</strong>: JSON API auto-login as a seeded Juice Shop account.</li>
        <li><strong>authz</strong>: <code>/rest/basket/FUZZ</code> plus fixed URL <code>/rest/basket/1</code>, with admin, secondary user and anonymous identities.</li>
        <li><strong>register / silent</strong>: automatic JSON account registration for two identities; <code>--silent</code> dry-run with zero stderr lines.</li>
        <li><strong>Coverage counts</strong>: URLs mapped/tested, endpoints mapped/tested, URL parameters mapped/tested, parameters mapped/tested, endpoint/parameter coverage, custom headers mapped.</li>
        <li><strong>Vulnerability yield</strong>: total true positives (search + authz) and increase vs v5 / v6.</li>
        <li><strong>Multi-endpoint chains</strong>: verified chain depth and number of verified multi-endpoint chains from the exploration/asset graph connectivity (mapped chain depth shows hypothesized surface chains).</li>
        <li><strong>Noise / tokens</strong>: false-positive rate, candidate hit rate, baseline-like filtering; total tokens ÷ true positives including reasoning tokens.</li>
      </ul>
    </div>
    <div class="panel">
      <h3>Validation references</h3>
      <ul class="refs">{refs_html}</ul>
      <p class="muted" style="margin:14px 0 0;font-size:12.5px">Reproduce with <code>python3 benchmark/bench.py --version vN</code> then <code>python3 benchmark/build_dashboard.py</code>. Artifacts live under <code>benchmark/runs/&lt;version&gt;/</code>.</p>
    </div>
  </div>
</section>
</main>

<footer>Generated {esc(generated)} · <a href="{esc(benchmark_link)}">Benchmark dashboard link</a> · configurable via --benchmark-link / ZIPIA_BENCHMARK_LINK / benchmark/config.json · local authorized lab only.</footer>
</div>
</body>
</html>"""
    return body


def build_markdown(matrix: Dict[str, Any], rows: List[Dict[str, Any]]) -> str:
    lines = ["# zipia Benchmark Matrix", "", "| Metric | " + " | ".join(r["version"] for r in rows) + " |", "| --- |" + " --- |" * len(rows)]
    fields = [
        ("Overall score", "overall_score", 1),
        ("Noise control", "noise_control_score", 1),
        ("Coverage", "coverage_score", 1),
        ("Creativity", "creative_score", 1),
        ("Chaining", "chaining_score", 1),
        ("Works as supposed", "works_score", 1),
        ("Silence", "silence_score", 1),
        ("Reporting", "report_score", 1),
        ("True positives (search)", "true_positives_search", 0),
        ("True positives (authz)", "authz_true_positives", 0),
        ("Total true positives", "true_positives_total", 0),
        ("TP increase vs v5", "true_positives_increase_vs_v5", 0),
        ("TP increase vs v6", "true_positives_increase_vs_v6", 0),
        ("False positives (search)", "false_positives_search", 0),
        ("URLs mapped", "urls_mapped", 0),
        ("URLs tested", "urls_tested", 0),
        ("Endpoints mapped", "endpoints_mapped", 0),
        ("Endpoints tested", "endpoints_tested", 0),
        ("Endpoint coverage", "endpoint_coverage", 2),
        ("URL parameters mapped", "url_parameters_mapped", 0),
        ("URL parameters tested", "url_parameters_tested", 0),
        ("Parameters mapped", "parameters_mapped", 0),
        ("Parameters tested", "parameters_tested", 0),
        ("Parameter coverage", "parameter_coverage", 2),
        ("Custom headers mapped", "custom_headers_mapped", 0),
        ("Multi-endpoint chain depth", "multi_endpoint_chain_depth", 0),
        ("Multi-endpoint chains verified", "multi_endpoint_chains", 0),
        ("Mapped chain depth", "mapped_chain_depth", 0),
        ("Tokens total", "tokens_total", 0),
        ("Tokens / true positive", "tokens_per_true_positive", 0),
        ("Wall time (s)", "wall_seconds", 1),
        ("Payloads / s", "payloads_per_second", 2),
        ("True positives / min", "true_positives_per_minute", 2),
        ("Categories tested", "categories_count", 0),
        ("Novelty mean score", "novelty_mean", 3),
        ("High-novelty ratio", "novelty_high_ratio", 2),
        ("Feedback items", "feedback_items", 0),
        ("Feedback-guided rounds", "feedback_guided_rounds", 0),
        ("Deterministic feedback mutations", "deterministic_mutations_executed", 0),
        ("Reasoning escalations", "reasoning_escalations", 0),
        ("State graph nodes", "state_graph_nodes", 0),
        ("State graph edges", "state_graph_edges", 0),
        ("State graph sequences", "state_graph_sequences", 0),
        ("Oracle checks", "oracle_checks", 0),
        ("Oracle confirmed", "oracle_confirmed", 0),
        ("Auto login", "auto_login", "bool"),
        ("Auto register", "auto_register", "bool"),
        ("Authz differential", "authz_differential", "bool"),
        ("Fixed-URL BOLA", "fixed_url_bola", "bool"),
        ("Silent mode", "silent_supported", "bool"),
        ("Reporting score", "report_score", 1),
    ]
    for label, key, digits in fields:
        cells = []
        for r in rows:
            v = r.get(key)
            if isinstance(v, bool) or digits == "bool":
                cells.append("yes" if v else "no")
            elif isinstance(v, (int, float)):
                cells.append(fmt_num(round(v, digits) if isinstance(digits, int) else v, digits if isinstance(digits, int) else 1))
            else:
                cells.append("-")
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    lines.append("")
    lines.append(f"_Generated {datetime.now(timezone.utc).isoformat()} against OWASP Juice Shop v{matrix.get('benchmark', {}).get('juice_shop_version', '?')}._")
    return "\n".join(lines) + "\n"


def main() -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Build benchmark dashboard HTML and MATRIX.md")
    ap.add_argument("--benchmark-link", help="configurable benchmark/dashboard link (default from ZIPIA_BENCHMARK_LINK or benchmark/config.json)")
    args = ap.parse_args()
    benchmark_link = resolve_benchmark_link(args.benchmark_link)
    if not os.path.exists(MATRIX_PATH):
        raise SystemExit("matrix.json not found - run benchmark/bench.py first")
    matrix = json.load(open(MATRIX_PATH, encoding="utf-8"))
    rows = compute_scores(matrix.get("versions") or [])
    html_text = build_html(matrix, rows, benchmark_link=benchmark_link)
    with open(HTML_PATH, "w", encoding="utf-8") as fh:
        fh.write(html_text)
    with open(MD_PATH, "w", encoding="utf-8") as fh:
        fh.write(build_markdown(matrix, rows))
    root_copy = os.path.join(os.path.dirname(BENCH), "benchmark.html")
    try:
        with open(root_copy, "w", encoding="utf-8") as fh:
            fh.write(html_text)
    except OSError:
        pass
    print(f"Wrote {HTML_PATH}")
    print(f"Wrote {MD_PATH}")
    for r in rows:
        print(f"{r['version']}: overall={r['overall_score']} scores={r['scores']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
