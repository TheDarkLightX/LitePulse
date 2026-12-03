#!/usr/bin/env python3
"""Draw the comparison's figure from a report summary: one row per kind of request."""

import argparse
import json
import math
from pathlib import Path
import sys
from xml.sax.saxutils import escape

SUMMARY_SCHEMA = "litepulse-compare-summary-v1"
NS_PER_MS = 1_000_000  # SI conversion.
ROLES = ("upstream", "candidate")

# Rows are drawn in this order, which is fixed in advance and never depends on the results.
GROUPS = (
    (("E1", "warm"), "State, asked again"),
    (("E3", "cold"), "State, asked for the first time"),
    (("E4", "head_change"), "First read after a new block"),
    (("E2", "cold"), "Blocks, receipts, logs and fees, first request"),
    (("E2", "warm"), "Blocks, receipts, logs and fees, asked again"),
)
SCENARIOS = (
    ("balance", "Balance"),
    ("nonce", "Nonce"),
    ("storage", "Storage slot"),
    ("code", "Contract code"),
    ("token_balance", "Token balance (call)"),
    ("router_quote", "Swap quote (call)"),
    ("estimate_transfer", "Gas estimate, plain transfer"),
    ("block", "Block by hash"),
    ("receipt", "Transaction receipt"),
    ("logs", "Logs of one block"),
    ("fee_history", "Fee history"),
)
VERDICTS = {
    "at least 2x faster": "at least 2× faster",
    "faster": "faster",
    "slower": "slower",
    "no difference shown": "no difference shown",
}

# Colours: a two-series categorical palette, blue then orange, with each mode's own steps.
# Both pairs pass a colour-vision-deficiency separation check against their surface; the
# orange is below 3:1 contrast on white, so every value it marks is also printed as text.
THEMES = {
    "light": {"surface": "#ffffff", "border": "#e7e7e7", "ink": "#191919", "muted": "#666666",
              "grid": "#e7e7e7", "axis": "#c2c2c2", "candidate": "#257de0", "upstream": "#f47230"},
    "dark": {"surface": "#191919", "border": "#303030", "ink": "#efefef", "muted": "#9c9c9c",
             "grid": "#303030", "axis": "#474747", "candidate": "#338ced", "upstream": "#e76624"},
}

# Geometry in CSS pixels. Text widths are not measured, so columns are sized for the longest
# label in SCENARIOS and for seven-character numbers at the body size.
WIDTH = 960
MARGIN = 24
LABEL_WIDTH = 204
PLOT_LEFT = MARGIN + LABEL_WIDTH
PLOT_WIDTH = 330
COLUMNS = (("Go ms", 58), ("Rust ms", 62), ("Go ÷ Rust", 70), ("95% interval", 92), ("Verdict", 120))
ROW = 24
GROUP_GAP = 30
HEAD = 104
FOOT = 74
DOT_RADIUS = 5  # A marker of at least 8 px across.
RING = 2  # Surface-coloured ring that keeps a dot legible where it meets the connector.
FONT = "system-ui, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"
BODY = 12.5
SMALL = 11.5


def milliseconds(nanoseconds):
    value = nanoseconds / NS_PER_MS
    if value >= 100:
        return f"{value:,.0f}"
    return f"{value:.1f}" if value >= 10 else f"{value:.2f}"


def multiple(ratio):
    # Two significant figures from 2 upward; below 2 a third, so that 1.96 is not shown as 2.0.
    if round(ratio, 1) >= 10:
        return f"{ratio:.0f}×"
    return f"{ratio:.1f}×" if round(ratio, 2) >= 2 else f"{ratio:.2f}×"


def rows(summary):
    """Every kind of request with a compared pair, in the fixed order; none is left out."""
    strata = [row for row in summary["strata"] if row["compared"] > 0]
    group_order = {key: index for index, (key, _) in enumerate(GROUPS)}
    scenario_order = {name: index for index, (name, _) in enumerate(SCENARIOS)}
    titles, names = dict(GROUPS), dict(SCENARIOS)

    def position(row):
        group = (row["endpoint"], row["phase"])
        return (group_order.get(group, len(GROUPS)), group,
                scenario_order.get(row["scenario"], len(SCENARIOS)), row["scenario"], row["method"])

    grouped = []
    for row in sorted(strata, key=position):
        group = (row["endpoint"], row["phase"])
        title = titles.get(group, f"{row['endpoint']} {row['phase']}")
        if not grouped or grouped[-1][0] != title:
            grouped.append((title, []))
        # A kind this table does not name keeps its raw name instead of disappearing.
        name = names.get(row["scenario"], f"{row['scenario']} ({row['method']})")
        grouped[-1][1].append((name, row))
    return grouped


def decades(grouped):
    values = [row[f"{role}_latency_ns"]["median"] / NS_PER_MS for _, items in grouped for _, row in items
              for role in ROLES]
    return math.floor(math.log10(min(values))), math.ceil(math.log10(max(values)))


def render(summary, theme, upstream_name, candidate_name, source):
    if summary.get("schema") != SUMMARY_SCHEMA:
        raise ValueError("expected a comparison summary")
    grouped = rows(summary)
    if not grouped:
        raise ValueError("the summary has no compared pairs to draw")
    colors = THEMES[theme]
    suppressed = summary.get("speed_ratio_suppression")
    low, high = decades(grouped)
    count = sum(len(items) for _, items in grouped)
    height = HEAD + count * ROW + len(grouped) * GROUP_GAP + FOOT
    pairs = [row["compared"] for _, items in grouped for _, row in items]
    spread = f"{min(pairs):,}" if min(pairs) == max(pairs) else f"{min(pairs):,} to {max(pairs):,}"

    def x(value_ms):
        return PLOT_LEFT + (math.log10(value_ms) - low) / (high - low) * PLOT_WIDTH

    def text(px, py, content, *, size=BODY, fill="ink", anchor="start", weight=None, numeric=False):
        attributes = [f'x="{px:.1f}"', f'y="{py:.1f}"', f'font-size="{size}"', f'fill="{colors[fill]}"']
        if anchor != "start":
            attributes.append(f'text-anchor="{anchor}"')
        if weight:
            attributes.append(f'font-weight="{weight}"')
        if numeric:
            attributes.append('style="font-variant-numeric: tabular-nums"')
        return f"<text {' '.join(attributes)}>{escape(content)}</text>"

    title = f"Median response time for each kind of request: {upstream_name} and {candidate_name}"
    subtitle = (f"Milliseconds on a logarithmic scale; lower is faster. {spread} paired requests per kind, "
                "each pair answered at the same block with equal results.")
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" viewBox="0 0 {WIDTH} {height}" '
        f'role="img" aria-labelledby="chart-title chart-desc" font-family="{FONT}">',
        f'<title id="chart-title">{escape(title)}</title>',
        f'<desc id="chart-desc">{escape(subtitle)} The same values are in the results table.</desc>',
        f'<rect x="0.5" y="0.5" width="{WIDTH - 1}" height="{height - 1}" rx="8" fill="{colors["surface"]}" '
        f'stroke="{colors["border"]}"/>',
        text(MARGIN, 34, title, size=15, weight=600),
        text(MARGIN, 54, subtitle, size=SMALL, fill="muted"),
    ]

    # Legend: a dot beside each name, so identity never rests on colour alone.
    legend_y = 78
    cursor = PLOT_LEFT
    for role, name in (("candidate", candidate_name), ("upstream", upstream_name)):
        out.append(f'<circle cx="{cursor + DOT_RADIUS}" cy="{legend_y - 4}" r="{DOT_RADIUS}" fill="{colors[role]}"/>')
        out.append(text(cursor + 2 * DOT_RADIUS + 6, legend_y, name, size=SMALL))
        cursor += 2 * DOT_RADIUS + 6 + 7 * len(name) + 22

    column_right = []
    edge = PLOT_LEFT + PLOT_WIDTH + 14
    for label, width in COLUMNS:
        edge += width
        column_right.append(edge)
    top = HEAD
    bottom = height - FOOT
    for exponent in range(low, high + 1):
        gx = x(10 ** exponent)
        out.append(f'<line x1="{gx:.1f}" y1="{top}" x2="{gx:.1f}" y2="{bottom}" stroke="{colors["grid"]}"/>')
        tick = f"{10 ** exponent:,}" if exponent >= 0 else f"{10 ** exponent:.{-exponent}f}"
        out.append(text(gx, bottom + 16, tick, size=SMALL, fill="muted", anchor="middle", numeric=True))
    out.append(text(PLOT_LEFT + PLOT_WIDTH / 2, bottom + 34, "median response time, ms", size=SMALL,
                    fill="muted", anchor="middle"))
    for (label, _), right in zip(COLUMNS[:4], column_right):
        out.append(text(right, top - 8, label, size=SMALL, fill="muted", anchor="end"))
    out.append(text(column_right[3] + 14, top - 8, COLUMNS[4][0], size=SMALL, fill="muted"))

    y = top
    for group_title, items in grouped:
        y += GROUP_GAP
        out.append(text(MARGIN, y - 10, group_title, size=SMALL, fill="muted", weight=600))
        out.append(f'<line x1="{MARGIN}" y1="{y - 3}" x2="{WIDTH - MARGIN}" y2="{y - 3}" stroke="{colors["grid"]}"/>')
        for name, row in items:
            middle = y + ROW / 2
            baseline = middle + 4
            medians = {role: row[f"{role}_latency_ns"]["median"] for role in ROLES}
            points = {role: x(medians[role] / NS_PER_MS) for role in ROLES}
            out.append(text(MARGIN, baseline, name))
            out.append(f'<line x1="{min(points.values()):.1f}" y1="{middle}" x2="{max(points.values()):.1f}" '
                       f'y2="{middle}" stroke="{colors["axis"]}" stroke-width="2" stroke-linecap="round"/>')
            for role in ROLES:
                out.append(f'<circle cx="{points[role]:.1f}" cy="{middle}" r="{DOT_RADIUS}" fill="{colors[role]}" '
                           f'stroke="{colors["surface"]}" stroke-width="{RING}"/>')
            for role, right in zip(ROLES, column_right):
                out.append(text(right, baseline, milliseconds(medians[role]), anchor="end", numeric=True))
            ratio, interval = row["ratio_of_medians"], row["bootstrap_95"]
            decided = row["verdict"] == "at least 2x faster" and not suppressed and interval is not None
            out.append(text(column_right[2], baseline, "—" if ratio is None else multiple(ratio), anchor="end",
                            numeric=True, weight=600 if decided else None))
            out.append(text(column_right[3], baseline,
                            "—" if interval is None else f"{multiple(interval[0])[:-1]}–{multiple(interval[1])}",
                            anchor="end", numeric=True, fill="muted"))
            verdict = verdict_words(row, suppressed)
            out.append(text(column_right[3] + 14, baseline, verdict, weight=600 if decided else None,
                            fill="ink" if decided or row["verdict"] == "slower" else "muted"))
            y += ROW

    note = ("“At least 2× faster” is said only where the lower ends of two 95% intervals both reach 2. "
            "Go ÷ Rust above 1 means the Rust service answered sooner.")
    out.append(text(MARGIN, height - 14, f"{note} Source: {source}", size=10.5, fill="muted"))
    out.append("</svg>")
    return "\n".join(out) + "\n"


def verdict_words(row, suppressed):
    if suppressed:
        return "not ranked"
    if row["bootstrap_95"] is None:
        return "too few pairs"
    return VERDICTS.get(row["verdict"], row["verdict"])


def table(summary, upstream_name, candidate_name):
    """The figure's rows as a Markdown table: the same kinds, order, rounding and words."""
    if summary.get("schema") != SUMMARY_SCHEMA:
        raise ValueError("expected a comparison summary")
    suppressed = summary.get("speed_ratio_suppression")
    lines = [f"| Request | {upstream_name}, median ms | {candidate_name}, median ms | Go ÷ Rust | 95% interval | Verdict | Pairs |",
             "|---|---:|---:|---:|---:|---|---:|"]
    for title, items in rows(summary):
        lines.append(f"| **{title}** | | | | | | |")
        for name, row in items:
            ratio, interval = row["ratio_of_medians"], row["bootstrap_95"]
            decided = row["verdict"] == "at least 2x faster" and not suppressed and interval is not None
            words = verdict_words(row, suppressed)
            lines.append("| " + " | ".join((
                name,
                *(milliseconds(row[f"{role}_latency_ns"]["median"]) for role in ROLES),
                "—" if ratio is None else f"**{multiple(ratio)}**" if decided else multiple(ratio),
                "—" if interval is None else f"{multiple(interval[0])[:-1]}–{multiple(interval[1])}",
                f"**{words}**" if decided else words,
                f"{row['compared']:,}",
            )) + " |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("summary", type=Path, help="summary.json from bench/report.py")
    parser.add_argument("--out", type=Path, required=True, help="folder for comparison-light.svg and comparison-dark.svg")
    parser.add_argument("--upstream-name", default="Go service")
    parser.add_argument("--candidate-name", default="LitePulse (Rust)")
    parser.add_argument("--source", default="summary.json", help="how the figure names its data")
    parser.add_argument("--table", type=Path, help="also write the rows as a Markdown table to this file")
    args = parser.parse_args(argv)
    try:
        summary = json.loads(args.summary.read_text(encoding="utf-8"))
        args.out.mkdir(parents=True, exist_ok=True)
        for theme in THEMES:
            (args.out / f"comparison-{theme}.svg").write_text(
                render(summary, theme, args.upstream_name, args.candidate_name, args.source), encoding="utf-8")
        if args.table:
            args.table.write_text(table(summary, args.upstream_name, args.candidate_name), encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"chart: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
