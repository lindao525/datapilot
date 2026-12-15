"""Inert SVG from the finite chart contract; no SVG, CSS or attributes from a model."""

from html import escape

from datapilot.charts.models import Chart
from datapilot.reports.models import LEGACY_VERSION, SUPPORTED_VERSIONS, VERSION

BLUE = "#245bc1"
TEAL = "#197c75"
RED = "#a33a43"
INK = "#152b43"
GRID = "#d9e2ee"


def _e(value):
    text = "".join(
        f"\\u{ord(char):04x}"
        if ord(char) < 32
        or ord(char) == 127
        or char in "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
        else char
        for char in str(value)
    )
    return escape(text, quote=True)


def _n(value):
    # Chart.model_validate has already bounded every coordinate to finite [0, 1].
    return format(float(value), ".6f").rstrip("0").rstrip(".") or "0"


def _x(position):
    return _n(3 + 94 * position) + "%"


def render_svg(
    chart: Chart | dict, *, standalone: bool = True, report_version: str = VERSION
) -> bytes:
    if report_version not in SUPPORTED_VERSIONS:
        raise ValueError("unsupported report version")
    readable = report_version != LEGACY_VERSION
    chart = Chart.model_validate(chart)
    kind = (
        {
            "grouped_bar": "分组条形图",
            "period_comparison": "本期与基期对比图",
            "contribution_bar": "变化贡献图",
            "time_series": "期间趋势图",
        }[chart.type]
        if readable
        else chart.type
    )
    unit = (
        {"CNY_cent": "分", "CNY": "元", "orders": "单", "ratio": "比例"}[chart.metric.unit]
        if readable
        else chart.metric.unit
    )
    trend = chart.type == "time_series"
    height = 280 if trend else max(136, 72 + 34 * len(chart.points))
    identifier = "plot-" + chart.id
    nodes = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="800" '
        f'height="{height}" role="img" aria-labelledby="{identifier}-title" '
        f'aria-describedby="{identifier}-desc" class="plot">',
        f'<title id="{identifier}-title">{_e(chart.title)}</title>',
        f'<desc id="{identifier}-desc">{_e(kind)}；单位{_e(unit)}。'
        "精确数值、缺失原因及来源见报告中的完整明细表。负值保留方向，缺期不补零。</desc>",
    ]
    if trend:
        top, bottom = 34, 220

        def y(position):
            return _n(bottom - (bottom - top) * position)

        for tick in chart.axis.ticks:
            nodes += [
                f'<line x1="3%" x2="97%" y1="{y(tick.position)}" '
                f'y2="{y(tick.position)}" stroke="{GRID}"/>',
                f'<text x="3%" y="{_n(float(y(tick.position)) - 5)}" '
                f'font-size="12" fill="{INK}">{_e(tick.label)}</text>',
            ]
        points = {point.key: point for point in chart.points}
        for link in chart.links:
            left, right = points[link.from_key], points[link.to_key]
            nodes.append(
                f'<line x1="{_x(left.x)}" x2="{_x(right.x)}" '
                f'y1="{y(left.position)}" y2="{y(right.position)}" '
                f'stroke="{BLUE}" stroke-width="2"/>'
            )
        for point in chart.points:
            if point.position is not None:
                nodes.append(
                    f'<circle cx="{_x(point.x)}" cy="{y(point.position)}" '
                    f'r="4" fill="{BLUE}"><title>{_e(point.label)}：'
                    f"{_e(point.display)}</title></circle>"
                )
            else:
                nodes.append(
                    f'<text x="{_x(point.x)}" y="245" text-anchor="middle" '
                    f'font-size="12" fill="{INK}">缺失</text>'
                )
        if chart.points:
            for point, anchor in ((chart.points[0], "start"), (chart.points[-1], "end")):
                nodes.append(
                    f'<text x="{_x(point.x)}" y="265" text-anchor="{anchor}" '
                    f'font-size="12" fill="{INK}">{_e(point.period.start)}</text>'
                )
    else:
        bottom = height - 28
        for tick in chart.axis.ticks:
            anchor = "start" if tick.position == 0 else "end" if tick.position == 1 else "middle"
            nodes += [
                f'<line x1="{_x(tick.position)}" x2="{_x(tick.position)}" '
                f'y1="24" y2="{bottom}" stroke="{GRID}"/>',
                f'<text x="{_x(tick.position)}" y="16" '
                f'text-anchor="{anchor}" '
                f'font-size="12" fill="{INK}">{_e(tick.label)}</text>',
            ]
        nodes.append(
            f'<line x1="{_x(chart.axis.zero)}" x2="{_x(chart.axis.zero)}" '
            f'y1="24" y2="{bottom}" stroke="{INK}" stroke-width="1.5"/>'
        )
        for index, point in enumerate(chart.points):
            series_label = (
                {"value": "观测值", "current": "本期", "baseline": "基期"}[point.series]
                if readable
                else point.series
            )
            y = 40 + 34 * index
            if point.position is not None:
                start = min(point.position, chart.axis.zero)
                width = abs(point.position - chart.axis.zero) * 94
                color = (
                    TEAL
                    if point.series == "baseline"
                    else (RED if point.position < chart.axis.zero else BLUE)
                )
                if point.position == chart.axis.zero:
                    nodes.append(
                        f'<circle cx="{_x(point.position)}" cy="{y}" r="3" '
                        f'fill="{color}"><title>{_e(point.label)}：0</title></circle>'
                    )
                else:
                    nodes.append(
                        f'<rect x="{_x(start)}" y="{y - 6}" width="{_n(width)}%" '
                        f'height="12" fill="{color}" '
                        f'fill-opacity="{"0.35" if point.series == "baseline" else "1"}" '
                        f'stroke="{color}"><title>{_e(point.label)}：'
                        f"{_e(point.display)}</title></rect>"
                    )
            nodes.append(
                f'<text x="3%" y="{y + 18}" font-size="12" fill="{INK}">'
                f"{_e(point.label[:28])}{'…' if len(point.label) > 28 else ''} · "
                f"{_e(series_label)} · {_e(point.display)}</text>"
            )
    if not chart.points:
        nodes.append(
            f'<text x="3%" y="70" font-size="12" fill="{INK}">'
            f"无可绘制分组：{_e('没有分组数据' if readable else chart.reason)}</text>"
        )
    nodes.append("</svg>")
    # A standalone export keeps its fixed intrinsic width; the HTML class makes
    # percentage x coordinates responsive while preserving a 12px text size.
    return "".join(nodes).encode("utf-8")
