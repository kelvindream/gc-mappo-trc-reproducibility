from __future__ import annotations

import html
import json
import math
import os
import re
import tempfile
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any


DEFAULT_TOLERANCE_PT = 1.5
DEFAULT_GUTTER_TOLERANCE_PT = 1.5


class PanelAlignmentError(RuntimeError):
    pass


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        temporary.replace(path)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def _alphabetic_id(index: int) -> str:
    result = ""
    value = index + 1
    while value:
        value, remainder = divmod(value - 1, 26)
        result = chr(ord("a") + remainder) + result
    return result


def _font_is_bold(weight: Any) -> bool:
    if isinstance(weight, (int, float)):
        return float(weight) >= 600
    return str(weight).lower() in {"bold", "semibold", "demibold", "heavy", "black"}


def _panel_label_anchor(axis: Any) -> tuple[str, list[float]] | None:
    for artist in axis.texts:
        label = artist.get_text().strip()
        if not re.fullmatch(r"[a-z]", label) or not _font_is_bold(artist.get_fontweight()):
            continue
        display = artist.get_transform().transform(artist.get_position())
        axes_xy = axis.transAxes.inverted().transform(display)
        if not (-0.35 <= axes_xy[0] <= 0.2 and 0.8 <= axes_xy[1] <= 1.35):
            continue
        inches = axis.figure.dpi_scale_trans.inverted().transform(display)
        return label, [float(inches[0] * 72), float(inches[1] * 72)]
    return None


def _normalise_groups(raw_groups: Sequence[Any] | None, prefix: str) -> list[dict[str, Any]]:
    groups = []
    for index, raw_group in enumerate(raw_groups or (), 1):
        if isinstance(raw_group, Mapping):
            panel_ids = raw_group.get("panels", ())
            group_id = str(raw_group.get("id") or f"{prefix}-{index}")
        else:
            panel_ids = raw_group
            group_id = f"{prefix}-{index}"
        if isinstance(panel_ids, (str, bytes)):
            raise ValueError(f"{prefix} group {group_id} must list panel ids")
        panel_ids = [str(panel_id) for panel_id in panel_ids]
        if len(panel_ids) < 2 or len(panel_ids) != len(set(panel_ids)):
            raise ValueError(f"{prefix} group {group_id} must contain distinct panel ids")
        groups.append({"id": group_id, "panels": panel_ids})
    return groups


def _inferred_groups(panels: Sequence[dict[str, Any]], orientation: str) -> list[dict[str, Any]]:
    grouped: dict[tuple[Any, ...], list[str]] = defaultdict(list)
    for panel in panels:
        if orientation == "row":
            key = (panel.get("grid_id"), panel.get("row_start"), panel.get("row_stop"))
        else:
            key = (panel.get("grid_id"), panel.get("col_start"), panel.get("col_stop"))
        if any(value is None for value in key):
            continue
        grouped[key].append(panel["id"])
    return [
        {"id": f"inferred-{orientation}-{index}", "panels": panel_ids}
        for index, panel_ids in enumerate((ids for ids in grouped.values() if len(ids) >= 2), 1)
    ]


def _normalise_exemptions(exemptions: Sequence[Mapping[str, Any]], known_ids: set[str]) -> list[dict[str, Any]]:
    allowed = {"row", "column", "panel-width", "horizontal-gutter",
               "vertical-gutter", "panel-label", "all"}
    result = []
    for index, exemption in enumerate(exemptions, 1):
        panels = exemption.get("panels", ())
        checks = exemption.get("checks", ())
        if isinstance(panels, str):
            panels = [panels]
        if isinstance(checks, str):
            checks = [checks]
        panels = [str(panel) for panel in panels]
        checks = [str(check) for check in checks]
        reason = str(exemption.get("reason") or "").strip()
        if not panels or not set(panels) <= known_ids:
            raise ValueError(f"exemption {index} must reference known panels")
        if not checks or not set(checks) <= allowed:
            raise ValueError(f"exemption {index} has invalid checks")
        if not reason:
            raise ValueError(f"exemption {index} needs a non-empty reason")
        result.append({"panels": panels, "checks": checks, "reason": reason})
    return result


def _is_exempt(exemptions: Sequence[Mapping[str, Any]], panel_id: str, check: str) -> bool:
    return any(
        panel_id in exemption["panels"]
        and (check in exemption["checks"] or "all" in exemption["checks"])
        for exemption in exemptions
    )


def _spread(values: Mapping[str, float]) -> float:
    return max(values.values()) - min(values.values()) if values else 0.0


def _finding(kind: str, group_id: str, panels: Sequence[str], tolerance: float,
             metrics: Mapping[str, Mapping[str, float]], message: str,
             severity: str = "FAIL") -> dict[str, Any]:
    return {
        "severity": severity,
        "kind": kind,
        "group": group_id,
        "panels": list(panels),
        "message": message,
        "tolerance_pt": tolerance,
        "metric_spreads_pt": {name: round(_spread(values), 6) for name, values in metrics.items()},
        "values_pt": {
            name: {panel: round(value, 6) for panel, value in values.items()}
            for name, values in metrics.items()
        },
    }


def _write_overlay(report: Mapping[str, Any], path: Path) -> None:
    layout = report["layout"]
    width = layout["figure"]["width_pt"]
    height = layout["figure"]["height_pt"]
    failed = {
        panel for finding in report["findings"] if finding["severity"] == "FAIL"
        for panel in finding.get("panels", ())
    }
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}pt" height="{height}pt" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
    ]
    for panel in layout["panels"]:
        left, bottom, right, top = panel["bbox_pt"]
        y = height - top
        color = "#d7191c" if panel["id"] in failed else "#2c7bb6"
        lines.append(
            f'<rect x="{left:.3f}" y="{y:.3f}" width="{right-left:.3f}" '
            f'height="{top-bottom:.3f}" fill="none" stroke="{color}" stroke-width="1.2"/>'
        )
        lines.append(
            f'<text x="{left+2:.3f}" y="{y+10:.3f}" font-family="Arial, sans-serif" '
            f'font-size="8" fill="{color}">{html.escape(panel["id"])}</text>'
        )
    lines.append(f'<text x="4" y="{height-5:.3f}" font-family="Arial, sans-serif" font-size="7">{report["verdict"]}</text>')
    lines.append("</svg>")
    _atomic_write(path, "\n".join(lines) + "\n")


def require_matplotlib_panel_alignment(
    fig: Any,
    *,
    json_out: str | Path | None,
    overlay_svg: str | Path | None,
    tolerance_pt: float,
    gutter_tolerance_pt: float,
    require_panel_labels: bool,
    strict: bool,
    row_groups: Sequence[Any] | None = None,
    column_groups: Sequence[Any] | None = None,
    exemptions: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    if tolerance_pt < 0 or gutter_tolerance_pt < 0:
        raise ValueError("alignment tolerances must be non-negative")

    fig.canvas.draw()
    width_in, height_in = (float(value) for value in fig.get_size_inches())
    width_pt, height_pt = width_in * 72, height_in * 72
    panels = []
    seen_subplot_cells = set()
    grid_ids: dict[int, str] = {}
    for axis in fig.axes:
        if not axis.get_visible() or str(axis.get_label() or "").startswith("<colorbar"):
            continue
        try:
            subplot_spec = axis.get_subplotspec()
        except AttributeError:
            subplot_spec = None
        if subplot_spec is not None:
            subplot_key = (id(subplot_spec.get_gridspec()), int(subplot_spec.num1), int(subplot_spec.num2))
            if subplot_key in seen_subplot_cells:
                continue
            seen_subplot_cells.add(subplot_key)
        panel_id = _alphabetic_id(len(panels))
        position = axis.get_position(original=False)
        panel = {
            "id": panel_id,
            "bbox_pt": [position.x0 * width_pt, position.y0 * height_pt,
                        position.x1 * width_pt, position.y1 * height_pt],
        }
        if subplot_spec is not None:
            grid_spec = subplot_spec.get_gridspec()
            grid_key = id(grid_spec)
            grid_ids.setdefault(grid_key, f"matplotlib-grid-{len(grid_ids) + 1}")
            panel.update({
                "grid_id": grid_ids[grid_key],
                "row_start": int(subplot_spec.rowspan.start),
                "row_stop": int(subplot_spec.rowspan.stop),
                "col_start": int(subplot_spec.colspan.start),
                "col_stop": int(subplot_spec.colspan.stop),
            })
        label_anchor = _panel_label_anchor(axis)
        if label_anchor is not None:
            panel["panel_label"], panel["panel_label_anchor_pt"] = label_anchor
        panels.append(panel)

    row_groups_normalised = _normalise_groups(row_groups, "row") or _inferred_groups(panels, "row")
    column_groups_normalised = _normalise_groups(column_groups, "column") or _inferred_groups(panels, "column")
    known_ids = {panel["id"] for panel in panels}
    for group in [*row_groups_normalised, *column_groups_normalised]:
        missing = set(group["panels"]) - known_ids
        if missing:
            raise ValueError(f"group {group['id']} references unknown panels: {', '.join(sorted(missing))}")
    exemptions_normalised = _normalise_exemptions(exemptions, known_ids)
    layout = {
        "schema_version": 1,
        "backend": "python-matplotlib",
        "figure": {"width_pt": width_pt, "height_pt": height_pt},
        "panels": panels,
        "row_groups": row_groups_normalised,
        "column_groups": column_groups_normalised,
        "exemptions": exemptions_normalised,
    }

    findings = []
    comparisons = 0
    panel_map = {panel["id"]: panel for panel in panels}
    for orientation, groups, check_name in (
        ("row", row_groups_normalised, "row"),
        ("column", column_groups_normalised, "column"),
    ):
        for group in groups:
            panel_ids = [panel_id for panel_id in group["panels"]
                         if not _is_exempt(exemptions_normalised, panel_id, check_name)]
            if len(panel_ids) < 2:
                continue
            comparisons += 1
            boxes = {panel_id: panel_map[panel_id]["bbox_pt"] for panel_id in panel_ids}
            if orientation == "row":
                metrics = {
                    "top": {panel: box[3] for panel, box in boxes.items()},
                    "bottom": {panel: box[1] for panel, box in boxes.items()},
                    "height": {panel: box[3] - box[1] for panel, box in boxes.items()},
                }
            else:
                metrics = {
                    "left": {panel: box[0] for panel, box in boxes.items()},
                    "right": {panel: box[2] for panel, box in boxes.items()},
                    "width": {panel: box[2] - box[0] for panel, box in boxes.items()},
                }
            if max(_spread(values) for values in metrics.values()) > tolerance_pt:
                findings.append(_finding(
                    f"{orientation}-axes-misalignment", group["id"], panel_ids, tolerance_pt, metrics,
                    f"Panels intended for one {orientation} are not aligned"))

            if orientation == "row" and len(group["panels"]) >= 3:
                width_ids = [panel_id for panel_id in panel_ids
                             if not _is_exempt(exemptions_normalised, panel_id, "panel-width")]
                widths = {panel_id: boxes[panel_id][2] - boxes[panel_id][0] for panel_id in width_ids}
                if len(widths) >= 2 and _spread(widths) > tolerance_pt:
                    findings.append(_finding(
                        "horizontal-panel-width-misalignment", group["id"], width_ids,
                        tolerance_pt, {"width": widths},
                        "Three-or-more-panel row contains unequal final axes widths"))

            anchors = {panel_id: panel_map[panel_id].get("panel_label_anchor_pt") for panel_id in panel_ids}
            missing_labels = [panel_id for panel_id, anchor in anchors.items() if anchor is None]
            if require_panel_labels and missing_labels:
                findings.append({
                    "severity": "WARN", "kind": "panel-label-not-auditable",
                    "group": group["id"], "panels": missing_labels,
                    "message": "Comparable panels are missing detectable top-left panel-label anchors",
                })
            label_ids = [panel_id for panel_id, anchor in anchors.items() if anchor is not None
                         and not _is_exempt(exemptions_normalised, panel_id, "panel-label")]
            if len(label_ids) >= 2:
                coordinate = 1 if orientation == "row" else 0
                metric_name = "label-y" if orientation == "row" else "label-x"
                label_values = {panel_id: anchors[panel_id][coordinate] for panel_id in label_ids}
                if _spread(label_values) > tolerance_pt:
                    findings.append(_finding(
                        f"{orientation}-panel-label-misalignment", group["id"], label_ids,
                        tolerance_pt, {metric_name: label_values},
                        "Panel-label anchors are not aligned within their comparable group"))

            gutter_check = "horizontal-gutter" if orientation == "row" else "vertical-gutter"
            gutter_ids = [panel_id for panel_id in panel_ids
                          if not _is_exempt(exemptions_normalised, panel_id, gutter_check)]
            if orientation == "row":
                ordered = sorted(gutter_ids, key=lambda panel_id: boxes[panel_id][0])
                gaps = {f"{first}->{second}": boxes[second][0] - boxes[first][2]
                        for first, second in zip(ordered, ordered[1:])}
            else:
                ordered = sorted(gutter_ids, key=lambda panel_id: boxes[panel_id][3], reverse=True)
                gaps = {f"{first}->{second}": boxes[first][1] - boxes[second][3]
                        for first, second in zip(ordered, ordered[1:])}
            if gaps and min(gaps.values()) < -tolerance_pt:
                findings.append(_finding("panel-axes-overlap", group["id"], gutter_ids,
                                         tolerance_pt, {"gutter": gaps}, "Panel axes overlap"))
            elif len(gaps) >= 2 and _spread(gaps) > gutter_tolerance_pt:
                findings.append(_finding(f"{gutter_check}-misalignment", group["id"], gutter_ids,
                                         gutter_tolerance_pt, {"gutter": gaps},
                                         "Comparable inter-panel gutters are not uniform"))

    fail_count = sum(finding["severity"] == "FAIL" for finding in findings)
    warn_count = sum(finding["severity"] == "WARN" for finding in findings)
    applicable = len(panels) > 1
    auditable = comparisons > 0
    if not applicable:
        verdict = "NOT APPLICABLE"
    elif not auditable:
        verdict = "NOT AUDITABLE"
    elif fail_count:
        verdict = "FIX BEFORE DELIVERY"
    elif warn_count:
        verdict = "REVIEW REQUIRED"
    else:
        verdict = "PASS"
    report = {
        "schema_version": 1, "applicable": applicable, "auditable": auditable,
        "verdict": verdict, "backend": "python-matplotlib",
        "summary": {"fail": fail_count, "warn": warn_count,
                    "comparisons": comparisons, "exemptions": len(exemptions_normalised)},
        "tolerances": {"alignment_pt": tolerance_pt, "gutter_pt": gutter_tolerance_pt},
        "layout": layout, "findings": findings,
    }
    if applicable and not auditable:
        report["errors"] = ["No comparable row or column groups were declared or inferred"]

    if json_out is not None:
        _atomic_write(Path(json_out), json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    if overlay_svg is not None:
        _write_overlay(report, Path(overlay_svg))

    blocked = fail_count or (strict and warn_count) or (applicable and not auditable)
    if blocked:
        details = "; ".join(f"{finding['severity']} {finding['kind']}" for finding in findings)
        raise PanelAlignmentError(f"Panel alignment: {verdict}" + (f" ({details})" if details else ""))
    return report
