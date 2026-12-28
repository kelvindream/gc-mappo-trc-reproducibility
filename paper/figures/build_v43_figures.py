#!/usr/bin/env python3
import argparse
import csv
import json
import re
import shutil
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import matplotlib as mpl
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.collections import LineCollection
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent
DATA = ROOT / "results/protocol_v43/analysis/reporting_statistics_v4_3.json"
FORMAL = ROOT / "results/protocol_v43/formal"
RESCO = ROOT / "nets/RESCO"
NETWORKS = {
    "ingolstadt7": RESCO / "ingolstadt7/ingolstadt7.net.xml",
    "cologne8": RESCO / "cologne8/cologne8.net.xml",
}
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from tools.figure_panel_alignment import require_matplotlib_panel_alignment

mpl.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["Arial", "Helvetica", "DejaVu Sans", "sans-serif"],
    "font.size": 7,
    "axes.labelsize": 7,
    "axes.titlesize": 8,
    "xtick.labelsize": 6.5,
    "ytick.labelsize": 6.5,
    "legend.fontsize": 6.5,
    "axes.spines.right": False,
    "axes.spines.top": False,
    "axes.linewidth": 0.7,
    "pdf.fonttype": 42,
    "svg.fonttype": "none",
    "savefig.facecolor": "white",
})

BLUE = "#3F78A8"
ORANGE = "#C58A3A"
TEAL = "#4C8C87"
GRAY = "#777777"
LIGHT = "#D8D8D8"
PALE = "#F3F5F6"
DARK = "#202124"


def load_data():
    document = json.loads(DATA.read_text())
    rows = []
    for family in document["families"]:
        for comparison in family["comparisons"]:
            row = dict(comparison)
            row["endpoint"] = family["endpoint"]
            rows.append(row)
    return document, rows


def save(fig, stem, *, row_groups=None, column_groups=None, exemptions=(), alignment=True,
         fixed_size=False, raster_dpi=600):
    fig.canvas.draw()
    if alignment:
        require_matplotlib_panel_alignment(
            fig,
            json_out=str(OUT / f"{stem}.alignment.json"),
            overlay_svg=str(OUT / f"{stem}.alignment.svg"),
            tolerance_pt=1.5,
            gutter_tolerance_pt=1.5,
            require_panel_labels=True,
            strict=True,
            row_groups=row_groups,
            column_groups=column_groups,
            exemptions=exemptions,
        )
    bounds = None if fixed_size else "tight"
    fig.savefig(OUT / f"{stem}.svg", bbox_inches=bounds)
    if fixed_size:
        svg_path = OUT / f"{stem}.svg"
        svg = re.sub(r'<!DOCTYPE[^>]*>', '', svg_path.read_text(), count=1)
        svg = re.sub(r'(font-size:\s*[\d.]+)px', r'\1', svg)
        svg_path.write_text(svg)
    fig.savefig(OUT / f"{stem}.pdf", bbox_inches=bounds)
    fig.savefig(OUT / f"{stem}.tiff", dpi=raster_dpi, bbox_inches=bounds,
                pil_kwargs={"compression": "tiff_lzw"})
    fig.savefig(OUT / f"{stem}.png", dpi=300, bbox_inches=bounds)
    plt.close(fig)


def panel_label(ax, label):
    ax.text(0.0, 1.025, label, transform=ax.transAxes, fontsize=9,
            weight="bold", ha="left", va="bottom")


def box(ax, xy, width, height, text, *, edge=BLUE, face="white", disabled=False,
        fontsize=6.2):
    patch = FancyBboxPatch(
        xy, width, height, boxstyle="round,pad=0.018,rounding_size=0.018",
        transform=ax.transAxes, facecolor=face, edgecolor=edge, linewidth=0.9,
        linestyle="--" if disabled else "-", zorder=3,
    )
    ax.add_patch(patch)
    ax.text(xy[0] + width / 2, xy[1] + height / 2, text,
            transform=ax.transAxes, ha="center", va="center", fontsize=fontsize,
            color=GRAY if disabled else DARK, linespacing=1.25, zorder=4)


def arrow(ax, start, end, *, color=BLUE, dashed=False):
    ax.add_patch(FancyArrowPatch(
        start, end, transform=ax.transAxes, arrowstyle="-|>", mutation_scale=8,
        linewidth=0.9, color=color, linestyle="--" if dashed else "-", zorder=2,
    ))


def read_network(path):
    root = ET.parse(path).getroot()
    segments = []
    source_rows = []
    for edge in root.findall("edge"):
        if edge.get("function") == "internal":
            continue
        lane = edge.find("lane")
        if lane is None or not lane.get("shape"):
            continue
        points = [tuple(map(float, token.split(","))) for token in lane.get("shape").split()]
        if len(points) >= 2:
            segments.append(points)
            source_rows.append(("edge", edge.get("id"), "", "", lane.get("shape")))
    signals = []
    for junction in root.findall("junction"):
        if junction.get("type") == "traffic_light":
            x, y = float(junction.get("x")), float(junction.get("y"))
            signals.append((junction.get("id"), x, y))
            source_rows.append(("controlled_junction", junction.get("id"), x, y, ""))
    return segments, signals, source_rows


def draw_network(ax, path, title):
    segments, signals, source_rows = read_network(path)
    ax.add_collection(LineCollection(segments, colors="#B8BDC2", linewidths=0.75,
                                     capstyle="round", joinstyle="round", zorder=1))
    xy = np.asarray([(x, y) for _, x, y in signals])
    ax.scatter(xy[:, 0], xy[:, 1], s=22, color=ORANGE, edgecolor="white",
               linewidth=0.6, zorder=3)
    ax.autoscale_view()
    ax.set_aspect("equal", adjustable="datalim")
    ax.margins(0.04)
    ax.set_xticks([])
    ax.set_yticks([])
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.set_title(title, loc="left", weight="bold", pad=3, x=0.06)
    ax.text(0.01, -0.015, f"{len(signals)} controlled signals", transform=ax.transAxes,
            fontsize=7, color=GRAY, ha="left", va="top", clip_on=False,
            bbox={"facecolor": "white", "edgecolor": "none", "pad": 0.8})
    return source_rows


def elbow(ax, points, *, color=BLUE, dashed=False, label=None, label_size=7):
    """Polyline connector: straight segments plus an arrow head on the last one."""
    for start, end in zip(points, points[1:]):
        ax.plot([start[0], end[0]], [start[1], end[1]], transform=ax.transAxes,
                color=color, lw=0.9, ls="--" if dashed else "-", zorder=2,
                solid_capstyle="round")
    arrow(ax, points[-2], points[-1], color=color, dashed=dashed)
    if label:
        ax.text(label[0], label[1], label[2], transform=ax.transAxes,
                fontsize=label_size, color=color, ha="center", va="center",
                bbox={"facecolor": "white", "edgecolor": "none", "pad": 0.8}, zorder=5)


def fig1_system():
    """Figure 1: implemented controller, including execution-time centralized values."""
    width, height = 190 / 25.4 * 72, 112 / 25.4 * 72
    fig = plt.figure(figsize=(width / 72, height / 72))
    ax = fig.add_axes([0, 0, 1, 1], xlim=(0, width), ylim=(0, height))
    ax.set_axis_off()

    def node(key, x, y, w, h, title, detail, *, accent=False, external=False):
        patch = FancyBboxPatch(
            (x, y), w, h, boxstyle="round,pad=0,rounding_size=3",
            facecolor="#EFF5F9" if accent else ("white" if external else PALE),
            edgecolor=BLUE if accent else "#A0A6AB", linewidth=0.8, zorder=3,
        )
        patch.set_gid(f"node-{key}")
        ax.add_patch(patch)
        ax.text(x + w / 2, y + h - 13, title, ha="center", va="center",
                fontsize=7.5, weight="bold", color=DARK, linespacing=1.2, zorder=4)
        ax.text(x + w / 2, y + 5, detail, ha="center", va="bottom",
                fontsize=7, color=DARK, linespacing=1.3, zorder=4)

    def flow(key, points, *, color=BLUE, dashed=False):
        if len(points) > 2:
            line, = ax.plot(*zip(*points[:-1]), color=color, lw=0.95,
                            ls="--" if dashed else "-", zorder=2)
            line.set_gid(f"edge-{key}-route")
        patch = FancyArrowPatch(points[-2], points[-1], arrowstyle="-|>",
                                mutation_scale=7, linewidth=0.95, color=color,
                                linestyle="--" if dashed else "-", shrinkA=0,
                                shrinkB=0, zorder=2)
        patch.set_gid(f"edge-{key}")
        ax.add_patch(patch)

    ax.text(12, 303, "GC-MAPPO-ind-noP | implemented controller", fontsize=9,
            weight="bold", color=DARK, va="center")
    node("sumo", 12, 224, 85, 55, "SUMO simulation", "RESCO network\n3600 s horizon", external=True)
    node("observation", 118, 224, 95, 55, "Observation", "Lane density + phase\none-hot + pressure")
    node("adapter", 234, 224, 80, 55, "Per-agent adapter", "Linear / Norm / Tanh\n128-d latent")
    node("encoder", 335, 224, 95, 55, "Graph attention", "4 heads; distance decay\nAdjacency mask", accent=True)
    node("actor", 451, 224, 75, 55, "Policy heads", "Independent\nper intersection")
    for name, start, end in [("sumo-obs", 97, 118), ("obs-adapter", 213, 234),
                             ("adapter-graph", 314, 335), ("graph-actor", 430, 451)]:
        flow(name, [(start, 251.5), (end, 251.5)])

    ax.text(234, 197, "VALUE PATH", fontsize=7,
            color=TEAL, weight="bold", va="center")
    node("critic", 335, 126, 95, 52, "Centralized critic", "Joint graph latents\n256-d hidden state")
    node("q", 451, 126, 75, 52, "Two Q heads", "Residual values\nConsensus gate")
    flow("graph-critic", [(382.5, 224), (382.5, 178)], color=TEAL)
    flow("graph-q", [(430, 235), (440, 235), (440, 186), (488.5, 186), (488.5, 178)], color=TEAL)
    flow("critic-q", [(430, 152), (451, 152)], color=TEAL)

    node("ppo", 118, 51, 95, 55, "PPO update", "Training only\nActor + value learning")
    node("action", 234, 51, 80, 55, "Phase action", "Deterministic\nargmax at evaluation")
    node("mask", 335, 51, 95, 55, "Mask + temperature", "Legal actions first\nThen divide by 0.3")
    node("logits", 451, 51, 75, 55, "Policy logits", "Actor + prior (0)\n+ soft-Q bias", accent=True)
    flow("actor-logits", [(526, 251.5), (532, 251.5), (532, 78.5), (526, 78.5)])
    flow("q-logits", [(488.5, 126), (488.5, 106)], color=TEAL)
    ax.text(481, 111, "Detached", ha="right", va="center", fontsize=7, color=TEAL)
    flow("logits-mask", [(451, 78.5), (430, 78.5)])
    flow("mask-action", [(335, 78.5), (314, 78.5)])
    flow("action-sumo", [(274, 51), (274, 40), (54.5, 40), (54.5, 224)])
    ax.text(62, 121, "Executed\nphase", fontsize=7, color=BLUE, va="center")

    flow("ppo-actor", [(165.5, 106), (165.5, 214), (274, 214), (274, 224)],
         color=GRAY, dashed=True)
    flow("ppo-critic", [(213, 96), (224, 96), (224, 171), (335, 171)],
         color=GRAY, dashed=True)
    flow("ppo-q", [(165.5, 51), (165.5, 31), (440, 31), (440, 119),
                    (510, 119), (510, 126)], color=GRAY, dashed=True)
    ax.text(12, 17, "Solid: execution-time information flow.  Dashed: training-only parameter updates.",
            fontsize=7, color=DARK, va="center")
    save(fig, "figure1_system", fixed_size=True, raster_dpi=1000)


def fig_supplementary_networks():
    """Supplementary Figure S2: the two evaluated RESCO networks."""
    fig, axes = plt.subplots(1, 2, figsize=(7.20, 3.05),
                             gridspec_kw={"wspace": 0.16})
    source_rows = []
    for network_ax, key, title, letter in zip(
        axes, ["ingolstadt7", "cologne8"], ["Ingolstadt7", "Cologne8"], ["a", "b"]
    ):
        source_rows.extend((key,) + row for row in draw_network(network_ax, NETWORKS[key], title))
        panel_label(network_ax, letter)
    fig.suptitle("Evaluated RESCO road networks and controlled signals",
                 x=0.075, y=0.995, ha="left", fontsize=9, weight="bold")
    save(fig, "supplementary_figure_s2_networks", row_groups=[["a", "b"]])

    with (OUT / "supplementary_figure_s2_source_data.tsv").open("w", newline="") as handle:
        writer = csv.writer(handle, delimiter="\t")
        writer.writerow(["network", "record_type", "id", "x", "y", "lane_shape"])
        writer.writerows(source_rows)


def fig1_protocol():
    fig, ax = plt.subplots(figsize=(7.15, 2.85))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")
    ax.text(0.02, 0.94, "Execution and analysis sequence", transform=ax.transAxes,
            fontsize=9, weight="bold", ha="left", va="top")
    steps = [
        (0.02, "Frozen r3\ndesign", "9 methods\n2 RESCO networks\n15 paired seeds"),
        (0.215, "Anonymous\nexecution", "270 formal tasks\n50 training episodes\n3,600-s evaluation"),
        (0.41, "Integrity\nchecks", "Hash-bound assets\nNo retries\nDemand conserved"),
        (0.605, "Blinded\nanalysis", "Travel time primary\nExact sign flips\n12-test Holm family"),
        (0.80, "Mapping\ndisclosure", "Method mapping opened\nPost-run audit\nDeviations logged"),
    ]
    for x, title, body in steps:
        ax.add_patch(FancyBboxPatch((x, 0.58), 0.17, 0.27,
                                    boxstyle="round,pad=0.012,rounding_size=0.015",
                                    facecolor="#F1F5F9", edgecolor="none"))
        ax.text(x + 0.012, 0.805, title, weight="bold", color=DARK, fontsize=7.2,
                va="top", linespacing=1.05)
        ax.text(x + 0.012, 0.695, body, color="#4B5563", fontsize=6.4,
                va="top", linespacing=1.30)
    ax.text(0.02, 0.40, "Pre-specified contrasts", weight="bold", fontsize=8)
    for x, label in zip((0.02, 0.24, 0.39, 0.56, 0.78),
                        ("Controller vs IPPO", "Direct prior", "Pressure obs.", "Action-value path", "Critic design")):
        ax.text(x, 0.335, label, color=BLUE if x == 0.02 else GRAY,
                weight="bold" if x == 0.02 else "normal", fontsize=6.5)
    ax.plot([0.02, 0.98], [0.285, 0.285], color=LIGHT, lw=0.8)
    ax.text(0.02, 0.225, "Primary interpretation", weight="bold", fontsize=8)
    ax.text(0.02, 0.155, "Direction repeated across two\nevaluated scenarios", color=TEAL,
            weight="bold", fontsize=6.5, va="top", linespacing=1.15)
    ax.text(0.42, 0.155, "Magnitude varied", color=ORANGE, weight="bold", fontsize=6.8,
            va="top")
    ax.text(0.70, 0.155, "Components unresolved", color=GRAY, weight="bold", fontsize=6.8,
            va="top")
    save(fig, "figure1_protocol", alignment=False)
    for ext in ("pdf", "svg", "png", "tiff"):
        shutil.copy2(OUT / f"figure1_protocol.{ext}", OUT / f"supplementary_figure_s1_protocol.{ext}")


def get_row(rows, endpoint, contrast, scenario):
    return next(r for r in rows if r["endpoint"] == endpoint and r["contrast_id"] == contrast
                and r["scenario_id"] == scenario)


def load_primary_seed_data(rows):
    data = {}
    for scenario in NETWORKS:
        paired = {}
        for code, method in (("M05", "GC-MAPPO-ind-noP"), ("M09", "IPPO")):
            values = {}
            pattern = f"formal-r3-{scenario}-*-{code}/private/evaluation_metrics.json"
            for path in FORMAL.glob(pattern):
                match = re.search(rf"{scenario}-(\d+)-{code}", str(path))
                values[int(match.group(1))] = float(json.loads(path.read_text())["travel_times"][0])
            if len(values) != 15:
                raise ValueError(f"Expected 15 {scenario} {code} seeds, found {len(values)}")
            paired[method] = values
        seeds = sorted(paired["IPPO"])
        if seeds != sorted(paired["GC-MAPPO-ind-noP"]):
            raise ValueError(f"Unmatched seeds for {scenario}")
        controller = np.asarray([paired["GC-MAPPO-ind-noP"][seed] for seed in seeds])
        ippo = np.asarray([paired["IPPO"][seed] for seed in seeds])
        frozen = get_row(rows, "travel_time", "C01", scenario)
        assert np.isclose(np.mean(controller - ippo), frozen["mean_paired_difference_treatment_minus_control"])
        data[scenario] = {"seeds": seeds, "controller": controller, "ippo": ippo,
                          "difference": controller - ippo, "summary": frozen}
    return data


def fig2_primary(rows):
    raw = load_primary_seed_data(rows)
    fig, axes = plt.subplots(1, 2, figsize=(7.15, 3.15), gridspec_kw={"wspace": 0.30})
    ax = axes[0]
    positions = {"ingolstadt7": (0.88, 1.18), "cologne8": (1.88, 2.18)}
    rng = np.random.default_rng(43)
    for scenario, label in (("ingolstadt7", "Ingolstadt7"), ("cologne8", "Cologne8")):
        d = raw[scenario]
        for values, x, color, method in ((d["controller"], positions[scenario][0], BLUE, "GC-MAPPO-ind-noP"),
                                          (d["ippo"], positions[scenario][1], GRAY, "IPPO")):
            jitter = rng.uniform(-0.035, 0.035, len(values))
            ax.scatter(np.full(len(values), x) + jitter, values, s=11, color=color,
                       alpha=0.72, edgecolor="white", linewidth=0.25, zorder=2)
            ax.plot([x - 0.09, x + 0.09], [values.mean(), values.mean()], color=DARK, lw=1.4, zorder=3)
    ax.set_xticks([1.03, 2.03], ["Ingolstadt7", "Cologne8"])
    ax.set_ylabel("Demand-complete travel time (s)")
    ax.set_title("Absolute seed-level outcomes", loc="left", weight="bold", x=0.07)
    ax.text(0.98, 0.96, "GC-MAPPO-ind-noP", transform=ax.transAxes, ha="right", va="top",
            fontsize=6.5, color=BLUE)
    ax.text(0.98, 0.90, "IPPO", transform=ax.transAxes, ha="right", va="top",
            fontsize=6.5, color=GRAY)
    panel_label(ax, "a")

    ax = axes[1]
    y = [1, 0]
    for yi, scenario, label, relative in zip(y, ("ingolstadt7", "cologne8"),
                                             ("Ingolstadt7", "Cologne8"), (35.8, 8.4)):
        d = raw[scenario]
        r = d["summary"]
        lo, hi = r["paired_difference_ci95"]
        mean = r["mean_paired_difference_treatment_minus_control"]
        ax.scatter(d["difference"], np.full(15, yi) + rng.uniform(-0.055, 0.055, 15),
                   s=9, color=LIGHT, edgecolor=GRAY, linewidth=0.35, zorder=1)
        ax.errorbar(mean, yi, xerr=[[mean - lo], [hi - mean]], fmt="o", color=BLUE,
                    ecolor=BLUE, elinewidth=1.5, capsize=3, ms=5, zorder=3)
    ax.axvline(0, color="#9CA3AF", lw=0.8, ls="--", zorder=0)
    ax.set_yticks(y, ["Ingolstadt7\n35.8% lower", "Cologne8\n8.4% lower"])
    for tick in ax.get_yticklabels():
        tick.set_multialignment("right")
    ax.set_xlabel("Paired travel-time difference (s)\nGC-MAPPO-ind-noP − IPPO")
    ax.set_title("Paired effects and relative improvement", loc="left", weight="bold", x=0.07)
    panel_label(ax, "b")
    fig.suptitle("GC-MAPPO-ind-noP reduced travel time in both evaluated networks",
                 x=0.075, y=1.00, ha="left", fontsize=9, weight="bold")
    save(fig, "figure2_primary_effect", row_groups=[["a", "b"]])
    return raw


def fig3_components(rows):
    contrasts = [
        ("C01", "GC-MAPPO-ind-noP vs IPPO", "context: complete controller"),
        ("C02", "GC-MAPPO-ind-noP vs GC-MAPPO-ind-P", "direct-prior bundle"),
        ("C03", "GC-MAPPO-ind-noP vs GC-noPressure", "pressure-feature bundle"),
        ("C04", "GC-MAPPO-ind-noP vs GC-noAV", "action-value / soft-Q bundle"),
        ("C05", "GC-noAV vs GraphActor-LocalCritic", "critic + actor bundle"),
        ("C06", "GraphActor-LocalCritic vs IPPO-ActorPressure-DS", "architecture bundle"),
    ]
    scenarios = (("ingolstadt7", "Ingolstadt7", BLUE), ("cologne8", "Cologne8", ORANGE))
    fig, ax = plt.subplots(figsize=(7.15, 4.30))
    ybase = np.arange(len(contrasts))[::-1]
    offsets = {"ingolstadt7": 0.12, "cologne8": -0.12}
    ax.axvline(0, color="#9CA3AF", lw=0.8, ls="--", zorder=0)
    ax.axhspan(4.50, 5.50, color="#EDF3F7", zorder=-2)
    ax.axhline(4.45, color="#A7ADB2", lw=0.8, zorder=-1)
    for scenario, label, color in scenarios:
        for i, (contrast, _, _) in enumerate(contrasts):
            r = get_row(rows, "travel_time", contrast, scenario)
            mean = r["mean_paired_difference_treatment_minus_control"]
            lo, hi = r["paired_difference_ci95"]
            ax.errorbar(mean, ybase[i] + offsets[scenario],
                        xerr=[[mean - lo], [hi - mean]], fmt="o", color=color,
                        ecolor=color, elinewidth=1.15, capsize=2.3, ms=4.2,
                        label=label if i == 0 else None)
    ax.set_yticks(ybase, [f"{name}\n({change})" for _, name, change in contrasts])
    for index, tick in enumerate(ax.get_yticklabels()):
        tick.set_multialignment("right")
        tick.set_fontsize(6.0 if index else 6.3)
    ax.set_xlabel("Paired travel-time difference (s; treatment − control)")
    ax.set_title("Bundled implementation contrasts did not isolate a component mechanism",
                 loc="left", weight="bold", pad=20)
    ax.text(0.01, 1.015, "Ingolstadt7", transform=ax.transAxes, fontsize=6.5,
            color=BLUE, weight="bold", ha="left", va="bottom")
    ax.text(0.22, 1.015, "Cologne8", transform=ax.transAxes, fontsize=6.5,
            color=ORANGE, weight="bold", ha="left", va="bottom")
    ax.text(0.01, -0.17, "C01 is context; C02–C06 are component-focused bundled implementation comparisons.",
            transform=ax.transAxes, fontsize=6.2, color="#4B5563", va="top", weight="bold")
    ax.text(0.01, -0.24, "Points are mean paired differences; bars are unadjusted 95% paired-seed bootstrap intervals.",
            transform=ax.transAxes, fontsize=6.0, color="#4B5563", va="top")
    ax.grid(axis="x", color="#ECEFF1", lw=0.6)
    fig.subplots_adjust(left=0.49, bottom=0.24, right=0.98, top=0.84)
    save(fig, "figure3_component_contrasts", alignment=False)


def write_source_data(rows, raw):
    cols = ["endpoint", "contrast_id", "scenario_id", "treatment", "control",
            "mean_paired_difference_treatment_minus_control", "paired_difference_ci95",
            "exact_two_sided_sign_flip_p", "holm_adjusted_p", "treatment_better_count",
            "treatment_worse_count", "tie_count"]
    with (OUT / "figure_source_data.tsv").open("w", newline="") as handle:
        writer = csv.writer(handle, delimiter="\t")
        writer.writerow(cols)
        for row in rows:
            writer.writerow([",".join(map(str, row[c])) if isinstance(row[c], list) else row[c] for c in cols])
    with (OUT / "figure2_seed_source_data.tsv").open("w", newline="") as handle:
        writer = csv.writer(handle, delimiter="\t")
        writer.writerow(["scenario_id", "seed", "GC-MAPPO-ind-noP_travel_time_s",
                         "IPPO_travel_time_s", "paired_difference_s"])
        for scenario, data in raw.items():
            for seed, controller, ippo, difference in zip(data["seeds"], data["controller"],
                                                           data["ippo"], data["difference"]):
                writer.writerow([scenario, seed, controller, ippo, difference])


def main():
    global DATA, FORMAL, OUT, RESCO, NETWORKS

    parser = argparse.ArgumentParser()
    parser.add_argument("--analysis-json", type=Path, default=DATA)
    parser.add_argument("--formal-root", type=Path, default=FORMAL)
    parser.add_argument("--output-dir", type=Path, default=OUT)
    parser.add_argument("--resco-root", type=Path, default=RESCO)
    parser.add_argument(
        "--only", nargs="+",
        choices=("figure1", "figure2", "figure3", "supplement", "networks", "source-data"),
        help="Build only the selected outputs; defaults to all outputs.",
    )
    args = parser.parse_args()
    DATA = args.analysis_json
    FORMAL = args.formal_root
    OUT = args.output_dir
    RESCO = args.resco_root
    NETWORKS = {
        "ingolstadt7": RESCO / "ingolstadt7/ingolstadt7.net.xml",
        "cologne8": RESCO / "cologne8/cologne8.net.xml",
    }
    OUT.mkdir(parents=True, exist_ok=True)

    selected = set(args.only or ("figure1", "figure2", "figure3", "supplement",
                                 "networks", "source-data"))
    _, rows = load_data()
    if "figure1" in selected:
        fig1_system()
    if "supplement" in selected:
        fig1_protocol()
    if "networks" in selected:
        fig_supplementary_networks()
    raw = fig2_primary(rows) if "figure2" in selected else None
    if "figure3" in selected:
        fig3_components(rows)
    if "source-data" in selected:
        if raw is None:
            raw = load_primary_seed_data(rows)
        write_source_data(rows, raw)


if __name__ == "__main__":
    main()
