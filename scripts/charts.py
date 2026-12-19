"""Draws the README charts (docs/charts/*.png) with matplotlib.

    pip install matplotlib
    python scripts/charts.py                 # test counts from the last `./mvnw verify`
    python scripts/charts.py audit.csv       # also the event mix from an audit CSV export
                                             # (Console -> Audit -> CSV after scripts/demo.sh)
"""
import collections
import csv
import glob
import re
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import MaxNLocator  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "charts"
BLUE, TEXT, MUTED, GRID = "#257de0", "#191919", "#666666", "#e6e6e6"
MODULES = {
    "authkit-core": "core (TOTP, recovery codes, policies)",
    "issuer-app": "issuer (HTTP flows, console, audit)",
    "walkthrough": "walkthrough helpers",
    "demo-api": "demo API",
    "demo-rp": "demo web app",
}


def style(ax, title):
    ax.set_title(title, loc="left", fontsize=13, color=TEXT, pad=14, fontweight="bold")
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(colors=MUTED, length=0)
    ax.xaxis.grid(True, color=GRID, linewidth=1)
    ax.set_axisbelow(True)
    for label in ax.get_yticklabels():
        label.set_color(TEXT)


def bars(labels, values, title, note, path):
    fig, ax = plt.subplots(figsize=(9, 0.48 * len(labels) + 1.6), dpi=150)
    y = range(len(labels))[::-1]
    ax.barh(list(y), values, color=BLUE, height=0.62)
    ax.set_yticks(list(y), labels)
    top = max(values)
    for yy, v in zip(y, values):
        ax.text(v + top * 0.01, yy, str(v), va="center", color=TEXT, fontsize=10)
    ax.set_xlim(0, top * 1.12)
    ax.xaxis.set_major_locator(MaxNLocator(integer=True))
    style(ax, title)
    fig.text(0.01, 0.01, note, color=MUTED, fontsize=8.5)
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    fig.savefig(path)
    plt.close(fig)
    print("wrote", path.relative_to(ROOT))


def test_counts():
    counts = {}
    for module in MODULES:
        total = 0
        for report in glob.glob(str(ROOT / module / "target/surefire-reports/TEST-*.xml")):
            head = Path(report).read_text(encoding="utf-8", errors="replace")[:2000]
            total += int(re.search(r'tests="(\d+)"', head).group(1))
        counts[MODULES[module]] = total
    if not any(counts.values()):
        sys.exit("No test reports found. Run ./mvnw verify first.")
    bars(list(counts), list(counts.values()),
         f"{sum(counts.values())} automated tests, by module",
         "Counted from the JUnit reports of ./mvnw verify. The beta release had 24.",
         OUT / "tests-by-module.png")


def event_mix(csv_path):
    with open(csv_path, newline="", encoding="utf-8") as f:
        types = collections.Counter(row["type"] for row in csv.DictReader(f))
    top = types.most_common(18)
    rest = sum(types.values()) - sum(n for _, n in top)
    labels = [t for t, _ in top] + (["other"] if rest else [])
    values = [n for _, n in top] + ([rest] if rest else [])
    bars(labels, values, "Security events recorded during one demo run",
         f"{sum(types.values())} audit events from scripts/demo.sh, by type (exported as CSV from the console).",
         OUT / "demo-audit-events.png")


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    test_counts()
    if len(sys.argv) > 1:
        event_mix(sys.argv[1])
