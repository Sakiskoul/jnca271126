import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


TEXTWIDTH = 6.84
HALF = 3.3
PDF_METADATA = {"Creator": None, "Producer": None, "CreationDate": None}
COLUMN = 3.3

PAIR_HEIGHT = 2.05
SINGLE_HEIGHT = 2.35


INK = "#1a1a1a"
ACCENT = "#1f5c99"
WARN = "#b3402a"
MUTED = "#9a9a9a"
FILL = "#e8eef4"
WARNFILL = "#f6e3de"

PALETTE = [ACCENT, WARN, "#4d7f5a", "#8a6d3b", "#6b5b95"]


def use():
    plt.rcParams.update({
        "font.family": "serif",
        "font.serif": ["DejaVu Serif", "Times New Roman", "Nimbus Roman"],
        "mathtext.fontset": "dejavuserif",
        "font.size": 8,
        "axes.labelsize": 8,
        "axes.titlesize": 8,
        "legend.fontsize": 6.5,
        "xtick.labelsize": 7,
        "ytick.labelsize": 7,
        "axes.linewidth": 0.6,
        "axes.edgecolor": "#444444",
        "axes.grid": False,
        "grid.linewidth": 0.4,
        "grid.alpha": 0.25,
        "xtick.major.width": 0.6,
        "ytick.major.width": 0.6,
        "xtick.major.size": 3,
        "ytick.major.size": 3,
        "legend.frameon": False,
        "figure.dpi": 300,
        "savefig.dpi": 300,
        "savefig.bbox": "tight",
        "savefig.pad_inches": 0.02,
        "pdf.fonttype": 42,
    })


def despine(ax, keep=("left", "bottom")):
    for side in ("top", "right", "left", "bottom"):
        ax.spines[side].set_visible(side in keep)


def grid(ax, axis="both"):
    ax.set_axisbelow(True)
    ax.grid(True, axis=axis, color="#b0b0b0", lw=0.4, alpha=0.35)
