"""
entropy_viz.py - Entropy Visualization
S09 PoC - T1027

Sinh bieu do entropy truoc/sau packing cho bao cao.

Dung:
    python src\entropy_viz.py <original.exe> <packed.exe>
    python src\entropy_viz.py C:\Windows\notepad.exe bin\packed_notepad.exe
"""

import sys, math, os
from collections import Counter

import matplotlib
matplotlib.use("Agg")   # khong can GUI, ghi thang ra file
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

BLOCK_SIZE = 256

# ─────────────────────────────────────────────
def shannon_entropy(data: bytes) -> float:
    if not data: return 0.0
    c = Counter(data)
    t = len(data)
    return -sum((v/t)*math.log2(v/t) for v in c.values())

def block_entropies(data: bytes) -> list:
    return [shannon_entropy(data[i:i+BLOCK_SIZE])
            for i in range(0, len(data), BLOCK_SIZE)
            if data[i:i+BLOCK_SIZE]]

def byte_histogram(data: bytes) -> np.ndarray:
    h = np.zeros(256)
    for b in data: h[b] += 1
    return h / len(data)

# ─────────────────────────────────────────────
def plot(orig_path: str, packed_path: str):
    orig   = open(orig_path,   "rb").read()
    packed = open(packed_path, "rb").read()

    oe = block_entropies(orig)
    pe = block_entropies(packed)

    oe_avg = sum(oe)/len(oe)
    pe_avg = sum(pe)/len(pe)
    oe_max = max(oe)
    pe_max = max(pe)

    oh = byte_histogram(orig)
    ph = byte_histogram(packed)

    # ── Figure ──────────────────────────────
    fig, axes = plt.subplots(2, 2, figsize=(14, 8))
    fig.suptitle(
        "S09 – Binary Packing Entropy Analysis (T1027)",
        fontsize=14, fontweight="bold", color="white")
    fig.patch.set_facecolor("#1e1e2e")

    for ax in axes.flat:
        ax.set_facecolor("#2a2a3e")
        ax.tick_params(colors="#cccccc")
        ax.xaxis.label.set_color("#cccccc")
        ax.yaxis.label.set_color("#cccccc")
        ax.title.set_color("white")
        for sp in ax.spines.values():
            sp.set_edgecolor("#444466")

    def bar_colors(vals):
        return ["#e05252" if v > 7.0
                else "#f0a830" if v > 6.0
                else "#52a0e0"
                for v in vals]

    # Plot 1: Block entropy – Original
    ax = axes[0][0]
    xs = np.arange(len(oe)) * BLOCK_SIZE
    ax.bar(xs, oe, width=BLOCK_SIZE*0.9,
           color=bar_colors(oe), alpha=0.85)
    ax.axhline(7.0, color="#ffcc44", ls="--",
               lw=1.2, label="Threshold 7.0")
    ax.axhline(oe_avg, color="#88ff88", ls="-.",
               lw=1.2, label=f"Avg={oe_avg:.3f}")
    ax.set_ylim(0, 8.5)
    ax.set_title(f"Original: {os.path.basename(orig_path)}")
    ax.set_xlabel("File offset (bytes)")
    ax.set_ylabel("Entropy (bits/byte)")
    ax.legend(fontsize=8, labelcolor="white",
              facecolor="#333355", edgecolor="#6666aa")

    # Plot 2: Block entropy – Packed
    ax = axes[0][1]
    xs = np.arange(len(pe)) * BLOCK_SIZE
    ax.bar(xs, pe, width=BLOCK_SIZE*0.9,
           color=bar_colors(pe), alpha=0.85)
    ax.axhline(7.0, color="#ffcc44", ls="--",
               lw=1.2, label="Threshold 7.0")
    ax.axhline(pe_avg, color="#88ff88", ls="-.",
               lw=1.2, label=f"Avg={pe_avg:.3f}")
    ax.set_ylim(0, 8.5)
    ax.set_title(f"Packed: {os.path.basename(packed_path)}")
    ax.set_xlabel("File offset (bytes)")
    ax.set_ylabel("Entropy (bits/byte)")
    ax.legend(fontsize=8, labelcolor="white",
              facecolor="#333355", edgecolor="#6666aa")

    # Plot 3: Byte distribution – Original
    ax = axes[1][0]
    ax.bar(range(256), oh, color="#5577cc",
           alpha=0.8, width=1.0)
    ax.set_title("Byte Distribution – Original")
    ax.set_xlabel("Byte value (0x00–0xFF)")
    ax.set_ylabel("Frequency")
    ax.set_xlim(0, 255)

    # Plot 4: Byte distribution – Packed
    ax = axes[1][1]
    ax.bar(range(256), ph, color="#cc5577",
           alpha=0.8, width=1.0)
    ax.set_title("Byte Distribution – Packed (flat = encrypted)")
    ax.set_xlabel("Byte value (0x00–0xFF)")
    ax.set_ylabel("Frequency")
    ax.set_xlim(0, 255)

    # Legend màu
    legend_patches = [
        mpatches.Patch(color="#e05252", label="Entropy > 7.0 (PACKED)"),
        mpatches.Patch(color="#f0a830", label="Entropy > 6.0 (Suspicious)"),
        mpatches.Patch(color="#52a0e0", label="Entropy ≤ 6.0 (Normal)"),
    ]
    fig.legend(handles=legend_patches,
               loc="lower center", ncol=3,
               fontsize=9, labelcolor="white",
               facecolor="#333355", edgecolor="#6666aa",
               bbox_to_anchor=(0.5, 0.01))

    # Verdict text
    high_o = sum(1 for e in oe if e > 7.0)
    high_p = sum(1 for e in pe if e > 7.0)
    verdict_text = (
        f"Original : avg={oe_avg:.4f}  max={oe_max:.4f}  "
        f"blocks>7.0: {high_o}/{len(oe)}\n"
        f"Packed   : avg={pe_avg:.4f}  max={pe_max:.4f}  "
        f"blocks>7.0: {high_p}/{len(pe)}\n"
        f"Delta    : +{pe_avg-oe_avg:.4f}  →  "
        f"{'PACKED/ENCRYPTED (bypass AV static scan)' if pe_avg>7.0 else 'Normal'}"
    )
    fig.text(0.5, 0.055, verdict_text,
             ha="center", fontsize=9,
             color="#ffdd88",
             bbox=dict(facecolor="#333355",
                       edgecolor="#6666aa",
                       boxstyle="round,pad=0.4"))

    plt.tight_layout(rect=[0, 0.12, 1, 0.96])
    out = "output\\entropy_comparison.png"
    os.makedirs("output", exist_ok=True)
    plt.savefig(out, dpi=150, bbox_inches="tight",
                facecolor=fig.get_facecolor())
    print(f"[+] Saved: {out}")
    print(f"\n    Original : avg={oe_avg:.4f}  max={oe_max:.4f}")
    print(f"    Packed   : avg={pe_avg:.4f}  max={pe_max:.4f}")
    print(f"    Delta    : +{pe_avg - oe_avg:.4f}")

# ─────────────────────────────────────────────
if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python src\\entropy_viz.py "
              "<original.exe> <packed.exe>")
        print("Example: python src\\entropy_viz.py "
              "C:\\Windows\\notepad.exe bin\\packed_notepad.exe")
        sys.exit(1)
    plot(sys.argv[1], sys.argv[2])