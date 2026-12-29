#!/usr/bin/env python3
"""Draw docs/img/emission.svg from the main emission schedule (crates/z0-core/src/params.rs).

usage: scripts/emission-chart.py [out.svg]

Integer arithmetic as in z0-core: 1,337,671,661 atoms a block until block 72,000, then
r_0 = 892,000,000 atoms and r_{j+1} = floor(r_j * 74 / 75) every 87,600 blocks, base budget
58,590,000 Z0, plus the 1,890,000 Z0 premine and two founders' rewards of 1,260,000 Z0 over the
first 3,153,600 blocks.
"""
import sys

ATOM = 100_000_000
S0 = 1_337_671_661
RESET_HEIGHT = 72_000
R0 = 892_000_000
MONTH = 87_600
BUDGET = 58_590_000 * ATOM
PREMINE = 1_890_000 * ATOM
FOUNDERS = 2 * 1_260_000 * ATOM
FOUNDER_BLOCKS = 3_153_600
CAP = 63_000_000 * ATOM
YEAR = 1_051_200
YEARS = 30


def schedule():
    """(first height, last height, base subsidy in atoms, base issued before) of each step."""
    rows, first, s, base = [], 1, S0, 0
    while base < BUDGET:
        end = RESET_HEIGHT - 1 if first < RESET_HEIGHT else first + MONTH - 1
        # the block that reaches the budget pays the remainder
        last = min(end, first + (BUDGET - base + s - 1) // s - 1)
        rows.append((first, last, s, base))
        base = min(base + s * (last - first + 1), BUDGET)
        s = R0 if first < RESET_HEIGHT else s * 74 // 75
        first = last + 1
    return rows


ROWS = schedule()
END = ROWS[-1][1]


def subsidy(height):
    return next((s for first, last, s, _ in ROWS if first <= height <= last), 0)


def issued(height):
    """Everything scheduled through `height`, in atoms."""
    base = next((b + min(s * (height - first + 1), BUDGET - b) for first, last, s, b in ROWS if first <= height <= last), BUDGET)
    founders = FOUNDERS * min(height, FOUNDER_BLOCKS) // FOUNDER_BLOCKS
    return PREMINE + founders + base


W, H = 760, 560
LEFT, RIGHT = 70, 24
PLOT_W = W - LEFT - RIGHT
TOP1, H1 = 58, 170
TOP2, H2 = 330, 170


def x_of(height):
    return LEFT + PLOT_W * height / (YEARS * YEAR)


def fmt(v):
    return f"{v:.2f}".rstrip("0").rstrip(".")


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "docs/img/emission.svg"
    y1 = lambda r: TOP1 + H1 - H1 * r / 16.0
    y2 = lambda a: TOP2 + H2 - H2 * a / CAP

    step = []
    for first, last, s, _ in ROWS:
        z = s / ATOM
        step.append(f"{x_of(first - 1):.1f},{y1(z):.1f} {x_of(last):.1f},{y1(z):.1f}")
    step.append(f"{x_of(END):.1f},{y1(0):.1f} {x_of(YEARS * YEAR):.1f},{y1(0):.1f}")
    supply = [f"{x_of(0):.1f},{y2(PREMINE):.1f}"] + [f"{x_of(last):.1f},{y2(issued(last)):.1f}" for _, last, _, _ in ROWS]
    supply.append(f"{x_of(YEARS * YEAR):.1f},{y2(CAP):.1f}")
    area = supply + [f"{x_of(YEARS * YEAR):.1f},{y2(0):.1f}", f"{x_of(0):.1f},{y2(0):.1f}"]

    p = []
    p.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
             'font-family="-apple-system, Segoe UI, Helvetica, Arial, sans-serif" role="img" '
             'aria-label="z0 main emission: block reward and total supply over 30 years">')
    p.append("<style>"
             ".bg{fill:#ffffff}.t1{fill:#191919}.t2{fill:#666666}.grid{stroke:#e6e6e6}.axis{stroke:#bdbdbd}"
             ".line{stroke:#257de0}.fill{fill:#257de0;fill-opacity:.12}.dot{fill:#257de0;stroke:#ffffff}"
             "@media (prefers-color-scheme: dark){.bg{fill:#191919}.t1{fill:#efefef}.t2{fill:#9c9c9c}"
             ".grid{stroke:#2e2e2e}.axis{stroke:#555555}.line{stroke:#338ced}.fill{fill:#338ced;fill-opacity:.16}"
             ".dot{fill:#338ced;stroke:#191919}}"
             "</style>")
    p.append(f'<rect class="bg" width="{W}" height="{H}" rx="8"/>')

    def title(y, text, sub):
        p.append(f'<text class="t1" x="{LEFT}" y="{y}" font-size="15" font-weight="600">{text}</text>')
        p.append(f'<text class="t2" x="{LEFT}" y="{y + 18}" font-size="12">{sub}</text>')

    def xaxis(top, h):
        for yr in range(0, YEARS + 1, 5):
            x = x_of(yr * YEAR)
            p.append(f'<text class="t2" x="{x:.1f}" y="{top + h + 18}" font-size="11" text-anchor="middle">{yr}</text>')
        p.append(f'<line class="axis" x1="{LEFT}" y1="{top + h}" x2="{W - RIGHT}" y2="{top + h}" stroke-width="1"/>')

    title(TOP1 - 30, "Base block reward (Z0 per block)",
          "13.38 until block 72,000, then 8.92 and 1/75 less every 87,600 blocks, about one month")
    for v in (0, 4, 8, 12, 16):
        y = y1(v)
        p.append(f'<line class="grid" x1="{LEFT}" y1="{y:.1f}" x2="{W - RIGHT}" y2="{y:.1f}" stroke-width="1"/>')
        p.append(f'<text class="t2" x="{LEFT - 8}" y="{y + 4:.1f}" font-size="11" text-anchor="end">{fmt(v)}</text>')
    xaxis(TOP1, H1)
    p.append(f'<polyline class="line" fill="none" stroke-width="2" stroke-linejoin="round" points="{" ".join(step)}"/>')
    for yr in (1, 5, 10):
        s = subsidy(yr * YEAR)
        x, y = x_of(yr * YEAR), y1(s / ATOM)
        p.append(f'<circle class="dot" cx="{x:.1f}" cy="{y:.1f}" r="4" stroke-width="2"/>')
        p.append(f'<text class="t1" x="{x + 8:.1f}" y="{y - 8:.1f}" font-size="11">year {yr}: {s / ATOM:.2f}</text>')
    p.append(f'<circle class="dot" cx="{x_of(0):.1f}" cy="{y1(S0 / ATOM):.1f}" r="4" stroke-width="2"/>')
    p.append(f'<text class="t1" x="{x_of(0) + 8:.1f}" y="{y1(S0 / ATOM) - 8:.1f}" font-size="11">start: {S0 / ATOM:.2f}</text>')

    title(TOP2 - 30, "Total supply (million Z0)",
          f"Premine, founders' reward and base subsidy; cap 63 million, reached in about {END / YEAR:.1f} years")
    for v in (0, 15.75, 31.5, 47.25, 63):
        y = y2(v * 1_000_000 * ATOM)
        p.append(f'<line class="grid" x1="{LEFT}" y1="{y:.1f}" x2="{W - RIGHT}" y2="{y:.1f}" stroke-width="1"/>')
        p.append(f'<text class="t2" x="{LEFT - 8}" y="{y + 4:.1f}" font-size="11" text-anchor="end">{fmt(v)}</text>')
    xaxis(TOP2, H2)
    p.append(f'<polygon class="fill" points="{" ".join(area)}"/>')
    p.append(f'<polyline class="line" fill="none" stroke-width="2" stroke-linejoin="round" points="{" ".join(supply)}"/>')
    for yr in (1, 5, 10, 20):
        a = issued(yr * YEAR)
        x, y = x_of(yr * YEAR), y2(a)
        p.append(f'<circle class="dot" cx="{x:.1f}" cy="{y:.1f}" r="4" stroke-width="2"/>')
        p.append(f'<text class="t1" x="{x + 2:.1f}" y="{y + 20:.1f}" font-size="11">{a / ATOM / 1e6:.1f}M ({100 * a / CAP:.0f}%)</text>')
    p.append(f'<text class="t2" x="{LEFT + PLOT_W / 2:.1f}" y="{H - 10}" font-size="11" text-anchor="middle">years after launch</text>')
    p.append("</svg>")
    with open(out, "w", encoding="ascii", newline="\n") as f:
        f.write("\n".join(p) + "\n")


if __name__ == "__main__":
    main()
