#!/usr/bin/env python3
"""Generate the communicator mockups for heard nodes in the Peers list and
discovering nearby nodes, as one SVG.

Drawn with generate.py's palette, type scale, avatars and rows, so these
boards match the messenger canvas. From this directory:

    python3 discover.py ../communicator-discover.svg
"""
import sys

import generate as g
import map as m
from generate import C, LINE, P, R, STRIP, T, W, H, TOP
from generate import F_BODY, F_SEC, F_SMALL, ROW

X0 = g.RAIL_W
LABEL_H = 22  # the Heard section's label

g.NODES.update({
    "Basin Ridge": {"shape": "triangle"},
    "Mill Creek": {"shape": "triangle"},
    "Unnamed 9Kd": {"hint": "9Kd*", "shape": "hexagon"},
    "Creek Gauge": {"shape": "hexagon"},
})

# name, hops ("Direct" or "n hops"), bars, heard, answered the ask
SAVED = [
    ("Pat Okafor", "Direct", 3, "5m"),
    ("Jo Reyes", "3 hops", None, "1h"),
    ("Rick Alvarez", "3 hops", None, "3h"),
    ("Sam Ito", "2 hops", None, "4h"),
]
HEARD = [
    ("Riverbend Camp", "Direct", 2, "12m"),
    ("Basin Ridge", "Direct", 1, "20m"),
    ("Lena Marsh", "2 hops", None, "2h"),
    ("Unnamed 9Kd", "3 hops", None, "5h"),
    ("Mill Creek", "2 hops", None, "9h"),
]
ANSWERS = [
    ("Ana Kaye", "Direct", 3, "now"),
    ("Creek Gauge", "Direct", 1, "now"),
]


# ---------------------------------------------------------------- rows
def node_row(y, name, hops, bars, heard, focused=False, fresh=False):
    """A peer's row as the Peers list draws it: avatar, name over how far
    away, when heard on the right. fresh: it answered the ask just sent."""
    o = []
    if focused:
        o.append(R(X0, y, W - X0, ROW, C["focus"]))
        o.append(R(X0, y, 4, ROW, C["accent"]))
    cy = y + ROW / 2
    o += g.avatar(X0 + 25, cy, 17, name)
    nx = X0 + 51
    shown = g.hint_text(name) if name.startswith("Unnamed") else name
    o.append(T(nx, y + 20, shown, F_BODY, C["text"], 600,
               mono=name.startswith("Unnamed")))
    o.append(T(W - 10, y + 19.5, heard, F_SMALL,
               C["accent"] if fresh else C["text3"], 600, "end"))
    mx = nx
    if bars:
        o += g.signal_bars(nx, y + 38, bars)
        mx += 22
    o.append(T(mx, y + 39, hops, F_SEC, C["text3"]))
    if not focused:
        o.append(LINE(nx, y + ROW - 0.5, W, y + ROW - 0.5))
    return o


def glyph_ask(cx, cy, col):
    """A dot sending waves to the right: asking."""
    o = [g.CIRC(cx - 7, cy, 3.2, col)]
    for r in (6, 11):
        o.append(P(f"M{cx - 7 + r * 0.6:.1f} {cy - r * 0.8:.1f} "
                   f"A{r} {r} 0 0 1 {cx - 7 + r * 0.6:.1f} {cy + r * 0.8:.1f}",
                   col, sw=2.2))
    return o


def action_row(y, glyph, label, focused=False, dim=False, right=None):
    """An action heading a list, as Add peer does."""
    o = []
    if focused:
        o.append(R(X0, y, W - X0, ROW, C["focus"]))
        o.append(R(X0, y, 4, ROW, C["accent"]))
    col = C["text3"] if dim else C["accent"]
    o += glyph(X0 + 25, y + ROW / 2, col)
    o.append(T(X0 + 51, y + ROW / 2 + 7, label, F_BODY, col, 600))
    if right:
        o.append(T(W - 10, y + ROW / 2 + 6, right, F_SMALL, C["text3"], 600,
                   "end"))
    if not focused:
        o.append(LINE(X0 + 51, y + ROW - 0.5, W, y + ROW - 0.5))
    return o


def plus(cx, cy, col):
    return g.glyph_plus(cx, cy, col, r=14)


def heard_label(y):
    return [g.section_label(X0 + 10, y + 16, "Heard")]


# ---------------------------------------------------------------- the list
def peers_list(scroll=0, focus=None, saved=SAVED, heard=HEARD, answers=(),
               ask="idle", wait=None, empty=False):
    """The whole Peers list, scrolled up by `scroll`: Add peer, the saved
    peers, then the Heard section, Discover nearby first. focus names the row
    focused: "add", "ask", or a node's name. ask: idle, asked or waiting."""
    body = []
    y = STRIP - scroll
    body += action_row(y, plus, "Add peer", focused=focus == "add")
    y += ROW
    for name, hops, bars, heard_t in saved:
        body += node_row(y, name, hops, bars, heard_t, focused=focus == name)
        y += ROW
    body += heard_label(y)
    y += LABEL_H
    if ask == "idle":
        body += action_row(y, glyph_ask, "Discover nearby",
                           focused=focus == "ask")
    elif ask == "asked":
        body += action_row(y, glyph_ask, "Discover nearby",
                           focused=focus == "ask",
                           dim=True, right=f"Again in {wait}s")
    y += ROW
    for name, hops, bars, heard_t in answers:
        body += node_row(y, name, hops, bars, heard_t, focused=focus == name,
                         fresh=True)
        y += ROW
    for name, hops, bars, heard_t in heard:
        body += node_row(y, name, hops, bars, heard_t, focused=focus == name)
        y += ROW
    if empty:
        body.append(T(X0 + 51, y + 26, "Nothing heard yet", F_SEC,
                      C["text3"]))
    o = [R(0, 0, W, H, C["bg"])]
    o += g.clip(body, X0, STRIP, W - X0, H - STRIP)
    o += m.rail4("Peers", focused=focus is None)
    o += g.status()
    return o


# Where the list must scroll to bring the Heard section up, and to its end.
HEARD_TOP = ROW * (1 + len(SAVED))
LIST_END = HEARD_TOP + LABEL_H + ROW * (1 + len(HEARD)) - (H - STRIP)


def ask_card(focus=0):
    """What Discover nearby asks for: every node, or one role."""
    labels = ["All nodes", "Repeaters", "Chat devices", "Trackers",
              "Sensors"]
    ih, title_h = 30, 30
    mw = 250
    mh = title_h + len(labels) * ih + 8
    mx = (W - mw) / 2
    my = STRIP + (H - STRIP - mh) / 2
    o = g.menu_card(mx, my, mw, mh)
    o.append(T(mx + 16, my + 21, "Discover nearby", F_SMALL, C["text2"], 700))
    o += g.menu_items(mx, my + title_h, mw, labels, focus, ih)
    return o


def unsaved_page(name, focus="Message"):
    """The page of a peer who is not saved, as any peer's is, with Save peer
    under Message and neither Automatic PFS nor Forget."""
    o = [R(0, 0, W, H, C["bg"])]
    addr = g.address(name)
    body = [T(10, TOP + 16, addr, F_SEC - 1, C["text2"], mono=True)]
    y = TOP + 24
    rows = [("Message", True), ("Save peer", False), ("View QR code", True),
            ("Share contact", True)]
    for label, chev in rows:
        body += g.setting_row(0, y, label, None, focused=focus == label,
                              chev=chev)
        y += 36
    o += g.clip(body, 0, TOP, W, H - TOP)
    o += g.screen_header(name, kind="peer", sub="Unsaved peer")
    o += g.status()
    return o


def heard_menu():
    """Holding the wheel on a heard node: its menu, under the row."""
    o = peers_list(HEARD_TOP, "Riverbend Camp")[:-len(g.status())]
    labels = ["Message", "Save peer", "Show on map"]
    mw = 200
    mh = len(labels) * 32 + 10
    mx, my = W - 8 - mw, STRIP + LABEL_H + 2 * ROW - 4
    o += g.menu_card(mx, my, mw, mh)
    o += g.menu_items(mx, my + 5, mw, labels, 0)
    o += g.status()
    return o


# ---------------------------------------------------------------- boards
BOARDS = [
    ("Heard nodes in Peers", "Nodes the device has heard but not saved "
     "join the Peers list below the saved peers, under a Heard label. "
     "Nothing is added at the top: Add peer stays the only action there.", [
        ("1 · Top of Peers", peers_list(focus="add"),
         "Unchanged: Add peer, then saved peers, most recently heard "
         "first."),
        ("2 · Past the saved peers", peers_list(HEARD_TOP - 2 * ROW,
                                               focus="ask"),
         "After the last saved peer, a Heard label starts the section. Discover "
         "nearby heads it, in the accent, as Add peer heads the list."),
        ("3 · Heard nodes", peers_list(HEARD_TOP, "Riverbend Camp"),
         "Unsaved nodes heard in the past day, most recently heard first, "
         "in the same rows as saved peers. The avatar's shape gives the "
         "role; a node that never gave a name goes by its hint."),
    ]),
    ("Discovering", "Discover nearby sends one Identity Request that no "
     "repeater carries. Nodes in range answer over the next half minute.", [
        ("4 · Who to discover", peers_list(HEARD_TOP - 2 * ROW, "ask")[
            :-len(g.status())] + ask_card() + g.status(),
         "Pressing Discover nearby opens a card starting on All nodes, so a "
         "second press sends. A role narrows who answers. Backspace closes "
         "it and nothing is sent."),
        ("5 · Discovering", peers_list(HEARD_TOP - ROW, "ask",
                                 answers=ANSWERS[:1], ask="asked", wait=38),
         "The row dims and counts down until it can be sent again, which "
         "the device holds back, not the screen: leaving and coming back "
         "does not end the wait."),
        ("6 · Answers arriving", peers_list(HEARD_TOP - ROW, "ask",
                                            answers=ANSWERS, ask="asked",
                                            wait=12),
         "Each answer lands at the top of Heard, its time in the accent "
         "while the wait lasts. A saved peer that answers moves up in its "
         "own section instead."),
    ]),
    ("A heard node", "A heard node opens and acts as an unsaved peer does "
     "anywhere else.", [
        ("7 · Opened", unsaved_page("Riverbend Camp"),
         "A press opens the node's page, as for any peer not saved: "
         "Message, then Save peer, and the rest of a saved peer's page but "
         "Automatic PFS and Forget. Saving moves the node up into the "
         "saved peers."),
        ("8 · Holding the wheel", heard_menu(),
         "The node's menu, as a chat's is. Show on map appears when it "
         "placed itself."),
        ("9 · Nothing saved yet", peers_list(focus="ask", saved=[]),
         "On a new device the Heard section follows Add peer directly, so "
         "Discover nearby is one turn from the top."),
    ]),
    ("Edges", "", [
        ("10 · Nothing heard", peers_list(focus="ask", saved=SAVED[:1],
                                          heard=[], empty=True),
         "With nothing heard in the past day, the section holds Discover nearby "
         "and one quiet line."),
        ("11 · End of the list", peers_list(LIST_END, "Unnamed 9Kd"),
         "The device keeps the 32 most recently heard unsaved nodes. The "
         "section shows those heard in the past day, so it rarely runs "
         "that long."),
    ]),
]


def main(path_out):
    margin, gap, cols = 80, 64, 3
    cw = cols * g.BOARD_W + (cols - 1) * gap
    cwidth = cw + 2 * margin
    o = [T(margin, 130, "Heard nodes and Discover nearby · communicator", 56,
           g.INK, 700),
         T(margin, 178, "T-LoRa Pager, 480×222, drawn at 2×. Turn moves, "
           "press selects, hold opens a menu, Backspace goes back.", 22,
           g.INK2)]
    y = 270
    for title, intro, boards in BOARDS:
        o.append(T(margin, y, title, 34, g.INK, 700))
        lines = g.wrap(intro, 19, cw) if intro else []
        for i, line in enumerate(lines):
            o.append(T(margin, y + 38 + i * 26, line, 19, g.INK2))
        y += 110 + (max(len(lines), 1) - 1) * 26
        for i in range(0, len(boards), cols):
            row = boards[i:i + cols]
            deepest = 0
            for j, (btitle, body, notes) in enumerate(row):
                x = margin + j * (g.BOARD_W + gap)
                o += g.board(x, y, btitle, body, notes)
                deepest = max(deepest, len(g.wrap(notes, 17,
                                                  g.BOARD_W - 10)))
            y += g.BOARD_H + 30 + deepest * 24 + 80
        y += 20
    height = y
    head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{cwidth}" '
            f'height="{height}" viewBox="0 0 {cwidth} {height}" role="img" '
            f'aria-labelledby="t" font-family="{g.SANS}"><title id="t">Heard '
            f'nodes and Discover nearby on the communicator, mockups</title><defs>'
            f'<filter id="shadow" x="-5%" y="-5%" width="110%" height="110%">'
            f'<feDropShadow dx="0" dy="3" stdDeviation="8" '
            f'flood-opacity="0.22"/></filter></defs>'
            f'<rect width="{cwidth}" height="{height}" fill="{g.CANVAS_BG}"/>')
    with open(path_out, "w") as f:
        f.write(head + "\n" + "\n".join(o) + "\n</svg>\n")


if __name__ == "__main__":
    main(sys.argv[1])
