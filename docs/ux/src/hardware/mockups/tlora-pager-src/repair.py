#!/usr/bin/env python3
"""Generate the communicator mockups for asking for a message's missing
parts by hand, as one SVG.

Drawn with generate.py's palette, type scale, transcript and menus, so these
boards match the messenger canvas. From this directory:

    python3 repair.py ../communicator-repair.svg
"""
import sys

import edit_delete as e
import generate as g
from generate import COMP_Y, T

ASK = "Ask for missing parts"
SAID = "Washed out past the second crossing, so take the ridge"


def crew(torn, focused=False, text=SAID, after=None):
    """Trail Crew, Sam's long message in the middle of it."""
    items = [dict(g.CREW[0]),
             {"k": "in", "who": "Sam Ito", "sender": "Sam", "text": text,
              "avatar": "peer", "focused": focused}]
    if torn:
        items[1]["torn"] = torn
    if after:
        items[1]["after"] = after
    items += [dict(g.CREW[2]), dict(g.CREW[3])]
    return items


def group_chat(items, overlay=()):
    return e.screen(items, [], header=g.screen_header("Trail Crew", "group",
                                                      "Group"),
                    overlay=g.composer_bar(placeholder="Message Trail Crew")
                    + list(overlay), bottom=g.BAR_Y)


FIRST = "Washed out past the"
LAST = "so take the ridge"


def screen_missing():
    return group_chat(crew("ask", text=FIRST))


def screen_menu():
    return group_chat(crew("ask", True, FIRST),
                      e.message_menu(["Reply", ASK, "View member", "Details"],
                                     1))


def screen_asking():
    return group_chat(crew("coming", True, FIRST))


def screen_arrived():
    return group_chat(crew(None, True))


def screen_unanswered():
    return group_chat(crew("ask", True, FIRST))


def screen_gone():
    return group_chat(crew("gone", True, FIRST, LAST))


BOARDS = [
    ("Asking for missing parts", "A long message arrives in parts. When "
     "some never come, a person can ask the sender for them, here and on the "
     "phones, for as long as the sender still keeps the message.", [
        ("1 · Parts missing", screen_missing(),
         "Only the first of three parts came, so the bubble is torn where "
         "the rest should be. The label at the tear is blue, with an arrow, "
         "while they can be asked for. Nothing asks for them by itself in a "
         "Group Chat unless I sent there lately."),
        ("2 · Its menu", screen_menu(),
         "Holding the wheel on it offers Ask for missing parts after Reply. "
         "It is offered while parts are missing and the sender can be asked: "
         "their full address is known, and the message is recent enough to "
         "be kept."),
        ("3 · Asking", screen_asking(),
         "One press asks for every missing part, one request each, paced as "
         "repair is. Dots move at the tear while the answers come, and the "
         "words fill in as they do."),
        ("4 · Arrived", screen_arrived(),
         "Every part came, and the bubble is whole. Its answer went to the "
         "whole group, so everyone else missing those parts has them too."),
        ("5 · Not answered", screen_unanswered(),
         "No answer came: the label is back, and the menu offers asking "
         "again while the message is recent enough. On EMERGENCY, asking "
         "waits on its warning, as asking for a missing message does."),
        ("6 · Gone for good", screen_gone(),
         "Here the middle part is missing, so the bubble is in two pieces. "
         "The sender said they no longer have it: the label is gray, and "
         "asking is not offered."),
    ]),
]


def main(path_out):
    margin, gap, cols = 80, 64, 3
    cw = cols * g.BOARD_W + (cols - 1) * gap
    cwidth = cw + 2 * margin
    o = [T(margin, 130, "Asking for missing parts · communicator", 56, g.INK,
           700),
         T(margin, 178, "T-LoRa Pager, 480×222, drawn at 2×. Turn moves, "
           "press selects, hold opens a message's menu, Backspace goes back.",
           22, g.INK2)]
    y = 270
    for title, intro, boards in BOARDS:
        o.append(T(margin, y, title, 34, g.INK, 700))
        o.append(T(margin, y + 38, intro, 19, g.INK2))
        y += 110
        for i in range(0, len(boards), cols):
            row = boards[i:i + cols]
            deepest = 0
            for j, (btitle, body, notes) in enumerate(row):
                x = margin + j * (g.BOARD_W + gap)
                o += g.board(x, y, btitle, body, notes)
                deepest = max(deepest, len(g.wrap(notes, 17, g.BOARD_W - 10)))
            y += g.BOARD_H + 30 + deepest * 24 + 80
        y += 20
    height = y
    head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{cwidth}" '
            f'height="{height}" viewBox="0 0 {cwidth} {height}" role="img" '
            f'aria-labelledby="t" font-family="{g.SANS}"><title id="t">Asking '
            f'for missing parts on the communicator, mockups</title><defs>'
            f'<filter id="shadow" x="-5%" y="-5%" width="110%" height="110%">'
            f'<feDropShadow dx="0" dy="3" stdDeviation="8" '
            f'flood-opacity="0.22"/></filter></defs>'
            f'<rect width="{cwidth}" height="{height}" fill="{g.CANVAS_BG}"/>')
    with open(path_out, "w") as f:
        f.write(head + "\n" + "\n".join(o) + "\n</svg>\n")


if __name__ == "__main__":
    main(sys.argv[1])
