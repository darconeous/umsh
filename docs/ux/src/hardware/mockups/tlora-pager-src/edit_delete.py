#!/usr/bin/env python3
"""Generate the communicator message editing and deleting mockups as one SVG.

Drawn with generate.py's palette, type scale, transcript and menus, so these
boards match the messenger canvas. From this directory:

    python3 edit_delete.py ../communicator-edit-delete.svg
"""
import sys

import generate as g
from generate import C, COMP_Y, H, P, R, STRIP, T, TOP, W
from generate import F_SEC, F_SMALL

ORIGINAL = "Just passed it. ETA 20 min."
EDITED = "Just passed it. ETA 35 min."
EDIT_AT = len("Just passed it. ETA 35")  # the 20 just retyped
LONG_ORIGINAL = ("Trail is washed out past the second creek crossing, so we "
                 "are taking the ridge route instead. Should add about 40 min.")
LONG_EDITED = LONG_ORIGINAL.replace("about 40 min", "about an hour")
STRIP_H = 42  # alternative B's strip, where Replying-to's goes


# ---------------------------------------------------------------- pieces
def message_menu(labels, focus, ih=29, danger=("Delete",), mine=False):
    """The message menu, reactions on top, as the messenger canvas draws
    it, with Delete in red. On my message it opens on the other side, so
    the bubble it acts on stays in view."""
    mw = 236
    mx, my = (8 if mine else W - 8 - mw), STRIP + 2
    mh = 44 + len(labels) * ih + 6
    o = g.menu_card(mx, my, mw, mh)
    cx, cy = mx + 8 + 17, my + 22
    for t in g.REACTIONS:
        o.append(g.CIRC(cx, cy, 17, "#2A313B"))
        o += g.reaction_glyph(t, cx, cy)
        cx += 37
    o.append(g.LINE(mx, my + 44.5, mx + mw, my + 44.5, C["menuline"]))
    o += g.menu_items(mx, my + 47, mw, labels, focus, ih, danger)
    return o


def edit_strip(original):
    """What is being edited, where Replying-to would be: the pencil, then
    the words as they went out."""
    qy = COMP_Y - STRIP_H
    o = [R(0, qy, W, STRIP_H, C["bg"]),
         R(12, qy + 4, 3, STRIP_H - 6, C["accent"], rx=1.5)]
    o += g.scaled(g.glyph_pencil(30, qy + 13, C["accent"]), 30, qy + 13, 1.2)
    o.append(T(42, qy + 18, "Editing message", F_SMALL, C["accent"], 700))
    o.append(T(24, qy + 37, g.fit(original, F_SEC, W - 36), F_SEC,
               C["text2"]))
    return o


def screen(items, composer, overlay=(), header=None, bottom=None):
    o = [R(0, 0, W, H, C["bg"])]
    tr, _ = g.transcript(items, TOP, bottom or (g.BAR_Y if composer == "bar"
                                                  else COMP_Y))
    o += tr
    o += header or g.ridge_header()
    if composer == "bar":
        o += g.composer_bar(g.DRAFT)
    else:
        o += composer
    o += list(overlay)
    o += g.status()
    return o


MINE = ["Reply", "Copy", "Edit", "Details", "Delete"]


# ---------------------------------------------------------------- editing
def screen_menu_edit():
    return screen(g.ridge_items(i1={"focused": True}), "bar",
                  message_menu(MINE, 2, mine=True))


UP_TO_MINE = 3  # the transcript up to my message and its status
FIELD_RING = "#CFE0FF"  # an active field drawn in my bubble's blue


def bubble_composer(text, at, cap=1, mode="active"):
    """The composer drawn as my next bubble: my blue, the bubble's tail
    corner, white words. cap: lines shown; a longer edit shows its last.
    mode: 'active' (ring and cursor), 'inactive' (thin ring, after Done) or
    'away' (under a card)."""
    fx, fw = 8, W - 16
    lines = (g.wrap(text, g.B_FS, fw - 34) if cap > 1 and text else [text])
    shown = lines[-cap:]
    fh = len(shown) * g.B_LH + 10
    fy = H - 3 - fh
    o = [R(0, fy - 3, W, H - fy + 3, C["bg"])]
    if mode != "away":
        o.append(P(g.rrect(fx - 3, fy - 3, fw + 6, fh + 6, 16, 16, 7, 16),
                   FIELD_RING, sw=2.2 if mode == "active" else 1.3))
    o.append(P(g.rrect(fx, fy, fw, fh, 14, 14, 5, 14), fill=C["out"]))
    for i, line in enumerate(shown):
        o.append(T(fx + 12, fy + 5 + 17.5 + i * g.B_LH, line, g.B_FS, "#fff"))
    if mode == "active":
        li, k = at
        li -= len(lines) - len(shown)
        o.append(R(fx + 12 + g.tw(shown[li][:k], g.B_FS) + 0.5,
                   fy + 7 + li * g.B_LH, 2.5, 20, "#fff"))
    return o, fy - 3


def editing_header():
    return g.screen_header("Editing", sub="Ridge Medic")


def editing_screen(text=EDITED, original=ORIGINAL, at=(0, EDIT_AT), cap=1,
                   mode="active", overlay=()):
    """Editing my message: the transcript turned to it, the message wearing
    a dotted outline in the field's ring color, and the composer drawn as
    the bubble it will become. The rest of the transcript is as it was."""
    o = [R(0, 0, W, H, C["bg"])]
    items = g.ridge_items(i1={"text": original})[:UP_TO_MINE]
    field, top = bubble_composer(text, at, cap, mode)
    tr, pos = g.transcript(items, TOP, top)
    o += tr
    bx, by, bw, bh = pos[1]
    o += g.clip([P(g.rrect(bx - 3.5, by - 3.5, bw + 7, bh + 7, 17, 17, 17,
                           17), FIELD_RING, sw=2.2,
                   extra=' stroke-dasharray="0.1 5"')],
                0, TOP, W, top - TOP)
    o += editing_header()
    o += field
    o += list(overlay)
    o += g.status()
    return o


def screen_editing():
    return editing_screen()


def screen_editing_long():
    lines = g.wrap(LONG_EDITED, g.B_FS, W - 16 - 34)
    li = next(i for i, ln in enumerate(lines) if "an hour" in ln)
    k = lines[li].index("an hour") + len("an hour")
    return editing_screen(LONG_EDITED, LONG_ORIGINAL, (li, k), cap=3)


def screen_leave_edit():
    return editing_screen(mode="inactive",
                          overlay=g.choice_card(
                              ["Send edit", "Discard edit", "Keep editing"],
                              260, focus=2, danger=("Discard edit",)))


def screen_edited():
    items = g.ridge_items(i1={"text": EDITED},
                          i2={"text": "Edited · Delivered"})
    return screen(items, g.composer(g.DRAFT, mode="inactive"))


def screen_emptied():
    return editing_screen("", at=(0, 0), mode="away",
                          overlay=g.choice_card(
                              ["Delete for everyone", "Cancel"], 280, focus=1,
                              danger=("Delete for everyone",)))


# ---------------------------------------------------------------- deleting
def screen_menu_delete():
    return screen(g.ridge_items(i1={"focused": True}), "bar",
                  message_menu(MINE, 4, mine=True))


def screen_confirm_delete():
    return screen(g.ridge_items(i1={"focused": True}), "bar",
                  g.choice_card(["Delete for everyone", "Cancel"], 280,
                                focus=1, danger=("Delete for everyone",)))


def screen_deleted():
    items = [dict(g.RIDGE[0]),
             {"k": "tomb", "side": "out", "text": "You deleted a message"},
             dict(g.RIDGE[3])]
    return screen(items, g.composer(g.DRAFT, mode="inactive"))


def screen_channel_delete():
    items = [dict(i) for i in g.CREW]
    items[2]["focused"] = True
    return screen(items, [], header=g.screen_header("Trail Crew", "channel",
                                                    "Channel"),
                  overlay=g.composer_bar(placeholder="Message Trail Crew")
                  + g.choice_card(["Delete for everyone", "Cancel"], 280,
                                  focus=1, danger=("Delete for everyone",)),
                  bottom=g.BAR_Y)


# ---------------------------------------------------------------- original
THEIRS_EDITED = [
    {"k": "in", "who": "rm", "text": "Meet at the north junction"},
    {"k": "status", "side": "in", "text": "Edited"},
    {"k": "out", "who": "me", "text": "On my way"},
    {"k": "status", "text": "Delivered"},
]


def screen_menu_original():
    items = [dict(i) for i in THEIRS_EDITED]
    items[0]["focused"] = True
    return screen(items, "bar",
                  message_menu(["Reply", "Copy", "View original", "Details"],
                               2, ih=30))


def screen_original():
    o = [R(0, 0, W, H, C["bg"])]
    body = []
    text = "Meet at the south junction"
    bw = g.tw(text, g.B_FS) + 2 * g.B_PX
    bh = g.B_LH + 2 * g.B_PY
    bx, by = 8, TOP + 12
    body.append(P(g.rrect(bx, by, bw, bh, 14, 14, 14, 5), fill=C["inb"]))
    body.append(T(bx + g.B_PX, by + g.B_PY + 18, text, g.B_FS, C["text"]))
    y = by + bh + 14
    for label, val in [("Sent", "14:22"), ("Edited", "14:25")]:
        body += g.setting_row(0, y, label, val)
        y += 36
    o += g.clip(body, 0, TOP, W, H - TOP)
    o += g.screen_header("Original message")
    o += g.status()
    return o


# ---------------------------------------------------------------- alternatives
# Ways to tell an edit from a reply. A reply looks forward: a quote above an
# ordinary field. An edit acts on a message already in the transcript, so
# these point back at it. I is the one the Editing boards use.


def dim(top, bottom):
    """The rest of the transcript, sunk back."""
    return [R(0, top, W, bottom - top, C["bg"], extra=' opacity="0.7"')]


def lit_bubble(text, bottom_y, top=TOP, ring=False, caret_at=None,
               maxw=g.B_MAX):
    """My bubble, drawn above the dimming, its bottom at bottom_y."""
    lines = g.wrap(text, g.B_FS, maxw - 2 * g.B_PX)
    bw = max(g.tw(line, g.B_FS) for line in lines) + 2 * g.B_PX
    bh = len(lines) * g.B_LH + 2 * g.B_PY
    bx, by = W - 8 - bw, bottom_y - bh
    o = []
    if ring:
        o.append(P(g.rrect(bx - 3.5, by - 3.5, bw + 7, bh + 7, 17, 17, 17,
                           17), C["accent"], sw=2.2))
    o.append(P(g.rrect(bx, by, bw, bh, 14, 14, 5, 14), fill=C["out"]))
    for i, line in enumerate(lines):
        o.append(T(bx + g.B_PX, by + g.B_PY + 18 + i * g.B_LH, line, g.B_FS,
                   "#fff"))
    if caret_at is not None:
        li, k = caret_at
        o.append(R(bx + g.B_PX + g.tw(lines[li][:k], g.B_FS) + 0.5,
                   by + g.B_PY + 4 + li * g.B_LH, 2.5, 20, "#fff"))
    return g.clip(o, 0, top, W, H - top)


def screen_alt_strip():
    """The first design: an Editing strip where Replying-to would be."""
    o = screen(g.ridge_items(), [], bottom=COMP_Y - STRIP_H)[:-len(g.status())]
    o += edit_strip(ORIGINAL)
    o += g.composer(EDITED, mode="active", at=EDIT_AT)
    o += g.status()
    return o


def screen_alt_in_place():
    """The bubble itself becomes the field."""
    o = [R(0, 0, W, H, C["bg"])]
    items = g.ridge_items()[:UP_TO_MINE]
    tr, pos = g.transcript(items, TOP, H)
    o += tr
    o += dim(TOP, H)
    _, by, _, bh = pos[1]
    o += lit_bubble(EDITED, by + bh, ring=True, caret_at=(0, EDIT_AT))
    o += g.screen_header("Editing", sub="Ridge Medic")
    o += g.status()
    return o


def screen_alt_own_screen():
    """A pushed screen with the field alone."""
    o = [R(0, 0, W, H, C["bg"])]
    y = TOP + 10
    o += g.field_frame(8, y, W - 16, 64, "active")
    o.append(T(20, y + 26, EDITED, g.F_BODY, C["text"]))
    o.append(g.caret(20 + g.tw(EDITED[:EDIT_AT], g.F_BODY) + 0.5, y + 10))
    y += 84
    o.append(g.section_label(12, y, "Sent as"))
    o.append(T(12, y + 26, ORIGINAL, F_SEC, C["text2"]))
    o += g.screen_header("Edit message", sub="Ridge Medic")
    o += g.status()
    return o


def screen_alt_lit():
    """The transcript turns to the message and sinks back around it; the
    header says what is happening. The composer is an ordinary one."""
    o = [R(0, 0, W, H, C["bg"])]
    items = g.ridge_items()[:UP_TO_MINE]
    tr, pos = g.transcript(items, TOP, COMP_Y)
    o += tr
    o += dim(TOP, COMP_Y)
    _, by, _, bh = pos[1]
    o += lit_bubble(ORIGINAL, by + bh)
    o += editing_header()
    o += g.composer(EDITED, mode="active", at=EDIT_AT)
    o += g.status()
    return o


def screen_alt_bubble_field():
    """Only the composer changes: it is drawn as my next bubble."""
    o = [R(0, 0, W, H, C["bg"])]
    items = g.ridge_items()[:UP_TO_MINE]
    field, top = bubble_composer(EDITED, (0, EDIT_AT))
    tr, _ = g.transcript(items, TOP, top)
    o += tr
    o += g.ridge_header()
    o += field
    o += g.status()
    return o


def screen_alt_both(text=EDITED, original=ORIGINAL, at=(0, EDIT_AT), cap=1):
    """Lit in place, and the field drawn as the bubble it will become."""
    o = [R(0, 0, W, H, C["bg"])]
    items = g.ridge_items(i1={"text": original})[:UP_TO_MINE]
    field, top = bubble_composer(text, at, cap)
    tr, pos = g.transcript(items, TOP, top)
    o += tr
    o += dim(TOP, top)
    _, by, _, bh = pos[1]
    o += g.clip(lit_bubble(original, by + bh), 0, TOP, W, top - TOP)
    o += editing_header()
    o += field
    o += g.status()
    return o


def screen_alt_both_long():
    lines = g.wrap(LONG_EDITED, g.B_FS, W - 16 - 34)
    li = next(i for i, ln in enumerate(lines) if "an hour" in ln)
    k = lines[li].index("an hour") + len("an hour")
    return screen_alt_both(LONG_EDITED, LONG_ORIGINAL, (li, k), cap=3)


ALTERNATIVES = ("Telling an edit from a reply", "The first design (B) and a "
                "reply differed only in a strip's words. A reply looks forward "
                "from a quote; an edit acts on a message already in the "
                "transcript, so the rest point back at that message. I and J "
                "are the design the Editing boards use.", [
    ("A · Replying, for comparison", g.screen_reply(),
     "The messenger canvas's reply: a quote strip over an ordinary field."),
    ("B · Strip (the first design)", screen_alt_strip(),
     "Only the strip's pencil and its words differ from A, which is the "
     "problem: at a glance, the two read the same."),
    ("C · In place", screen_alt_in_place(),
     "The bubble becomes the field, everything else sinks back, and the "
     "composer goes. Clearest, but every bubble form needs a field form: "
     "taller than the screen, a reply's quote, reactions, a card, a "
     "message in parts, a bubble that grows past the header as you type."),
    ("D · Its own screen", screen_alt_own_screen(),
     "A pushed screen, the field and the words as sent. Simple, and long "
     "messages cost nothing, but the conversation leaves view, and that "
     "is where the reason for the edit usually is."),
    ("E · Lit in place", screen_alt_lit(),
     "The transcript turns to the message and sinks back around it, so "
     "the original is shown where it stands, not quoted. The header reads "
     "Editing. The field is the ordinary one."),
    ("F · Field as my bubble", screen_alt_bubble_field(),
     "Only the composer changes: my blue, the bubble's tail corner, white "
     "words. It previews what the bubble will become. A reply's field "
     "never looks like this."),
    ("G · E and F together", screen_alt_both(),
     "Lit in place says which message; the blue field says this "
     "is that message's new text. Neither draws anything new inside the "
     "transcript, so every bubble form works as it is."),
    ("H · G with a long message", screen_alt_both_long(),
     "The field grows to three lines and shows the last, as a long draft "
     "does. The lit bubble is clipped under the header, as any message "
     "taller than the room left is."),
    ("I · G with a dotted outline", editing_screen(),
     "Nothing sinks back. The message being edited wears a dotted outline "
     "in the field's ring color, tying the two together; the rest of the "
     "transcript stays as it was."),
    ("J · I with a long message", screen_editing_long(),
     "The outline runs off under the header with the bubble, so its open "
     "end says the message goes on."),
])


BOARDS = [
    ("Editing", "A message of mine offers Edit for four hours after it was "
     "written, as on the phones. The words go back into the composer; the "
     "draft that was there is set aside until the edit is done.", [
        ("1 · My message, menu", screen_menu_edit(),
         "Holding the wheel on my message opens the menu the messenger "
         "canvas draws, with Edit and Delete added, on the far side so the "
         "bubble stays in view. Past four hours, Edit is gone; Delete "
         "stays."),
        ("2 · Editing", screen_editing(),
         "The transcript turns to the message, which wears a dotted outline; "
         "nothing else changes. The header reads Editing, and the composer "
         "is drawn as my bubble, in my blue with the tail corner. It opens "
         "active with the cursor at the end. Enter sends the edit; unchanged "
         "words send nothing."),
        ("3 · Editing a long message", screen_editing_long(),
         "The field grows to three lines and shows the last, as a long draft "
         "does. The outline runs off under the header with the bubble, so "
         "its open end says the message goes on."),
        ("4 · Leaving an edit", screen_leave_edit(),
         "After Done, the ring thins as any field's does, and Backspace "
         "leaves the edit. Unchanged, it just goes; changed, it asks first. "
         "Keep editing is focused: Send edit transmits and Discard throws "
         "away typing, so neither is one stray press away."),
        ("5 · Edited", screen_edited(),
         "The bubble takes the new words in place, and its caption reads "
         "Edited ahead of the delivery state, which follows the edit. The "
         "set-aside draft is back in the composer."),
        ("6 · Emptied", screen_emptied(),
         "Enter on an emptied edit asks to delete instead, since an empty "
         "edit is a deletion on the wire. Cancel is focused and returns "
         "to the empty field."),
    ]),
    ("Deleting", "Delete takes a message of mine back for everyone who "
     "received it. It stays offered as long as the message stands.", [
        ("7 · Delete in the menu", screen_menu_delete(),
         "Last, and in red, as the phones place it."),
        ("8 · Confirm", screen_confirm_delete(),
         "The card names what happens rather than asking a question. "
         "Cancel is focused, as for Delete chat."),
        ("9 · Deleted", screen_deleted(),
         "The bubble becomes one italic line on my side, as on the phones, "
         "and its reactions go with it."),
        ("10 · In a channel", screen_channel_delete(),
         "The same card: everyone is the channel. On EMERGENCY, the "
         "first transmission after boot shows the red warning first, as "
         "for any other action there."),
    ]),
    ("Original words", "An edited message, mine or someone else's, offers "
     "View original.", [
        ("11 · Edited message, menu", screen_menu_original(),
         "View original sits after Copy, as on the phones. Edit and Delete "
         "never appear on someone else's message."),
        ("12 · Original message", screen_original(),
         "The words as first received, read-only, then when it was sent "
         "and edited. Times show only when the clock is known; ages since "
         "power-on stand in otherwise."),
    ]),
]


BOARDS.append(ALTERNATIVES)


def main(path_out):
    margin, gap, cols = 80, 64, 3
    cw = cols * g.BOARD_W + (cols - 1) * gap
    cwidth = cw + 2 * margin
    o = [T(margin, 130, "Editing and deleting · communicator", 56, g.INK, 700),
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
            f'aria-labelledby="t" font-family="{g.SANS}"><title id="t">Editing '
            f'and deleting messages on the communicator, mockups</title><defs>'
            f'<filter id="shadow" x="-5%" y="-5%" width="110%" height="110%">'
            f'<feDropShadow dx="0" dy="3" stdDeviation="8" '
            f'flood-opacity="0.22"/></filter></defs>'
            f'<rect width="{cwidth}" height="{height}" fill="{g.CANVAS_BG}"/>')
    with open(path_out, "w") as f:
        f.write(head + "\n" + "\n".join(o) + "\n</svg>\n")


if __name__ == "__main__":
    main(sys.argv[1])
