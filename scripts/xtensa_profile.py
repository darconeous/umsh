#!/usr/bin/env python3
"""Symbolizes the communicator's sampling profile against its ELF.

A T-Deck or Pager image built with the `gui-profile` feature samples core
0's program counter from core 1 during the autopilot's frames and logs the
counts as `p` and `pf` debug lines (see
firmware-esp32/firmware/esp32-tracker/src/communicator/profile.rs). Record
the board's serial output to a file, then:

    xtensa_profile.py CAPTURE ELF [--engine 0|1] [--phase P] [--merge]
                      [--tag 0-3] [--top N] [--lines N] [--rom ROM_ELF]

Tags: 0 Buoyant's frames, 1 the autopilot's step, 2 the engine's layout,
3 the engine's paint. --merge sums an engine's phases; --lines adds the
hottest source lines (with their inlined callers) under each function.
Counts are by 16-byte bucket, each symbolized at its start + 6. Needs the
Xtensa binutils on PATH (`source ~/export-esp.sh`); the ROM ELF names the
time spent in ROM (memcpy, memmove, division).
"""
import argparse, bisect, collections, os, pickle, re, subprocess

ap = argparse.ArgumentParser()
ap.add_argument('cap'); ap.add_argument('elf')
ap.add_argument('--top', type=int, default=25)
ap.add_argument('--lines', type=int, default=0, help='source lines per function')
ap.add_argument('--phase'); ap.add_argument('--engine', type=int)
ap.add_argument('--tag', type=int)
ap.add_argument('--merge', action='store_true')
ap.add_argument('--rom', default=os.path.expanduser(
    '~/.espressif/tools/esp-rom-elfs/20240305/esp32s3_rev0_rom.elf'))
a = ap.parse_args()

TAGS = {0: 'buoyant', 1: 'step', 2: 'layout', 3: 'paint'}
data = open(a.cap, 'rb').read().decode('latin1')
pending = collections.Counter()
prof = collections.defaultdict(collections.Counter)
meta = collections.defaultdict(lambda: [0, 0, 0])
for msg in re.findall(r'\[\s*\d+ ms\] (?:\[debug-dropped=\d+\] )?([^\r\n~]*)', data):
    if msg.startswith('p '):
        for key, n in re.findall(r'([0-9a-f]{8}):([0-9a-f]+)', msg):
            pending[int(key, 16)] += int(n, 16)
        continue
    m = re.match(r'pf (\w+) e=(\d) n=(\d+) k=(\d+) x=(\d+)', msg)
    if m:
        ph, e = ('all' if a.merge else m.group(1)), int(m.group(2))
        for key, n in pending.items():
            prof[(ph, e, key >> 30)][(0x40000000 | (key & 0x3fffffff)) + 6] += n
        mm = meta[(ph, e)]
        mm[0] += int(m.group(3)); mm[1] += int(m.group(5)); mm[2] += 1
        pending.clear()

def short(name):
    name = re.sub(r'::h[0-9a-f]{16}$', '', name)
    out, depth = [], 0
    for ch in name:
        if ch == '<':
            depth += 1
            if depth == 1 and not out: out.append('<')
            continue
        if ch == '>':
            depth -= 1
            if depth == 0 and out and out[0] == '<' and '>' not in out: out.append('>')
            continue
        if depth <= 1: out.append(ch)
    s = ''.join(out)
    s = re.sub(r'\b(?:[a-z_][a-z0-9_]*::)+([a-z_][a-z0-9_]*::[A-Za-z_][A-Za-z0-9_]*)', r'\1', s)
    return s[-120:]

def table(elf, keep=True):
    # Listing a communicator ELF takes most of a minute: keep it beside it.
    cache = elf + '.syms.pickle'
    if keep and os.path.exists(cache) and os.path.getmtime(cache) > os.path.getmtime(elf):
        return pickle.load(open(cache, 'rb'))
    nm = subprocess.run(['xtensa-esp32s3-elf-nm', '-n', '-S', '-C', '--defined-only', elf],
                        capture_output=True, text=True).stdout
    rows = []
    for line in nm.splitlines():
        p = line.split(maxsplit=3)
        if len(p) == 4 and p[2] in 'tTwW':
            s = int(p[0], 16); rows.append((s, s + int(p[1], 16), short(p[3])))
        elif len(p) == 3 and p[1] in 'tTwW':
            s = int(p[0], 16); rows.append((s, s, short(p[2])))
    rows.sort()
    if keep:
        pickle.dump(rows, open(cache, 'wb'))
    return rows

rom = table(a.rom, keep=False) if os.path.exists(a.rom) else []
rows = table(a.elf) + [(s, e, 'ROM ' + n) for s, e, n in rom]
rows.sort()
starts = [r[0] for r in rows]

def func(pc):
    i = bisect.bisect_right(starts, pc) - 1
    if i < 0:
        return f'?{pc:08x}'
    s, e, n = rows[i]
    if pc < e or (e == s and pc - s < 0x400):
        return n
    return f'?{pc:08x}'

def addr2line(elf, pcs):
    if not pcs:
        return {}
    out = subprocess.run(['xtensa-esp32s3-elf-addr2line', '-e', elf, '-i', '-f', '-C', '-a']
                         + [f'{pc:x}' for pc in pcs], capture_output=True, text=True).stdout
    res, cur, lines, i = {}, None, out.splitlines(), 0
    while i < len(lines):
        l = lines[i]
        if l.startswith('0x'):
            cur = int(l, 16); res[cur] = []; i += 1; continue
        loc = lines[i + 1] if i + 1 < len(lines) else ''
        loc = re.sub(r'^.*?/((crates|src|firmware|library)/)', r'\1', loc)
        loc = re.sub(r' \(discriminator \d+\)', '', loc)
        res[cur].append((short(l).split('::')[-1], loc))
        i += 2
    return res

for (ph, e) in sorted(meta):
    if a.phase and ph != a.phase: continue
    if a.engine is not None and e != a.engine: continue
    n, x, d = meta[(ph, e)]
    print(f'=== {ph} e={e}: {d} dumps, {n} samples kept, {x} dropped')
    for tag in sorted(TAGS):
        if a.tag is not None and tag != a.tag: continue
        c = prof.get((ph, e, tag))
        if not c: continue
        total = sum(c.values())
        byf = collections.Counter(); members = collections.defaultdict(list)
        for pc, k in c.items():
            f = func(pc); byf[f] += k; members[f].append(pc)
        print(f'--- {TAGS[tag]}: {total} samples = {total/100:.1f} ms')
        top = byf.most_common(a.top)
        info = {}
        if a.lines:
            pcs = [pc for f, _ in top if not f.startswith('ROM') for pc in members[f]]
            info = addr2line(a.elf, pcs)
        for f, k in top:
            print(f'{100*k/total:5.1f}% {k:7d}  {f}')
            if a.lines and not f.startswith('ROM'):
                byl = collections.Counter()
                for pc in members[f]:
                    chain = info.get(pc) or [('?', '?')]
                    byl[' <- '.join(f'{fn}@{loc}' for fn, loc in chain[:3])] += c[pc]
                for l, kk in byl.most_common(a.lines):
                    print(f'        {100*kk/total:5.1f}%  {l[:230]}')
