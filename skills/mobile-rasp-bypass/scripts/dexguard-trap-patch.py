#!/usr/bin/env python3
"""Neutralize DexGuard's hash-sized "huge allocation" trap family in a decoded
smali tree (the OOM/ANR trap). Static patch, because for DexGuard apps you do
NOT use Frida — frida-server's mere presence wakes the native tamper gate.

WHY
    A trap computes an array size from a tamper hash, so new-array asks ART for
    hundreds of MB. Measured: "Failed to allocate a 979670696 byte allocation".
    Success-after-seconds trips the 20 s service-start ANR; failure OOM-kills the
    process before the Activity exists -- the "1 in 3 cold starts" flakiness.
    The shape is:

        new-array v0, v1, [I     # v1 is the hash, not a length
        add-int/lit8 v5, v1, -0x1
        aput v7, v0, v5          # written once, at index v1-1
        ...                      # mul/rem junk on v1
        const/4 v1, 0x0          # index forced to 0 by an earlier trap patch
        aget v0, v0, v1          # read once, at index 0

FIX
    Insert `const/4 <sizeReg>, 0x1` right before new-array, ONLY where the full
    shape matches (array written once and read once at index 0, so shrinking to
    1 is provably safe). const/4 writes an int -> type-correct for any array
    element type (array sizes are always int).

TWO LESSONS THE DEXGUARD RESEARCH PAID FOR (apply to ALL smali trap patching):
  * Swap the OPCODE, not a register. Rewriting a register's value (e.g.
    rem-int/2addr -> const/4) makes the verifier re-type it and reject later
    uses ("register vN has type BooleanConstant but expected Reference").
    Changing div-int -> add-int keeps the int type and passes.
  * Never `goto` PAST a trap block. Registers the skipped block defined are used
    downstream -> "VerifyError: Invalid reg type for array index".

USAGE
    python3 dexguard-trap-patch.py <decoded-smali-dir> [--apply] [--scope REGEX]
    Without --apply it only reports. --scope limits which files are touched
    (default: first-party obfuscated package `/o/` and `/com/<vendor>/`); never
    patch third-party dirs (io/netty, io/flutter, kotlin) where new-array + -1
    is ordinary looping and rewriting it is silent corruption.
"""
import argparse
import re
import sys
from pathlib import Path

NEW_ARRAY = re.compile(r'^(\s*)new-array (v\d+), (v\d+), \[[IBCSJFDZ]\s*$')
ADD_MINUS_ONE = re.compile(r'^\s*add-int/lit8 (v\d+), (v\d+), -0x1\s*$')
APUT = re.compile(r'^\s*aput(?:-\w+)? v\d+, (v\d+), (v\d+)\s*$')
AGET = re.compile(r'^\s*aget(?:-\w+)? v\d+, (v\d+), (v\d+)\s*$')
CONST0 = re.compile(r'^\s*const/4 (v\d+), 0x0\s*$')


def patch_file(path: Path, apply: bool):
    lines = path.read_text(errors='ignore').split('\n')
    out, i, hits = [], 0, 0
    while i < len(lines):
        m = NEW_ARRAY.match(lines[i])
        if not m:
            out.append(lines[i]); i += 1; continue
        indent, arr_reg, size_reg = m.group(1), m.group(2), m.group(3)
        window = lines[i + 1:i + 12]
        # The safe shape: size_reg feeds an add-int -1 that indexes an aput into
        # arr_reg, and later an aget from arr_reg at a forced-0 index.
        has_minus_one = any(ADD_MINUS_ONE.match(w) and ADD_MINUS_ONE.match(w).group(2) == size_reg for w in window)
        aputs = [APUT.match(w) for w in window if APUT.match(w)]
        wrote_once = sum(1 for a in aputs if a.group(1) == arr_reg) == 1
        forced_zero = any(CONST0.match(w) for w in window)
        agets = [AGET.match(w) for w in window if AGET.match(w) and AGET.match(w).group(1) == arr_reg]
        read_at_zero = len(agets) >= 1
        if has_minus_one and wrote_once and forced_zero and read_at_zero:
            hits += 1
            out.append('%s# PATCHED: hash-sized allocation shrunk to 1 (safe: written once, read at 0)' % indent)
            out.append('%sconst/4 %s, 0x1' % (indent, size_reg))
            print('  %s:%d  shrink new-array %s (size <- %s)' % (path, i + 1, arr_reg, size_reg))
        out.append(lines[i]); i += 1
    if hits and apply:
        path.write_text('\n'.join(out))
    return hits


def main():
    ap = argparse.ArgumentParser(description='DexGuard huge-allocation trap patcher (smali)')
    ap.add_argument('dir', help='decoded smali tree (apktool output)')
    ap.add_argument('--apply', action='store_true', help='write changes (default: dry-run report)')
    ap.add_argument('--scope', default=r'/(?:o|com/[^/]+)/',
                    help='regex of paths to patch (default: first-party obfuscated + com/<vendor>)')
    a = ap.parse_args()
    scope = re.compile(a.scope)
    root = Path(a.dir)
    if not root.is_dir():
        sys.exit('not a directory: ' + a.dir)
    total = files = 0
    for f in root.rglob('*.smali'):
        rel = '/' + str(f.relative_to(root))
        if not scope.search(rel):
            continue
        if re.search(r'/(io/netty|io/flutter|kotlin|kotlinx|okhttp3|androidx)/', rel):
            continue  # third-party: new-array + -1 is ordinary looping
        n = patch_file(f, a.apply)
        if n:
            total += n; files += 1
    print('\n%s %d trap site(s) in %d file(s)%s' %
          ('PATCHED' if a.apply else 'WOULD PATCH', total, files, '' if a.apply else ' (dry-run; pass --apply)'))


if __name__ == '__main__':
    main()
