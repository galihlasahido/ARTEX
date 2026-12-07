# mobile-rasp-bypass helpers

Reusable Frida instrumentation (Frida 17 API) and one static smali patcher,
distilled from real RASP teardown. Generic — edit the `CONFIG` block at the top
of each JS for your target's module / package names (find them with `trace.js`
first). Authorized research only; all of this runs against **your own**
instrumented emulator, never in the ARTEX container.

| Script | Workflow step | Use |
|---|---|---|
| `trace.js` | 2 — measure first | READ-ONLY tracer: which props / files the guard reads, and from which module. Always run this before writing any bypass. |
| `dialog-trace.js` | 6 — find the decider | Stack-trace whoever shows the reject dialog/toast → concrete class/method names. |
| `death-trace.js` | toolkit | When the process dies with no Java exception: hook every exit/signal path. **Pair with the logcat tombstone.** |
| `env-mask.js` | 4 — caller-limited masking | Spoof props / Build / `/proc` **only for guard-module callers** (global spoofing breaks EGL / crashes ART). |
| `seciron-verdict.js` | 9 — SecIron | Sanitize `Sepolicy$Result` at every delivery point; `any()`→false; `responseType`→0. |
| `dialog-neutralize.js` | 9 — AppSealing/Everisk & co. | Let `Dialog.show()` run fully, then hide the window (show-then-hide). No-op the exit helper. |
| `dexguard-trap-patch.py` | DexGuard (no Frida) | Static smali patch: shrink the hash-sized `new-array` OOM/ANR trap. Dry-run by default. |

## Typical order

1. `frida -U -n <app> -l trace.js` → learn the read surface + the guard module.
2. Reproduce the reject; `frida -U -n <app> -l dialog-trace.js` → the chain.
3. Enumerate classes / dump methods of the named package (inline, see SKILL.md).
4. Set `GUARD_MOD` / `PKG` in the scripts; load `env-mask.js` + the vendor one
   (`seciron-verdict.js` or `dialog-neutralize.js`) together.
5. If it still dies: `death-trace.js` + logcat. Then cold-start verify (≥45 s).

**DexGuard is the exception:** do not run Frida at all (frida-server presence
trips the native gate). Decode the APK (`apktool d`), run
`python3 dexguard-trap-patch.py <decoded> --apply`, apply the gate-method and
throw-branch patches by hand (swap opcode, not register; never goto past a
trap), rebuild and sign with your own key, and reinstall.

These are starting points, not turnkey: class/method names are build-specific
and change on app updates. The methodology in `../SKILL.md` is what carries over.
