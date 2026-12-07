# proven/ — reviewed, reusable RASP bypasses (per app)

Curated bypasses that are known to work, so a **new** task against an app we've
already cracked can load the bypass and go straight to the backend instead of
re-deriving it (the expensive part of a hardened-app engagement).

## Layout

```
proven/
  <app-id>/                     e.g. id.co.banksultra.mobilebanking/
    MANIFEST.md                 one row per artifact (see columns below)
    <script>.js                 working Frida script, CONFIG block filled in
    <patch>.{smali,patch,md}    static patch recipe / patched-lib notes
```

`MANIFEST.md` columns:

```
| file | versionCode | RASP vendor | defeats | load command | verified (UTC) | source task |
```

## How it's filled (and why promotion is manual)

A worker **reads** this tree at Fase 1 to find a match for the app id + build
(`versionCode`). It must **not write** here: the skill tree is read-only to agent
processes at runtime (on macOS it's the image copy; by design a task cannot alter
another task's or the engine's files). That keeps proven scripts reviewed and
tamper-proof — one task can't plant a script a later task runs blindly on the
emulator.

When a task lands a new working bypass it leaves the candidate in its own
`<task-dir>/main/rasp-bypass/` and records a fact that it's ready to promote. The
operator reviews it and copies it here (a normal commit to the fork). Match stale
entries by `versionCode`: app updates move class/method offsets, so a bypass for
an older build is a starting point, not a guarantee.

Authorized research only; restricted distribution — do not publish these.
