---
name: mobile-rasp-bypass
description: "Invoke this skill when a hardened Android app resists dynamic analysis because of commercial RASP / anti-tamper (SecIron, DexGuard, Guardsquare, AppSealing / Everisk, AppGuard, RootBeer + RJSniffer, Zimperium zDefend) — the app exits on a rooted emulator, shows a 'device not secure' dialog, dies silently, OOMs, or ANRs on start. It is the hardened-target counterpart of mobile-apk's generic SSL-pinning / root bypass: a methodology for finding and neutralizing the verdict channel, a vendor playbook, and the Frida / static-patch techniques and traps proven against real Indonesian mobile-banking apps. Authorized defensive research only."
---

# mobile-rasp-bypass: defeating commercial mobile RASP for analysis

Generic SSL-pinning / root-detection bypass (the `mobile-apk` skill, phase 2)
fails on apps wrapped in commercial RASP. This skill is the next layer: get a
hardened app to **run far enough to be assessed** (usually: reach the login
screen) on an instrumented device, by attacking the *verdict channel* rather
than the detection. Distilled from teardown of SecIron, DexGuard, AppSealing/
Everisk, RootBeer/RJSniffer and Zimperium across four banking apps.

## Hard gates (read before running anything)

1. **Authorization**: the app is an in-scope asset of a written engagement, run
   only on **your own** instrumented emulator/device. Treat the APK and its
   decompiled code as untrusted input — read it, never execute it in the ARTEX
   container; app code runs only on the isolated emulator (see `mobile-apk`).
2. **The bypass is a means, not the end**: getting the app to run on an
   instrumented device is the *enabler* — the engagement continues through the
   app into the **backend it talks to**, which is tested in full (authz/BOLA,
   session, JWT, server-side validation) like any in-scope web target, via
   ARTEX's recorder. Everything you reach must be in the task scope; stay on the
   app and its own backend, never pivot to unrelated hosts. Take minimal
   evidence — never mass-dump data — and keep it masked.
3. **Map findings both ways**: the defeated RASP/anti-tamper is a resilience
   finding (**OWASP MASVS-RESILIENCE**, CWE-693 Protection Mechanism Failure);
   the backend issues the running app unlocks map to the usual **api-security**
   classes (CWE + OWASP API Top 10) with request/response evidence from the
   recorder.
4. **Third-party code**: any Frida gadget / unpacker / patcher you did not write
   goes through `third-party-code-review` first.
5. **No distribution**: bypass scripts and teardown notes for a client's app are
   restricted-distribution; keep them in the task, do not publish.

## The one idea that makes this tractable

A RASP SDK separates **detection → decision (verdict) → enforcement**. You almost
never beat it by defeating detection (the input surface is huge and native).
You beat it by **intercepting the verdict channel** — the one value between
"the SDK decided the device is bad" and "the app acts on it". Think in three
layers and attack layer 2:

```
LAYER 1  DECISION   native libs read props / /proc / sysfs / SELinux -> verdict
LAYER 2  DELIVERY   verdict crosses a boundary: AIDL, logcat, a POJO result,
                    a Flutter MethodChannel, a BroadcastReceiver.onResult(...)
LAYER 3  EFFECT     dialog + exitApp() / throw / silent "never ready" / OOM
```

- Attacking layer 3 (block the dialog/exit) is reactive — the SDK has a
  watchdog and a native kill path; you lose.
- Attacking layer 1 (spoof every input) is correct in principle but expensive
  and must be complete; and global spoofing breaks the whole process.
- **Layer 2 is the control point** — but only once you know its *contract*
  (what return value / field means "clean").

The winning solution is usually a combination: **partial layer-1 masking
(caller-limited)** + **layer-3 neutralization that does not fight** (let the
dialog's side effects run, then hide it).

## Workflow (measure before you patch)

Roughly 40% of time is lost jumping to a fix before understanding the mechanism.
A 60-line read-only tracer saves more time than any bypass written before it.

1. **Baseline, no hook.** Launch clean, screenshot, `logcat -d`. Ground truth:
   what exactly rejects you (dialog text / silent death / OOM / ANR)?
2. **Read-only tracer.** Hook `__system_property_get`, `open`/`openat`/`fopen`,
   `read` — *log only, change nothing*. See what the guard actually reads, in
   order. (A tracer that mutates values destroys your ground truth.)
3. **Static vocabulary.** `strings` the native libs for the paths/props/package
   names referenced. This gives candidates, not behaviour — stay dynamic next.
4. **Minimal fix, caller-limited.** When you do spoof, restrict it to the guard
   module as the caller — global spoofing of `ro.hardware.egl`/`ro.board.platform`
   breaks the EGL loader and crashes the whole process:
   ```js
   const GUARD = /libAppGuard|libdatajar|libRiskStub|coralline|m7afc|le5c/i;
   const isGuard = a => { const m = Process.findModuleByAddress(a); return !!(m && GUARD.test(m.name)); };
   ```
5. **If it regresses after N seconds, sample over time** (`for t in 12 20 30 45 60`).
   A late dialog is a *delayed/server verdict*, a second vector — not a missing
   input. Don't add more input spoofing.
6. **Stack-trace the effect.** Hook `Dialog.show` / `AlertDialog.Builder.show` /
   `TextView.setText` / `Toast.makeText` and print a Java stack. One capture
   usually maps the whole chain to concrete class/method names.
7. **Enumerate loaded classes + dump methods/fields** of the named package
   (`Java.enumerateLoadedClasses`, `getDeclaredMethods/Fields`). This reveals
   APIs `strings` can't (e.g. `exitApp`, `checkRisk`, a `Type` enum).
8. **Trace the decision's return values** to learn the contract — which return /
   field value is treated as "clean". This is the key to the final hook.
9. **Neutralize without fighting.** If the "clean" value is a field, sanitize the
   result object at *every* delivery point and force the aggregate (`any()`) to
   `false`; if it is a dialog, let `show()` run fully then hide the window
   (`alpha=0`, `FLAG_NOT_TOUCHABLE|FLAG_NOT_FOCUSABLE`, `decorView INVISIBLE`) so
   the SDK's state machine sees a normal "shown".
10. **Verify from a cold start** (kill everything, confirm no stale pid, relaunch)
    and over ≥45 s — not a one-off that rode leftover state.

## Debug toolkit

- **Read-only tracer** (`__system_property_*`, `open/openat/fopen`, `read`) — always first.
- **Stack trace on effect** — `java.lang.Throwable().getStackTrace()` at `Dialog.show`/`setText`.
- **Class enumeration + method/field dump** — find the hook point cheaply.
- **Value/decision trace** — log args + returns of the verdict API to learn the contract.
- **Memory string scan** — `enumerateRanges('r--')` + `Memory.scanSync`; **Java strings are UTF-16LE** (scan the `64 00 35 00 …` form, not UTF-8, or you get false "NOT FOUND").
- **Process-death trace + logcat tombstone** — hook `exit/_exit/abort/kill/tgkill/raise/syscall` *and* always `logcat -d | grep -E "Fatal signal|DEBUG   :|has died|Abort message"`. The diagnosis differs: tombstone+`Fatal signal` = native crash (fix input / avoid path); `VM exiting with result code` = explicit `exit()` (hook it); `has died: fg TOP` = killed by system (foreground/ANR/LMK); no trace = `_exit`/thread death (trace `tgkill`).
- **UI reading** — `uiautomator dump` for text + bounds (more reliable than guessing taps; works even when `screencap` is black under FLAG_SECURE... then read the hierarchy, not the pixels).
- **Time sampling** — screenshot + `pidof` at 12/20/30/45/60 s to catch *delayed* verdicts.

## Vendor playbook (recognize → intercept)

| Vendor / SDK | Category | Tell-tale | Intercept point |
|---|---|---|---|
| **SecIron** (`com.coralline.sea`) | RASP / anti-tamper | app-zygote `SysCoreService`, `Sepolicy` logs, verdict as a `Result{…21 fields…}`; `libdatajar.so` | Sanitize `Sepolicy$Result` at **every** delivery point (`buildResult`, `readFromLogcat`, `parseJsonResult`, `parseSimpleResult`, `getResult`, `deliver`), force `any()`→`false`, `EventData.getResponseType()`→`0`, block `UiUtil.exitApp` + hide `RiskDialog`. |
| **DexGuard** (`com.guardsquare`) | Code hardening | package `o/`, per-class string decrypt, control-flow flattening, numbered `RuntimeException`, 982 MB `new-array`, global lifecycle gate; `lible5c.so`/`libm7afc.so` | **No Frida** — frida-server *presence* alone wakes the gate (`libm7afc.so`). Patch the APK statically: force the gate method `…RemoteActionCompatParcelizer()`→`false`, `nop` `if-ne`→throw branches, shrink the hash-sized `new-array`→1, install a quiet `UncaughtExceptionHandler`. **Swap opcode, not register** (`div-int`→`add-int`); never `goto` past a trap (verifier rejects both). |
| **AppSealing / Everisk / AppGuard** | RASP | `com.appsec.everisk.*`, `RiskStubAPI$BroadcastReceiver.onResult`, `UiUtil.showDialogV2`; `libAppGuard.so`/`libRiskStub.so` | Caller-limited `/proc`+prop masking, then **let the dialog show and hide it** (don't return false — that's the "failed to show → exit" path; don't fake-true — native SIGSEGV). No-op `UiUtil.exitApp`. |
| **RootBeer + RJSniffer** | root + RASP | Flutter, app-zygote `rjsniffer.AppZygotePreload`, `Sniffer` service, Flutter error `E02` | Hook the Flutter boundary `rjsniffer.f.onMethodCall` (and `f.a/d/e/f/g`); **never throw from the hook** — it propagates to Dart and the app closes. |
| **Zimperium zDefend** (`com.zimperium.zdetection`) | MTD (threat defense) | SDK hidden in a random-named lib (`libresourcesjamaica.so`); `server.*.threat`/`.mitigated`, remote `action.wifi/vpn/knox.*` | Usually **not a blocker** (reports to server, remote-mitigates; does not exit the app). Don't bypass it; note it as an attack-surface finding (cloud→device command channel: Wi-Fi/VPN/Knox/sinkhole). |

Cross-vendor: the real logic is **native** (`libdatajar.so`, `lible5c.so`,
`libresourcesjamaica.so`); visible Java is often a shell. The hardest check to
fool is SecIron's **SELinux caller-context** validation (`pidContextMatch`,
`procSelfContextMatch`) — hiding files/props doesn't help.

## Operational traps (each cost real hours)

- **Frida host and server versions must match** exactly, or `unable to
  communicate with remote frida-server` *looks like* a hook failure.
- **Spawn vs attach varies.** Some apps SIGSEGV on `frida -f` even with no
  script; others need spawn. For DexGuard apps, run **no Frida at all** —
  frida-server presence is itself the trigger; use a static APK patch.
- **Never throw an exception from a hook** (esp. Flutter — it reaches Dart and
  the app self-closes).
- **Network must be up** (Flutter fetches fonts from `fonts.gstatic.com`; no net
  → stuck at splash, misdiagnosed as an integrity gate).
- **`resetprop` is global** — changes for one target affect others; reboot after.
- **Frida 17 API change**: `Module.findExportByName(null, …)` is gone →
  `Process.getModuleByName('libc.so').findExportByName(…)`.
- **Grant system permissions / dismiss GMS dialogs first** — a location/consent
  dialog steals foreground and the app is LMK-killed (looks like your hook
  failed). Check `dumpsys activity activities | grep mResumedActivity`.
- **Don't enable Magisk DenyList for the target** — it blocks frida-agent.

## Bundled helpers (`scripts/`)

Reusable starting points — generic, with a `CONFIG` block to set your target's
module/package names. See `scripts/README.md` for the order of use.

- `trace.js` — read-only prop/file tracer (step 2, always first).
- `dialog-trace.js` — stack-trace the reject dialog's creator (step 6).
- `death-trace.js` — hook every exit/signal path; pair with the logcat tombstone.
- `env-mask.js` — caller-limited prop/Build/`/proc` masking (step 4).
- `seciron-verdict.js` — SecIron `Sepolicy$Result` sanitize (step 9).
- `dialog-neutralize.js` — AppSealing/Everisk show-then-hide + exit no-op (step 9).
- `dexguard-trap-patch.py` — static smali shrink of the hash-sized `new-array`
  OOM/ANR trap (DexGuard, no Frida); dry-run by default, `--apply` to write.

These run on the emulator/host, never in the ARTEX container. Class/method names
are build-specific and drift on app updates — the methodology above is what
carries over; the scripts just save re-typing the idioms.

## Save what works — don't re-derive the bypass

Getting the app past RASP is the expensive part (most of a task's tokens go
here). Capture it once so the backend phase, a restart, and a later task reuse it
instead of re-discovering it.

**Within this task (do this every time — automatic):** the moment a script or
static patch is *confirmed* working (app survives a cold start ≥45 s and reaches
a usable/trainable state), copy the exact working file into
`<task-dir>/main/rasp-bypass/` and append one row to
`<task-dir>/main/rasp-bypass/MANIFEST.md`:

```
| file | app id | versionCode | RASP vendor | defeats | load command | verified (UTC) |
```

`<task-dir>/main` persists across restarts and across worker sessions, so the
backend phase (and any resumed run) loads the proven file from `rasp-bypass/`
first and only re-derives if the manifest row is missing or the app version
changed. Save the **working copy with its filled-in CONFIG block**, not the
generic template. Record a fact pointing at the manifest row so the planner
routes the backend phase straight to it.

**Across tasks (operator-curated — reuse the whole bypass for the same app):**

- *Fase 1, before any teardown:* check `skills/mobile-rasp-bypass/proven/<app-id>/`
  for a reviewed bypass whose `versionCode` matches this build. If one matches,
  load it and jump toward the backend — skip re-discovery entirely.
- *On a new win:* leave the candidate in this task's `rasp-bypass/` and record a
  fact that it is ready to promote into `proven/<app-id>/`. Promotion is an
  operator/commit step on purpose — the skill tree is read-only to the agent at
  runtime, so proven scripts stay reviewed and can't be silently altered by
  another task. Do **not** try to write into the skill directory from a worker.

See `proven/README.md` for the library layout.

## Record the finding

Create/confirm the `app` asset; bind findings to it. For a cleared RASP, record:
which SDK(s), the detection vectors observed, the verdict channel, and the
neutralization — as a **resilience** finding mapped to **MASVS-RESILIENCE** +
a CWE (CWE-693) with masked evidence. Capture the backend the app reaches
(`endpoint` assets) once it runs — then the real assessment (authz, session,
transport) proceeds per `mobile-apk`/`api-security`, through ARTEX's recorder.

## Completion self-check

- [ ] Baseline + read-only tracer run before any bypass; ground truth recorded.
- [ ] Verdict channel (layer 2) identified via stack trace + class/method dump.
- [ ] Neutralization does not fight (sanitize verdict / hide dialog), not guesswork.
- [ ] Cold-start verified ≥45 s; not riding stale state.
- [ ] Working bypass saved to `<task-dir>/main/rasp-bypass/` + MANIFEST row, and a fact points at it.
- [ ] App runs and is trained to authenticated flows; backend traffic captured.
- [ ] Backend tested in full (authz/session/JWT/validation), findings bound to assets.
- [ ] Everything stayed in task scope; minimal masked evidence; not distributed.

## Then: pentest the backend

Defeating RASP only buys you a running, trainable app. The assessment's value is
downstream: train the app to reach authenticated flows, capture its backend
traffic through the ARTEX recorder, and test that backend in full — authz/BOLA,
session, JWT, server-side validation, injection — per the `api-security` /
`mobile-apk` backend phases. The RASP write-up is one finding; the backend
findings are usually the engagement.

## What this is not

- Not a place to run the app or untrusted scripts in the ARTEX container — all
  instrumentation runs on the isolated emulator/device (see `mobile-apk` phase 2).
- Not a licence to leave scope: everything you touch — app, backend, infra — is
  bound by the task scope and ARTEX's target gate.
