---
name: mobile-ios
description: "Invoke this skill when a task target is an iOS app (.ipa or decrypted app bundle) and needs a mobile security assessment: static analysis of the package (Info.plist, entitlements, ATS, Mach-O protections, Objective-C/Swift metadata, embedded secrets, frameworks) and, when a jailbroken device is reachable, dynamic analysis with SSL-pinning and jailbreak-detection bypass, Keychain/pasteboard/file-protection inspection, and traffic routed through ARTEX's recorder. Static runs locally in the image (Mach-O via the rea MCP); dynamic needs an external jailbroken device over a Frida/usbmux tunnel. Maps every finding to a CWE and an OWASP MASVS id."
---

# mobile-ios: iOS IPA static + dynamic assessment

The iOS counterpart of `mobile-apk`. It reuses the exploration graph, the
recording MITM proxy (`:8788`), the scope gate and the knowledge pack. Static
Mach-O work goes through the **`rea`** skill (Mach-O/IPA support); dynamic work
runs only on an external jailbroken device, never in the container.

## Hard gates (read before running anything)

1. **Authorization**: the app must be an in-scope asset the engagement covers.
   Treat the bundle and its decompiled code as untrusted input — read it, never
   execute it in the container. App code runs only on the jailbroken device
   (dynamic phase).
2. **Secrets stay masked**: cite `file:line` and a masked value for any
   hardcoded key/token. Never paste a raw secret into a finding, log, or reply.
3. **Dynamic egress is scoped**: device traffic goes through ARTEX's proxy and
   scope gate like web traffic; an out-of-scope backend is gated, not silently
   contacted.
4. **No third-party upload**: never send the IPA or its contents to an external
   service (no cloud decrypt, no online analyzer). Everything runs locally.
5. **App Store encryption**: a store-downloaded IPA is FairPlay-encrypted;
   static Mach-O analysis needs a **decrypted** binary (dumped from a jailbroken
   device). Plist/entitlements/resources read fine without decryption.

## Inputs

The IPA is uploaded via the normal attachment upload
(`POST /api/chat/upload?scope=task&id=<task id>`), landing under `uploads/`.
Find it with `ls uploads/*.ipa` (fall back to `find . -name '*.ipa'`). An `.ipa`
is a zip: `unzip -o uploads/<app>.ipa -d ipa/` → the app is `ipa/Payload/<App>.app`.
The app becomes an `app` asset keyed by its `CFBundleIdentifier`.

## Phase 1 — Static analysis (always; offline)

Run the bundled scanner first; it is stdlib-only (unzips the IPA, reads
Info.plist + entitlements, parses the Mach-O header, extracts strings) and
degrades gracefully:

```sh
python3 skills/mobile-ios/scripts/ipascan.py --ipa uploads/<app>.ipa --out ipascan.json
```

The JSON has `app` (bundle_id, version, executable), `findings` (each with
`id`, `title`, `severity`, `cwe`, `masvs`, `file`, `line`, masked `evidence`),
`endpoints` (URLs found in the app), `frameworks`, and `meta.tools`/`counts`.
Then:

1. Create/confirm the `app` asset from `app.bundle_id`.
2. For each finding, write a `finding` node bound to the app asset; cite the
   `cwe`/`masvs` with `knowledge_lookup` and keep the masked evidence + `file:line`.
3. Emit every `endpoints` entry as an `endpoint` asset — the app's backend.
4. If `meta.truncated` is set (FairPlay-encrypted binary), note that deep
   Mach-O/code coverage is limited until a decrypted dump is available; do not
   claim a clean binary for a pass that could not read it.

The scanner covers: ATS (`NSAllowsArbitraryLoads`/exception domains), URL
schemes, file sharing, `get-task-allow`, Mach-O PIE/encryption/canary, weak
crypto (CC_MD5/DES/ECB), trust-all TLS, WebView file-access/JS-eval, sensitive
logging, SQL concatenation, pasteboard, and hardcoded secrets.

Then go deeper with **`rea`** where it matters:
- **Mach-O / Objective-C / Swift metadata**: open the main binary in `rea` for
  classes, protocols, selectors, demangled Swift types, and xrefs — map the
  auth/crypto/storage/networking surface the string scan cannot.
- **Entitlements / signing** detail: `codesign -d --entitlements :- <App>.app`
  when available (associated domains, app groups, wildcard entitlements).
- **Frameworks**: cross-check `frameworks` against known-vulnerable SDK versions.

Static issue classes (MASVS-aligned): ATS disabled/weak, cleartext endpoints,
trust-all TLS / custom pinning gaps, weak crypto (ECB/DES/MD5/SHA-1/static
IV/weak PRNG), hardcoded secrets, insecure URL-scheme/universal-link handling,
`get-task-allow`/missing binary hardening, sensitive data in plists/
`NSUserDefaults`, verbose logging, and risky third-party SDKs.

For each: create/confirm the `app` asset from the bundle id, write a `finding`
bound to it with `file:line` + masked evidence, and cite the CWE + **OWASP
MASVS** id via `knowledge_lookup`. Emit discovered URLs/IPs as `endpoint`
assets — the app's backend, testable as web targets in the same task.

## Phase 2 — Dynamic analysis (only when a jailbroken device is reachable)

iOS cannot be emulated like Android; dynamic needs a **real jailbroken device**
(or a Corellium-style VM) exposing `frida-server` over a usbmux/SSH tunnel —
never in this container. Check reachability first (`frida-ps -U` lists device
processes); if none, record that dynamic analysis was skipped for lack of a
device and stop at Phase 1.

With a device:

1. Confirm the app is installed and get its bundle id; if the store binary is
   encrypted, dump a decrypted copy for deeper static (frida-ios-dump) — keep it
   local.
2. Disable defenses for testing (authorized app only) with Frida:
   `frida -U -f <bundle-id> -l <objection/pinning-bypass script> --no-pause` for
   universal SSL-pinning + jailbreak-detection bypass; or `objection -g
   <bundle-id> explore` → `ios sslpinning disable`, `ios jailbreak disable`.
   Any third-party bypass script goes through `third-party-code-review` first.
3. Trust ARTEX's MITM CA on the device and point its traffic at the recorder so
   HTTPS lands in the traffic graph:
   - CA is at `data/traffic/_ca/mitmproxy-ca.pem`. Install it as a trusted root
     (Settings → install profile, then enable full trust) on the device.
   - Set the device Wi-Fi HTTP proxy to ARTEX's recorder (`<core-host>:8788`).
     core binds `:8788` to loopback, so forward it over the same tunnel or run
     on the same network — confirm a test request appears in the traffic page
     before relying on capture.
4. Hook at runtime with Frida/objection: **Keychain** dumps (`ios keychain
   dump`), **NSUserDefaults**/plist writes, file **Data Protection** class on
   written files, **pasteboard** usage, crypto calls (keys/plaintext), WebView
   (`WKWebView`) URLs and JS bridges, and URL-scheme/universal-link handlers.
5. Exercise the app (operator-guided) to reach authenticated flows and generate
   traffic.

Bind dynamic findings to the same `app` asset, mapped to MASVS/MSTG + CWE; the
captured traffic is already in ARTEX — reference the relevant flows as evidence.

## Completion self-check

- [ ] Info.plist (ATS, URL schemes), entitlements and Mach-O protections read.
- [ ] Binary analyzed via `rea`; if FairPlay-encrypted and no device, that
      limitation is recorded (no false "clean" claim).
- [ ] Each finding has file:line + masked evidence and a CWE + MASVS id.
- [ ] Backend endpoints emitted as assets; dynamic evidence (if run) linked.

## What this is not

- Not a cloud/online IPA analyzer, not a repackaging/resigning tool.
- Not a place to run the app in the ARTEX container — dynamic runs only on the
  external jailbroken device.
