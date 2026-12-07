---
name: deserialization
description: "Invoke this skill when a target accepts serialized objects (Java, PHP, .NET, Python pickle, Ruby/YAML, Node node-serialize) and may deserialize them unsafely: identify the format, build or select a gadget chain, verify RCE lab-first with a benign payload, then prove impact on the target with the minimum. Gated like php2shell — lab reproduction is mandatory before touching the target."
---

# deserialization: unsafe deserialization → RCE

Recovers remote code execution from unsafe object deserialization the way
`php2shell` recovers RCE from LFI: identify, build the chain, reproduce in a
lab, then prove on the target with a benign payload and stop. Gadget tooling is
vendored and audited; nothing runs against the target before it works in a lab.

## Hard gates (read before touching any target)

1. **Authorization**: the target must be in scope with explicit permission for
   exploitation to RCE (not merely scanning). Out-of-scope egress is gated.
2. **Lab-first is mandatory**: reproduce the chain in an isolated lab
   (matching runtime/library versions) before sending anything to the target.
   No "spray gadgets at prod".
3. **Benign proof only**: the first target payload is non-destructive — a timed
   `sleep`, or a DNS/HTTP callback to a listener you control. Stop at proven
   execution; do not drop a shell, persist, or run destructive commands without
   a further explicit approval.
4. **Third-party gadgets**: `ysoserial`, `ysoserial.net`, `phpggc`, pickle/
   YAML/node gadgets — anything you did not write — go through
   `third-party-code-review` first and are pinned, not pulled live.

## Inputs (handoff from recon)

A sink that deserializes client-controlled bytes: a cookie/param/body, a
message queue payload, an upload, or an API field. Save a captured request.

## Phase 1 — Identify the format

From magic bytes / shape:
- **Java**: `AC ED 00 05` (raw) or `rO0` (base64). Content-Type often
  `application/x-java-serialized-object`.
- **PHP**: `O:<n>:"Class"` / `a:`/`s:` (the `unserialize()` grammar).
- **.NET**: BinaryFormatter/`LosFormatter`/`ObjectStateFormatter`/JSON.NET
  `$type`; `AAEAAAD` (base64 of `00 01 00 00 00`).
- **Python**: pickle opcodes (`\x80\x04`, `.` terminator); `__reduce__`.
- **Ruby/YAML**: `!ruby/object:`; **Node**: `_$$ND_FUNC$$_` (node-serialize).

## Phase 2 — Select / build the gadget chain (lab)

Enumerate the libraries on the classpath/dependency set (from `rea`, error
leaks, or recon). Pick the gadget the present libraries enable (e.g. Java
CommonsCollections/CommonsBeanutils, PHP Laravel/Monolog/Guzzle via phpggc,
.NET TypeConfuseDelegate). Build it with the vendored tool for a **benign**
command first (`sleep 5`, `nslookup <collaborator>`).

## Phase 3 — Reproduce in the lab

Stand up the matching runtime in the image, feed the payload through the same
deserialization call, and confirm the benign command fires. Only a chain that
works in the lab proceeds.

## Phase 4 — Prove on the target (minimum)

Send the lab-verified benign payload to the target sink through ARTEX's
recorder. Confirm via timing or your collaborator callback. Stop at proven
execution.

## Phase 5 — Record the finding

1. Create/confirm the `endpoint` asset for the sink.
2. Write a `finding`: format, gadget chain + enabling library, the benign proof
   (timing/callback), and the exact request. Cite **CWE-502** and **OWASP
   A08:2021 (Software and Data Integrity Failures)** via `knowledge_lookup`.
3. Reference the lab repro and captured target flow as evidence.

## Completion self-check

- [ ] Format identified; gadget matches a library actually present.
- [ ] Chain reproduced in a lab before any target request.
- [ ] Target proof is benign (sleep/callback), not a destructive command.
- [ ] Finding cites CWE-502 + OWASP A08 with lab + traffic evidence.

## What this is not

- Not a straight-to-prod gadget sprayer, not a shell-dropper by default.
- Not a place to run untrusted gadget code outside the lab sandbox.
