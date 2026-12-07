---
name: xss-dom
description: "Invoke this skill when a web target may have reflected, stored, or DOM-based cross-site scripting, or a weak Content-Security-Policy: confirm actual script execution in a real browser (not just reflection), classify the sink, and assess whether the CSP is bypassable. Drives the real browser through playwright-cli and records traffic through ARTEX's proxy."
---

# xss-dom: client-side XSS and CSP assessment

Fills the client-side gap that `api-security` (server/API side) leaves. A
reflection is not a vulnerability until script *executes*; this skill confirms
execution in a headless browser via `playwright-cli` (already in the image),
then judges the CSP.

## Boundaries (read first)

1. **Authorization + scope**: only in-scope origins; the browser's requests go
   through ARTEX's recorder and scope gate like any web traffic.
2. **Callbacks to your own listener**: an XSS proof exfiltrates to
   infrastructure you control (a benign beacon), never to a third party, and
   never targets a real user's session or data.
3. **Non-destructive**: prove execution (e.g. a unique `console`/DOM marker or a
   beacon to your listener). Do not pivot to account takeover, keylogging of
   real users, or persistence beyond what proves the bug.
4. **Third-party payloads** (polyglots, CSP-bypass gadgets) go through
   `third-party-code-review` first.

## Inputs (handoff from recon)

Candidate sinks from `api-recon`/crawl: reflected parameters, values rendered
into HTML/JS/attributes, `postMessage`/`location`/`innerHTML`/`document.write`
usage (DOM), and any stored-input surface (names, comments, profile fields).

## Phase 1 — Reflection / sink triage

For each candidate, send a unique canary and locate where it lands: HTML body,
attribute, JS string, URL, or a DOM sink reading `location`/`name`/`referrer`.
The context dictates the payload (tag break vs attribute break vs JS break vs
DOM gadget). Record context before firing a payload.

## Phase 2 — Confirm execution in a real browser

Use `playwright-cli` headless to load the page with the payload and detect
**execution**, not reflection — a unique marker the payload sets
(`window.__xss__ = '<nonce>'`, a DOM node, or a beacon to your listener):

```sh
# navigate with the crafted URL / submit the stored input, then assert the
# marker fired. Capture a screenshot and the console log as evidence.
playwright-cli open "<target-url-with-payload>"
```

For stored XSS: submit via the input surface, then load the page that renders
it and assert the marker. For DOM XSS: drive the sink (fragment, `postMessage`,
`name`) and assert without a server round-trip.

## Phase 3 — CSP assessment

Read the response `Content-Security-Policy`. Flag bypassable shapes:
`unsafe-inline`/`unsafe-eval`, wildcard or overly broad `script-src`, missing
`object-src`/`base-uri`, reflected or predictable `nonce`, JSONP/Angular/known
CDN gadget sources, and `script-src 'self'` with an upload or open-redirect on
the same origin. State concretely whether a working payload survives the CSP.

## Phase 4 — Record the finding

1. Create/confirm the `endpoint` asset for the vulnerable page.
2. Write a `finding`: type (reflected/stored/DOM), the sink + context, the
   payload that executed, and the CSP verdict. Cite **CWE-79** and **OWASP
   A03:2021 (Injection)** via `knowledge_lookup`.
3. Attach the playwright screenshot/console evidence and reference the captured
   traffic flows.

## Completion self-check

- [ ] Execution confirmed by a marker in a real browser, not just reflection.
- [ ] Sink/context identified; payload matches the context.
- [ ] CSP judged explicitly (bypassable or effective, with the reason).
- [ ] Finding cites CWE-79 + OWASP A03 with browser + traffic evidence.

## What this is not

- Not a reflection scanner that calls anything "XSS" without execution.
- Not a tool for attacking real users' sessions — proofs use your own markers.
