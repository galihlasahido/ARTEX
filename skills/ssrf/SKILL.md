---
name: ssrf
description: "Invoke this skill when a parameter makes the server fetch a URL or connect to a host supplied by the client and may be Server-Side Request Forgery: confirm server-side outbound control via an out-of-band callback, then assess reach to cloud metadata (169.254.169.254), internal-only services, and non-HTTP schemes (gopher/dict/file/redis). Proves impact with the minimum, through ARTEX's recorder and scope gate."
---

# ssrf: SSRF detection → scoped exploitation

Turns a server-side fetch into a proven finding with measured reach, then stops.
Confirmation uses a callback listener you control; escalation to metadata or
internal services is read-only and never crosses the scope gate silently.

## Hard gates (read before touching any target)

1. **Authorization + scope**: the target is an in-scope asset. The scope gate
   still governs where the server is made to connect — an out-of-scope
   destination reached *through* SSRF is a gated action, not a free pivot.
2. **OOB only to your own infrastructure**: confirm with DNS/HTTP to a listener
   you control, never a third-party service.
3. **Read-only proof**: demonstrate reach (a metadata key name, an internal
   banner, a short response) — do not use SSRF to exfiltrate credentials in
   bulk, mutate internal state, or launch further attacks without approval.
4. **No denial of service**: no internal port floods; probe narrowly.

## Inputs (handoff from recon)

A parameter that takes a URL/host/filename and triggers a server fetch:
webhooks, URL preview/thumbnail, PDF/HTML renderers, import-by-URL, SSO/OIDC
`redirect_uri`/metadata, XML (XXE→SSRF), and image/avatar fetchers. Save the
captured request so probes reuse the exact shape.

## Phase 1 — Confirm outbound control (OOB)

Point the parameter at a unique subdomain on your collaborator listener; a DNS
or HTTP hit proves the server made the request (blind SSRF). A reflected
response body (the fetched content comes back) is full SSRF — note which.

## Phase 2 — Filter / SSRF-protection bypass

If a naive payload is blocked, test the standard bypasses and record which
works: `http://` redirect to an internal target, alternate IP encodings
(decimal/octal/hex/`[::]`/`0.0.0.0`), DNS-rebinding, embedded credentials
(`http://expected@attacker`), and scheme abuse (`gopher://`, `dict://`,
`file://`). Each is a benign probe to your listener or an in-scope internal.

## Phase 3 — Assess reach (read-only)

Only to the extent scope/program allows, and read-only:
- **Cloud metadata**: `169.254.169.254` (AWS IMDSv1; note if IMDSv2 blocks it),
  GCP `metadata.google.internal` (needs `Metadata-Flavor: Google`), Azure IMDS.
  Prove reach by reading a non-secret key name; do not pull full credentials.
- **Internal services**: fingerprint a reachable internal host/port (banner,
  title) to show the trust boundary is crossed.
- **gopher→redis/smtp**: only as a lab-verified proof-of-concept, with approval.

## Phase 4 — Record the finding

1. Create/confirm the `endpoint` asset for the vulnerable request.
2. Write a `finding`: the parameter, blind-vs-full, the working bypass, and the
   demonstrated reach (metadata/internal). Cite **CWE-918** and **OWASP
   A10:2021 (SSRF)** via `knowledge_lookup`.
3. Reference the collaborator hit and captured flows as evidence; state reach
   factually, do not overclaim.

## Completion self-check

- [ ] Server-side outbound control confirmed via a callback you control.
- [ ] Any bypass used is recorded; blind vs full SSRF stated.
- [ ] Reach proof is read-only and minimal (no bulk credential pull).
- [ ] Finding cites CWE-918 + OWASP A10 with OOB + traffic evidence.

## What this is not

- Not a pivot box for attacking arbitrary internal hosts — scope gate applies.
- Not a credential-exfiltration tool; reach is proven, not harvested.
