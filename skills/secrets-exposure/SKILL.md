---
name: secrets-exposure
description: "Invoke this skill when hunting exposed secrets and sensitive files on an authorized web target: exposed .git/.svn/.env, backup and config files, secrets in JavaScript bundles and source maps, and leaked API keys/tokens. Dumps exposed VCS safely to a sandbox, scans history and bundles, classifies each secret, and validates blast radius with a single read-only touch — never destructive use."
---

# secrets-exposure: exposed secrets and sensitive files

High-signal, low-noise hunting for credentials and data a target leaks to the
public web. Pairs with `api-recon` (it surfaces the JS bundles) and `rea` (for
compiled bundles). Everything is read-only; a found secret is validated with the
lightest possible touch and reported for rotation, not used.

## Hard gates (read before touching any target)

1. **Authorization + scope**: only in-scope hosts; retrieval of exposed paths is
   a normal web request through the recorder and scope gate.
2. **Read exposed, don't exploit**: validate a credential's blast radius with a
   **single read-only identity call** (e.g. `aws sts get-caller-identity`,
   `GET /user` for a token). Do **not** list/download data, create resources,
   move laterally, or reuse the credential further without explicit approval.
3. **Secrets stay masked**: cite where (`url` / `file:line` / commit) and a
   masked value. Never paste a raw secret into a finding, log, or chat reply.
4. **Sandbox dumps**: dump exposed repos into the task sandbox under `uploads/`
   or a scratch dir; treat dumped content as untrusted input (read, don't run).
5. **Third-party tooling** (gitleaks/trufflehog/git-dumper) runs locally; any
   you did not vendor goes through `third-party-code-review` first.

## Phase 1 — Probe exposed paths

Test for the common exposures (benign GETs):
- VCS: `/.git/HEAD`, `/.git/config`, `/.svn/entries`, `/.hg/`.
- Env/config: `/.env`, `/.env.local`, `/config.php.bak`, `/wp-config.php~`,
  `/appsettings.json`, `/docker-compose.yml`, `/.aws/credentials`.
- Backups/archives: `/backup.zip`, `/<host>.sql`, editor swap files
  (`.php.swp`, `~`), directory listing enabled.
A 200 with real content (not a SPA fallback) is the signal; confirm shape.

## Phase 2 — Safe retrieval

- Exposed `.git`: dump with git-dumper into the sandbox, then `git log`/`git
  show` to recover source and secrets from history (deleted secrets persist in
  history).
- Exposed `.env`/config/backup: fetch to the sandbox.

## Phase 3 — JS bundles and source maps

From the crawled front-end (`api-recon`): fetch bundles and any `.map` files;
reconstruct original sources from source maps (unwebpack-style). Scan for
hardcoded keys, internal endpoints, feature flags, and commented-out secrets.

## Phase 4 — Scan and classify

Run `gitleaks`/`trufflehog` over the dumped repo history and the bundles.
Classify each hit by type (cloud key, API token, DB DSN, private key, JWT
secret) and likely scope. De-duplicate; drop obvious test/placeholder values.

## Phase 5 — Minimal blast-radius validation

For a credential that looks live, make exactly **one** read-only identity call
to confirm it is valid and whose it is (masked). Stop there.

## Phase 6 — Record the finding

1. Create/confirm the `endpoint`/`app` asset the leak belongs to.
2. Write a `finding` per distinct secret/exposure: type, location (masked),
   validity result, and blast radius. Cite **CWE-200 (Exposure)** /
   **CWE-540 (Source Code)** / **CWE-312 (Cleartext Storage)** and **OWASP
   A05:2021 (Security Misconfiguration)** / **A07** via `knowledge_lookup`.
3. Recommend **rotation** as the remediation; reference the captured response.

## Completion self-check

- [ ] Exposed paths confirmed with real content (not SPA fallbacks).
- [ ] Dumps live in the sandbox; history and bundles scanned.
- [ ] Each live secret validated with one read-only call, then left alone.
- [ ] Findings mask every value and cite CWE-200/540/312 + OWASP A05.

## What this is not

- Not a credential-use or lateral-movement tool — validation is one read-only
  call, remediation is rotation.
- Not a place to run dumped repo code — dumped content is untrusted input.
