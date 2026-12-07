---
name: cloud-audit
description: "Invoke this skill when a task targets cloud infrastructure (AWS, GCP, Azure) the engagement is authorized to assess: enumerate the account/project posture with provided or discovered credentials, flag IAM over-permissioning, public storage (S3/GCS/Blob), exposed metadata/secrets, network exposure, and logging gaps — read-only by default, mapped to the provider's benchmark and CWE. Also follows up credentials recovered by ssrf/secrets-exposure."
---

# cloud-audit: cloud posture assessment (AWS / GCP / Azure)

Assesses a cloud account/project the engagement is authorized for, read-only.
Pairs with `ssrf` (metadata → temporary credentials) and `secrets-exposure`
(leaked keys) — when those recover a credential, this skill scopes its blast
radius properly.

## Hard gates (read before touching any provider)

1. **Authorization + scope**: the account/project (and the specific services)
   must be explicitly in scope. Cloud is multi-tenant — never pivot to a
   resource or account the engagement does not cover.
2. **Read-only by default**: enumeration and `describe/list/get` only. Do
   **not** create, modify, delete, start/stop resources, attach policies, or
   exfiltrate data stores without explicit per-action operator approval.
3. **Credential hygiene**: credentials (provided, or recovered via
   ssrf/secrets-exposure) stay in the task sandbox, masked in findings
   (`AKIA…****`), never logged raw. Prefer short-lived/STS tokens.
4. **No cost/noise bombs**: no resource creation, no bulk object downloads, no
   enabling paid features. Narrow, targeted calls.
5. **Third-party tooling** (prowler, ScoutSuite, pacu modules, cloud SDKs you
   did not vendor) goes through `third-party-code-review` first.

## Inputs

Provider + scope + a credential: an access key/role (AWS), service-account key
or `gcloud` auth (GCP), or app-registration/CLI creds (Azure). Or a credential
recovered by `ssrf`/`secrets-exposure`.

## Phase 1 — Identity & blast radius

Confirm whose credential it is and what it can do, read-only:
- AWS: `aws sts get-caller-identity`; enumerate attached/inline policies, roles
  assumable, and effective permissions (least-privilege violations).
- GCP: `gcloud auth list`, project IAM bindings for the identity.
- Azure: `az account show`, role assignments for the principal.
State the blast radius factually (what this identity can reach).

## Phase 2 — Posture enumeration (benchmark-aligned)

Run a read-only posture pass (prowler/ScoutSuite or targeted SDK calls) and
record concrete findings:
- **Public storage**: world-readable S3/GCS buckets, public Blob containers,
  bucket ACL/policy misconfig.
- **IAM**: over-broad roles (`*:*`), wildcard trust policies, long-lived keys,
  users without MFA, unused privileged principals.
- **Secrets/metadata**: secrets in env/userdata/launch templates, IMDSv1
  enabled (SSRF risk), KMS misuse.
- **Network**: security groups / firewall rules open to `0.0.0.0/0` on
  sensitive ports, public DB/management endpoints.
- **Logging/visibility**: CloudTrail/Audit Logs disabled, no flow logs.

## Phase 3 — Record findings

1. Create assets for in-scope cloud resources (account/project, buckets,
   endpoints) and bind findings to them.
2. For each: severity, the exact misconfig, the read-only evidence (describe
   output, masked), and remediation. Map to the provider benchmark (CIS
   AWS/GCP/Azure) and a CWE (e.g. CWE-732 Incorrect Permission, CWE-16/A05
   Misconfiguration, CWE-284 Access Control) via `knowledge_lookup`.
3. For a public data store, prove exposure by listing a few key *names* — do
   not download the data.

## Completion self-check

- [ ] Identity + blast radius established before enumerating.
- [ ] Every call read-only; no create/modify/delete without approval.
- [ ] Credentials masked; scope never crossed to another account/tenant.
- [ ] Findings map to a CIS benchmark id + a CWE with describe evidence.

## What this is not

- Not a resource-provisioning, data-exfiltration, or persistence tool.
- Not a cross-account pivot box — in-scope account/project only.
