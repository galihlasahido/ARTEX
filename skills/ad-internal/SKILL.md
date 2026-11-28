---
name: ad-internal
description: "Invoke this skill when a task has authorized internal-network / Active Directory access (a foothold host, VPN, or domain credential) and needs AD assessment: domain and trust enumeration, SMB/LDAP/Kerberos misconfig, Kerberoast/AS-REP roasting, credential and ACL attack-path mapping (BloodHound-style), and scoped lateral movement — proof-of-access with the minimum, never destructive."
---

# ad-internal: Active Directory / internal network assessment

For an engagement explicitly authorized to test an internal network and its
Active Directory. Everything below assumes that authorization and a reachable
internal position (a foothold, VPN, or low-priv domain account).

## Hard gates (read before touching the domain)

1. **Authorization + scope**: internal testing and AD attacks are authorized in
   writing, and the in-scope hosts/subnets/domain are defined. Never touch
   out-of-scope hosts, other domains, or production DCs beyond read/enum without
   explicit approval.
2. **Non-destructive, proof-of-access**: the goal is to demonstrate reachable
   privilege and attack paths, not to disrupt. Do **not** disable accounts,
   change passwords, modify GPOs/ACLs, drop ransomware-like payloads, or run
   DCSync/dump NTDS without explicit per-action operator approval. Prefer
   read-only enumeration and offline cracking in the sandbox.
3. **Credential hygiene**: hashes/tickets/passwords stay in the task sandbox,
   masked in findings; crack offline, never spray broadly without approval
   (lockout risk).
4. **No lockouts / no noise storms**: password spraying is slow, within the
   domain lockout policy, and operator-approved; no mass service crashes.
5. **Third-party tooling** (impacket, netexec/crackmapexec, BloodHound/
   SharpHound, Rubeus, mimikatz, responder) goes through
   `third-party-code-review` first and runs from the sandbox/foothold only.

## Inputs

A reachable internal position: a foothold host, VPN access, or a domain
credential (user/pass, hash, or ticket), plus the in-scope ranges/domain.

## Phase 1 — Enumeration (read-only)

- Hosts/services: scoped discovery (alive hosts, SMB/LDAP/Kerberos/WinRM).
- Domain: users, groups, computers, GPOs, trusts, password policy, and the
  domain/forest structure via LDAP (`ldapsearch`, netexec, BloodHound
  collection). Note delegation (unconstrained/constrained/RBCD), AdminCount,
  and privileged group membership.
- SMB: readable shares, SYSVOL (GPP cpassword), null/guest sessions.

## Phase 2 — Credential attacks (gated)

- **Kerberoast**: request SPN tickets, crack offline in the sandbox.
- **AS-REP roast**: accounts with pre-auth disabled, crack offline.
- **Spraying**: only operator-approved, within lockout policy, one password per
  round.
- Relay/poisoning (responder/ntlmrelayx) only when explicitly authorized.

## Phase 3 — Attack-path mapping

Build the privilege graph (BloodHound) from the collected data: shortest paths
from the current principal to Domain Admin / high-value targets via ACL abuse,
delegation, nested groups, and session/credential reuse. Describe the path;
only *walk* a step with operator approval, read/enum where possible.

## Phase 4 — Record findings

1. Create assets for in-scope hosts/domain objects; bind findings to them.
2. For each: the misconfig/attack path, the proof (enum output or a cracked
   hash — masked), the privilege gained, and remediation. Map to MITRE ATT&CK
   technique ids (e.g. T1558 Kerberoasting, T1557 relay, T1207) and a relevant
   CWE (CWE-284/CWE-522) via `knowledge_lookup`.

## Completion self-check

- [ ] Authorization + in-scope ranges confirmed before any domain traffic.
- [ ] Credential attacks gated; cracking offline; spraying lockout-safe.
- [ ] Destructive/DCSync/NTDS actions only with explicit per-action approval.
- [ ] Findings map to ATT&CK + CWE with masked evidence.

## What this is not

- Not a domain-takeover-at-all-costs tool; it proves paths, non-destructively.
- Not for out-of-scope hosts, other domains, or unapproved production changes.
