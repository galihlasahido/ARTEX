---
name: k8s-container
description: "Invoke this skill when a task targets Kubernetes or container infrastructure the engagement is authorized to assess: exposed API server / kubelet / etcd / dashboard, RBAC over-permissioning, dangerous pod specs (privileged, hostPath, hostPID/Net), service-account token abuse, image and registry exposure, and container-escape surface — read-only enumeration first, escapes proven lab-first. Maps findings to CWE and the relevant benchmark."
---

# k8s-container: Kubernetes & container security assessment

For an engagement authorized to assess a Kubernetes cluster and/or container
images. Enumeration is read-only; escape/privilege paths are demonstrated
lab-first, never destructively against a live cluster.

## Hard gates (read before touching the cluster)

1. **Authorization + scope**: the cluster/namespace(s) and registries are
   explicitly in scope. Clusters are multi-tenant — stay in the authorized
   namespaces; never touch other tenants' workloads.
2. **Read-only by default**: `get/list/describe`, `auth can-i`, image pulls for
   analysis. Do **not** create/delete pods, exec into others' workloads, mount
   host paths, or escape to the node without explicit per-action approval.
3. **Escapes are lab-first**: demonstrate a container-escape or privilege path
   in an isolated lab pod first; on the target, prove reachability (e.g. a
   mountable hostPath, a usable SA token) without actually breaking out unless
   approved.
4. **Token/secret hygiene**: service-account tokens, kubeconfig, and registry
   creds stay in the sandbox, masked in findings.
5. **Third-party tooling** (kubectl, kube-hunter, kubeaudit, trivy, peirates,
   amicontained) goes through `third-party-code-review` first.

## Inputs

A kubeconfig / in-cluster service-account token / reachable API endpoint, or a
container image reference, plus the in-scope namespaces/registries.

## Phase 1 — Exposure & identity (read-only)

- Externally exposed components: API server (anonymous auth?), kubelet
  (`:10250` read/exec), etcd (`:2379` unauthenticated), Dashboard, cAdvisor.
- Current identity & RBAC: `kubectl auth can-i --list`; the SA's bindings and
  what it can reach across namespaces (over-permissioned roles, cluster-admin
  bindings, `create pods`/`pods/exec` as privilege escalation).

## Phase 2 — Workload & config posture

- Dangerous pod specs: `privileged`, `hostPID`/`hostNetwork`/`hostIPC`,
  `hostPath` mounts, added capabilities (`SYS_ADMIN`), missing
  securityContext/PodSecurity, automounted SA tokens.
- Secrets: Kubernetes Secrets readable by the SA, secrets in env/ConfigMaps.
- Images (trivy): vulnerable base layers, embedded secrets, running as root,
  exposed registry.

## Phase 3 — Escape / privilege path (lab-first, gated)

Map the path from the current position to node/cluster compromise (SA token →
API → create privileged pod → hostPath → node; or a known CVE). Reproduce the
escape in a lab pod; on the target, prove the prerequisite is present
(read/enum), and only execute the break-out with operator approval.

## Phase 4 — Record findings

1. Create assets for in-scope cluster/namespace/image; bind findings to them.
2. For each: the misconfig/path, read-only evidence (describe/can-i output,
   masked tokens), privilege gained, and remediation. Map to a CWE
   (CWE-269 privilege mgmt, CWE-732 permissions, CWE-16/A05 misconfig) and the
   CIS Kubernetes Benchmark via `knowledge_lookup`.

## Completion self-check

- [ ] Identity + RBAC reach established read-only before anything else.
- [ ] No pod create/exec/escape on the target without per-action approval.
- [ ] Escapes reproduced in a lab; target proof is prerequisite-only.
- [ ] Findings map to CIS K8s + CWE with masked evidence.

## What this is not

- Not a cluster-takeover or cryptominer-deploy tool; it proves paths safely.
- Not for workloads/namespaces/registries outside the authorized scope.
