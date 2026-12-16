package server

import (
	"strings"
	"testing"
)

// Route isolation classification (per-user data isolation / converge auth work).
//
// operatorPatterns lists every authenticated route a non-admin ('user') may
// reach; each one therefore either enforces per-user isolation or exposes no
// per-user tenant data. This test forces every such route into exactly one
// bucket, so a route added or renamed by an upstream merge cannot silently join
// the reachable set without a deliberate isolation decision.
//
//   - task-path / finding-path / archive-path: gated centrally in requirePerm
//     by taskAccessOK / findingAccessOK / archiveAccessOK (keyed on the id in
//     the path). Classified automatically by substring — no manual entry.
//   - selfGated: the handler itself filters to the caller's own data (verified
//     by reading the handler and, for isolation-critical routes, a two-user
//     test). Listed explicitly below.
//   - sharedOrGlobal: exposes no per-user tenant data (global config, provider
//     settings, shared singletons) OR is an open item flagged for the owner's
//     review (see doc comment on the set). Listed explicitly below.
//
// A new operatorPatterns key that matches none of these fails the test: add it
// to the right bucket after deciding how it must be isolated.

// selfGated: routes whose handler filters results/mutations to the caller's own
// company / task / conversation / finding / workspace. Every entry here has been
// verified against its handler.
var driftSelfGated = map[string]bool{
	"DELETE /api/assets":                                    true,
	"DELETE /api/companies/{id}":                            true,
	"DELETE /api/conversations/{id}":                        true,
	"DELETE /api/conversations/{id}/side-questions":         true,
	"DELETE /api/llm/records":                               true,
	"DELETE /api/workspace/delete":                          true,
	"GET /api/assets":                                       true,
	"GET /api/assets/counts":                                true,
	"GET /api/audit":                                        true,
	"GET /api/chat/mentions":                                true,
	"GET /api/commands":                                     true,
	"GET /api/commands/stats":                               true,
	"GET /api/companies":                                    true,
	"GET /api/companies/{id}":                               true,
	"GET /api/conversations":                                true,
	"GET /api/conversations/{id}/messages":                  true,
	"GET /api/conversations/{id}/messages/{seq}":            true,
	"GET /api/conversations/{id}/side-questions":            true,
	"GET /api/conversations/{id}/target-pins":               true,
	"GET /api/exploration/activity":                         true,
	"GET /api/exploration/activity/{seq}":                   true,
	"GET /api/exploration/activity/history":                 true,
	"GET /api/exploration/activity/stream":                  true,
	"GET /api/exploration/findings":                         true,
	"GET /api/exploration/findings/asset-tree":              true,
	"GET /api/exploration/findings/export":                  true,
	"GET /api/exploration/findings/groups":                  true,
	"GET /api/exploration/findings/retests/active":          true,
	"GET /api/exploration/findings/stats":                   true,
	"GET /api/exploration/frontier":                         true,
	"GET /api/exploration/graph":                            true,
	"GET /api/exploration/intents":                          true,
	"GET /api/exploration/main-sessions":                    true,
	"GET /api/exploration/nodes":                            true,
	"GET /api/exploration/tokens":                           true,
	"GET /api/intercept/history":                            true,
	"GET /api/intercept/history/{id}":                       true,
	"GET /api/intercept/history/{id}/execution":             true,
	"GET /api/intercept/pending":                            true,
	"GET /api/intercept/pending/{id}":                       true,
	"GET /api/intercept/task/{taskID}":                      true,
	"GET /api/intercept/task/{taskID}/pending-summary":      true,
	"GET /api/llm/context/summary":                          true,
	"GET /api/llm/records":                                  true,
	"GET /api/llm/records/{id}":                             true,
	"GET /api/llm/records/by-model":                         true,
	"GET /api/llm/records/tasks":                            true,
	"GET /api/report":                                       true,
	"GET /api/side-questions/{requestID}/events":            true,
	"GET /api/stats":                                        true,
	"GET /api/task-archives":                                true,
	"GET /api/tasks":                                        true,
	"GET /api/tokens/conversations":                         true,
	"GET /api/tokens/daily":                                 true,
	"GET /api/tokens/usage":                                 true,
	"GET /api/traffic":                                      true,
	"GET /api/traffic/blob":                                 true,
	"GET /api/traffic/exchange":                             true,
	"GET /api/traffic/export/har":                           true,
	"GET /api/traffic/hosts":                                true,
	"GET /api/traffic/stream":                               true,
	"GET /api/workspace/download":                           true,
	"GET /api/workspace/list":                               true,
	"GET /api/workspace/read":                               true,
	"PATCH /api/conversations/{id}":                         true,
	"PATCH /api/conversations/{id}/profile":                 true,
	"POST /api/active":                                      true,
	"POST /api/assets":                                      true,
	"POST /api/chat":                                        true,
	"POST /api/chat/upload":                                 true,
	"POST /api/companies":                                   true,
	"POST /api/companies/{id}/scope":                        true,
	"POST /api/conversations":                               true,
	"POST /api/conversations/{id}/messages":                 true,
	"POST /api/conversations/{id}/side-questions":           true,
	"POST /api/conversations/{id}/stop":                     true,
	"POST /api/conversations/{id}/target-pins/{pid}/revoke": true,
	"POST /api/conversations/delete/batch":                  true,
	"POST /api/exploration/findings/bulk-report-state":      true,
	"POST /api/exploration/findings/bulk-status":            true,
	"POST /api/exploration/main-session/new":                true,
	"POST /api/intercept/pending/{id}/decide":               true,
	"POST /api/intercept/pending/batch-decide":              true,
	"POST /api/side-questions/{requestID}/cancel":           true,
	"POST /api/task-archives/delete/batch":                  true,
	"POST /api/task-archives/restore/batch":                 true,
	"POST /api/tasks":                                       true,
	"POST /api/tasks/archive/batch":                         true,
	"POST /api/tasks/category/batch":                        true,
	"POST /api/tasks/control/batch":                         true,
	"POST /api/workspace/mkdir":                             true,
	"POST /api/workspace/upload":                            true,
	"POST /api/workspace/write":                             true,
}

// sharedOrGlobal: routes that expose no per-user tenant data. Genuinely shared
// config reads: agents, llm/*, mcp/*, settings, tools, skills, visibility,
// browser/*, gc, me, intercept rules/judge/tool-config, asset-intercept rules,
// target-gate exemptions/history/posture, notify channels/meta, chat-bridges,
// and the sync/scopesentry status/projects/tasks reads (the latter list the
// EXTERNAL ScopeSentry platform's data, not ARTEX tasks). All WRITE routes for
// these (intercept/asset-intercept/notify/chat-bridge/target-gate/mcp) are
// absent from operatorPatterns and so admin-only, fail-closed.
//
// The open items the audit found were moved OUT of operatorPatterns (now
// admin-only): notify/deliveries (leaked finding titles cross-user),
// intercept/judge/usage (fleet-wide aggregate), sync/scopesentry datasource+sync
// (global-integration config write), and task-categories/task-templates
// create+patch+delete (a user could rewrite a shared taxonomy and NULL other
// users' tasks). See adminOnlyIsolationRoutes below. task-groups is self-gated
// per membership. These are pinned here so a NEW route cannot land in this
// bucket unnoticed; moving one to selfGated requires reading its handler.
var driftSharedOrGlobal = map[string]bool{
	"GET /api/agents":                         true,
	"GET /api/agents/{key}":                   true,
	"GET /api/agents/{key}/prompts":           true,
	"GET /api/agents/{key}/triggers":          true,
	"GET /api/agents/{key}/variables":         true,
	"GET /api/agents/{key}/visibility":        true,
	"GET /api/asset-intercept/rules":          true,
	"GET /api/browser/status":                 true,
	"GET /api/browser/stream":                 true,
	"GET /api/chat-bridges":                   true,
	"GET /api/intercept/judge":                true,
	"GET /api/intercept/rules":                true,
	"GET /api/intercept/tool-config":          true,
	"GET /api/llm":                            true,
	"GET /api/llm/pool":                       true,
	"GET /api/llm/profiles":                   true,
	"GET /api/llm/retry-policy":               true,
	"GET /api/mcp":                            true,
	"GET /api/mcp/{id}/tools":                 true,
	"GET /api/me":                             true,
	"GET /api/notify/channels":                true,
	"GET /api/notify/meta":                    true,
	"GET /api/settings":                       true,
	"GET /api/settings/noise":                 true,
	"GET /api/skill-gaps":                     true,
	"GET /api/skills":                         true,
	"GET /api/skills/{name}/files":            true,
	"GET /api/skills/{name}/files/{file...}":  true,
	"GET /api/skills/{name}/usage":            true,
	"GET /api/skills/missing":                 true,
	"GET /api/sync/scopesentry/projects":      true,
	"GET /api/sync/scopesentry/status":        true,
	"GET /api/sync/scopesentry/tasks":         true,
	"GET /api/target-gate/exemptions":         true,
	"GET /api/target-gate/exemptions/history": true,
	"GET /api/target-gate/posture":            true,
	"GET /api/task-categories":                true,
	"GET /api/task-groups":                    true,
	"GET /api/task-templates":                 true,
	"GET /api/tools":                          true,
	"GET /api/visibility/{kind}/{id}":         true,
	"GET /api/visibility/skill/{name}":        true,
	"POST /api/browser/control":               true,
	"POST /api/browser/input":                 true,
	"POST /api/browser/start":                 true,
	"POST /api/gc":                            true,
}

func driftClassify(pattern string) string {
	switch {
	case strings.Contains(pattern, "/api/tasks/{id}"):
		return "task-path"
	case strings.Contains(pattern, "/api/exploration/findings/{id}"):
		return "finding-path"
	case strings.Contains(pattern, "/api/task-archives/{id}"):
		return "archive-path"
	case driftSelfGated[pattern]:
		return "self-gated"
	case driftSharedOrGlobal[pattern]:
		return "shared"
	default:
		return ""
	}
}

// Every operator (non-admin-reachable) route must be classified exactly once.
func TestRouteIsolationClassificationComplete(t *testing.T) {
	for pattern := range operatorPatterns {
		if driftClassify(pattern) == "" {
			t.Errorf("route %q is reachable by a non-admin but is not classified for isolation.\n"+
				"Decide how it isolates per-user data and add it to driftSelfGated (handler filters to the caller)\n"+
				"or driftSharedOrGlobal (no per-user tenant data / flagged for review) in route_isolation_drift_test.go.", pattern)
		}
	}
}

// The explicit buckets must not drift from operatorPatterns: no stale entry (a
// listed route that no longer exists / is no longer operator-reachable) and no
// overlap between the two manual sets or with the auto path-gated set.
func TestRouteIsolationBucketsNoStaleOrOverlap(t *testing.T) {
	for _, set := range []struct {
		name string
		m    map[string]bool
	}{{"driftSelfGated", driftSelfGated}, {"driftSharedOrGlobal", driftSharedOrGlobal}} {
		for pattern := range set.m {
			if !operatorPatterns[pattern] {
				t.Errorf("%s lists %q, which is not a non-admin-reachable operator route (stale entry)", set.name, pattern)
			}
			if strings.Contains(pattern, "/api/tasks/{id}") || strings.Contains(pattern, "/api/exploration/findings/{id}") || strings.Contains(pattern, "/api/task-archives/{id}") {
				t.Errorf("%s lists %q, which is already auto-gated by its path; remove it from the manual set", set.name, pattern)
			}
		}
	}
	for pattern := range driftSelfGated {
		if driftSharedOrGlobal[pattern] {
			t.Errorf("route %q is in both driftSelfGated and driftSharedOrGlobal; it must be in exactly one", pattern)
		}
	}
}

// adminOnlyIsolationRoutes are routes the isolation audit moved OUT of
// operatorPatterns because they exposed cross-user data or let a non-admin
// mutate global shared state. They must stay admin-only (absent from
// operatorPatterns) and keep existing as registered authenticated routes, so a
// future upstream merge cannot silently re-open them to the 'user' role.
var adminOnlyIsolationRoutes = []string{
	"GET /api/notify/deliveries",
	"GET /api/intercept/judge/usage",
	"POST /api/sync/scopesentry/datasource",
	"POST /api/sync/scopesentry/sync",
	"POST /api/task-categories",
	"PATCH /api/task-categories/{id}",
	"DELETE /api/task-categories/{id}",
	"POST /api/task-templates",
	"PATCH /api/task-templates/{id}",
	"DELETE /api/task-templates/{id}",
}

func TestAdminOnlyIsolationRoutesStayGated(t *testing.T) {
	perms := testServer().apiRoutes().perms
	for _, pattern := range adminOnlyIsolationRoutes {
		if operatorPatterns[pattern] {
			t.Errorf("%q is back in operatorPatterns; the isolation audit made it admin-only (re-opening it lets a non-admin mutate shared config or read cross-user data)", pattern)
		}
		if _, ok := perms[pattern]; !ok {
			t.Errorf("%q is no longer a registered route; update adminOnlyIsolationRoutes", pattern)
		}
	}
}
