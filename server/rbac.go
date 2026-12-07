package server

import "net/http"

// Role-based access control for authenticated API routes.
//
// Upstream registers every route as perm.Public or perm.Authenticated (see
// server/perm); it has no notion of roles. We layer a second check on top of
// perm.Authenticated: a route is operator-level only if its pattern is in
// operatorPatterns; every other authenticated route requires the admin role.
//
// The allowlist is INVERTED on purpose. If it listed the admin routes instead,
// a route added by an upstream merge — or one we simply forgot to classify —
// would default to operator and be silently reachable by every account. With
// the operator set as the allowlist, an unlisted route is admin-only: a new
// route fails closed until it is reviewed and, if it is operator work, added
// here. TestOperatorPatternsAreAuthenticatedRoutes asserts every key is a real
// perm.Authenticated route, so a pattern renamed or removed upstream breaks the
// build instead of silently ceasing to gate.
//
// The set was derived from the full runtime route table: every authenticated
// route EXCEPT the admin ones. Admin = our pre-convergence admin set (user
// management, LDAP, task-group administration, System-configuration writes,
// log reads, company re-attribution and owner transfer, destructive/outbound
// traffic actions, asset-interception rules) plus the routes new in upstream
// that are configuration or management: the proxy-pool CRUD, the LLM policy
// write, and the global-proxy connection test. Operator work — tasks, findings
// and their traffic evidence, chat and side-questions, the shared browser,
// approvals, workspace, config and recording reads — is on the allowlist.
var operatorPatterns = map[string]bool{
	"DELETE /api/assets":                                           true,
	"DELETE /api/companies/{id}":                                   true,
	"DELETE /api/conversations/{id}":                               true,
	"DELETE /api/conversations/{id}/side-questions":                true,
	"DELETE /api/exploration/findings/{id}":                        true,
	"DELETE /api/exploration/findings/{id}/traffic/{binding_id}":   true,
	"DELETE /api/llm/records":                                      true,
	"DELETE /api/task-archives/{id}":                               true,
	"DELETE /api/task-categories/{id}":                             true,
	"DELETE /api/task-templates/{id}":                              true,
	"DELETE /api/tasks/{id}":                                       true,
	"DELETE /api/tasks/{id}/assets/{assetID}":                      true,
	"DELETE /api/tasks/{id}/chat/side-questions":                   true,
	"DELETE /api/tasks/{id}/constraints/{cid}":                     true,
	"DELETE /api/tasks/{id}/credentials/{cid}":                     true,
	"DELETE /api/tasks/{id}/goals/{gid}":                           true,
	"DELETE /api/tasks/{id}/intents/{iid}/side-questions":          true,
	"DELETE /api/tasks/{id}/intercept-rules/{rid}":                 true,
	"DELETE /api/tasks/{id}/scope/{sid}":                           true,
	"DELETE /api/workspace/delete":                                 true,
	"GET /api/agents":                                              true,
	"GET /api/agents/{key}":                                        true,
	"GET /api/agents/{key}/prompts":                                true,
	"GET /api/agents/{key}/triggers":                               true,
	"GET /api/agents/{key}/variables":                              true,
	"GET /api/agents/{key}/visibility":                             true,
	"GET /api/asset-intercept/rules":                               true,
	"GET /api/assets":                                              true,
	"GET /api/assets/counts":                                       true,
	"GET /api/audit":                                               true,
	"GET /api/browser/status":                                      true,
	"GET /api/browser/stream":                                      true,
	"GET /api/chat-bridges":                                        true,
	"GET /api/chat/mentions":                                       true,
	"GET /api/commands":                                            true,
	"GET /api/commands/stats":                                      true,
	"GET /api/companies":                                           true,
	"GET /api/companies/{id}":                                      true,
	"GET /api/conversations":                                       true,
	"GET /api/conversations/{id}/messages":                         true,
	"GET /api/conversations/{id}/messages/{seq}":                   true,
	"GET /api/conversations/{id}/side-questions":                   true,
	"GET /api/conversations/{id}/target-pins":                      true,
	"GET /api/exploration/activity":                                true,
	"GET /api/exploration/activity/history":                        true,
	"GET /api/exploration/activity/stream":                         true,
	"GET /api/exploration/activity/{seq}":                          true,
	"GET /api/exploration/findings":                                true,
	"GET /api/exploration/findings/asset-tree":                     true,
	"GET /api/exploration/findings/export":                         true,
	"GET /api/exploration/findings/groups":                         true,
	"GET /api/exploration/findings/retests/active":                 true,
	"GET /api/exploration/findings/stats":                          true,
	"GET /api/exploration/findings/{id}":                           true,
	"GET /api/exploration/findings/{id}/lineage":                   true,
	"GET /api/exploration/findings/{id}/retests":                   true,
	"GET /api/exploration/findings/{id}/traffic":                   true,
	"GET /api/exploration/findings/{id}/traffic/{binding_id}":      true,
	"GET /api/exploration/findings/{id}/traffic/{binding_id}/body": true,
	"GET /api/exploration/frontier":                                true,
	"GET /api/exploration/graph":                                   true,
	"GET /api/exploration/intents":                                 true,
	"GET /api/exploration/main-sessions":                           true,
	"GET /api/exploration/nodes":                                   true,
	"GET /api/exploration/tokens":                                  true,
	"GET /api/intercept/history":                                   true,
	"GET /api/intercept/history/{id}":                              true,
	"GET /api/intercept/history/{id}/execution":                    true,
	"GET /api/intercept/judge":                                     true,
	"GET /api/intercept/judge/usage":                               true,
	"GET /api/intercept/pending":                                   true,
	"GET /api/intercept/pending/{id}":                              true,
	"GET /api/intercept/rules":                                     true,
	"GET /api/intercept/task/{taskID}":                             true,
	"GET /api/intercept/task/{taskID}/pending-summary":             true,
	"GET /api/intercept/tool-config":                               true,
	"GET /api/llm":                                                 true,
	"GET /api/llm/context/summary":                                 true,
	"GET /api/llm/pool":                                            true,
	"GET /api/llm/profiles":                                        true,
	"GET /api/llm/records":                                         true,
	"GET /api/llm/records/by-model":                                true,
	"GET /api/llm/records/tasks":                                   true,
	"GET /api/llm/records/{id}":                                    true,
	"GET /api/llm/retry-policy":                                    true,
	"GET /api/mcp":                                                 true,
	"GET /api/mcp/{id}/tools":                                      true,
	"GET /api/me":                                                  true,
	"GET /api/notify/channels":                                     true,
	"GET /api/notify/deliveries":                                   true,
	"GET /api/notify/meta":                                         true,
	"GET /api/report":                                              true,
	"GET /api/settings":                                            true,
	"GET /api/settings/noise":                                      true,
	"GET /api/side-questions/{requestID}/events":                   true,
	"GET /api/skill-gaps":                                          true,
	"GET /api/skills":                                              true,
	"GET /api/skills/missing":                                      true,
	"GET /api/skills/{name}/files":                                 true,
	"GET /api/skills/{name}/files/{file...}":                       true,
	"GET /api/skills/{name}/usage":                                 true,
	"GET /api/stats":                                               true,
	"GET /api/sync/scopesentry/projects":                           true,
	"GET /api/sync/scopesentry/status":                             true,
	"GET /api/sync/scopesentry/tasks":                              true,
	"GET /api/target-gate/exemptions":                              true,
	"GET /api/target-gate/exemptions/history":                      true,
	"GET /api/target-gate/posture":                                 true,
	"GET /api/task-archives":                                       true,
	"GET /api/task-archives/{id}":                                  true,
	"GET /api/task-categories":                                     true,
	"GET /api/task-templates":                                      true,
	"GET /api/tasks":                                               true,
	"GET /api/tasks/{id}":                                          true,
	"GET /api/tasks/{id}/asset-refs":                               true,
	"GET /api/tasks/{id}/chat/side-questions":                      true,
	"GET /api/tasks/{id}/chat/status":                              true,
	"GET /api/tasks/{id}/constraints":                              true,
	"GET /api/tasks/{id}/coverage":                                 true,
	"GET /api/tasks/{id}/coverage-graph":                           true,
	"GET /api/tasks/{id}/credentials":                              true,
	"GET /api/tasks/{id}/egress":                                   true,
	"GET /api/tasks/{id}/goals":                                    true,
	"GET /api/tasks/{id}/intent-assets":                            true,
	"GET /api/tasks/{id}/intents/{iid}/side-questions":             true,
	"GET /api/tasks/{id}/intercept-rules":                          true,
	"GET /api/tasks/{id}/lessons":                                  true,
	"GET /api/tasks/{id}/llm/resolution":                           true,
	"GET /api/tasks/{id}/outcome":                                  true,
	"GET /api/tasks/{id}/scope":                                    true,
	"GET /api/tasks/{id}/target-pins":                              true,
	"GET /api/tokens/conversations":                                true,
	"GET /api/tokens/daily":                                        true,
	"GET /api/tokens/usage":                                        true,
	"GET /api/tools":                                               true,
	"GET /api/traffic":                                             true,
	"GET /api/traffic/blob":                                        true,
	"GET /api/traffic/exchange":                                    true,
	"GET /api/traffic/export/har":                                  true,
	"GET /api/traffic/hosts":                                       true,
	"GET /api/traffic/stream":                                      true,
	"GET /api/visibility/skill/{name}":                             true,
	"GET /api/visibility/{kind}/{id}":                              true,
	"GET /api/workspace/download":                                  true,
	"GET /api/workspace/list":                                      true,
	"GET /api/workspace/read":                                      true,
	"PATCH /api/conversations/{id}":                                true,
	"PATCH /api/conversations/{id}/profile":                        true,
	"PATCH /api/exploration/findings/{id}":                         true,
	"PATCH /api/exploration/findings/{id}/traffic/{binding_id}":    true,
	"PATCH /api/task-categories/{id}":                              true,
	"PATCH /api/task-templates/{id}":                               true,
	"PATCH /api/tasks/{id}":                                        true,
	"PATCH /api/tasks/{id}/category":                               true,
	"PATCH /api/tasks/{id}/constraints/{cid}":                      true,
	"PATCH /api/tasks/{id}/goals/{gid}":                            true,
	"POST /api/active":                                             true,
	"POST /api/assets":                                             true,
	"POST /api/browser/control":                                    true,
	"POST /api/browser/input":                                      true,
	"POST /api/browser/start":                                      true,
	"POST /api/chat":                                               true,
	"POST /api/chat/upload":                                        true,
	"POST /api/companies":                                          true,
	"POST /api/companies/{id}/scope":                               true,
	"POST /api/conversations":                                      true,
	"POST /api/conversations/delete/batch":                         true,
	"POST /api/conversations/{id}/messages":                        true,
	"POST /api/conversations/{id}/side-questions":                  true,
	"POST /api/conversations/{id}/stop":                            true,
	"POST /api/conversations/{id}/target-pins/{pid}/revoke":        true,
	"POST /api/exploration/findings/bulk-report-state":             true,
	"POST /api/exploration/findings/bulk-status":                   true,
	"POST /api/exploration/findings/{id}/deepen":                   true,
	"POST /api/exploration/findings/{id}/retests":                  true,
	"POST /api/exploration/findings/{id}/traffic":                  true,
	"POST /api/exploration/main-session/new":                       true,
	"POST /api/gc":                                                 true,
	"POST /api/intercept/pending/batch-decide":                     true,
	"POST /api/intercept/pending/{id}/decide":                      true,
	"POST /api/side-questions/{requestID}/cancel":                  true,
	"POST /api/sync/scopesentry/datasource":                        true,
	"POST /api/sync/scopesentry/sync":                              true,
	"POST /api/task-archives/delete/batch":                         true,
	"POST /api/task-archives/restore/batch":                        true,
	"POST /api/task-archives/{id}/restore":                         true,
	"POST /api/task-categories":                                    true,
	"POST /api/task-templates":                                     true,
	"POST /api/tasks":                                              true,
	"POST /api/tasks/archive/batch":                                true,
	"POST /api/tasks/category/batch":                               true,
	"POST /api/tasks/control/batch":                                true,
	"POST /api/tasks/{id}/archive":                                 true,
	"POST /api/tasks/{id}/assets":                                  true,
	"POST /api/tasks/{id}/chat/side-questions":                     true,
	"POST /api/tasks/{id}/chat/stop":                               true,
	"POST /api/tasks/{id}/constraints":                             true,
	"POST /api/tasks/{id}/control":                                 true,
	"POST /api/tasks/{id}/credentials":                             true,
	"POST /api/tasks/{id}/extend":                                  true,
	"POST /api/tasks/{id}/goals":                                   true,
	"POST /api/tasks/{id}/intents/rerun-blocked":                   true,
	"POST /api/tasks/{id}/intents/{iid}/control":                   true,
	"POST /api/tasks/{id}/intents/{iid}/messages":                  true,
	"POST /api/tasks/{id}/intents/{iid}/rerun":                     true,
	"POST /api/tasks/{id}/intents/{iid}/side-questions":            true,
	"POST /api/tasks/{id}/intercept-rules":                         true,
	"POST /api/tasks/{id}/intercept-rules/{rid}/toggle":            true,
	"POST /api/tasks/{id}/lessons/extract":                         true,
	"POST /api/tasks/{id}/retarget":                                true,
	"POST /api/tasks/{id}/scope":                                   true,
	"PUT /api/tasks/{id}/group":                                    true, // owner places own task in a group (taskAccessOK-gated)
	"GET /api/task-groups":                                         true, // a user lists the groups it belongs to
	"POST /api/tasks/{id}/target-pins/{pid}/revoke":                true,
	"POST /api/workspace/mkdir":                                    true,
	"POST /api/workspace/upload":                                   true,
	"POST /api/workspace/write":                                    true,
	"PUT /api/exploration/findings/{id}/traffic/order":             true,
	"PUT /api/tasks/{id}/intercept-rules/{rid}":                    true,
	"PUT /api/tasks/{id}/llm":                                      true,
}

// authorizeAuthenticated enforces both the session and the role for a route
// recorded as perm.Authenticated. It runs inside requirePerm, after requireAuth
// has resolved and attached the principal for every non-exempt path; the
// /api/auth/* routes that requireAuth exempts by prefix carry no context
// identity, so this resolves one directly for them. Every authenticated route
// requires the admin role unless its pattern is in operatorPatterns. It writes
// the response and returns false when the request is denied. 403 (not 401) on a
// role failure keeps a valid operator session logged in; the frontend treats
// 401 as an expired session.
func (s *Server) authorizeAuthenticated(w http.ResponseWriter, r *http.Request, pattern string) (principal, bool) {
	id, ok := identityFrom(r.Context())
	if !ok {
		id, ok = s.session(extractToken(r))
	}
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return principal{}, false
	}
	if !operatorPatterns[pattern] && !id.admin() {
		writeErr(w, 403, "administrator access required")
		return principal{}, false
	}
	return id, true
}
