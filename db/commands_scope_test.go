package db

import "testing"

// TestScopeConditions locks the per-user scope SQL the operator-data listings
// (tool executions, LLM records) rely on: admin is unrestricted, a restricted
// caller with no accessible rows gets a false predicate (sees nothing), and the
// inlined ids are digit-validated so a non-numeric task id cannot inject SQL.
func TestScopeConditions(t *testing.T) {
	// Admin (Restrict=false) adds no predicate.
	admin := Scope{}
	if got := admin.expCondition("u.exploration_id"); got != "" {
		t.Errorf("admin expCondition = %q, want empty", got)
	}
	if got := admin.recordCondition("task_id"); got != "" {
		t.Errorf("admin recordCondition = %q, want empty", got)
	}

	// Restricted caller with no accessible exploration ids / tasks → "false".
	empty := Scope{Restrict: true}
	if got := empty.expCondition("u.exploration_id"); got != "false" {
		t.Errorf("empty expCondition = %q, want false", got)
	}
	if got := empty.recordCondition("task_id"); got != "false" {
		t.Errorf("empty recordCondition = %q, want false", got)
	}

	// Restricted with exploration ids → inlined IN list.
	exp := Scope{Restrict: true, ExpIDs: []int64{1, 2}}
	if got := exp.expCondition("u.exploration_id"); got != "u.exploration_id IN (1,2)" {
		t.Errorf("expCondition = %q", got)
	}

	// Restricted with task ids → quoted IN list; non-numeric ids are dropped
	// (defense in depth against a non-numeric task id reaching inlined SQL).
	rec := Scope{Restrict: true, TaskIDs: []string{"3", "4", "x'; DROP"}}
	if got := rec.recordCondition("task_id"); got != "task_id IN ('3','4')" {
		t.Errorf("recordCondition = %q", got)
	}

	// All task ids non-numeric → no accessible rows.
	bad := Scope{Restrict: true, TaskIDs: []string{"abc", ""}}
	if got := bad.recordCondition("task_id"); got != "false" {
		t.Errorf("recordCondition(non-numeric) = %q, want false", got)
	}

	if isNumericID("12") != true || isNumericID("") != false || isNumericID("1a") != false {
		t.Error("isNumericID digit validation wrong")
	}
}
