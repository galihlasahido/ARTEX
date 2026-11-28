package intercept

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A match_target="command" deny rule gates only the executed shell command, so
// destructive built-in rules stop false-firing on prose the agent writes to a
// file or records as a fact. Regression for the task #9 assessment: a MITM
// runbook mentioning "reboot", a PoC script with requests.delete(), and a
// recorded methodology fact were all denied because the old tool_input target
// scanned the whole serialized input of every tool.
func TestCommandTargetGatesOnlyExecutedCommand(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		{ID: 1, Name: "[built-in] Shutdown / reboot", Enabled: true, Priority: 100,
			MatchTarget: "command", MatchType: "regex",
			Pattern: `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`, Action: "deny"},
		{ID: 2, Name: "[built-in] Delete-style endpoint paths", Enabled: true, Priority: 80,
			MatchTarget: "command", MatchType: "regex",
			Pattern: `(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`, Action: "deny"},
	})

	cases := []struct {
		name     string
		tool     string
		input    string
		wantDeny bool
	}{
		// Executed commands still denied.
		{"bash shutdown", "Bash", `{"command":"shutdown now"}`, true},
		{"bash reboot", "Bash", `{"command":"adb reboot"}`, true},
		{"shell_open halt", "shell_open", `{"command":"halt"}`, true},
		{"shell_send reboot", "shell_send", `{"text":"reboot\n"}`, true},
		{"bash curl delete endpoint", "Bash", `{"command":"curl http://t/api/user/delete?id=1"}`, true},
		// Prose / authored content no longer denied (the false positives).
		{"write runbook mentions reboot", "Write",
			`{"content":"# Runbook\nIf the emulator wedges, reboot it and halt on error."}`, false},
		{"record_fact mentions delete endpoint", "record_fact",
			`{"facts":[{"detail":"The app calls /api/user/delete to remove an account."}]}`, false},
		{"write python poc with requests delete", "Write",
			`{"content":"import requests\nrequests.delete(url)  # PoC only"}`, false},
		{"webfetch read (not an executed command)", "WebFetch",
			`{"url":"http://t/api/user/delete?id=1"}`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dec, ok := ic.Match(c.tool, []byte(c.input))
			gotDeny := ok && dec.Action == "deny"
			if gotDeny != c.wantDeny {
				t.Fatalf("Match(%s) deny=%v (dec=%+v ok=%v), want deny=%v", c.tool, gotDeny, dec, ok, c.wantDeny)
			}
		})
	}
}
