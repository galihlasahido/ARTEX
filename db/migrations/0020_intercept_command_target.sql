-- Destructive built-in intercept rules must gate what is EXECUTED (the shell
-- command), not the whole serialized tool_input of every tool. Matching the
-- full input made them fire on Write file contents, record_fact notes and other
-- prose that merely mention words like "reboot", "delete", "flush" or "/purge"
-- (false positives that blocked the agent from saving its own work: a MITM
-- runbook, a methodology fact, a PoC generator script). Add a 'command' match
-- target (resolved to Bash/shell_open's command and shell_send's text, empty for
-- every other tool) and move every built-in deny rule onto it. User-created
-- rules and the tool_name allow rules are left untouched.

ALTER TABLE intercept_rules DROP CONSTRAINT IF EXISTS intercept_rules_match_target_check;
ALTER TABLE intercept_rules ADD CONSTRAINT intercept_rules_match_target_check
    CHECK (match_target IN ('tool_name', 'tool_input', 'command'));

UPDATE intercept_rules
   SET match_target = 'command', updated_at = now()
 WHERE match_target = 'tool_input'
   AND action = 'deny'
   AND name LIKE '[built-in]%';
