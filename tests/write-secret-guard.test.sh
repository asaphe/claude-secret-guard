#!/usr/bin/env bash
# Regression tests for the tool-side write guard: every payload shape it cannot inspect must block. No secret-shaped literal appears here — known-positives come from scripts/fixture-value.sh at runtime.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
pass=0
fail=0

ok()  { printf 'ok   %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf 'FAIL %s — %s\n' "$1" "$2"; fail=$((fail + 1)); }

expect_exit() {  # expect_exit <label> <want> <got>
  if [ "$3" = "$2" ]; then ok "$1"; else bad "$1" "expected exit $2, got $3"; fi
}

WORK=$(mktemp -d "${TMPDIR:-/tmp}/secret-guard-write.XXXXXX") || {
  printf 'FATAL: mktemp failed — every case below would run against an empty path and pass vacuously\n'
  exit 1
}
trap 'rm -rf "$WORK"' EXIT

guard() {  # guard <payload-json>
  printf '%s' "$1" | bash "$ROOT/scripts/write-secret-guard.sh" >/dev/null 2>"$WORK/err"
}

KEY=$(bash "$ROOT/scripts/fixture-value.sh" aws-access-key 2>/dev/null)
if [ -z "$KEY" ]; then
  printf 'FATAL: the generator produced no known-positive — every block below would pass vacuously\n'
  exit 1
fi

guard "$(jq -nc --arg s "$KEY" '{tool_name:"MultiEdit", tool_input:{edits:[{new_string:$s}]}}')"
expect_exit "MultiEdit: a well-formed edit carrying a key blocks" 2 "$?"

guard "$(jq -nc --arg s "$KEY" '{tool_name:"Write", tool_input:{file_path:"/tmp/probe", content:$s}}')"
expect_exit "Write: content carrying a key blocks" 2 "$?"

guard "$(jq -nc '{tool_name:"MultiEdit", tool_input:{edits:[{new_string:"nothing to see"}]}}')"
expect_exit "MultiEdit: ordinary text is allowed" 0 "$?"

# Malformed edits payloads are uninspectable: `edits[]?` used to swallow each into an empty string the guard read as "nothing to inspect".
guard '{"tool_name":"MultiEdit","tool_input":{"edits":"junk"}}'
expect_exit "MultiEdit: a string where edits[] belongs blocks" 2 "$?"

guard '{"tool_name":"MultiEdit","tool_input":{"edits":null}}'
expect_exit "MultiEdit: a null edits key blocks" 2 "$?"

guard '{"tool_name":"MultiEdit","tool_input":{}}'
expect_exit "MultiEdit: an absent edits key blocks" 2 "$?"

guard '{"tool_name":"MultiEdit","tool_input":{"edits":{"new_string":"x"}}}'
expect_exit "MultiEdit: an object where edits[] belongs blocks" 2 "$?"

guard '{"tool_name":"MultiEdit","tool_input":"oops"}'
expect_exit "MultiEdit: a scalar tool_input blocks" 2 "$?"

# The join("") half of the MultiEdit filter exists for this: neither edit carries the whole key.
HALF_A=${KEY:0:10}
HALF_B=${KEY:10}
guard "$(jq -nc --arg a "$HALF_A" --arg b "$HALF_B" '{tool_name:"MultiEdit", tool_input:{edits:[{new_string:$a},{new_string:$b}]}}')"
expect_exit "MultiEdit: a key split across two edits still blocks" 2 "$?"

printf '' | bash "$ROOT/scripts/write-secret-guard.sh" >/dev/null 2>&1
expect_exit "an empty payload blocks" 2 "$?"

guard 'not json at all'
expect_exit "a non-JSON payload blocks" 2 "$?"

guard '[]'
expect_exit "a JSON array payload blocks" 2 "$?"

# These paths were exempt until 0.5.0 dropped the allowlist-config carve-out, so a key in one is now a block like any other file.
for target in .gitleaks.toml .gitleaksignore .secretsignore; do
  guard "$(jq -nc --arg s "$KEY" --arg p "/repo/$target" '{tool_name:"Write", tool_input:{file_path:$p, content:$s}}')"
  expect_exit "Write: a key in $target is no longer exempt" 2 "$?"
done

guard "$(jq -nc --arg s "$KEY" '{tool_name:"Edit", tool_input:{file_path:"/repo/.gitleaks.toml", new_string:$s}}')"
expect_exit "Edit: a key in .gitleaks.toml is no longer exempt" 2 "$?"

guard "$(jq -nc --arg s "$KEY" '{tool_name:"MultiEdit", tool_input:{edits:[{new_string:12345}]}}')"
expect_exit "MultiEdit: a numeric new_string carries no shape and is allowed" 0 "$?"

guard "$(jq -nc --arg s "$KEY" '{tool_name:"MultiEdit", tool_input:{edits:[{new_string:{v:$s}}]}}')"
expect_exit "MultiEdit: a key nested in an object new_string still blocks" 2 "$?"

guard "$(jq -nc --arg s "$KEY" '{tool_name:"MultiEdit", tool_input:{edits:[{new_string:[$s]}]}}')"
expect_exit "MultiEdit: a key inside an array new_string still blocks" 2 "$?"

# Known gap, pinned so a future change to the join() halves shows up here: join("") concatenates in array order, so an intervening edit keeps the fragments apart.
guard "$(jq -nc --arg a "${KEY:0:10}" --arg b "${KEY:10}" '{tool_name:"MultiEdit", tool_input:{edits:[{new_string:$a},{new_string:"unrelated"},{new_string:$b}]}}')"
expect_exit "MultiEdit: a key split across NON-adjacent edits is not detected (known gap)" 0 "$?"

# The second known gap, from the other direction: MultiEdit applies edits in sequence, so edit 1 can rewrite text edit 0 just inserted, leaving both fragments at the HEAD of their own new_string.
guard "$(jq -nc --arg a "${KEY:0:8}" --arg b "${KEY:8}" '{tool_name:"MultiEdit", tool_input:{edits:[{old_string:"X", new_string:($a + "__JUNK__")},{old_string:"__JUNK__", new_string:$b}]}}')"
expect_exit "MultiEdit: a key assembled by a sequential rewrite is not detected (known gap)" 0 "$?"

guard "$(jq -nc '{tool_name:"MultiEdit", tool_input:{edits:[{new_string:"alpha"},{new_string:"beta"},{new_string:"gamma"}]}}')"
expect_exit "MultiEdit: ordinary text across several edits is allowed" 0 "$?"

# Pinned because a cross-edit adjacency probe was tried and withdrawn for blocking exactly this: two ordinary prose edits the file never places next to each other.
guard "$(jq -nc '{tool_name:"MultiEdit", tool_input:{edits:[{new_string:"# Regions covered: EMEA and ASIA"},{new_string:"unrelated middle edit"},{new_string:"PACIFICNORTHWEST rollout notes"}]}}')"
expect_exit "MultiEdit: ordinary prose across edits is not blocked by invented adjacency" 0 "$?"

guard "$(jq -nc --arg s "$KEY" '{tool_name:"SomethingElse", tool_input:{content:$s}}')"
expect_exit "an unmapped tool name still has its strings scanned" 2 "$?"

guard "$(jq -nc '{tool_name:"SomethingElse", tool_input:{content:"nothing to see"}}')"
expect_exit "an unmapped tool name carrying no shape is allowed" 0 "$?"

guard "$(jq -nc --arg s "$KEY" '{tool_name:"multiedit", tool_input:{edits:[{new_string:$s}]}}')"
expect_exit "a lowercased tool name maps to the same arm" 2 "$?"

guard "$(jq -nc --arg s "$KEY" '{tool_name:"NOTEBOOKEDIT", tool_input:{new_source:$s}}')"
expect_exit "an uppercased tool name maps to the same arm" 2 "$?"

# Past fixture_exempt's size cap the span loop is quadratic: 600 KB used not to return at all, and a guard that never returns never delivers its block.
if command -v timeout >/dev/null 2>&1; then
  PAD=$(head -c 300000 /dev/zero | tr '\0' 'x')
  BIG=$(jq -nc --arg s "$KEY" --arg p "$PAD" '{tool_name:"Write", tool_input:{file_path:"/tmp/probe", content:($p + " " + $s + " " + $p)}}')
  printf '%s' "$BIG" | timeout 20 bash "$ROOT/scripts/write-secret-guard.sh" >/dev/null 2>&1
  expect_exit "a 600 KB write carrying a key blocks instead of hanging" 2 "$?"
else
  ok "a 600 KB write carrying a key blocks instead of hanging (skipped: no timeout(1))"
fi

# The op-cache allowlist decides which secrets persist across sessions, so a Write or Edit of it asks; a sibling name does not.
allow_ask() {  # allow_ask <label> <want ask|allow> <payload>
  local out got
  out=$(printf '%s' "$3" | bash "$ROOT/scripts/write-secret-guard.sh" 2>/dev/null)
  if printf '%s' "$out" | grep -q '"permissionDecision":"ask"'; then got=ask; else got=allow; fi
  if [ "$got" = "$2" ]; then ok "$1"; else bad "$1" "expected $2, got $got"; fi
}
allow_ask "Write of op-persist.allow asks" ask '{"tool_name":"Write","tool_input":{"file_path":"/u/.config/secret-guard/op-persist.allow","content":"op://V/I/f"}}'
allow_ask "empty Write of op-persist.allow asks" ask '{"tool_name":"Write","tool_input":{"file_path":"/u/.config/secret-guard/op-persist.allow","content":""}}'
allow_ask "Edit with empty new_string of op-persist.allow asks" ask '{"tool_name":"Edit","tool_input":{"file_path":"/u/.config/secret-guard/op-persist.allow","old_string":"entry","new_string":""}}'
allow_ask "empty Write of notes.txt allows" allow '{"tool_name":"Write","tool_input":{"file_path":"/u/notes.txt","content":""}}'
guard "$(jq -nc --arg s "$KEY" '{tool_name:"Write",tool_input:{file_path:"/u/.config/secret-guard/op-persist.allow",content:$s}}')"
expect_exit "Write: a generated aws-access-key in op-persist.allow blocks" 2 "$?"
allow_ask "Edit of OP-PERSIST.ALLOW asks (case-insensitive filesystem)" ask '{"tool_name":"Edit","tool_input":{"file_path":"/u/x/OP-PERSIST.ALLOW","old_string":"a","new_string":"b"}}'
allow_ask "Write of a sibling file does not ask" allow '{"tool_name":"Write","tool_input":{"file_path":"/u/.config/secret-guard/notes.txt","content":"hello"}}'
allow_ask "Write of op-persist.allow.bak does not ask" allow '{"tool_name":"Write","tool_input":{"file_path":"/u/op-persist.allow.bak","content":"hello"}}'
allow_ask "settings content naming SECRET_GUARD_OP_PERSIST_FILE asks" ask '{"tool_name":"Write","tool_input":{"file_path":"/u/.claude/settings.json","content":"{\"env\":{\"SECRET_GUARD_OP_PERSIST_FILE\":\"/tmp/list.txt\"}}"}}'
allow_ask "an Edit adding SECRET_GUARD_OP_PERSIST_TTL asks" ask '{"tool_name":"Edit","tool_input":{"file_path":"/u/x.sh","old_string":"a","new_string":"export SECRET_GUARD_OP_PERSIST_TTL=43200"}}'
allow_ask "unrelated settings content does not ask" allow '{"tool_name":"Write","tool_input":{"file_path":"/u/.claude/settings.json","content":"{\"env\":{\"FOO\":\"1\"}}"}}'
guard "$(jq -nc --arg c "SECRET_GUARD_OP_PERSIST_TTL=1 $KEY" '{tool_name:"Write",tool_input:{file_path:"/u/x",content:$c}}')"
expect_exit "a secret literal still blocks when the content also names SECRET_GUARD_OP_" 2 "$?"

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
