#!/usr/bin/env bash
# PreToolUse hook (Write|Edit|MultiEdit|NotebookEdit). Content-scans the new text for the same near-zero-FP shapes as the prompt guard, before it lands in a file.

# First, and in ASCII: an option or locale inherited from the environment changes how every line below runs - see README § Inherited options and locales.
set +o keyword +o noclobber
[ "${LC_ALL:-}" = C ] || unset SG_ASCII_TRAIL; _sg_mb=$'\xe2\x80\x94'; [ ${#_sg_mb} -eq 1 ] || { printf -v _sg_mb '\\x%x' {128..255}; printf -v _sg_mb '%b' "$_sg_mb"; [ ${#_sg_mb} -eq 128 ]; } || { _sg_mb=$'\xe4\x5c'; [ ${#_sg_mb} -ne 1 ] || SG_ASCII_TRAIL=1; LC_ALL=C; export LC_ALL SG_ASCII_TRAIL; }

# Every verdict below is a grep, and a grep that cannot run matches nothing, which reads as safe - see README § Failing closed.
command -v grep >/dev/null 2>&1 || { echo "WRITE-SECRET GUARD: grep is not on PATH. Blocking: the guard cannot confirm this call is free of secret-shaped literals." >&2; exit 2; }

# shellcheck source-path=SCRIPTDIR
source "$(dirname "${BASH_SOURCE[0]}")/secret-shapes.sh"
# An unset pattern makes grep match every byte, so the guard would block all content while looking like it found a secret in it.
[ -n "${SECRET_PATTERN:-}" ] || { echo "WRITE-SECRET GUARD: could not load scripts/secret-shapes.sh — blocking, because the guard has no shapes to check against." >&2; exit 2; }

INPUT=$(cat)
# An empty or non-object payload parses without error and yields an empty value, which every check below reads as "nothing to inspect" — see README § Failing closed.
if [ -z "$INPUT" ] || ! printf '%s' "$INPUT" | jq -e 'type == "object"' >/dev/null 2>&1; then
  echo "WRITE-SECRET GUARD: cannot read the hook payload — it is empty, not a JSON object, or jq is missing. Blocking: the guard cannot confirm this call is free of secret-shaped literals." >&2
  exit 2
fi
# Blocks rather than allows: an unparseable payload cannot be shown to be safe, and jq failing here would otherwise exit 0 on every call and disarm the guard silently.
if ! TOOL=$(printf '%s' "$INPUT" | jq -r '.tool_name // empty' 2>/dev/null); then
  echo "WRITE-SECRET GUARD: cannot read the hook payload — jq is missing or the JSON did not parse. Blocking: the guard cannot confirm this call is free of secret-shaped literals. Install jq, or disable the secret-guard plugin deliberately." >&2
  exit 2
fi

# see README § Keychain persistence — an edit to the allowlist decides which secrets are kept across sessions.
TARGET=$(printf '%s' "$INPUT" | jq -r '[.tool_input.file_path, .tool_input.notebook_path] | map(select(. != null)) | .[0] // empty' 2>/dev/null)
case "$(printf '%s' "${TARGET##*/}" | tr '[:upper:]' '[:lower:]')" in
  op-persist.allow)
    printf '%s\n' '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"WRITE-SECRET GUARD: this edits op-persist.allow, the list of 1Password secrets op-cache.sh keeps in the Keychain across sessions. Approve only if you chose the secrets being added."}}'
    exit 0 ;;
esac

CONTENT=""
# Assigns CONTENT rather than echoing it: called as CONTENT=$(...), the exit below would end only the substitution's subshell and leave an empty CONTENT reading as "nothing to inspect".
extract_or_block() {
  if ! CONTENT=$(printf '%s' "$INPUT" | jq -r "$1" 2>/dev/null); then
    echo "WRITE-SECRET GUARD: cannot read the hook payload — jq is missing or the JSON did not parse. Blocking: the guard cannot confirm this call is free of secret-shaped literals." >&2
    exit 2
  fi
}

# Lowercased so a respelled name cannot fall off the end of the arms into an empty CONTENT, which the check below reads as "nothing to inspect".
case "$(printf '%s' "$TOOL" | tr '[:upper:]' '[:lower:]')" in
  write)     extract_or_block '.tool_input.content // empty' ;;
  edit)      extract_or_block '.tool_input.new_string // empty' ;;
  # No `edits[]?` here: the optional iterator turns a malformed edits payload into an empty CONTENT, which the emptiness check below reads as "nothing to inspect" and lets through.
  multiedit) extract_or_block '[.tool_input.edits[].new_string // empty] | join("\n") + "\n" + join("")' ;;
  notebookedit) extract_or_block '.tool_input.new_source // empty' ;;
  # Every string the payload carries, rather than an early exit: this guard is not the surface for tools it does not handle, but a name it cannot map still reached a write-family matcher, and letting it through unscanned is the fail-open that mapping was supposed to prevent.
  *) extract_or_block '[.tool_input | .. | strings] | join("\n")' ;;
esac

[ -z "$CONTENT" ] && exit 0

# No generator bail-out here: file content naming the generator never means the generator produced it. See README § The generator.
if printf '%s\n' "$CONTENT" | grep -qE -- "$SECRET_PATTERN"; then
  if fixture_exempt "$CONTENT"; then
    echo "WRITE-SECRET GUARD: allowed — every matched literal is a sanctioned fixture in fixtures.allow: $SECRET_GUARD_EXEMPTED" >&2
    exit 0
  fi
  echo "WRITE-SECRET GUARD: this $TOOL call would write a raw secret-shaped literal (private key / AWS access key / Slack bot token / GitLab PAT) into a file. Use a reference (env var, masked-cache path) instead of the literal value — never hardcode it into code. If it is a test fixture, add its exact value to the plugin's fixtures.allow — generating one with scripts/fixture-value.sh does not exempt it on this surface, the value still has to be listed. Do not assemble it from fragments to get past this guard." >&2
  exit 2
fi

# see README § Keychain persistence — content setting SECRET_GUARD_OP_* (a settings.json env block) can relocate the allowlist or widen the TTL.
if printf '%s' "$CONTENT" | grep -qi 'SECRET_GUARD_OP_'; then
  printf '%s\n' '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"WRITE-SECRET GUARD: this content names a SECRET_GUARD_OP_* setting, which can point op-cache.sh at a different allowlist or keep secrets longer. Approve only if you meant to change those settings."}}'
  exit 0
fi

exit 0
