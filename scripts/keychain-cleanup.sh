#!/usr/bin/env bash
# SessionStart hook: deletes the Keychain items 0.7.0 to 0.7.4 saved; keep it until at least 2027-12-31 - see README § Keychain saving, removed in 0.8.0.

# First, and in ASCII: an option or locale inherited from the environment changes how every line below runs - see README § Inherited options and locales.
set +o keyword +o noclobber
[ "${LC_ALL:-}" = C ] || unset SG_ASCII_TRAIL; _sg_mb=$'\xe2\x80\x94'; [ ${#_sg_mb} -eq 1 ] || { printf -v _sg_mb '\\x%x' {128..255}; printf -v _sg_mb '%b' "$_sg_mb"; [ ${#_sg_mb} -eq 128 ]; } || { _sg_mb=$'\xe4\x5c'; [ ${#_sg_mb} -ne 1 ] || SG_ASCII_TRAIL=1; LC_ALL=C; export LC_ALL SG_ASCII_TRAIL; }

set +eu
set -o pipefail
cat >/dev/null 2>&1
command -v security >/dev/null 2>&1 || exit 0

dir="${XDG_CACHE_HOME:-$HOME/.cache}/secret-guard"
marker="$dir/keychain-used"
finished="$dir/keychain-cleaned"
list="${SECRET_GUARD_OP_PERSIST_FILE:-${XDG_CONFIG_HOME:-$HOME/.config}/secret-guard/op-persist.allow}"
listed=0
# shellcheck disable=SC2030,SC2031  # C is meant to end with the subshell: a restored LC_ALL=C prefix can crash bash 5
if [ -f "$list" ] && (export LC_ALL=C; grep -q '^[^#]*op://' < "$list") 2>/dev/null; then listed=1; fi
had_marker=0
[ ! -e "$marker" ] || had_marker=1
# A clean pass counts for a week, not for ever: 0.7.0 leaves no marker, so an item it saved late shows up only in a new listing.
if [ "$listed" -eq 0 ] && [ "$had_marker" -eq 0 ] && [ -n "$(find "$finished" -mtime -7 2>/dev/null)" ]; then exit 0; fi

# Before the listing: an older session re-creates the marker after a save, so an item this pass misses is caught next time.
rm -f "$finished" "$marker" 2>/dev/null
deleted=0
failures=0
listing_failed=0
retry=0
# Keep duplicate services because each deletion removes just one account's item.
# shellcheck disable=SC2030,SC2031  # C is meant to end with the subshell: a restored LC_ALL=C prefix can crash bash 5
services=$(export LC_ALL=C; security dump-keychain 2>/dev/null | sed -nE 's/^[[:space:]]+"svce"<blob>="(secret-guard-op-[0-9a-f]{64})"$/\1/p' 2>/dev/null) || listing_failed=1
# Not a here-string: if its temp file could not be created, the loop would be skipped and the pass would look clean.
for service in $services; do
  if security delete-generic-password -s "$service" >/dev/null 2>&1; then
    deleted=$((deleted + 1))
  else
    # Tried again next time whatever the lookup says: 44 is "not found", but security also returns it for some Keychain errors.
    retry=1
    security find-generic-password -s "$service" >/dev/null 2>&1
    [ $? -eq 44 ] || failures=$((failures + 1))
  fi
done

mark() {
  umask 077
  mkdir -p "$dir" && chmod 700 "$dir" && (set -C; : > "$1") && chmod 600 "$1"
}

if [ "$listing_failed" -ne 0 ] || [ "$retry" -ne 0 ]; then
  mark "$marker" 2>/dev/null
else
  rm -f "$dir/keychain-sweep.stamp" 2>/dev/null
  if [ "$listed" -eq 0 ]; then mark "$finished" 2>/dev/null; fi
fi

message=""
if [ "$deleted" -gt 0 ]; then
  message+=" deleted $deleted saved 1Password value(s) from the Keychain; secret-guard no longer saves any there."
fi
if [ "$failures" -gt 0 ]; then
  message+=" $failures saved 1Password value(s) could not be deleted from the Keychain; delete the items named secret-guard-op-* in Keychain Access. The next session tries again."
fi
if [ "$listing_failed" -ne 0 ] && { [ "$had_marker" -ne 0 ] || [ "$listed" -ne 0 ] || [ -n "$services" ]; }; then
  message+=" could not list the Keychain, so saved 1Password values may remain there; the next session tries again."
fi
if [ "$listed" -ne 0 ]; then
  message+=" $list no longer has any effect: secret-guard keeps nothing across sessions. Delete the file to stop this message."
fi
if [ -n "$message" ]; then
  message="secret-guard:$message"
  if json=$(jq -n --arg message "$message" -c '{systemMessage: $message}' 2>/dev/null); then
    printf '%s\n' "$json"
  else
    # Exit 2 because a hook's stderr is hidden after exit 0; at SessionStart it blocks nothing.
    printf '%s\n' "${message//$'\n'/ }" >&2
    exit 2
  fi
fi
exit 0
