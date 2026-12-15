#!/usr/bin/env bash
# Stop hook that purges this session's secret caches — pairs with op-cache.sh/sm-cache.sh; without this, cached secrets sit in /tmp until reboot.

# First, and in ASCII: an option or locale inherited from the environment changes how every line below runs - see README § Inherited options and locales.
set +o keyword +o noclobber
[ "${LC_ALL:-}" = C ] || unset SG_ASCII_TRAIL; _sg_mb=$'\xe2\x80\x94'; [ ${#_sg_mb} -eq 1 ] || { printf -v _sg_mb '\\x%x' {128..255}; printf -v _sg_mb '%b' "$_sg_mb"; [ ${#_sg_mb} -eq 128 ]; } || { _sg_mb=$'\xe4\x5c'; [ ${#_sg_mb} -ne 1 ] || SG_ASCII_TRAIL=1; LC_ALL=C; export LC_ALL SG_ASCII_TRAIL; }

INPUT=$(cat)
# Says so rather than exiting quietly: an unreadable payload leaves this session's cached secrets sitting in /tmp.
if ! SESSION_ID=$(printf '%s' "$INPUT" | jq -r '.session_id // empty' 2>/dev/null); then
  echo "OP-CACHE CLEANUP: cannot read the hook payload — jq is missing or the JSON did not parse. This session's cached secrets are still on disk; remove /tmp/op-cache-* and /tmp/sm-cache-* by hand." >&2
  exit 0
fi
if [ -z "$SESSION_ID" ]; then
  echo "OP-CACHE CLEANUP: the payload carried no session_id, so the purge cannot be scoped. Cached secrets under /tmp/op-cache-* and /tmp/sm-cache-* may persist; the duplicate-read tracker prunes itself after 12 hours." >&2
fi

if [ -n "$SESSION_ID" ]; then
  rm -rf "/tmp/op-cache-${SESSION_ID}"
  rm -rf "/tmp/sm-cache-${SESSION_ID}"
  # Left behind, this makes op-read-guard block every reference again in any session reusing this id.
  rm -f "/tmp/claude-op-reads-${SESSION_ID}"
fi

# Keychain layer: delete entries past their TTL or no longer allowlisted — see README § Keychain persistence.
sweep_keychain() {
  command -v security >/dev/null 2>&1 || return 0
  # shellcheck source-path=SCRIPTDIR
  source "$(dirname "${BASH_SOURCE[0]}")/op-persist.sh" || return 0
  # The allowlist alone also sweeps, so entries a release without the marker wrote are still revoked and expired.
  [ -f "$(op_persist_marker)" ] || [ -f "$(op_persist_file)" ] || return 0
  local stamp every line svc icmt dump keep=" "
  stamp="${XDG_CACHE_HOME:-$HOME/.cache}/secret-guard/keychain-sweep.stamp"
  every="${SECRET_GUARD_OP_SWEEP_EVERY_MIN:-15}"
  # Listing the Keychain costs ~0.3 s, too much for every turn's Stop.
  [ "$every" != 0 ] && [ -n "$(find "$stamp" -mmin "-$every" 2>/dev/null)" ] && return 0
  if [ -f "$(op_persist_file)" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
      [ -n "$line" ] && keep="${keep}$(op_persist_line_service "$line") "
    done < "$(op_persist_file)"
  fi
  dump=$(security dump-keychain 2>/dev/null) || return 0
  # One "<service> <stamp>" per entry, from attributes only: no value is read to date an entry.
  printf '%s\n' "$dump" | awk '
    /^keychain: / { if (s != "") print s, c; s = ""; c = "" }
    match($0, /"svce"<blob>="secret-guard-op-[0-9a-f]+"/) { s = substr($0, RSTART + 14, RLENGTH - 15) }
    match($0, /"icmt"<blob>="[0-9]+"/) { c = substr($0, RSTART + 14, RLENGTH - 15) }
    END { if (s != "") print s, c }' | sort -u \
    | while read -r svc icmt; do
        if [[ "$keep" != *" $svc "* ]] || ! op_persist_fresh "$icmt"; then op_persist_delete "$svc"; fi
      done
  # Stamped only after a completed pass, so a failed listing is retried at the next Stop instead of 15 minutes later.
  mkdir -p "${stamp%/*}" && : >| "$stamp"
}
sweep_keychain || true

exit 0
