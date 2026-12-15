#!/usr/bin/env bash
# Shared by op-cache.sh and op-cache-cleanup.sh: where the Keychain layer's allowlist and TTL come from, and how an entry is named and dated — see README § Keychain persistence.

OP_PERSIST_TTL_MAX=43200
# shellcheck disable=SC2034  # read by op-cache.sh: hex of a value, under the ~4 KB line `security -i` accepts
OP_PERSIST_HEX_MAX=3800

op_persist_file() { printf '%s' "${SECRET_GUARD_OP_PERSIST_FILE:-${XDG_CONFIG_HOME:-$HOME/.config}/secret-guard/op-persist.allow}"; }
op_persist_marker() { printf '%s/secret-guard/keychain-used' "${XDG_CACHE_HOME:-$HOME/.cache}"; }

# Empty when persistence is off: a non-integer or zero TTL disables it rather than guessing; above the cap it is the cap.
op_persist_ttl() {
  local t="${SECRET_GUARD_OP_PERSIST_TTL:-14400}"
  [[ "$t" =~ ^[0-9]+$ ]] && [ "$t" -gt 0 ] || return 0
  [ "$t" -le "$OP_PERSIST_TTL_MAX" ] || t=$OP_PERSIST_TTL_MAX
  printf '%s' "$t"
}

op_persist_key() { printf '%s\n%s' "$1" "$2" | shasum -a 256 | awk '{print $1}'; }  # <account> <uri>

op_persist_service() { printf 'secret-guard-op-%s' "$(op_persist_key "$1" "$2")"; }

# An allowlist line is `<uri>` or `<account> <uri>`; one starting op:// has no account, so a URI holding a space is not split.
op_persist_line_service() {
  case "$1" in
    op://*) op_persist_service "" "$1" ;;
    *' '*) op_persist_service "${1%% *}" "${1#* }" ;;
    *) op_persist_service "" "$1" ;;
  esac
}

# 0 when <epoch> is an integer no later than now and younger than the TTL; a future stamp would never expire.
op_persist_fresh() {
  local stamp=$1 ttl age
  ttl=$(op_persist_ttl)
  [ -n "$ttl" ] && [[ "$stamp" =~ ^[0-9]{1,12}$ ]] || return 1
  age=$(( $(date +%s) - 10#$stamp ))  # 10#: a leading zero would be read as octal and abort the caller
  [ "$age" -ge 0 ] && [ "$age" -lt "$ttl" ]
}

# The entry's write time, from its comment attribute, so dating an entry never reads its value.
op_persist_stamp() {
  security find-generic-password -s "$1" -a "$USER" 2>/dev/null | sed -nE 's/^[[:space:]]*"icmt"<blob>="([0-9]+)".*/\1/p' | head -1
}

op_persist_delete() { security delete-generic-password -s "$1" -a "$USER" >/dev/null 2>&1 || true; }
