#!/usr/bin/env bash
# Cache a 1Password `op read` value per session to avoid repeated biometric prompts — drop-in replacement for `op read`, masked by default. See README § Masked-cache wrappers for usage.

set -euo pipefail

MASK=1
REFRESH=0
ACCOUNT=""
while :; do
  case "${1:-}" in
    --mask) MASK=1; shift ;;
    --reveal) MASK=0; shift ;;
    --refresh) REFRESH=1; shift ;;
    --account)
      ACCOUNT="${2:-}"
      if [ -z "$ACCOUNT" ]; then
        echo "op-cache.sh: --account requires a value" >&2
        exit 64
      fi
      shift 2
      ;;
    *) break ;;
  esac
done

URI="${1:-}"
if [ -z "$URI" ]; then
  echo "usage: op-cache.sh [--account <account>] [--reveal] [--refresh] op://Vault/Item/field" >&2
  exit 64
fi

if [[ ! "$URI" =~ ^op:// ]]; then
  echo "op-cache.sh: argument must start with op://" >&2
  exit 64
fi

# shellcheck source-path=SCRIPTDIR
source "$(dirname "${BASH_SOURCE[0]}")/session-namespace.sh"
SESSION_ID=$(session_namespace)
CACHE_DIR="/tmp/op-cache-${SESSION_ID}"
# Created private rather than widened afterwards: between mkdir and chmod the directory sat at the process umask, readable by any local user.
(umask 077; mkdir -p "$CACHE_DIR")
chmod 700 "$CACHE_DIR"

KEY=$(printf '%s\n%s' "$ACCOUNT" "$URI" | shasum -a 256 | awk '{print $1}')
CACHE_FILE="${CACHE_DIR}/${KEY}"

emit() {
  if [ "$MASK" -eq 1 ]; then
    local bytes; bytes=$(wc -c < "$CACHE_FILE" | tr -d ' ')
    echo "[MASKED] $URI cached at $CACHE_FILE (${bytes} bytes) — reference via \$(cat $CACHE_FILE), never print the contents"
  else
    cat "$CACHE_FILE"
  fi
}

if [ "$REFRESH" -eq 0 ] && [ -s "$CACHE_FILE" ]; then
  emit
  exit 0
fi

# Cross-session layer, opt-in per URI: see README § Keychain persistence.
# shellcheck source-path=SCRIPTDIR
source "$(dirname "${BASH_SOURCE[0]}")/op-persist.sh"
PERSIST_FILE=$(op_persist_file)
KC_SERVICE=$(op_persist_service "$ACCOUNT" "$URI")
persist=0
if [ -f "$PERSIST_FILE" ] && [ -n "$(op_persist_ttl)" ] \
  && command -v security >/dev/null 2>&1 && command -v xxd >/dev/null 2>&1; then
  want="$URI"
  [ -n "$ACCOUNT" ] && want="$ACCOUNT $URI"
  if grep -qxF -- "$want" "$PERSIST_FILE"; then persist=1; fi
fi

if [ "$persist" -eq 1 ] && [ "$REFRESH" -eq 0 ]; then
  if hex=$(security find-generic-password -s "$KC_SERVICE" -a "$USER" -w 2>/dev/null); then
    if op_persist_fresh "$(op_persist_stamp "$KC_SERVICE")" && [[ "$hex" =~ ^[0-9a-f]+$ ]]; then
      (umask 077; printf '%s' "$hex" | xxd -r -p >| "$CACHE_FILE")
      if [ -s "$CACHE_FILE" ]; then
        emit
        exit 0
      fi
    fi
    # Stale or malformed: removed now, so an entry is never left past its TTL just because the read below fails.
    op_persist_delete "$KC_SERVICE"
  fi
fi

if [ -n "$ACCOUNT" ]; then
  VALUE=$(op read --account "$ACCOUNT" "$URI")
else
  VALUE=$(op read "$URI")
fi
# set -e already exits above on a failed read, with op's own stderr intact; this catches success-but-empty, which used to exit 0 without caching or emitting.
if [ -z "$VALUE" ]; then
  echo "op-cache: empty value returned for $URI" >&2
  exit 1
fi

umask 077
printf '%s' "$VALUE" >| "$CACHE_FILE" # >| because an inherited noclobber refused the overwrite --refresh exists for

if [ "$persist" -eq 1 ]; then
  # Hex-encoded and fed on stdin: no quoting to escape inside `security -i`, and the value never enters an argv.
  hex=$(printf '%s' "$VALUE" | xxd -p | tr -d '\n')
  if [ "${#hex}" -gt "$OP_PERSIST_HEX_MAX" ]; then
    echo "op-cache: $URI is too large to persist (over $((OP_PERSIST_HEX_MAX / 2)) bytes); cached for this session only" >&2
  else
    # The write time goes in the comment attribute (-j), so the sweep can date an entry without reading its value.
    if printf 'add-generic-password -U -s "%s" -a "%s" -j "%s" -w "%s"\n' "$KC_SERVICE" "$USER" "$(date +%s)" "$hex" \
      | security -i >/dev/null 2>&1; then
      marker=$(op_persist_marker)
      if [ ! -e "$marker" ]; then
        if ! { mkdir -p "${marker%/*}" && chmod 700 "${marker%/*}" \
          && (umask 077; : > "$marker") && chmod 600 "$marker"; }; then
          echo "op-cache: could not create persistence marker $marker; continuing with the session cache" >&2
        fi
      fi
    else
      echo "op-cache: could not persist $URI to the Keychain; the next session reads 1Password again" >&2
    fi
  fi
fi
emit
