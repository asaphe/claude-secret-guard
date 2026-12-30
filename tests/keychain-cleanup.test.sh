#!/usr/bin/env bash
# A cleanup regression can delete unrelated items, so the hook only sees a private bin directory and fake accounts.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/secret-guard-keychain.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
export HOME="$WORK/home" XDG_CACHE_HOME="$WORK/cache" XDG_CONFIG_HOME="$WORK/config"
unset SECRET_GUARD_OP_PERSIST_FILE
mkdir -p "$HOME" "$WORK/bin" "$WORK/stub" "$WORK/json" "$WORK/items" "$XDG_CONFIG_HOME/secret-guard"
for tool in bash cat find grep sed rm mkdir chmod; do
  ln -s "$(type -P "$tool")" "$WORK/bin/$tool"
done
ln -s "$(type -P jq)" "$WORK/json/jq"
export WORK
cat > "$WORK/stub/security" <<'STUB'
#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >> "$WORK/calls"
if [ "$1" = dump-keychain ]; then
  [ "$#" -eq 1 ] || exit 2
  [ ! -e "$XDG_CACHE_HOME/secret-guard/keychain-used" ] || echo late >> "$WORK/calls"
  for item in "$WORK"/items/*; do
    [ -f "$item" ] || continue
    { read -r service; read -r label; read -r account; } < "$item"
    printf 'keychain: "login.keychain-db"\n    0x00000007 <blob>="%s"\n    "acct"<blob>="%s"\n    "svce"<blob>="%s"\n' "$label" "$account" "$service"
  done
  if [ -f "$WORK/save" ]; then
    cat "$WORK/save" > "$WORK/items/new"
    : > "$XDG_CACHE_HOME/secret-guard/keychain-used"
  fi
  [ ! -e "$WORK/list-error" ] || { echo 'listing failed' >&2; exit 1; }
  exit 0
fi
[ "$#" -eq 3 ] && [ "$2" = -s ] || exit 2
for item in "$WORK"/items/*; do
  [ -f "$item" ] || continue
  read -r service < "$item"
  [ "$service" = "$3" ] || continue
  case "$1" in
    find-generic-password) [ "$item" != "$WORK/items/unavailable" ] || exit 36; echo "found"; exit 0 ;;
    delete-generic-password)
      case "$item" in "$WORK/items/stuck"|"$WORK/items/unavailable") echo refused >&2; exit 1 ;; esac
      rm "$item"
      [ "$item" != "$WORK/items/raced" ] || exit 44
      echo deleted >&2
      exit 0 ;;
  esac
done
exit 44
STUB
chmod 755 "$WORK/stub/security"

pass=0
fail=0
dir="$XDG_CACHE_HOME/secret-guard"
marker="$dir/keychain-used"
finished="$dir/keychain-cleaned"
stamp="$dir/keychain-sweep.stamp"
list="$XDG_CONFIG_HOME/secret-guard/op-persist.allow"
one="secret-guard-op-$(printf '%064d' 1)"
two="secret-guard-op-$(printf '%064d' 2)"
fake=FAKE_STORED_VALUE
deleted='deleted 1 saved 1Password value(s) from the Keychain; secret-guard no longer saves any there.'
failure='1 saved 1Password value(s) could not be deleted from the Keychain; delete the items named secret-guard-op-* in Keychain Access. The next session tries again.'
listing='could not list the Keychain, so saved 1Password values may remain there; the next session tries again.'
notice='no longer has any effect: secret-guard keeps nothing across sessions. Delete the file to stop this message.'
dump='dump-keychain'
delete="delete-generic-password -s"
lookup="find-generic-password -s"

put() {
  printf '%s\n' "$2" "${3:-label}" "${4:-$1}" "$fake" > "$WORK/items/$1"
}

mode() { stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"; }

run() {
  local label=$1 message=$2 calls=$3 state=$4 variant=${5:-normal}
  local bin="$WORK/bin" status=0 problem="" want=0
  [ "$variant" != no-jq ] || want=2
  [ "$variant" = no-security ] || bin="$WORK/stub:$bin"
  [ "$variant" = no-jq ] || bin="$WORK/json:$bin"
  : > "$WORK/calls"
  (
    export PATH="$bin"
    if [ "$variant" = no-security ]; then
      if command -v security >/dev/null 2>&1; then exit 99; fi
    else
      [ "$(command -v security)" = "$WORK/stub/security" ] || exit 99
    fi
    exec bash "$ROOT/scripts/keychain-cleanup.sh"
  ) <<< '{}' > "$WORK/out" 2> "$WORK/err" || status=$?
  if [ "$status" -eq 99 ]; then echo 'FATAL: unsafe security resolution'; exit 1; fi
  if [ "$status" -ne "$want" ]; then
    problem="exit $status, not $want"
  elif grep -Eq '(^|[[:space:]])-[wgd]' "$WORK/calls" || grep -Fq "$fake" "$WORK/out" "$WORK/err"; then
    problem="password requested or printed"
  elif [ "$(cat "$WORK/calls")" != "$calls" ]; then
    problem="unexpected security calls: $(cat "$WORK/calls")"
  elif [ -z "$message" ]; then
    if [ -s "$WORK/out" ] || [ -s "$WORK/err" ]; then problem="expected silence"; fi
  elif [ "$variant" = no-jq ]; then
    if [ -s "$WORK/out" ] || ! cmp -s "$WORK/err" <(printf 'secret-guard: %s\n' "$message"); then problem="wrong stderr fallback"; fi
  elif [ -s "$WORK/err" ] || [ "$(wc -l < "$WORK/out")" -ne 1 ] ||
    ! jq -es --arg m "secret-guard: $message" '. == [{systemMessage: $m}]' "$WORK/out" >/dev/null; then
    problem="expected one JSON message: $message"
  fi
  case "$state" in
    finished) [ ! -e "$marker" ] && [ "$(mode "$dir")" = 700 ] && [ "$(mode "$finished")" = 600 ] && [ ! -e "$stamp" ] || problem="wrong completion state or modes" ;;
    retry) [ ! -e "$finished" ] && [ "$(mode "$dir")" = 700 ] && [ "$(mode "$marker")" = 600 ] || problem="wrong retry state or modes" ;;
    clear) [ ! -e "$finished" ] && [ ! -e "$marker" ] && [ ! -e "$stamp" ] || problem="stale cleanup state" ;;
    saved) [ -f "$marker" ] && [ -f "$finished" ] && [ -f "$WORK/items/new" ] || problem="concurrent save lost" ;;
    absent) [ ! -e "$dir" ] || problem="unexpected cache directory" ;;
    *) exit 1 ;;
  esac
  if [ -z "$problem" ]; then
    printf 'ok   %s\n' "$label"; pass=$((pass + 1))
  else
    printf 'FAIL %s — %s\n' "$label" "$problem"; fail=$((fail + 1))
  fi
}

remaining() {
  local actual
  actual=$(cd "$WORK/items" && shopt -s nullglob && printf '%s ' *)
  if [ "${actual% }" != "$1" ]; then
    printf 'FAIL unexpected items after cleanup — expected %s, got %s\n' "$1" "$actual"
    fail=$((fail + 1))
  fi
}

run "without security no files are created" "" "" absent no-security
[ ! -e "$XDG_CACHE_HOME" ] && [ -z "$(find "$HOME" "$XDG_CONFIG_HOME" -type f)" ] || exit 1
run "first start lists once even without a marker or list" "" "$dump" finished
put old "$one"
run "finished skips the Keychain entirely" "" "" finished
remaining old
touch -t 202001010000 "$finished"
run "a week later an item 0.7.0 saved without a marker is still found" "$deleted" "$dump
$delete $one" finished
remaining ''
put old "$one"
rm "$finished"
: > "$stamp"
put other "$one"
run "0.7.0 saves under two accounts are both removed" "${deleted/1 saved/2 saved}" "$dump
$delete $one
$delete $one" finished
remaining ''

: > "$marker"
put old "$one"
run "an old session saved after cleanup" "$deleted" "$dump
$delete $one" finished
put concurrent "$two"
mv "$WORK/items/concurrent" "$WORK/save"
: > "$marker"
run "a marker recreated during the dump survives" "" "$dump" saved
rm "$WORK/save"
run "a new marker overrides finished" "$deleted" "$dump
$delete $two" finished
remaining ''

printf 'account op://V/I/f\n' > "$list"
put listed "$one"
run "an account list overrides finished and combines both notices" "$deleted $list $notice" "$dump
$delete $one" clear
remaining ''
run "a retained list warns on every start" "$list $notice" "$dump" clear
: > "$WORK/list-error"
run "listed users see both warnings when listing fails" "$listing $list $notice" "$dump" retry
rm "$list"
run "an existing marker warns and is restored on listing failure" "$listing" "$dump" retry
rm "$marker"
run "a failed listing is quiet when nothing suggests a saved item" "" "$dump" retry
run "a second failed listing in a row is reported" "$listing" "$dump" retry
rm "$marker"
put partial "$one"
run "a failed listing still deletes and reports what it showed" "$deleted $listing" "$dump
$delete $one" retry
remaining ''
rm "$WORK/list-error"
put missed "$one"
run "the next session retries the failed listing" "$deleted" "$dump
$delete $one" finished
remaining ''

rm "$finished"
put stuck "$one"
put working "$two"
run "a failed deletion does not stop other deletions" "$deleted $failure" "$dump
$delete $one
$lookup $one
$delete $two" retry
remaining stuck
mv "$WORK/items/stuck" "$WORK/items/unavailable"
run "a delete and a lookup that both fail count as a failure" "$failure" "$dump
$delete $one
$lookup $one" retry
remaining unavailable
mv "$WORK/items/unavailable" "$WORK/items/raced"
run "an item reported as gone is not counted, but the next session checks" "" "$dump
$delete $one
$lookup $one" retry
run "the check after an item was reported as gone" "" "$dump" finished
remaining ''

rm "$finished"
printf ' # op://V/I/f\naccount # op://ignored\n\n' > "$list"
put unrelated my-secret-guard-op-notes
put notes secret-guard-op-notes
put backup "$one-backup"
put prefix "x $one"
put short "${one%?}"
put uppercase "${one%?}A"
put label normal "$one"
put account ordinary label "$two"
put trailing "$one\" extra"
run "comments and lookalike services, labels and accounts are ignored" "" "$dump" finished
remaining 'account backup label notes prefix short trailing unrelated uppercase'

export SECRET_GUARD_OP_PERSIST_FILE="$WORK/custom \"list\""
printf 'op://V/I/f' > "$SECRET_GUARD_OP_PERSIST_FILE"
run "a custom list path is honored and JSON escaped" "$SECRET_GUARD_OP_PERSIST_FILE $notice" "$dump" clear
run "missing jq produces only one stderr line" "$SECRET_GUARD_OP_PERSIST_FILE $notice" "$dump" clear no-jq
unset SECRET_GUARD_OP_PERSIST_FILE
: > "$list"
run "an empty list is silent" "" "$dump" finished
rm "$finished"
rmdir "$dir"
: > "$dir"
run "unwritable cache state is silent" "" "$dump" clear
run "unwritable cache state makes the next start list again" "" "$dump" clear

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
