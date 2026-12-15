#!/usr/bin/env bash
# shellcheck disable=SC2319  # check() takes the status of the condition on the line before it, by design
# Regression tests for the masked-cache wrappers: a read that succeeds but returns nothing must fail closed.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
pass=0
fail=0

ok()  { printf 'ok   %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf 'FAIL %s — %s\n' "$1" "$2"; fail=$((fail + 1)); }

expect_exit() {  # expect_exit <label> <want> <got>
  if [ "$3" = "$2" ]; then ok "$1"; else bad "$1" "expected exit $2, got $3"; fi
}

WORK=$(mktemp -d "${TMPDIR:-/tmp}/secret-guard-caches.XXXXXX") || {
  printf 'FATAL: mktemp failed — every case below would run against an empty path and pass vacuously\n'
  exit 1
}
trap 'rm -rf "$WORK"' EXIT
export SECRET_GUARD_OP_PERSIST_FILE="$WORK/no-persist.allow"  # keep the real allowlist and Keychain out of the cases above the persistence block

# Not routed through fixture-value.sh: this is deliberately not secret-shaped, so it needs no allowlist entry.
FIXTURE=NOT_A_SECRET_FIXTURE

stub() {  # stub <upstream-binary> <mode>
  mkdir -p "$WORK/bin"
  local body
  # Keyed on binary as well as mode: sm-cache.sh asks for the whole JSON object, so an `aws` stub echoing a bare value would not exercise the field selection this suite is here to pin.
  case "$1:$2" in
    op:good)          body="echo $FIXTURE" ;;
    aws:good)         body="printf '%s' '{\"SecretString\":\"$FIXTURE\"}'" ;;
    aws:binary)       body="printf '%s' '{\"SecretBinary\":\"YmluYXJ5LW9ubHk=\"}'" ;;
    aws:literal-none) body="printf '%s' '{\"SecretString\":\"None\"}'" ;;
    aws:empty-string) body="printf '%s' '{\"SecretString\":\"\"}'" ;;
    *:empty)          body="exit 0" ;;
    *:fail)           body="echo 'upstream refused' >&2; exit 7" ;;
  esac
  printf '#!/usr/bin/env bash\n%s\n' "$body" > "$WORK/bin/$1"
  chmod +x "$WORK/bin/$1"
}

cache_file_for() {  # cache_file_for <session-id>
  find "/tmp/sm-cache-$1" -type f 2>/dev/null | head -1
}

run() {  # run <script> <upstream-binary> <mode> <args...>
  local script="$1" upstream="$2" mode="$3"; shift 3
  stub "$upstream" "$mode"
  PATH="$WORK/bin:$PATH" CLAUDE_CODE_SESSION_ID="cachetest-$$-$RANDOM" \
    bash "$ROOT/scripts/$script" "$@" >/dev/null 2>"$WORK/err"
}

run op-cache.sh op good --mask "op://V/I/f"
expect_exit "op-cache: a real value caches and succeeds" 0 "$?"

run op-cache.sh op empty --mask "op://V/I/f"
expect_exit "op-cache: success-but-empty fails closed" 1 "$?"

run op-cache.sh op fail --mask "op://V/I/f"
expect_exit "op-cache: upstream failure propagates its exit code" 7 "$?"

run sm-cache.sh aws good --mask some-secret-id
expect_exit "sm-cache: a real value caches and succeeds" 0 "$?"

run sm-cache.sh aws empty --mask some-secret-id
expect_exit "sm-cache: success-but-empty fails closed" 1 "$?"

run sm-cache.sh aws fail --mask some-secret-id
expect_exit "sm-cache: upstream failure propagates its exit code" 7 "$?"

# set -e used to abort before the error-surfacing echo, so the captured stderr was discarded.
if grep -q "upstream refused" "$WORK/err"; then
  ok "sm-cache: upstream stderr reaches the caller"
else
  bad "sm-cache: upstream stderr reaches the caller" "stderr was swallowed: $(cat "$WORK/err")"
fi

# `--query SecretString --output text` renders an absent field as the literal "None", which the emptiness check passed — so "None" was cached and reported as a 4-byte secret.
run sm-cache.sh aws binary --mask some-secret-id
expect_exit "sm-cache: a binary-only secret fails closed instead of caching \"None\"" 1 "$?"
if grep -q "SecretBinary" "$WORK/err"; then
  ok "sm-cache: the binary-only case names SecretBinary as the reason"
else
  bad "sm-cache: the binary-only case names SecretBinary as the reason" "stderr was: $(cat "$WORK/err")"
fi

run sm-cache.sh aws empty-string --mask some-secret-id
expect_exit "sm-cache: an explicitly empty SecretString still fails closed" 1 "$?"

# The other half of the same fix: a secret whose value really is the four characters None must survive, or the fix trades one wrong answer for another.
SESSION="cachetest-none-$$-$RANDOM"
stub aws literal-none
PATH="$WORK/bin:$PATH" CLAUDE_CODE_SESSION_ID="$SESSION" \
  bash "$ROOT/scripts/sm-cache.sh" --mask some-secret-id >/dev/null 2>"$WORK/err"
expect_exit "sm-cache: a secret whose value is literally \"None\" still caches" 0 "$?"
CACHED=$(cache_file_for "$SESSION")
if [ -n "$CACHED" ] && [ "$(cat "$CACHED")" = "None" ]; then
  ok "sm-cache: the literal \"None\" value is cached verbatim"
else
  bad "sm-cache: the literal \"None\" value is cached verbatim" "cache held: ${CACHED:+$(cat "$CACHED")}"
fi
rm -rf "/tmp/sm-cache-$SESSION"

run op-cache.sh op empty --mask "op://V/I/f"
if [ -s "$WORK/err" ]; then ok "op-cache: the empty case names itself on stderr"; else bad "op-cache: the empty case names itself on stderr" "no diagnostic emitted"; fi

# An exported SHELLOPTS=noclobber refused the overwrite, so --refresh failed on every cached value; env, as SHELLOPTS is readonly here.
for spec in op-cache.sh:op:op://V/I/f sm-cache.sh:aws:some-secret-id; do
  IFS=: read -r script upstream ref <<<"$spec"
  SESSION="cachetest-noclobber-$$-$RANDOM"
  stub "$upstream" good
  PATH="$WORK/bin:$PATH" CLAUDE_CODE_SESSION_ID="$SESSION" bash "$ROOT/scripts/$script" --mask "$ref" >/dev/null 2>"$WORK/err"
  PATH="$WORK/bin:$PATH" CLAUDE_CODE_SESSION_ID="$SESSION" env SHELLOPTS=noclobber bash "$ROOT/scripts/$script" --refresh --mask "$ref" >/dev/null 2>"$WORK/err"
  expect_exit "${script%.sh}: --refresh overwrites the cached value under noclobber" 0 "$?"
  rm -rf "/tmp/op-cache-$SESSION" "/tmp/sm-cache-$SESSION"
done

# Keychain persistence: a file-backed `security` stub (value in kc/<service>, -j write time in kc/<service>.icmt) and an `op` that counts its calls, so a hit is proven by op NOT running.
mkdir -p "$WORK/kc"
cat > "$WORK/bin/security" <<EOF
#!/usr/bin/env bash
printf '%s\\n' "\$*" >> "$WORK/security-calls"
case "\$1" in
  find-generic-password)
    shift; w=""; while [ \$# -gt 0 ]; do case "\$1" in -s) s=\$2; shift ;; -w) w=1 ;; esac; shift; done
    [ -e "$WORK/kc/\$s" ] || exit 44
    if [ -n "\$w" ]; then cat "$WORK/kc/\$s"; else printf '    "icmt"<blob>="%s"\n' "\$(cat "$WORK/kc/\$s.icmt" 2>/dev/null)"; fi ;;
  -i)
    read -r line
    if [ "\${#line}" -gt 4096 ]; then exit 1; fi
    s=\$(printf '%s' "\$line" | sed -E 's/.* -s "([^"]*)".*/\1/'); w=\$(printf '%s' "\$line" | sed -E 's/.* -w "([^"]*)".*/\1/'); j=\$(printf '%s' "\$line" | sed -nE 's/.* -j "([^"]*)".*/\1/p')
    printf '%s' "\$w" > "$WORK/kc/\$s"; printf '%s' "\$j" > "$WORK/kc/\$s.icmt" ;;
  delete-generic-password) shift; while [ \$# -gt 0 ]; do [ "\$1" = -s ] && s=\$2; shift; done; rm -f "$WORK/kc/\$s" "$WORK/kc/\$s.icmt" ;;
  dump-keychain)
    for f in "$WORK"/kc/*; do case "\$f" in *.icmt) continue ;; esac; [ -e "\$f" ] || continue
      printf 'keychain: "x"\n    "icmt"<blob>="%s"\n    "svce"<blob>="%s"\n' "\$(cat "\$f.icmt" 2>/dev/null)" "\${f##*/}"; done
    printf 'keychain: "x"\n    "svce"<blob>="someone-else"\n' ;;
esac
EOF
chmod +x "$WORK/bin/security"
printf '#!/usr/bin/env bash\necho x >> "%s/op-calls"\necho "%s"\n' "$WORK" "$FIXTURE" > "$WORK/bin/op"
chmod +x "$WORK/bin/op"
printf 'op://V/Persist/f\n' > "$WORK/persist.allow"

persist_run() {  # persist_run <uri> [extra args...]; one fresh session per call, prints the cached value
  local s="cachetest-kc-$$-$RANDOM" uri="$1"; shift
  PATH="$WORK/bin:$PATH" CLAUDE_CODE_SESSION_ID="$s" XDG_CACHE_HOME="$WORK/cache" SECRET_GUARD_OP_PERSIST_FILE="$WORK/persist.allow" \
    bash "$ROOT/scripts/op-cache.sh" "$@" --mask "$uri" >/dev/null 2>"$WORK/err" || return $?
  cat "/tmp/op-cache-$s/"* 2>/dev/null
  rm -rf "/tmp/op-cache-$s"
}
op_calls() { wc -l < "$WORK/op-calls" 2>/dev/null | tr -d ' ' || echo 0; }
entries() { find "$WORK/kc" -type f ! -name '*.icmt' | wc -l | tr -d ' '; }
check() {  # check <label> <condition-exit-status> <detail>
  if [ "$2" -eq 0 ]; then ok "$1"; else bad "$1" "$3"; fi
}
# shellcheck source-path=SCRIPTDIR/..
source "$ROOT/scripts/op-persist.sh"
SVC=$(op_persist_service "" op://V/Persist/f)
HEX=$(printf '%s' "$FIXTURE" | xxd -p | tr -d '\n')
NOW=$(date +%s)

: > "$WORK/op-calls"
v1=$(persist_run op://V/Persist/f); v2=$(persist_run op://V/Persist/f)
[ "$(op_calls)" = 1 ] && [ "$v1" = "$FIXTURE" ] && [ "$v2" = "$FIXTURE" ]
check "op-cache: an allowlisted URI is served from the Keychain in a second session" $? "op calls=$(op_calls) v1=$v1 v2=$v2"
[ "$(cat "$WORK/kc/$SVC")" = "$HEX" ] && [[ "$(cat "$WORK/kc/$SVC.icmt")" =~ ^[0-9]+$ ]]
check "op-cache: the value is stored as hex and the write time as the comment attribute" $? "value=$(cat "$WORK/kc/$SVC") icmt=$(cat "$WORK/kc/$SVC.icmt")"
[ -f "$WORK/cache/secret-guard/keychain-used" ] \
  && [ "$(stat -c '%a' "$WORK/cache/secret-guard/keychain-used" 2>/dev/null || stat -f '%Lp' "$WORK/cache/secret-guard/keychain-used")" = 600 ] \
  && [ "$(stat -c '%a' "$WORK/cache/secret-guard" 2>/dev/null || stat -f '%Lp' "$WORK/cache/secret-guard")" = 700 ]
check "op-cache: persistence creates a mode-600 marker in a mode-700 directory" $? "marker=$(ls -ld "$WORK/cache/secret-guard" "$WORK/cache/secret-guard/keychain-used" 2>/dev/null)"

READONLY_CACHE="$WORK/readonly-cache"
mkdir "$READONLY_CACHE"; chmod 500 "$READONLY_CACHE"
MARKER_URI=op://V/Marker/f
MARKER_SVC=$(op_persist_service "" "$MARKER_URI")
printf '%s\n' "$MARKER_URI" > "$WORK/marker.allow"
mkdir "$WORK/fail-bin"
cat > "$WORK/fail-bin/chmod" <<EOF
#!/usr/bin/env bash
for path; do :; done
case "\$path" in "$READONLY_CACHE"/*) exit 1 ;; esac
exec /bin/chmod "\$@"
EOF
chmod +x "$WORK/fail-bin/chmod"
SESSION="cachetest-marker-failure-$$-$RANDOM"
masked=$(PATH="$WORK/fail-bin:$WORK/bin:$PATH" CLAUDE_CODE_SESSION_ID="$SESSION" XDG_CACHE_HOME="$READONLY_CACHE" \
  SECRET_GUARD_OP_PERSIST_FILE="$WORK/marker.allow" bash "$ROOT/scripts/op-cache.sh" --mask "$MARKER_URI" 2>"$WORK/err")
marker_status=$?
expect_exit "op-cache: marker failure after a Keychain write still succeeds" 0 "$marker_status"
if [[ "$masked" == *"[MASKED]"* ]] && [[ "$masked" != *"$FIXTURE"* ]]; then
  ok "op-cache: marker failure still prints masked output"
else
  bad "op-cache: marker failure still prints masked output" "stdout was: $masked"
fi
if grep -Fq "$READONLY_CACHE/secret-guard/keychain-used" "$WORK/err"; then
  ok "op-cache: marker failure warning names the marker path"
else
  bad "op-cache: marker failure warning names the marker path" "stderr was: $(cat "$WORK/err")"
fi
PATH="$WORK/bin:$PATH" op_persist_delete "$MARKER_SVC"
chmod 700 "$READONLY_CACHE"

: > "$WORK/op-calls"
persist_run op://V/Other/f >/dev/null; persist_run op://V/Other/f >/dev/null
[ "$(op_calls)" = 2 ] && [ "$(entries)" = 1 ]
check "op-cache: a URI not on the allowlist is never written to or read from the Keychain" $? "op calls=$(op_calls) entries=$(entries)"

: > "$WORK/op-calls"
persist_run op://V/Persist/f --refresh >/dev/null
[ "$(op_calls)" = 1 ]
check "op-cache: --refresh bypasses the Keychain" $? "op calls=$(op_calls)"

: > "$WORK/op-calls"
printf '%s' "$((NOW - 14400 - 5))" > "$WORK/kc/$SVC.icmt"
persist_run op://V/Persist/f >/dev/null
[ "$(op_calls)" = 1 ]
check "op-cache: the default TTL is 4 hours" $? "op calls=$(op_calls)"

: > "$WORK/op-calls"
printf '%s' "$((NOW - 14400 - 5))" > "$WORK/kc/$SVC.icmt"
SECRET_GUARD_OP_PERSIST_TTL=43200 persist_run op://V/Persist/f >/dev/null
[ "$(op_calls)" = 0 ]
check "op-cache: a launch-time TTL of 12 hours extends it" $? "op calls=$(op_calls)"

[ "$(SECRET_GUARD_OP_PERSIST_TTL=999999 op_persist_ttl)" = 43200 ]
check "op-persist: a TTL above 12 hours is capped at 12 hours" $? "got $(SECRET_GUARD_OP_PERSIST_TTL=999999 op_persist_ttl)"

: > "$WORK/op-calls"
printf '%s' "$((NOW + 315360000))" > "$WORK/kc/$SVC.icmt"
persist_run op://V/Persist/f >/dev/null
[ "$(op_calls)" = 1 ]
check "op-cache: an entry stamped in the future is treated as expired" $? "op calls=$(op_calls)"

: > "$WORK/op-calls"
printf 'not-hex' > "$WORK/kc/$SVC"
v=$(persist_run op://V/Persist/f)
[ "$(op_calls)" = 1 ] && [ "$v" = "$FIXTURE" ]
check "op-cache: a malformed Keychain entry falls back to 1Password" $? "op calls=$(op_calls) v=$v"

: > "$WORK/op-calls"
SECRET_GUARD_OP_PERSIST_TTL=0 persist_run op://V/Persist/f >/dev/null
[ "$(op_calls)" = 1 ]
check "op-cache: TTL 0 disables persistence" $? "op calls=$(op_calls)"

# An expired entry is deleted even when the 1Password read that follows fails, so it never outlives its TTL.
printf '%s' "1000" > "$WORK/kc/$SVC.icmt"
printf '#!/usr/bin/env bash\necho "op locked" >&2; exit 6\n' > "$WORK/bin/op"; chmod +x "$WORK/bin/op"
persist_run op://V/Persist/f >/dev/null
[ "$(entries)" = 0 ]
check "op-cache: an expired entry is deleted even when 1Password then fails" $? "entries=$(entries)"

# A value too large for one `security -i` line is refused with a message instead of failing silently.
printf '#!/usr/bin/env bash\nhead -c 3000 /dev/zero | tr "\\\\0" a\n' > "$WORK/bin/op"; chmod +x "$WORK/bin/op"
persist_run op://V/Persist/f >/dev/null
[ "$(entries)" = 0 ] && grep -q "too large to persist" "$WORK/err"
check "op-cache: a value too large for the Keychain is refused with a message" $? "entries=$(entries) err=$(cat "$WORK/err")"

# The sweep keeps fresh allowlisted entries and deletes expired, future-stamped and de-listed ones; it is throttled.
SVC_FRESH=$(op_persist_service "" op://V/Persist/f)
SVC_OLD=$(op_persist_service acct op://V/Old/f)
SVC_SPACE=$(op_persist_service "" "op://V/My Item/f")
SVC_FUTURE=$(op_persist_service "" op://V/Future/f)
SVC_GONE=$(op_persist_service "" op://V/Removed/f)
printf 'op://V/Persist/f\nacct op://V/Old/f\nop://V/My Item/f\nop://V/Future/f\n' > "$WORK/persist.allow"
sweep() {  # sweep <every-min>
  printf '{"session_id":"cachetest-sweep-%s"}' "$$" | PATH="$WORK/bin:$PATH" XDG_CACHE_HOME="$WORK/cache" \
    SECRET_GUARD_OP_PERSIST_FILE="$WORK/persist.allow" SECRET_GUARD_OP_SWEEP_EVERY_MIN="$1" bash "$ROOT/scripts/op-cache-cleanup.sh" 2>"$WORK/err"
}
# The Keychain is untouched until persistence has actually been used.
rm -f "$WORK/cache/secret-guard/keychain-used"; mv "$WORK/persist.allow" "$WORK/persist.allow.hold"
: > "$WORK/security-calls"; sweep 0
[ ! -s "$WORK/security-calls" ]
check "cleanup: no marker and no allowlist skips every security command" $? "calls=$(cat "$WORK/security-calls")"
mv "$WORK/persist.allow.hold" "$WORK/persist.allow"; : > "$WORK/security-calls"; sweep 0
grep -qx 'dump-keychain' "$WORK/security-calls"
check "cleanup: an allowlist without a marker still sweeps entries an earlier release wrote" $? "calls=$(cat "$WORK/security-calls")"
rm -f "$WORK/cache/secret-guard/keychain-sweep.stamp"
mkdir -p "$WORK/cache/secret-guard"; chmod 700 "$WORK/cache/secret-guard"; (umask 077; : > "$WORK/cache/secret-guard/keychain-used")
: > "$WORK/security-calls"; sweep 0
grep -qx 'dump-keychain' "$WORK/security-calls"
check "cleanup: marker allows a Keychain dump" $? "calls=$(cat "$WORK/security-calls")"
rm -f "$WORK/cache/secret-guard/keychain-sweep.stamp"

put() { printf '%s' "$HEX" > "$WORK/kc/$1"; printf '%s' "$2" > "$WORK/kc/$1.icmt"; }  # put <service> <stamp>
seed() { put "$SVC_FRESH" "$NOW"; put "$SVC_OLD" 1000; put "$SVC_SPACE" "$NOW"; put "$SVC_FUTURE" "$((NOW + 315360000))"; put "$SVC_GONE" "$NOW"; }
rm -f "$WORK/cache/secret-guard/keychain-sweep.stamp"; seed; sweep 15
[ -f "$WORK/kc/$SVC_FRESH" ] && [ -f "$WORK/kc/$SVC_SPACE" ] && [ ! -e "$WORK/kc/$SVC_OLD" ] && [ ! -e "$WORK/kc/$SVC_FUTURE" ] && [ ! -e "$WORK/kc/$SVC_GONE" ]
check "cleanup: the sweep keeps fresh allowlisted entries (a URI with a space included) and deletes expired, future-stamped and de-listed ones" $? "left: $(ls "$WORK/kc")"
seed; sweep 15
[ -e "$WORK/kc/$SVC_OLD" ]
check "cleanup: a second sweep inside the window is skipped" $? "it ran again"
# A leading-zero stamp is read in base 10: as octal it aborted the sweep loop, leaving every later entry in place.
rm -rf "$WORK"/kc/*
cp "$WORK/persist.allow" "$WORK/persist.allow.keep"; for n in 1 2 3 4 5 6 7 8; do printf 'op://V/Zero%s/f\n' "$n"; done > "$WORK/persist.allow"
for n in 1 2 3 4 5 6 7 8; do put "$(op_persist_service "" "op://V/Zero$n/f")" 1000; done
put "$(op_persist_service "" op://V/Zero5/f)" 0000000009
sweep 0
[ "$(entries)" = 0 ]
check "cleanup: a leading-zero stamp does not stop the sweep" $? "left: $(entries) entries; err=$(cat "$WORK/err")"
mv "$WORK/persist.allow.keep" "$WORK/persist.allow"
SECRET_GUARD_OP_PERSIST_TTL=0 sweep 0
[ "$(entries)" = 0 ]
check "cleanup: TTL 0 sweeps every entry away" $? "left: $(ls "$WORK/kc")"
mv "$WORK/persist.allow" "$WORK/persist.allow.off"; seed; sweep 0
[ "$(entries)" = 0 ]
check "cleanup: a removed allowlist file sweeps every entry away" $? "left: $(ls "$WORK/kc")"
# A listing that fails leaves no stamp, so the next Stop retries instead of waiting out the window.
rm -f "$WORK/cache/secret-guard/keychain-sweep.stamp"; printf '#!/usr/bin/env bash\nexit 1\n' > "$WORK/bin/security"; sweep 15
[ ! -e "$WORK/cache/secret-guard/keychain-sweep.stamp" ]
check "cleanup: a failed Keychain listing does not stamp the sweep" $? "stamp written"

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
