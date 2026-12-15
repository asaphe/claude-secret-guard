# claude-secret-guard

A Claude Code plugin that prevents secrets from landing in Claude's
context, prompt history, or the files it writes — narrow, near-zero-false-positive
pattern blocks, not a comprehensive scanner.

## Why this exists

Claude Code sessions routinely touch real secrets — fetching them from a
secret manager, reading a `.env` file, pasting a token into a prompt to
debug something. Every one of those is a path a secret can take into a
transcript, a prompt-history file, or a file Claude writes. This plugin
closes the highest-value slice of that surface:

1. **Prompt paste** (`UserPromptSubmit`) — blocks a prompt before it's ever
   written to history if it contains an obvious raw secret shape.
2. **Writing a secret into a file** (`PreToolUse` on `Write`/`Edit`/`MultiEdit`,
   plus the Bash equivalent for heredoc/redirect/`tee`) — the same shape
   check, applied to content Claude is about to persist to disk. This is
   the highest-value guard here: a secret hardcoded into a script is worse
   than one that only ever touched a local log, since the script can get
   committed and shared.
3. **Reading an existing secret file** (`PreToolUse` on `Read`, plus the
   Bash equivalent for `cat`/`head`/`tail`/`less`/`more`/`grep`) — an "ask"
   gate (not a hard block) on filenames that look like live secrets: `.env`,
   private keys, kubeconfigs.
4. **Fetching a secret from a manager and printing it raw** (`PreToolUse`
   on `Bash`) — blocks `op read`, `op item get --reveal`/`--otp`,
   `op document get` and `op inject` with nowhere but stdout to send the
   value, `op run --no-masking`, and `aws secretsmanager get-secret-value`/
   `batch-get-secret-value` when called directly, and points at the masked
   wrapper scripts instead (see below).

**This is deliberately not comprehensive.** The pattern set (PEM and PuTTY
private-key headers, AWS access keys, Slack bot/user/app tokens, the GitLab
token families) is the same narrow,
near-zero-false-positive list everywhere in this plugin, on purpose — a
false positive on `Write`/`Edit` breaks the task outright, unlike a
post-hoc log scanner where a false positive is free. If you want broad,
after-the-fact detection across your logs (JWTs, more token shapes,
structural PEM handling, validity-gated rewrites), pair this with
[redacto](https://github.com/asaphe/redacto) — a different tool for a
different risk tolerance: this plugin trades recall for safety on a live,
blocking path; redacto trades the other way on an already-ended transcript.

## Install

```sh
claude plugin marketplace add asaphe/claude-secret-guard
claude plugin install secret-guard@claude-secret-guard
```

No external dependencies beyond what you're already using: `jq` (hook
JSON parsing), `perl` (the reader gate's word splitting, ships with macOS
and most Linux distributions), and `op`/`aws` CLI only if you use the
masked-cache wrappers.

## Failing closed

`secret-mask-guard.sh` is the one stage here that exists to stop a
plaintext secret reaching the transcript, so it refuses anything it
cannot actually inspect: an empty or non-JSON hook payload, or command
text it cannot read because `jq` is unavailable. It blocks with a message
naming the missing tool, rather than letting the command run unchecked.

**Every stage does the same for `jq` specifically.** An unreadable hook
payload blocks the call rather than being read as "nothing to inspect" —
`jq -r '… // empty'` returns an empty string when `jq` is missing or the
JSON does not parse, and every check downstream treats empty as "nothing
here", which silently disarms the guard. That is deliberate and it is not
free: with `jq` absent, every guarded call is refused. **The same holds for
`grep`**, which makes every verdict: a `grep` that cannot run matches
nothing, so the Bash, Read, Write and prompt hooks refuse the call when it is
not on PATH. Every other tool the hooks run either fails toward asking when
missing or has a builtin stand-in: the Read hook takes the file name by
expansion rather than `basename`, and the reader drops an over-budget brace
word's braces by pattern when `tr` cannot run.

`perl` is the exception, on purpose. The reader gate splits a command into
words with it, and falls back to a bare split when `perl` cannot run, so the
gate still asks rather than going silent. Blocking every call instead would
make an absent interpreter a hard outage.

**A stage that bash aborts partway refuses.** An expansion error, or a
function call past an inherited `FUNCNEST`, ends the command bash is running.
A stage runs as one function, so that command is the whole stage, which then
exits 1, and Claude Code runs a command whose hook exits 1. No stage exits 1
on purpose, so when a stage the authority ran as a function ends with 1, the
authority blocks, or asks for the reader. A stage file run as its own `bash`
ends with a line that only an aborted stage reaches, and that line blocks or
asks the same way.

**Nothing in a command is masked as data.** A heredoc body, a commit message
or a PR body that names a guarded command is held to that command's rule,
because whether the shell runs the text is not decided by where it sits. A
later command can run a body from a variable (`read` then `eval`), a file
(`> f` then `bash f`, `./f` or `source f`), a descriptor (`exec 3<<`) or a
group whose output reaches a shell. A flag value can be the operand a shell
runs (`bash -c -m "…"`) or the command word itself (`x=-m "cmd" args`). Which
quote ends where depends on the comments, escapes and heredocs before it.
Telling those apart takes a shell parser. The cost is a block or a prompt on
text that only *describes* a guarded command: write that text with the Write
tool and pass it by file (`git commit -F <file>`,
`gh pr create --body-file <file>`). The reader gate has one narrow
exception, for a command that is nothing but heredocs written to data
sinks — see [Heredoc bodies written as data](#heredoc-bodies-written-as-data).

### Respellings the predicates normalize

A predicate matches the verb as written, one line at a time, so a rewrite that
changes the bytes without changing what the shell runs used to walk straight
past it. All of these were ordinary fetches that reached the transcript
unblocked: a backslash-newline continuation inside the matched phrase (`op \`
then `read op://…`), a quoted subcommand (`op "read" op://…`), a binary name
split across a quote (`o"p" read op://…`), a backslash inside either word
(`o\p read`, `op re\ad`), the `$'…'` and `$"…"` quoting forms, and a tab where
the two-word verbs spelled their separator as a literal space.

`normalize_cmd()` in `scripts/strip-cmd.sh` undoes exactly that — it joins
continuations, deletes backslashes, and unwraps a quote pair — and the guards
match on its output. **A quote pair holding whitespace is deliberately left
alone**, because that is the only thing separating a command that *performs*
the fetch from one that *searches for the phrase*: without the exception,
`grep -rn "op read" .` becomes a hard block with no approval path.

Normalization is not the universal widening it looks like: it widens a
predicate that matches on words, but *narrows* one that matches on a quote
character. `write-secret-guard-bash.sh` therefore scans the raw and the
normalized spelling as two lines and takes either.

There is no longer a wrapper-path exemption. A legitimate `op-cache.sh` call
does not match the fetch predicates anyway, so all the exemption could ever
clear was text that merely *named* the path — a trailing
`# see scripts/op-cache.sh` used to turn a real fetch into a pass. For the same
reason `op read` is no longer conditioned on the absence of `op item get`: one
command can carry both, and the raw read still needs blocking.

### Inherited options and locales

A hook runs with the environment Claude Code was started with, and some of
that environment changes how bash runs every line of a script. Each hook and
each Bash stage therefore opens with the same preamble, in ASCII, before any
line that depends on it:

- **Options from `SHELLOPTS`.** An exported `SHELLOPTS` turns its options on
  in every bash that starts. Two of them disarmed the guards: `keyword`
  moves each `local x=…` into the environment of `local`, so a gate built
  from an empty variable matches nothing, and `noclobber` stops the reader
  writing into the temporary file it just created, so it inspects no words.
  The preamble turns both off. No other option changes a verdict, except two
  that are out of reach: under `noexec` bash runs no line at all, and under
  `onecmd` it counts the `#!` line as its one command, so neither runs the
  preamble. Every other bash script on the machine stops working the same
  way under either.
- **Legacy multibyte locales.** Claude Code hands the hooks UTF-8. Under
  Shift-JIS, GBK, Big5, GB18030 or EUC, `grep` matches nothing on a line that
  holds a byte the locale cannot decode, so any non-ASCII character in a
  command, a file path or a prompt let it through every guard. Bash also
  parses its own script in that locale. The preamble recognizes these locales
  the way the one-`jq` parse does (`—` is neither one character nor three
  one-byte characters) and switches the hook to the C locale for everything
  after it, the same locale a hook runs in when none is set. In C each byte
  is a character, so every ASCII pattern matches the bytes it matches in
  UTF-8.
- **What C cannot see.** Under Shift-JIS, GBK, Big5 and GB18030, and under
  macOS's EUC decoders, the shell that runs the command can take an ASCII
  byte after a non-ASCII one as part of that character: `cat —\ .env` reads
  `.env` under Shift-JIS and `cat 日\ .env` does under macOS eucJP, while in
  UTF-8 and C the backslash escapes the space and the word is `— .env`. The
  joined byte can be a quote, a `;`, a brace or a space too: under macOS
  eucJP, `echo 日'; cat .env; #'` runs `cat .env`, because the quote that
  would make the rest text belongs to the character. So where the locale's
  decoder joins an ASCII byte to a character (the preamble tests the locale
  itself, not its name), any Bash command holding a non-ASCII byte asks,
  since no check here can tell how the shell will parse it. glibc's EUC
  decoders join none, so this does not fire there.

## Fetches inside an invoked script

Every predicate above reads the command line. A command that runs a script —
`bash deploy.sh`, `source env.sh`, `./provision.sh` — puts the fetch one file
away, where none of them can see it, and the value still reaches the transcript
the moment the script runs.

So a command in that shape is followed into the file, and the guard re-enters
itself on the contents. Re-entering rather than re-implementing is the point:
the file is held to exactly the predicates above, not to a second copy of them
that a later widening would reach only one of.

What counts as an invoked script:

- The operand of `sh`/`bash`/`zsh`/`ksh`/`dash`, `source` or `.`, and a path
  executed directly (`./x.sh`, `/opt/x.sh`, `~/x.sh`).
- **Command position only.** A path that is merely an argument — `cat x.sh`,
  `grep -n foo x.sh` — is data, and scanning arguments is the false-positive
  class these predicates already refuse. A leading assignment, `sudo`, `env`,
  `exec`, `time` or `nohup` does not change which word is the command, and
  neither does a flag on one — but a flag that takes an operand (`sudo -u
  root`, `env -u FOO`, `exec -a name`) has to carry the operand with it, or
  the operand itself reads as the command. An operand attached to its flag
  (`sudo -uroot`) carries its own, so the next word is still the command.
- Not under `-n`, which parses the file without running any of it.
- Two levels: the invoked script, and what that script sources.

Reading the file drops full-line comments — prose about a command is not a
command, the same distinction drawn for a command that only *describes* a
guarded fetch — and then keeps the lines that name `op` or `secretsmanager` at
all, plus the lines that invoke a further script, over one normalization of the
whole file. Without that narrowing, re-entry costs a subprocess per line of the
script. A command that starts no script at all is cleared in the shell, with no
subprocess spawned, because this runs on every Bash call.

A path the guard cannot resolve without running something is skipped rather
than guessed at. `~`, `$HOME`, and a path built from the script's own directory
(`$(dirname "$0")`, `${BASH_SOURCE[0]%/*}`) resolve; anything assembled from
another expansion does not. A relative path resolves against the payload's
`cwd`.

### Why this plugin's own tree is exempt

A candidate resolving inside this plugin's own directory is skipped. The masked
wrappers perform the fetch on purpose and mask what they print, so scanning
them would block the exact call the guard's own message tells you to make; the
tests carry guarded command text as data for the same reason the fixtures do.

The exemption is a comparison of resolved paths, never a match on the text, so
it cannot be claimed by naming one of these files — the wrapper-path exemption
that was removed from the command predicates was removed precisely because a
trailing `# see scripts/op-cache.sh` could claim it. Copy a wrapper out of the
tree and it blocks, which is what keeps this an exemption for these files
rather than for their contents.

## Reader-gate words and filenames

The reader gate sees the command as written, flag values included, so a
key file named as a word of its own asks wherever it sits once the
command names a reader: `cat README.md && gh pr create --body ".env"`
prompts. That costs a confirmation, never a missed read. A key inside a
longer quoted string, such as `--body "cat .env notes"`, is part of one
word and does not ask, as below.

That gate also tokenizes with shell quoting rules rather than bare word
splitting. Splitting on whitespace left quote characters attached, so
`cat "secrets.pem"` never matched the basename patterns that
`cat secrets.pem` did. A `#` comment and each heredoc body are cut out
first and tokenized as pieces of their own, never dropped: a quote inside
one would otherwise pair with a quote in the code around it, and every
command between the two would read as one quoted word. A piece it cannot
parse — an unbalanced quote — falls back to a bare split of that piece
with quotes removed, before redirects are split off, so the gate still
asks rather than going silent and `cat<.env` still names `.env`. When
the command as a whole, or any piece of it, will not parse, the bare
split of the whole command is read first as well, as it was before
pieces were cut out, so the cut never makes the gate ask less often
than it did. A body is read at the depth of the command around it, and a
`find` inside a body does not carry its exemption past the body's end. A
body line that only begins with the delimiter (`EOF.env` under `<<EOF`)
does not end the body, and what follows the delimiter on that line is
read as a word as well.

Text the shell runs as a command line is split the way the shell splits
it. An unquoted `|`, `;` or `&` ends a word, so `cat secrets.pem|head`
names `secrets.pem`. The operand of a shell's `-c`
(`bash -c "cat secrets.pem | head -1"`, `bash -o pipefail -c …`), the
operand of `eval`, and the body of a `$(…)` substitution — including one
inside double quotes, such as `eval "$(cat <<'EOF' … EOF)"` — are split
into their own words, at any depth. Every other quoted word stays whole:
a `grep -E` alternation, a `jq -c` filter, a commit message, a string in a
`python3 -` heredoc. Splitting every quoted word that held `|`, `;` or `&`
was tried first and prompted on ordinary commands: `jq` filters with a
`.key` segment, `grep` alternations of path globs, Markdown code spans in
a heredoc. The `-c` counts only when a shell owns it, since `jq -c` is the
far more common spelling.

Globs are not expanded for the *verdict*, since the hook's working
directory is not necessarily the one the command will run in, and a
verdict that depends on it is not reproducible. An unresolved pattern is
judged by its secret-like stem instead: `cat .env*`, `cat .ssh/*`,
`cat *.pem`, `cat id_*` and `cat *kubeconfig*` ask. Bare `*`/`?`,
ordinary globs such as `*.log`, and git pathspecs such as
`:!**/tests/**` do not. These stems come from the literal filename
patterns above; a broad glob can still include a secret file, so this
gate does not promise to catch every read through one.

### Which wildcards are asked about

A stem counts only as a whole name segment of the last path component,
because a substring match asked on words that are not paths at all: a
kubectl or jq expression (`env[*]`), a grep regex (`env\.ENVIRONMENT`,
`oidc_id_token|id_token.*refresh`), Python text (`{**os.environ}`). The
segment rules:

- `.env` and the key extensions (`.pem`, `.key`, `.p12`, `.pfx`) are
  followed by the end of the name, a wildcard, `.`, `-`, `_`, `~` or a
  bracket class: `*.env`, `.env*`, `app.env.*`, `*.key.bak`, `*.key~`,
  `.env[.]*` ask; `*.environment`, `*.keys` and a jsonpath index such as
  `env[*]` do not.
- A `{a,b}` list or a `{x..y}` letter or number range is expanded as the
  shell would, in any word, and each alternative is judged on its own:
  `cat {*.pem,*.key}`, `cat *.pem{,.bak}`, `cat .env{,.local}`,
  `cat id_{rsa,ed25519}` and `cat *.pe{l..n}` ask. A number range is walked
  in base 10 without zero padding (`{08..12}` gives `8` to `12`), and only
  when both ends have at most six digits.
- A word the gate does not expand (over 4 KB, more than 64 alternatives,
  more than 512 across the command, or a range it cannot walk) asks when,
  with its braces and commas removed, it still holds a secret name anywhere
  in it, not only as a whole name segment, or a secret name's letters in
  order with only punctuation or spaces between them. So
  `cat .{e,a1..a70}nv`, `cat .{e,:}nv{…65 more}` and also
  `cat {1..70}.environment.yaml` ask, while `cat part{1..100}.log` and
  `printf 'x%.0s' {1..300}` stay silent. A name
  split by letters past that budget (`.{e,abc}nv` after 512 alternatives
  elsewhere in the command) is not caught; 0.6.14 caught no split name.
- A word longer than 4 KB, glob or not, is judged by a single match for a
  secret name anywhere in it, since trimming it to its last path component
  is too slow on bash 3.2 to finish within the hook's timeout. So a 6 KB
  commit message that mentions `.environment` asks when the command also
  runs a reader.
- An absolute glob with more than two wildcard path components is not
  listed in the prompt, since walking the filesystem for it has no time
  bound.
- A command too long to scan within 20 seconds asks, since a hook killed at
  its timeout lets the command run unchecked.
- `id_` starts the name or follows a wildcard: `id_*`, `*id_rsa*` ask;
  `DEPLOYMENT_ID_*` does not. After `.`, `-` or `_` it counts only when a
  key type follows: `backup-id_rsa*` asks, `okta_id_token*` does not.
- `kubeconfig` starts the name or follows a wildcard, `.`, `-` or `_`.
- Only the text after the last `=` is judged, since that is what an
  assignment, a flag value or a URL query names: `F=~/.ssh/id_*` asks,
  `contents/x.env?ref=<sha>` does not.
- A last path component holding a regex alternation or escape (`|`, `\`),
  or a JMESPath or jq shape (`[]`, `[?`, a `]` with no `[` before it), is a
  pattern for a matcher, not a path the shell expands. A `|` or `\` in a
  directory before it does not count: `cat "a|b"/*.pem` asks.
- A `.ssh` or `.kube/config` component anywhere in the word still asks,
  whatever the last component is.
- A directory component beginning with `.` that contains a wildcard and
  can match `.ssh` asks (for example, `~/.s?h/*` or `~/.[s]sh/*`); a
  `[..]` class counts as a wildcard here. A literal or wildcarded
  `.kube` component asks when the next and last component can match
  `config` (for example, `~/.kub?/conf*` or `.kube/*`).
- A word with only a bracket class and no `*` or `?` (for example,
  `cat .[e]nv`) is not judged as a glob.

A quoted path with spaces is still a path: `cat "/My Drive/keys/*.pem"`
asks.

### Which literal names are asked about

The literal checks (live env file, private key, kubeconfig) skip a last
component shaped like a JMESPath or jq expression, the same `[]`, `[?`,
`|` and unopened-`]` shapes as above: `Contents[].Key` and
`to_entries[]|select(.key)` name fields, not files. A dotted name ending in
a key extension (`s.key`, `self.key`) still asks: nothing in its shape
separates an object field from a key file, and `server.key` is the common
case. A template name, `.env.<anything>.example|sample|template|dist` (such as
`.env.development.local.example`), is not a live env file, while
`.env.example.local` still asks. Terraform's `each.key` and `var.key`, bare or
inside `[...]`, are expressions rather than key files and do not ask; `local.key`,
`self.key` and `server.key` still do.

### Heredoc bodies written as data

`cat >> notes.md <<'EOF'` followed by prose that names `python/**` or
`.env` used to ask as if `cat` were reading those words, and the prompt
gave the approver no way to see that nothing reads them. The reader gate
now skips a heredoc body's words when, and only when, the **whole
command** has this shape:

- Every command in it is either a data sink fed by exactly one heredoc,
  or `mkdir`. The sinks are `cat` (bare, `/bin/cat` or `/usr/bin/cat`)
  with nothing but one `>` or `>>` redirect to a file; `tee` with only
  `-a` and file operands, optionally redirected to a file;
  `git [-C dir] commit` reading its message with `-F -`/`--file=-`; and
  `gh pr|issue create|comment|edit|review` reading `--body-file -`/`-F -`.
- Every heredoc delimiter is quoted (`<<'EOF'`, `<<"EOF"`), because an
  unquoted one expands the body and runs any `$(…)` in it before the sink
  sees the text.
- The command text outside the bodies holds no `|`, lone `&`, `(`, `)`,
  `{`, `}`, backtick or backslash, so nothing pipes a body onward,
  substitutes it, groups it with a later reader of its output, sends it to
  a descriptor or a process substitution, or continues a line.

Commands are separated only by line breaks, `;` and `&&`. Anything else —
a shell, `eval`, `source`/`.`, `./f`, an interpreter, an assignment
prefix, `exec 3<<`, `read … <<`, `git -c`, `gh api`, any unknown command —
keeps the whole command on the strict path, subject to the interpreter
rule below. That is what keeps each shell route in
[Failing closed](#failing-closed) shut: a body written to `f` and then run
by `bash f`, `. f` or `./f` in the same command, held in a variable for
`eval`, or put on a descriptor, all still ask. The comment, delimiter-line
and code words around a skipped body are still scanned.

What the exception cannot see is a run that happens *outside* the
command: a later Bash call that executes the file, a sink writing to a
file something else executes on its own (`~/.bashrc`, a git hook, a FIFO
a background shell reads). That is the same reach the Write tool already
has, and the recommended "write it to a file, pass it by file" workaround
has the same property.

A heredoc consumed by `python`/`python3` (including versioned Python),
`node`, `perl` or `ruby` is checked for literal secret names, with
wildcard tokens ignored. The same applies when `cat` or `tee` writes a
file and a later interpreter command names that destination or its
basename, including after a `cd`. A following shell, `source` or `eval`,
or a later command running the file by any path (such as `/tmp/x.sh` or
`x.sh`), keeps the file body on the strict path. An unquoted body containing a
shell substitution, an unterminated body, an unknown consumer or an
unrelated interpreter also stays strict. The surrounding shell command
retains its usual checks, and literal secret-name checks inside an
interpreter body remain active.

### What a reader-gate prompt says

Every prompt names the flagged word, where it sits — the command line, a
heredoc body and the command it is fed to, a shell `-c` operand, an
`eval` operand, a `$(…)` substitution, a comment, or the bare split of a
command that did not parse — and what approving lets happen: the command
runs as written, and if it does read that file, its contents enter the
context/transcript. The approver's question becomes "is this word a file
the command reads?", which they can answer from the command in front of
them.

### What an unresolved glob prompt says

Naming only the pattern asks the approver to judge whether it "could
match a secret", which the prompt gives them no way to answer — and a
gate whose only stable replies are always-yes and always-no is one whose
reader has stopped reading it.

So the prompt names the files where it honestly can. An **absolute**
pattern has no working-directory dependence, so it is expanded when the
prompt is written and up to six matching filenames go into the message:
`cat /etc/ssl/private/*.key` asks with *it matches 2 file(s): server.key
ca.key*. A **relative** one is still not expanded, and says
so rather than implying the guard knows more than it does.

Expansion happens only on the ask path, so an ordinary command pays
nothing for it, and it carries **filenames only** — putting contents in
the prompt would hand over exactly what the prompt exists to withhold.

Bash reader asks are not logged unless `HOOK_DIAG_ASK_LOG` is set to a
non-empty path. When enabled, each record has `ts`, `hook`, `session`,
`decision` and the complete command flattened to one line. Decision classes
are `ask:literal`, `ask:wildcard`, `ask:inspection`, `ask:persist-layer`,
`ask:deadline` and `ask:aborted`. Logging failure leaves the permission
decision intact. The log contains command text, so keep it private as you
would a transcript.

### Why a negated find predicate is exempt

`find . -name x.md -not -path '*/.git/*' | head -2` used to ask about
`*/.git/*`, whose basename is a bare wildcard. That token is an
*exclusion*: a negated predicate can only shrink the set of files the
command touches, so it is never something the command reads, and the
reader that armed the gate (`head`) is reading `find`'s stdout rather
than a path. Every `find … -not -path` pipeline containing a reader
prompted, which is most of them.

The exemption is the narrowest shape that covers it — `-not` or `!`,
then a `-path`/`-name`/`-wholename`/`-regex` predicate, then the token —
and it is live only inside a window where find's own grammar governs. A
`find` **token** arms that window and the next reader token closes it,
so `cat -not -path .env` asks, and so does
`find . -type d | head -2; cat -not -path .env`, where the `find`
belongs to a different command on the same line. Arming on a text match
over the whole command instead was tried first and was a fail-open in
both of those, and in `echo "use find for this"; cat -not -path .env`,
where the word never named a command at all. A reader *before* find does
not close the window, since `head -2 <(find . -not -path '*/.git/*')`
still has find governing its own arguments.

Only a `find` in command position arms it: the first word, a word after
`;`, `|`, `&` or a line break, the first word of an unquoted `$(…)`,
`<(…)` or backtick substitution or of a double-quoted one the gate
follows (a single-quoted `'$(find'` is text), or a word after `sudo`,
`env`, `exec`, `time`, `nohup`, `nice`, `command`, `xargs` or `doas`. A
`find` that is only a word of text, such as a flag value or a heredoc
line read as data, opens nothing, and the end of a comment, a body or a
substitution closes the window, so a `find` inside one never reaches the
words after it. The whole-command bare split, read when the command will
not parse or when `perl` is missing, is read with no exemption at all,
since it cannot tell a command from text.

Nothing positive is exempted, because a positive predicate can *widen*
what a later `-exec` reads: `find . -name '*.pem'` still asks, and so
does `grep --include='*.pem'`.

Two conditions past the shape itself close the ways the shape alone
lies. A **second negation** makes the predicate positive again, so it
selects the files it names rather than excluding them —
`find . ! ! -name '*.pem' -exec cat {} +` reads every key it matches,
and is not exempt; a third negation fails closed with the rest rather
than being counted. And the operand must carry a **wildcard**, because a
negated predicate naming a literal path is indistinguishable here from a
filename: that is what let a `find`-shaped *argument* to a reader —
`less bin/find -not -path .env` — lend find's grammar to a secret. The
exemption can therefore only ever skip a token containing `*` or `?`,
which is what the reported false positive always was.

### Why grep is gated unconditionally

`grep` is treated as a reader whether or not `-r` is present. The recursive
flag decides *how many* files are read, never whether the one named is a key:
`grep AKIA .env` reads `.env` exactly as `grep -r AKIA .` reaches it. Gating on
`-r` would have exempted the single-file spelling, which is the common one.

The same reasoning admits a reader named by path — `/bin/cat`, `./cat` — since
the basename is what decides, not how the binary was spelled.

### Why the pattern operand is scanned

`grep AKIA... secrets.pem` names two things: a pattern and a file. Only the
second is read, so an earlier version tried to model `grep`'s flag grammar
well enough to skip the pattern operand and judge the file alone.

That modelling is where the fail-opens were. `grep` takes its pattern from a
flag (`-e`, `-f`), from an `--include`/`--exclude` glob, or positionally, and
which one applies depends on flags that may be bundled (`-rne`), separated
from their value, or spelled long with `=`. Every simplification of that
grammar left a spelling where the *file* operand was classified as the pattern
and went unscanned.

So every token is scanned, the pattern operand included. The cost is a prompt
on `grep secrets.pem README.md`, where the key-shaped word is what is being
searched *for* rather than read — rare, and it fails safe. The alternative
failed the other way, silently, on four spellings.

### Why a kubectl output template is exempt

`kubectl get pods -o jsonpath='{.items[*].spec.containers[*].env[*].name}' |
grep RELAY` holds a wildcard and the text `.env`, so the wildcard check read
the template as a glob that could match a `.env` file and asked. kubectl
applies an inline template to API objects; it never opens it as a local file.
The ask therefore protected nothing, and an agent working in the background
waits on it until someone answers.

The exemption models only the one part of kubectl's grammar that matters. The
token must be the value of `-o`/`--output` (spelled `-o X`, `-oX`, `-o=X`,
`--output X` or `--output=X`), start with an inline format (`jsonpath=`,
`jsonpath-as-json=`, `custom-columns=`, `go-template=`, `template=`), and sit in
a command whose program is literally `kubectl`. Everything else keeps being
scanned:
- the `-file` formats and `--template`, which can name a path;
- `-f`, `--kubeconfig` and `kubectl cp` operands;
- words after a separator or a substitution;
- a program named by a variable;
- the no-perl bare split.

A spelling the rule does not recognise is scanned as before, so a miss asks
instead of failing open — the failure direction § Why the pattern operand is
scanned asks for.

The segment rule (§ Which wildcards are asked about) now clears the
`env[*]` shape on its own. The exemption still matters for a template whose
literal text holds a secret segment, such as `{.metadata.name}.env*`.

## Why one Bash authority script, not several parallel hooks

`hooks/hooks.json` registers a single script (`bash-secret-authority.sh`)
for the `Bash` matcher, which internally chains `secret-mask-guard.sh` →
`write-secret-guard-bash.sh` → `op-read-guard.sh` → `read-secret-guard-bash.sh`
in a fixed order and exits on the first block. This isn't just tidiness:
Claude Code runs multiple hooks registered on the same matcher without
documented ordering guarantees, and a hook that rewrites the command
(`updatedInput`) can silently override another hook's block for the same
call if they're registered as independent parallel hooks. Chaining
block-before-rewrite inside one script sidesteps that ambiguity entirely.
If you add your own Bash hook alongside this plugin, keep that in mind —
especially if yours rewrites `tool_input.command`.

### Process launches per call

The authority and `op-read-guard.sh` run on every Bash call, and every
process they launch is one more event for anything that audits process
launches, such as an endpoint security agent. So the hot path launches as few
processes as it can while producing exactly the output it would otherwise
produce. A command that names none of the guarded tools, readers or file
writes costs one `jq`, and a reader that names nothing secret-looking adds a
`mktemp` and an `rm`.

- **Exec form.** `hooks/hooks.json` sets `args`, so Claude Code spawns each
  script directly instead of through `sh -c`.
- **One parse.** `scripts/hook-payload.sh` reads the payload with the `read`
  builtin and extracts the command, event and session id with one `jq`. It
  does so only for a single JSON object whose fields are each a string or
  absent, which is the shape where every stage's own `jq -r '.x // empty'`
  returns the same text. A field holding `\u0000` is not that shape: bash
  drops the NUL from a stage's own `$(jq -r …)`, so `op rea\u0000d` reads as
  `op read`, while one `jq` would hand the stages the escape. Neither is a
  payload with no session id, from the payload or `CLAUDE_CODE_SESSION_ID`,
  because the duplicate-read tracker is then named after the parent process,
  which a sourced stage does not share. The parse hands jq's shell quoting to
  `eval`, so it runs only in UTF-8 or where each byte from 0x80 to 0xff is a
  character of its own: an EUC decoder can take a quote as a later byte of a
  character, and a value ending in such a character would end its quoting
  early. The authority's preamble has already switched such a locale to C
  (see [Inherited options and locales](#inherited-options-and-locales)), so
  this guards a `hook-payload.sh` sourced without it. Any other payload,
  including an empty or unparseable one, is piped to each stage as before,
  so each stage refuses or reads it with its own parse and its own message. NUL bytes on stdin are
  dropped, as `$(cat)` drops them.
- **Stages are loaded once and run in forks.** Each stage file holds its
  stage as a function. The authority sources the helpers and the four stage
  files in its own process, and each stage runs in the command substitution
  that captures its output, a fork rather than a new `bash`, keeping its own
  exit, traps and variables. No fork opens a script: on a macOS machine with
  an endpoint security agent, every process that a forked shell started after
  opening one of these scripts waited about 250 ms, at least once in each
  stage that ran a tool, so a call took 0.3 to 1.4 s. A helper the authority
  could not load is sourced by the stage itself, and a stage file that did not
  load as a function is sourced in the fork, so either fails exactly as it
  did. Run directly, or sourced by anything else, a stage file runs its
  function, and an inherited `FUNCNEST` is first raised by the one level that
  call adds, read as bash reads it: blanks and a `+` around the number are
  dropped, and `0` or `00` stays no limit. The mask guard is two functions, so a bash that cannot parse the
  second, as bash 3.2 in posix mode cannot parse `< <(…)`, still runs the op
  read check in the first. With `BASH_ENV` set, which every new `bash` reads,
  each stage still runs as its own `bash`, as does a stage file the authority
  cannot read, and so does every stage under an inherited `FUNCNEST`, since a
  stage run by the authority is a function call deeper. So does every stage
  when an option that acts on the
  lines that changed differs from a script's default, as `SHELLOPTS=errexit`,
  `POSIXLY_CORRECT` or `BASHOPTS=nocasematch` make it: only the defaults take
  the one-jq route.
- **One normalization.** `normalize_cmd` is a pure function, and every stage
  normalizes the same command. The authority computes it once, and a stage's
  call with that same text reuses the result byte for byte.
- **Gates that exec nothing.** Normalization only deletes characters
  (`\`, newline, `$`, `"` and `'`). So if the raw text cannot spell a word
  with only those characters between its letters, no normalized text can
  contain the word, and no predicate that needs it can match. `norm_may_hold`
  tests that with bash's own regex engine before the `grep` that needs the
  word. A false answer skips the `grep`, and a true one runs it unchanged. In a
  UTF-8 locale bash's `=~` fails on any invalid byte, which would read as
  "cannot contain the word", the one answer a gate must never give wrongly.
  So the gate's answer is the C locale's, and it gets it without a subprocess
  wherever it can. A match in the stage's own locale stands: a wrong "may
  contain" only costs the `grep`. ASCII text matches these ASCII patterns
  alike in every locale. In UTF-8, and where every character is one byte, no
  ASCII byte can be part of another character, so a miss over text that
  decodes is the C locale's miss too. The gate recognizes those locales by
  `—` counting as one character or three. Text that does not decode, and
  text in any other locale (in Shift-JIS, GBK or Big5 a character's second
  byte can be an ASCII one), is tested in the C locale, in a subshell. The
  gate never sets and then restores the stage's locale: in a
  forked stage with `LC_ALL` and `LANG` empty, that restore can crash bash 5,
  and under an invalid locale it prints a warning each time.
- **One grep per boolean.** Several `grep -qE` calls over the same input
  that feed one yes/no answer are merged into one alternation. A line
  matches the merged pattern exactly when it matches one of the parts.
- **Builtin stand-ins on the one-jq route.** Only there, where the shell
  options are the defaults, and only over ASCII text, each of these gives the
  answer of the tool it stands in for:
  - `normalize_cmd` unwraps quote pairs by parameter expansion instead of
    `sed`, for up to 2,048 characters and 64 quotes of a kind, past which the
    loop costs more than the `sed` it saves. A pair never spans a line, so the
    loop over the whole text is the `sed` over each line. `sed` must still be
    on `PATH`, since without it the text has always come back as given.
  - The write guard first matches its `grep` pattern with bash's engine,
    minus `\b` and with a line start also allowed after a newline. Both only
    widen the pattern, so a miss is `grep`'s miss too and skips the `grep`,
    and a match runs the `grep` unchanged. The secret-shape `grep` is gated
    the same way. A pattern holding an escape that bash's engine reads unlike
    `grep` (`\s`, `\w`, `\<`, a back-reference) is left to `grep`.
  - The reader gate is matched by bash's engine instead of `grep`. A newline
    is whitespace, which the pattern accepts on either side of a reader name,
    so a match over the whole text is a match on one of its lines. Here and in
    the stem check below, only a clean miss clears: a pattern bash cannot
    compile leaves the command to the full check.
  - The reader skips its `perl` tokenizer when no brace in the command can
    expand (no comma, and no two dots with only punctuation between them) and
    the command cannot spell a secret stem (`.env`, `.pem`, `.key`, `.p12`,
    `.pfx`, `.ssh`, `id_` or `kubeconfig`, in either case) with only
    non-alphanumeric characters between its letters. Every word the reader
    judges is a piece of the command with only such characters taken out, so
    such a command has nothing to flag. Its temporary file is created first,
    so a failure to create one still asks.
  - On bash 5, the mask guard joins up to 8 KB of lines by parameter
    expansion instead of `tr`.
- **Segments are gated too.** The mask guard splits a command into segments,
  and a heredoc gives one segment per line. A `sed` and three `grep`s on every
  line of a 500-line heredoc take about 40 s. That is past the hook timeout,
  and a hook killed at its timeout lets the command through unchecked. So each
  segment is gated as above, and a line that cannot spell `op` and one of its
  subcommands costs nothing.

On bash 3.2, the `/bin/bash` macOS ships, `${var//pattern/replacement}`
takes time proportional to the number of matches times the length of the
string. Replacing the newlines of a 37 KB, 500-line command took about 50 s.
Where such a replacement can run over a whole command, the code uses `tr`
instead. `normalize_cmd` deletes continuations and backslashes by pattern, and
4 KB of mixed backslashes and newlines took 11 s on bash 3.2. Before bash 5, a
text over 512 characters holding a backslash goes through `perl` and `tr`,
which produce the same bytes; without them it falls back to the builtin
replacement. That holds only in a UTF-8 or C locale, named in full or by
its codeset alone (macOS's `LC_CTYPE=UTF-8`). In Shift-JIS, GBK or
Big5, a backslash byte can be the second byte of a character, which bash
keeps and `perl` would delete, so there the builtin replacement runs; a hook's
preamble switches those locales to C first, so this applies only to
`strip-cmd.sh` sourced without one.

Trailing newlines are stripped in one pass, never one at a time: the payload
read uses a command substitution, and the `jq` parse counts them from the end
of the string. Copying the string once per newline took 14 s for 20,000 of
them on stdin under bash 3.2, and 27 s for 60,000 after a command under bash 5.

## Masked-cache wrappers

`scripts/op-cache.sh` and `scripts/sm-cache.sh` are drop-in replacements
for `op read` and `aws secretsmanager get-secret-value` that cache the
value once per session under `/tmp/{op,sm}-cache-<session-id>/` (mode 600)
and print a masked confirmation + the cache file path instead of the value
itself — reference the value downstream via `$(cat <printed-path>)`. Pass
`--reveal` to opt into printing the real value when you genuinely need to
(e.g. checking its format), and `--refresh` to force a re-fetch if the
secret rotated mid-session. `scripts/aws-batch-secrets.sh` is the same
idea for `batch-get-secret-value` (defaults to a masked name+byte-length
summary; `--values --reveal` opts into full values).

`aws-batch-secrets.sh` reports what it fetched, not what it listed: its
trailer reads `Fetched N of M secrets`, and any shortfall — a batch the
CLI refused, an unparseable response, or per-secret `Errors[]` inside an
otherwise successful call — marks the run `INCOMPLETE` and exits non-zero
(the AWS CLI's own status where there was one, `1` otherwise). Partial
results are still printed, so a caller that branches on the exit code
never mistakes a truncated audit for a complete one — but branch on `$?`
(or `${PIPESTATUS[0]}`), never on the length of the output: a run that
fetched 5 of 25 still emits a well-formed 5-element result, and piping it
into `jq` replaces the script's status with `jq`'s.

`sm-cache.sh` selects `SecretString` out of the full JSON response rather
than asking for it with `--query SecretString --output text`. That form
renders an absent field as the literal string `None` — the AWS CLI's text
formatter printing Python's `None` — which is four non-empty bytes, so a
secret holding only `SecretBinary` used to be cached and reported as a
4-byte value. A binary-only secret now fails closed and says so; a secret
whose value genuinely is the text `None` still caches correctly. This
makes `jq` a hard dependency of that wrapper.

`scripts/op-cache-cleanup.sh` is a `Stop` hook that purges both cache
directories when the session ends, so values don't sit in `/tmp`
indefinitely.

### Keychain persistence

The 1Password CLI authorizes per TTY, and an agent's shell has none, so
each `op read` in a new session can raise a fresh 1Password approval even
while the app is unlocked. For URIs you list, `op-cache.sh` also keeps the
value in the macOS login Keychain, so later sessions reuse it without
calling `op`.

- **Opt-in per URI.** List one exact URI per line in
  `~/.config/secret-guard/op-persist.allow` (override the path with
  `SECRET_GUARD_OP_PERSIST_FILE`). For a call with `--account`, the line is
  `<account> <uri>`. A line starting `op://` never has an account, so a URI
  containing a space is read whole. Anything not listed keeps the
  per-session behaviour.
- **Bounded.**
  - An entry older than `SECRET_GUARD_OP_PERSIST_TTL` seconds is deleted
    when next read and fetched again from 1Password.
  - The default is 14400 (4 hours). Set it when starting a long session
    (`SECRET_GUARD_OP_PERSIST_TTL=43200 claude`) to keep entries longer.
  - Values above 43200 (12 hours, 1Password's own limit) are capped. `0`
    turns persistence off.
  - An entry dated in the future counts as expired. `--refresh` always goes
    to 1Password and rewrites the entry.
- **Swept.**
  - `op-cache-cleanup.sh` runs on `SessionStart` and `Stop`. It deletes
    every `secret-guard-op-*` entry that is past the TTL or no longer listed
    in the allowlist. Removing a URI from the file, or the file itself,
    revokes its entry.
  - The first persisted entry creates a mode-600 marker under
    `${XDG_CACHE_HOME:-$HOME/.cache}/secret-guard`; cleanup skips Keychain
    listing until that marker exists. Entries are dated from their comment
    attribute, so the sweep reads no secret values.
  - Listing the Keychain costs about 0.3 s, so the sweep runs at most once
    every `SECRET_GUARD_OP_SWEEP_EVERY_MIN` minutes (default 15; `0` means
    every run). A pass that cannot list the Keychain is retried at the next
    run.
  - Uninstalling the plugin stops the sweep. Purge by hand first:
    `security dump-keychain | sed -nE 's/.*"svce"<blob>="(secret-guard-op-[0-9a-f]+)".*/\1/p' | sort -u | while read -r s; do security delete-generic-password -s "$s" >/dev/null; done`
- **Stored** as item `secret-guard-op-<sha256 of account and uri>`, with
  the value hex-encoded in the password and the write time in the comment.
  It is written through `security -i` on stdin, so the value never appears
  in an argv. A value over 1,900 bytes does not fit one `security -i` line;
  it is cached for the session only, and the wrapper says so. The masked
  output and the session file are unchanged.
- **Guarded.** These ask first:
  - a Bash command that names a `secret-guard-op-` entry, `op-persist.allow`,
    or a `SECRET_GUARD_OP_PERSIST_*` / `SECRET_GUARD_OP_SWEEP_*` setting;
  - any `security find-generic-password` / `find-internet-password` with
    `-w` or `-g`, or `security dump-keychain -d`, whatever entry it names;
  - `op-cache.sh` run with an inline or exported `HOME`, `XDG_CONFIG_HOME` or
    `XDG_CACHE_HOME`, which would relocate the allowlist or the sweep marker;
  - a Write or Edit of `op-persist.allow`, or one whose content names
    `SECRET_GUARD_OP_` (a `settings.json` `env` block, for example).

  Outside `op-cache.sh`, those commands could print a kept secret, forge an
  entry, or widen the list or the TTL.

  The check matches command text. It misses **any command that avoids these
  strings**, for example a glob on the list file (`op-persist.al*`), quotes
  splitting a name (`secret-guard"-op-"…`), a name assembled at runtime, or
  a `settings.json` `env` block setting `HOME`, `XDG_CONFIG_HOME` or
  `XDG_CACHE_HOME` (the
  relocated list must still be created as `op-persist.allow`, which asks).
  It stops an agent widening the layer through ordinary commands, not a
  determined one. Using the layer means accepting that residual.
- **Trust boundary.**
  - The item's only trusted application is `/usr/bin/security`, so any
    process running as your user can read it through `security` without a
    prompt. That is less protection than an item an app created for itself,
    which prompts other callers.
  - Time Machine snapshots of the login keychain can outlive the TTL.
  - The per-session file under `/tmp` was already readable by the same
    processes for the length of a turn. This layer extends that window to
    the TTL. List only what an agent reads across many sessions.
- Without `security` or `xxd` (non-macOS), persistence is skipped.

### Cache namespacing

Caches and the duplicate-read tracker key on the Claude Code session id
when there is one. Outside a session — a wrapper run straight from a
shell — the fallback used to be the bare parent PID, and PIDs recycle: two
unrelated shells could land on one cache path, where a stale hit serves a
value that has since rotated. The fallback is now
`uid<uid>-pid<pid>-<hash of the parent's start time>`, so a reissued PID
resolves to a different namespace and two users on a shared `/tmp` never
share a path at all. With neither `sha256sum` nor `shasum` usable the start
time is carried whole rather than hashed, since dropping the component
would reinstate the PID collision it exists to prevent. Without `ps` it
degrades to uid plus PID rather than refusing to run.

The tracker's session-less name was previously the fixed string `shared`,
identical for every user on the machine. Combined with the ownership check
that refuses a tracker this user does not own, the first account to create
it locked every other one out of the guard — on a sticky `/tmp` with no way
to remove it. There is no shared name any more. Because a `Stop` hook can
only scope a purge when the payload carried a session id, a tracker created
outside one also prunes itself after 12 hours instead of refusing reads
forever against a record nothing will clear.

AWS profile: all three wrapper scripts read `AWS_PROFILE` if set, or fall
back to whatever your `aws` CLI's own default credential resolution does —
pass `--profile` explicitly to override either.

## Sanctioned fixtures

A known-positive control for a secret scanner **is** a secret-shaped literal.
Without a sanctioned route the only way past the guards is to hide the value
from them — splitting it across variables and rejoining at runtime — which
trains a bypass habit and leaves no record that an exemption was taken. Two
mechanisms replace that habit. Neither reads a destination path, so both work
on the `Bash` surface where most blocks arrive.

### The exact-value allowlist

`fixtures.allow`, shipped with the plugin and read from beside the guard that
uses it.

- One exact value per line. Blank lines and `#` lines are ignored; every other
  line is compared byte-for-byte, so a trailing space silently makes an entry
  dead.
- A call is exempt **only when every matched literal in it is listed**. One
  unlisted match blocks the whole call — otherwise a command carrying an
  approved fixture alongside a real credential would pass.
- A missing or unreadable file blocks everything.
- A private-key header can never be listed, PEM or PuTTY. It is byte-identical
  in a real key, so honouring one would blind the guards to every private key;
  such an entry is ignored and announced on stderr. Generate PEM fixtures
  instead.
- An entry must be a **complete** value of a guarded shape, not a fragment or a
  prefix. A prefix would subtract the part every rotation of the same
  credential shares, so listing one fixture would silently exempt its
  replacements; such an entry is ignored.
- Exemption works by subtracting the listed values from the payload and
  re-testing the remainder, not by enumerating matches. `grep -oE` and
  `grep -qE` disagree on GNU grep when a match's leading boundary was consumed
  by the one before it, so enumeration misses the second of two adjacent
  secrets on Linux while passing on macOS.

When an exemption is taken the guard names the values it cleared on stderr —
but Claude Code sends a hook's stderr to the debug log on **exit 0** and shows
it only on **exit 2**. So the notice is an audit trail you can go and read, not
something surfaced at the moment it happens.

The patterns themselves are untouched by any of this. The allowlist subtracts
named values; it never reshapes a shape.

### The generator

`scripts/fixture-value.sh <shape>` prints one conforming value on stdout for
`aws-access-key`, `slack-bot-token`, `slack-user-token`, `slack-app-token`,
`gitlab-pat`, `gitlab-runner-token`, or `pem-private-key`. It
takes a shape name and nothing else — there is no argument that accepts a
value, which is what makes it incapable of emitting a real secret. It also
checks its own output against the guard pattern before printing, because a
value the guards would not flag is useless as a known-positive.

Generating is not the workaround it resembles. Hiding a value splits a literal
you already have; generating produces one that did not exist until the command
ran, so there is nothing being kept from anyone.

### What this does not make safe

A session can add a value to `fixtures.allow` and then write it. The exemption
is visible in the diff and gated at review, but it is not gated in-session —
strictly better than the alternative, where the same manoeuvre leaves no
artifact at all.

One shape cannot currently be allowlisted: a Slack bot token is matched by its
`xoxb-<digits>-<digits>` prefix as well as its full form, and an entry has to
be a complete value, so listing the full token works while a truncated one is
refused. Nothing else about Slack detection changed.

## Why there is no allowlist-config exemption

Earlier versions let `write-secret-guard.sh` exit 0 without scanning when the
write targeted a secret-scanner allowlist — `.gitleaks.toml`, `gitleaks.toml`,
`.gitleaksignore`, `.secretsignore` — on the reasoning that enumerating ignored
values is what those files are for. That exemption is gone as of 0.5.0.

It was a fail-open, and the shape of it is the reason: the guard exists to stop
a secret being written to disk, and the exemption handed any caller a set of
four basenames that switched the guard off entirely. Writing a real credential
to `.gitleaksignore` was never checked, and "the scanner would ignore it
anyway" only holds while that file stays an allowlist — it is an ordinary file
that can be renamed, copied, or committed to a repo whose scanner reads a
different config. A guard that can be disarmed by choosing a filename is not a
guard on the write; it is a guard on the writer's cooperation.

Both surfaces now behave the same way, which also removes the asymmetry that
made the old behaviour hard to reason about: `write-secret-guard-bash.sh` never
carried the exemption, because a command string only lets the real target be
inferred, and inferred wrongly — `tee .gitleaks.toml other.env` writes both.

If a scanner allowlist genuinely needs a secret-shaped literal, it is a fixture
and belongs in `fixtures.allow`, where its diff is reviewable; see
§ Sanctioned fixtures. Generate the value with `scripts/fixture-value.sh`
rather than typing one.

## What this plugin does not do

- No log sweeping — see [redacto](https://github.com/asaphe/redacto) for
  that; the two are designed to be used together.
- No generic-keyword-context detection (`generic-api-key`-style heuristics)
  — too high a false-positive rate for a hard-blocking path.
- No coverage for exotic exfiltration paths (e.g. a secret smuggled through
  a base64-encoded blob) — this guards the direct, common cases, not an
  adversarial one.
- The 1Password predicates key on the flags the CLI itself documents as
  revealing — `--reveal` and `--otp` on `item get`, no stdout-avoiding
  destination on `document get` and `inject`, `--no-masking` on `run`. A
  subcommand or output format that prints a concealed value without one of
  those is not matched, and nothing here verifies that `op run` really does
  mask its subprocess's output. Each flag is looked for in the fetch's own
  `;`/`&`-delimited segment, so `op item get X && op-cache.sh --reveal <uri>`
  is two commands and not a revealing item-get. For `--reveal`, `--otp` and
  `--no-masking` the segments are also cut a second way that leaves a quoted
  `;`, `&` or newline alone, so a value such as `--title 'a;b'` cannot cut the
  fetch off from its flag; either way of cutting can block.
- `op document get` and `op inject` are allowed when their output has somewhere
  to go that is not the transcript: `--out-file`/`-o`, a stdout redirect, or a
  pipe. A pipe whose *consumer* prints the value — `op inject -i x | cat` — is
  therefore not blocked. Only a destination the shell would actually run counts:
  text after an unquoted `#` is dropped as a comment, a redirect operator or
  output flag inside quotes is read as the argument it is, and the pipe has to be
  the fetch's own — one *feeding* `op` is not a destination for what `op` prints.
  The text after the fetch is read twice, once honouring backslash escapes, and
  both readings need a destination, so an escaped quote does not end a quoted
  run early and expose a `>` inside it. Every occurrence of the fetch in a
  segment needs a destination of its own, so an `--out-file` inside a quoted
  value that only names the fetch does not clear a real one later in the
  segment. The check still reads flags rather than resolving a path, so it does
  not verify that the named file is anywhere sensible.
- Normalization covers every respelling that still spells the verb as adjacent
  words. A verb assembled at runtime from an expansion is not matched.
- A `MultiEdit` value split so that no two fragments are adjacent in array order
  is not detected: the guard concatenates the edits in order, so an intervening
  edit keeps the halves apart, and a sequential rewrite (edit 1 replacing text
  edit 0 inserted) can assemble a value from two fragments that are each at the
  head of their own edit. A cross-edit adjacency probe was tried and withdrawn:
  which text ends up adjacent depends on the file being edited, which the hook
  payload does not contain, so every model of it is a guess that is both too
  narrow and too broad.
- On the AWS side only Secrets Manager carries a predicate.
  `aws ssm get-parameter --with-decryption`, `aws kms decrypt` and
  `aws sts get-session-token` all print a plaintext value and none is matched.
- A script is followed two levels deep — the one invoked and what it sources.
  A fetch a third file away is not reached, and only shell interpreters are
  followed: `python3 fetch.py` is not opened, so a fetch shelled out from
  another language is not seen.
- Inside an invoked script the scan is textual. A fetch behind a condition that
  would never be taken still blocks, because nothing here runs the file to find
  out, and a fetch in a file this plugin's own tree contains is not scanned at
  all.
- The reader list in the ask gate is closed — `cat`, `head`, `tail`, `less`,
  `more`, `grep`. A file read by any other program does not reach the basename
  patterns.
- Nothing is masked as data, so a runbook, commit message or PR body that
  names a guarded command blocks or asks as if it ran it — see
  [Failing closed](#failing-closed). Pass such text by file instead. The
  reader gate alone skips a quoted-delimiter heredoc fed to a data sink in
  a command that does nothing else — see
  [Heredoc bodies written as data](#heredoc-bodies-written-as-data).
- The reader gate arms only on a reader word, so a file opened by an
  interpreter's own API (`python3 - <<'EOF'` then `open("k.pem")`) is not
  seen; a reader the body shells out to (`os.system("cat k.pem")`) is.
- The reader gate splits a `$(…)` substitution but not a backtick one, so
  ``echo "`tail -c 64 server.key` done"`` is read as one word; Markdown code
  spans in a `python3 -` heredoc use the same character and would prompt.
  A `$(…)` written inside such a heredoc's strings is split as shell all the
  same, and a shell's `-c` counts only when the shell is among the four words
  before the `-c`.

## License

Apache-2.0.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) — sign off your commits
(`git commit -s`), no CLA required.
