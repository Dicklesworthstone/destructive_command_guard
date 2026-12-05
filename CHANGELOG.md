# Changelog

All notable changes to **dcg** (Destructive Command Guard) are documented here.

Versions marked **[Release]** have published GitHub Releases with pre-built binaries.
Versions marked **[Pre-release]** are GitHub prereleases that were not promoted
to latest.
Versions marked **[Tag]** are git tags only (no binaries published).

Repository: <https://github.com/Dicklesworthstone/destructive_command_guard>

---

## [v0.18.1](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.18.1) -- 2026-12-06 [Release]

This patch release fixes `dcg update` so it finds the latest release again,
however large the project's release history grows.

**`dcg update` asks GitHub for the latest release directly.** `dcg update`
without `--version`, `dcg update --check` and the background "new version
available" notice found the newest version by reading GitHub's full release
listing. The update library refuses a listing page larger than 4 MiB, and this
repository's listing passed that size when v0.18.0 was published. From then on
those commands failed on every installed version with "listing page body
exceeded the 4194304-byte cap", and the notice stopped appearing. They now ask
GitHub's `/releases/latest` endpoint, which returns a single release, so the
answer no longer depends on the size of the listing. The listing is read only
if that request fails, and if both fail the error names both attempts.
`dcg update --version vX.Y.Z` is unchanged.

**Versions up to 0.18.0 still read the listing.** The notes of older GitHub
releases were shortened to a summary and a link to this file, which brought
the listing back under the limit, so `dcg update` works on those versions
again. If an older version still reports the 4194304-byte cap, run
`dcg update --version v0.18.1` or the installer. Neither reads the listing.

## [v0.18.0](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.18.0) -- 2026-12-05 [Release]

This release lets operators declare local CLIs that read a heredoc as data
(#684) and set the closing instruction of denial reasons (#679), reviews
`rimraf` like `rm -rf` and checks the operands of the Trash utilities (#675),
adds tmux server rules to the opt-in `system.processes` pack (#686), registers
and checks Antigravity (`agy`) hooks on every platform (#677, #685), hardens
heredoc pipeline evaluation, and removes several false blocks (#653, #664,
#673, #674, #680, #681, #687).

**Declared heredoc data receivers (#684).** A `[[heredoc.data_receivers]]`
entry in the user, system or an explicit `DCG_CONFIG` file names a program,
and optionally its subcommands, that reads stdin as data:

```toml
[[heredoc.data_receivers]]
program = "mytool"
subcommands = [["search"], ["task", "comment"]]
reason = "These modes accept text on stdin and never execute it"
```

The quoted body of `mytool search - <<'EOF'` is then not judged as shell. The
program word and the subcommand words must match in the command as it was
submitted. No exemption applies through wrappers, a path-spoofed or rebound
program (function, alias, `hash -p`, `PATH=`), a heredoc inside a nested
shell's quoted script, an unquoted delimiter, a here-string, or a pipeline that
runs the receiver's output. Commands after the terminator and other pipeline
stages are still checked. A repository's automatically discovered `.dcg.toml`
cannot add receivers. See [docs/configuration.md](docs/configuration.md).

**Operator-set denial trailer (#679).** `[output] denial_trailer = "..."`
replaces the closing instruction of every denial reason an agent reads, and
`[rules."<pack_id>:<pattern_name>"] denial_trailer` sets it for one rule. An
external pack's own `denial_trailer` still wins for its rules. This changes
wording only; the command is still denied. A value must be 1 to 400
characters with no control characters, otherwise the built-in text is used and
`dcg config`/`dcg doctor` report it. A repository `.dcg.toml` cannot set it.
For Codex, the stderr footer's "ask the user" sentence follows the configured
text.

**`rimraf` is reviewed like `rm -rf`, and Trash operands are checked (#675).**
A new `core.filesystem:rimraf-general` rule (High) denies `rimraf` of anything
outside a literal temp directory, also when a package runner starts it (`npx`,
`pnpx`, `bunx`, `npm exec`/`npm x`, `pnpm`, `pnpm exec`/`dlx`, `yarn`,
`yarn exec`/`dlx`/`run`, `bun x`/`bun run`). `trash`, `trash-put`,
`gio trash` and moves into a platform Trash directory are denied as
`core.filesystem:trash-unsafe-target` for an empty, dynamic, current-directory,
home, root or broad operand; literal paths stay allowed. Installing the
package and the word as data (`echo`, `grep`, a commit message) stay allowed.
Projects whose agents run `rimraf dist` now get a denial; allowlist the command
or the rule if that is intended.

**tmux server protection (#686).** The opt-in `system.processes` pack now
denies `tmux kill-server` (critical) and `tmux kill-session` (high), also
through `sudo`, `command`, `TMUX_TMPDIR=`, `if-shell` and `set-hook`. Other tmux
commands are unaffected. Machines that already enable `system.processes` get
these rules on upgrade.

**`kill -1` (#676).** The `kill-every-process` explanation now says that a
leading `-1` is the signal (SIGHUP). A `-1` after a PID, as in
`kill 12345 -1`, is a target for bash's `kill`, and is now denied.

**Antigravity (`agy`) hooks (#677, #685).**
- On Windows, `dcg install --agy` writes a handler that cmd.exe can run: the
  absolute dcg path with no `shell` key. The PowerShell form failed every
  shell call in agy.
- `install.sh` registers a detected Antigravity on Linux and macOS (skipped
  with `--no-configure`), and both installers check the registration before
  reporting protection.
- `dcg doctor` checks the effective `run_command` registration across user and
  workspace hook files, validates every lifecycle handler, and repairs missing
  or disabled dcg hooks without enabling or rewriting other handlers.
  Uninstall clears registrations in both scopes.

**`dcg doctor`** reports custom packs that fail to load (with the source path
and loader error) in every output format, instead of marking pattern packs
healthy, and reports an inherited `DCG_BYPASS` that turns hook mode off. Both
stay errors under `--fix`.

**Hardened heredoc pipeline evaluation.** Heredocs that feed a pipeline are
judged in more of the forms that shells accept.

**More precise analysis.**
- Variable assignments are credited only where the shell applies them (not
  from a pipeline stage, a background job, a skipped branch or a comment) when
  dcg resolves `rm`, `mv` and redirect targets.
- Embedded-code analysis that runs out of its structural bounds (parser size,
  traversal or protected-write scan limits) is reported as incomplete and is
  never treated as clean.

**False blocks removed.**
- A new file in the home directory created with `>` stays allowed when the
  command also redirects stderr, before or after it (`2>/dev/null`, `2>&1`, a
  temp or relative file) (#681).
- A heredoc given to a script or `ssh 'bash -s'` is no longer labelled by
  language-looking words in its own body; destructive bodies are still denied
  (#687).
- An executable bound to a literal (`T=/usr/bin/true; $T -d | cat`) keeps
  that proof in a pipeline, so its `-d`/`-D`/`-f` operands are not read as
  `git branch` flags (#680).
- Literal Python in a read-only final pipeline filter (`... | python3 -c '...'`)
  is recognized, including a backtick inside it (#653).
- Python heredocs that write literal prose to documentation files with
  `pathlib`, or append text with `+=`, are data (#664).
- Python helpers that read a known file keep their identity, and a structural
  analysis limit is reported as such rather than as a failure to analyse (#673).
- A quoted heredoc fed to `node` with runtime options (`--input-type=module`
  and others) is judged as JavaScript (#674).

**Allowlists (#661).** A rule entry for `heredoc.posix:substitution-unverified`
now takes effect. It waives only the substitutions dcg could not parse;
parseable substitutions elsewhere in the command are still checked. Opaque
long-option values are checked the same way whatever packs are enabled, and
`dcg corpus --use-allowlist` runs a corpus against the active layered
allowlist.

**Installer.** `install.sh` recovers a lock whose pid file is empty or
missing. Such a lock (left by a full disk or a run killed at the wrong moment)
made every later run fail with "Another installer is running".

**Dependencies.** toml 1.2.3, toml_edit 0.25.21, sha2 0.11.2, vergen-gix
10.1.0.

## [v0.17.2](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.17.2) -- 2026-11-25 [Release]

This patch release adds the opt-in `system.processes` pack, analyzes more
wrapped and obfuscated command forms the way the shell runs them, judges a
literal value given to a pager, editor, browser or similar setting as the
command it runs, removes several false blocks (printed `for` loop words, large
quoted data heredocs, script operands in `xargs` pipelines), renames two keys
in `dcg config --format json` (#555), and updates dependencies.

**Opt-in `system.processes` pack (`bd-wx2x`).** Enable it with
`enabled = ["system.processes"]` on machines shared by several agents. It denies
kills that pick their targets by pattern, parent-tree walk or broadcast: `pkill`,
`killall`/`killall5`, `kill -1`, kills fed by `pgrep`/`pidof`/`lsof -t`/`ps`
(including recursive `kill_tree` loops and `ps -o ppid=` of a `nohup`'d job, which
is PID 1), `xargs kill`, `find -exec kill`, remote pattern kills over `ssh`,
interpreter broadcasts (`os.kill(-1, …)`, `os.killpg(0, …)`, `process.kill(-1)`,
`psutil.process_iter()` kill loops) and `launchctl bootout gui/<uid>` of a whole
domain. Kills of recorded PIDs stay allowed: literal PIDs, `$!`, job specs,
recorded process groups (`kill -TERM -- -$PGID`), `kill -0` probes, and a pidfile
read back with `kill "$(cat job.pid)"` or `kill "$(< job.pid)"`. The pidfile
exemption is a semantic proof on the unmasked segment, because built-in regexes
never see the body of a `$(...)`. Known false positive: the unquoted
`kill $(< job.pid)` is still denied (`bd-2mli`). Two real incidents on one developer Mac shaped
the rules (BSD `pkill` reading `-P 1` as patterns; a `kill_tree` walk from
launchd). The pack is off by default.

**`dcg config --format json` reports the heredoc fallback settings under their
config keys (#555).** The `heredoc` object listed `fallback_on_parse_error` and
`fallback_on_timeout` as `fail_open_on_parse_error` and `fail_open_on_timeout`,
which read as "allow when analysis fails". The settings choose bounded fallback
scanning, and the JSON now uses the names you write in `[heredoc]`. Scripts that
parse this output need the new key names.

**A quoted `for` loop word that the loop only prints no longer trips
`containers.docker` (#666).** `for c in 'git status' 'docker rm -f web'; do
printf '%s\n' "$c"; done` was denied as `containers.docker:rm-force` although
nothing ran the text. The docker rules now stand down for that shape only: the
docker text is one quoted word of a `for` or `select` list whose variable name
is lowercase (and not zsh's `prompt`, `mailpath` or a search path such as
`path`), every other statement is `do`, `done`,
`printf` (with no options and a literal format whose conversions are `%s`,
`%b`, `%q` or `%%`), `echo`, `:`, `true`, or `break` or `continue` with at most a
literal count, and the command has no pipe, redirection, substitution,
assignment, function definition or `$` other than a plain `"$name"` with no
`[` after it. A loop body or later statement that runs the word (`$c`,
`eval "$c"`, `sh -c "$c"`, `hyperfine "$c"`), a pipe or redirect of the printed
text, a loop variable such as `PAGER` that another program runs, and a `printf`
the command rebinds all still deny. Quoted docker text outside a loop keeps its
previous verdict.

**More command forms are analyzed the way the shell runs them.** Windows `cmd`
commands that build their program name or switches from variable expansions,
`modprobe` options supplied through the environment (directly or through `env`,
`exec` or `sudo`), PowerShell call expressions that follow comments, and more
wrapper, declaration and variable-binding forms are now normalized before the
packs run, so the existing `windows.*`, `system.services` and core rules apply
to them. Benign `cmd` commands, read-only operations and `modprobe` dry runs
keep their verdicts. Known false positive: a program named by a quoted variable
that is given `-D` or `-d` and a word, such as `"$CC" main.c -D NDEBUG`, is
judged like the unquoted spelling and can be denied as
`core.git:branch-dynamic-token`. Name the program literally, or allow the exact
command once it is reviewed.

**A literal value given to a pager, editor, browser or similar setting is
judged as the command it runs.** Settings such as `PAGER`, `EDITOR`, `VISUAL`,
`BROWSER` and `SHELL` name a program that other programs run, so their value is
program text, not data. Ordinary values such as `less`, `cat`, `vim`,
`code --wait` and `/bin/zsh` stay allowed. The extra check runs only for
commands that name one of these settings.

**Large quoted data heredocs no longer trip the oversized-command scan.** When a
command is too large for full analysis, heredoc bodies proven to be inert quoted
data are masked before the fallback scan, `<<` operators inside those bodies
(shift operators in a large source file, for example) no longer use up the
operator budget, and the scan splits the command at statement boundaries for
POSIX shells, PowerShell and `cmd` instead of at fixed strides. When a split
could separate a variable assignment from its later use, the scan fails closed.

**Script operands are no longer mistaken for interpreter source flags.** In
`xargs` and `parallel` pipelines whose consumer is an interpreter running a
script file, a script path that happened to contain the letter of the
interpreter's source flag was read as that flag, so every record was judged as
source text. Only an argument that starts with `-` is now treated as a flag;
explicit source flags still mark each record as source.

**Clearer attribution for degraded heredoc analysis.** When analysis of a quoted
Python or JavaScript heredoc body is degraded, the resulting denial is reported
as `heredoc.shell:incomplete-analysis`. A concrete pack match in the surrounding
command is still reported under that pack's rule.

**Dependencies.** `nix` 0.32.0, and a `Cargo.lock` refresh within the existing
version requirements: `clap` 4.6.10, `rich_rust` 0.2.4 (which drops a duplicate
`fancy-regex`), `hyper` 1.13.0, `h2` 0.4.21, `globset` 0.4.22, `ignore` 0.4.35,
`crc32fast` 1.5.6 and `zlib-rs` 0.6.9.

---

## [v0.17.1](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.17.1) -- 2026-11-23 [Release]

This patch release ships whole-command lookaround preservation for custom
packs (`#671`), finishes the `careful_company_running_windows.guardrails`
tri-state native argv proof so command-looking `--agent` argument data with
escaped quotes is not falsely blocked while preserving all self-weakening and
environment-override blocks, fixes `install.sh` on minimal containers lacking
`python3` (plus Linux `procps-ng` Cursor detection), and resolves
`RUSTSEC-2026-0594` (`cookie` `0.18.3`).

**Unscoped custom-pack lookarounds retain whole-command context (#671).** A
lookahead or lookbehind can depend on text across a shell separator even when
the rule consumes text inside only one segment. Those matches no longer get
discarded as duplicates of a segment-only evaluation. Source-preserving custom
matching also retains assignments and wrappers needed by such assertions.
Safe-pattern exemptions and rule allowlists still apply; an exempt occurrence
cannot hide a later or overlapping match of the same rule. Searches preserve
anchors, lookbehind, UTF-8 boundaries, and the evaluation deadline.

**Guardrails pack tri-state argv proof & leading env-var overrides (`bd-guardrails-global-options`).**
`dcg_segment_action_span` now returns a tri-state proof (`Action` / `Inert` /
`Unprovable`). Proven-inert top-level `dcg` invocations with command-looking
`--agent` values (including escaped quotes such as POSIX `"`, ANSI-C `\'`
and PowerShell backtick-escaped quotes) no longer trigger the regex fallback's
`dcg`-command branch, while all self-weakening subcommands (`allow-once`,
`allow`, `allowlist add|add-command|import`, `uninstall`), unprovable segments
(wrappers, substitutions, unknown flags, redirections), and environment
override branches (`DCG_BYPASS=1`, `DCG_DISABLE=...`, `Set-Item env:DCG_BYPASS`,
including leading `NAME=value` prefixes) remain strictly blocked.

**Minimal-container `install.sh` without `python3` & Linux `pgrep` Cursor detection.**
When `python3` is unavailable and `~/.claude/settings.json` already exists,
`configure_claude_code` now delegates to the freshly installed native `dcg
install` binary (atomic, host-field-preserving pure-Rust merge) and falls back
gracefully with a non-fatal warning when native merge is inapplicable; all
`configure_*` calls in `install.sh` are guarded so a hook-merge failure never
aborts installation under `set -e`. Cursor process detection now captures
`pgrep -fa` on Linux (`-fl` on macOS) before filtering so `procps-ng`'s short
process name output no longer matches its own `grep` sibling on bare containers.

**Security advisory fix (`RUSTSEC-2026-0594`).** Updated `cookie` from
`0.18.2` to `0.18.3` in `Cargo.lock` (`cargo audit`: 0 vulnerabilities).

## [v0.17.0](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.17.0) -- 2026-11-21 [Release]

This release closes more commands that ran unguarded (PowerShell
`Tee-Object`/`Out-File` truncation, commands behind `builtin`, zsh
precommand modifiers and macOS launchers, shell variables past neutral
commands, `command -p eval`), fixes the Antigravity installer so its hook
actually fires, names the Codex hook, stops the hook from blocking its own
recommended `dcg test --stdin` heredoc form, and builds release binaries
for speed instead of size. The full test suite and `clippy -D warnings` are
green again; 52 tests that had started failing after 0.16.0 are fixed.

**Release binaries are now built with `opt-level = 3`.** Earlier releases
were size-optimized (`opt-level = "z"`) with only the regex crates built for
speed. The hook runs on every agent shell command, so the whole binary is
now built for speed. Paired A/B benchmarks on the same commit show 16/16
measured hook workloads faster in CPU p50 (up to 39%–43% lower wall p50 on
300-line heredocs) with identical verdicts.

**`dcg install --agy` now registers a hook Antigravity calls (#652).** The
installer wrote `"matcher": "Bash"`, but Antigravity's shell tool is
`run_command`, so the hook loaded and never fired. The matcher is now
`run_command`, and re-running `dcg install --agy` migrates an existing
`Bash` entry in place.

**The Codex hook has a name (#669).** `install.sh` and `install.ps1` now
write `"statusMessage": "dcg (destructive command guard)"`, so Codex's
`/hooks` review lists dcg instead of "Unnamed hook". A label you set
yourself is kept.

**`dcg test|explain|classify --stdin` fed by a quoted heredoc is no longer
blocked (#665).** The hook's own denial tip recommends that form. A quoted
heredoc whose only reader is a bare `dcg test|explain|classify --stdin` is
now data, like the inline-argument and `< file` forms. An unquoted
delimiter still exposes its `$(...)` expansions, and a heredoc piped on to
a shell, or a command after it, is still judged.

**`command -p eval …` is judged as `eval`.** `-p` only changes the search
path, so `command -p eval 'rm -rf ~'` runs the `eval`; it was allowed.
`command -v`/`-V` (and `-pv`) remain lookups.

**PowerShell `Tee-Object` and `Out-File` truncation is guarded (#642).**
Without `-Append`, both overwrite their target like `>` does; they now get
the same `core.filesystem` verdicts as the redirect, with credential and
`.git` targets keeping their stronger rules (8f9af5f7, 3cdb2240). Bare
lowercase `tee` in an unknown dialect is read as the Unix program unless
the command shows PowerShell evidence.

**Fewer false positives in quoted heredocs and interpreter source.**
Arithmetic shifts such as `$((1<<2))` no longer make a logged rule deny
(#649); a quoted conflict-marker or regex body (`[^\n]*`) no longer reads as
a cmd.exe caret word (#654); long quoted Python bodies no longer hit the
Windows filesystem analysis bound or an incomplete PowerShell scan off
Windows (#647, #569); a quoted string inside `python3 -c` that is only
compared is no longer read as an `rm -rf` (#645); quoted `python3 -`
heredocs containing `>` and backticks followed by shell commands stay
allowed (#660); literal interpreter bindings (`PY=/usr/bin/python3; $PY -c
…`) and quoted `>` in unresolved-command arguments stay allowed (#608,
#621); and a quoted `<<'EOF'` heredoc no longer hides the redirect proof of
an earlier `$VAR` target (#439).

**More arguments are judged as what they expand to.** Proven literal
arguments such as `git reset $(echo --hard)` or `F=--hard; git reset "$F"`
now reach the plain command's rules (18687c83), and a name rebound with
`hash -p` cannot supply a false finding.

**Other fixes.** OpenCode receives a verdict for warn decisions (#639); an
incomplete analysis no longer reports a deadline that never ran out (#643);
the installers authenticate pinned release scripts before running them
(#638); and the 52 test regressions and 3 clippy lints introduced since
0.16.0 are resolved (#670).

**Dependencies.** `tru` 0.3.0 (library only), `rusqlite` 0.43, `vergen-gix`
10.0.4 and current patch releases across the tree. `cargo audit` reports no
vulnerabilities; the remaining advisories are informational (`heapless`,
reached only through the build script's git metadata, and the
unmaintained `chrono` and `unsafe-libyaml`).

**Known issues.** Nine pre-existing tests across six targets (`#623` and
one oversized-input test in `repro_290`) remain red, down from ten in
0.16.0; none weakens a denial, and there are zero new test regressions.

**A dynamic command word or malformed shell before an interpreter heredoc no
longer crashes the hook (#628).** In 0.16.0, `P=x; $P; python3 - <<'EOF'`,
or a stray `)` or an unclosed `{` before a Python, Node or Ruby heredoc with
a quoted delimiter, sent heredoc analysis into unbounded recursion. The hook
overflowed its stack and exited without a verdict, and Claude Code ran the
command. These commands now get a normal verdict: the reported
`shutil.rmtree` is denied as `heredoc.python:shutil_rmtree`, and its
harmless twin is allowed. Reported by Khang5687 (290d783a).

**Commands run through `builtin`, zsh's `noglob`/`nocorrect`, or macOS's
`arch`/`xcrun` are now judged as the command they run.** In 0.16.0,
`builtin command git reset --hard` was allowed in Claude Code's Bash tool,
and `builtin command mkfs.ext4 /dev/sda1` was allowed everywhere, though
0.15.3 denied it. `noglob git reset --hard`, `arch -arm64 git reset --hard`,
`xcrun git reset --hard`, `taskpolicy … git …` and `sandbox-exec … git …`
were allowed too. Writes to credential files behind a launcher were allowed
in 0.15.3 and 0.16.0 alike: `strace -f tee ~/.ssh/authorized_keys`, and the
same behind `firejail`, `gosu`, `unshare`, `flock`, `chroot`, `watch` and
similar. These now deny under the rule the plain command gets (2975ad77).

**A command run through a shell variable is denied even when other commands
come between.** `true; m=mkfs.ext4; $m /dev/sda1`, and the same shape for
`dd` and `wipefs`, were allowed in every shell: a command before the
assignment hid it. Gemini CLI, Cursor, Copilot and OpenCode also got an
allow for `$d reset --hard` and `true; d=git; $d reset --hard`, which Claude
Code's Bash tool denied. These now deny as `system.disk:*` or
`core.git:reset-hard`. Harmless uses such as `d=git; true; $d status` are
still allowed (0e32c953).

## [v0.16.0](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.16.0) -- 2026-11-01 [Release]

This release closes commands that ran unguarded (writes hidden by `IFS`
splitting, by shell variables or by `git rev-parse` paths, redirections
written against the command word, upper-case program names, ssh_config
command options, OpenCode v2's `shell` tool, and Python, Deno, Bun and awk
process calls dcg did not read) and adds Amp, Muse Code and Factory Droid
integrations. It also fixes a long list of false positives reported against
0.15.3, most of them in quoted Python and Node heredocs, and makes a
configuration file that fails to load block commands instead of being
skipped.

**A configuration file that fails to load now blocks every shell command
(#568).** In 0.15.3 a user or system `config.toml` that did not parse, held
an invalid policy value or could not be read was skipped, and dcg ran with
its defaults, without that file's block rules. Now the hook denies every
shell command with a reason that names the file and points to
`dcg doctor --strict`, and `dcg test` exits 3 with a `configuration_error`.
`DCG_FAIL_CLOSED` and `DCG_UNVERIFIED_DECISION` cannot open it up again. A
`DCG_CONFIG` that names a missing file is handled the same way. A malformed
repository `.dcg.toml` that dcg found on its own is still not fatal. After
upgrading, run `dcg test 'git status'` once to confirm your configuration
loads (5b1d5bf3).

**OpenCode and Oh My Pi users: regenerate the plugin or bridge after
upgrading.** OpenCode v2 calls its shell tool `shell`, which the plugin
generated by earlier versions skipped, so every v2 shell command ran
unguarded (#547). The Oh My Pi bridge treated a dcg exit without a readable
verdict as an allow (#564). Both fixes live in the generated files. Run
`dcg install --opencode --force` or `dcg install --omp --force`, or let
`dcg update` do it (it does when its installer detects the agent, unless you
pass `--no-configure`), then restart the agent (e31cc145, 450a2897).

**Claude Code users who set `CLAUDE_CONFIG_DIR`: run `dcg install` or
`dcg doctor --fix` after upgrading (#541).** Earlier versions never read that
variable and put the hook in `~/.claude/settings.json`, so the profile
Claude Code actually used may have no dcg hook, and nothing reported it
(65004aa6, 4911e6f3).

**Custom pack authors: check your packs after upgrading.** A rule that can
only match zero width now stops its pack from loading, safe patterns now
match the original command with its environment assignments and wrappers,
and `packs.disabled` now turns off packs loaded from `custom_paths`. See
Behaviour changes below (11b3f00a, e0554cd0, c490820f).

**Two heredoc checks are looser than in 0.15.3, on purpose.** Quoted
interpreter heredocs are now judged in the interpreter's language, and a
substitution in an unquoted heredoc body is judged as the command inside it.
Some text that 0.15.3 refused because it could not verify it is now allowed.
See Behaviour changes and Known issues below (f9e87482, e4e06296).

### Behaviour changes you may notice

- **Quoted interpreter heredocs are judged in the interpreter's language
  (#544, #560).** 0.15.3 also read a body given to `python3 -`, `node`, `ruby`
  or `perl` as shell, and refused what it could not prove harmless. When dcg
  proves the interpreter reads the body as its program, that shell reading is
  gone, so a backtick or `$(…)` in the body is no longer a substitution. This
  loosens fail-closed behaviour. In a sample of the rows this change moved,
  160 went from deny to allow, 9 from allow to indeterminate and 2 from deny
  to indeterminate; those are counts from the sample, not totals. In a wider
  synthetic comparison with 0.15.3, across about 40,000 heredoc forms, 847
  that 0.15.3 denied are allowed here: 153 are 144 unquoted and 9 quoted
  bodies whose 0.15.3 rule was `heredoc.shell:launcher-unverified` (the
  unquoted ones are the next entry), 76 hold commands that are allowed when
  typed plainly, and 618 cannot run what they contain, because Python rejects
  the body or the text sits in a JavaScript template literal with no `${}`. A
  `python` or `python2` body with a backtick expression comes back
  `indeterminate`, because Python 2 evaluates it. Of the forms 0.15.3 denied,
  138 come back `indeterminate`: 136 with a python receiver and 2 Node
  bodies. Dynamic execution in these bodies has a new check, with limits; see
  Embedded code and heredocs (f9e87482). The CHANGELOG.md in the v0.16.0 tag
  gives the pre-final (o3s) counts; these are the counts for the released
  build.
- **A substitution in an unquoted heredoc body is judged as the command inside
  it.** In `git commit -F - <<EOF` or `cat <<EOF`, a `$(…)` in the body really
  runs. 0.15.3 denied every such body as `heredoc.shell:launcher-unverified`.
  This release judges the inner command as if it were typed plainly, which
  loosens fail-closed behaviour: a substitution whose command dcg cannot
  resolve, or one that is harmless when typed plainly, is now allowed. The
  same substitution in `git commit -m "$(…)"` was already allowed in 0.15.3,
  which explains the inconsistency and does not make the change safer. Still
  denied: a destructive command dcg recognises in the substitution
  (`rm -rf /`, a home or relative path, `cd /etc && rm -rf *`), `sh -c`,
  `python3 -c`, `eval`, `curl | sh`, and any substitution in a body fed to
  `sh` or `bash`. Three of dcg's own tests still expect the old deny; see
  Known issues (e4e06296).
- **Each command is also read without its redirections.** The shell removes
  a redirection from argv wherever it stands, but packs read it as a word.
  Written against the command word or before it, a redirection took the
  executable position and hid the command, so `git>/dev/null reset --hard`
  was allowed; written after an operand, it ended the command early. Pack
  matching now also reads every command with its redirections blanked, under
  POSIX, Cmd and PowerShell syntax, and a denial from either reading wins.
  Where a command's input comes from (a heredoc fed to `psql`, for example)
  is still read from the full command. In a replay of about 79,000 commands
  this changed 58 verdicts, all from allow to deny; six were agent commands
  whose `git` call took an unquoted variable and ended in a redirection,
  which the dynamic-token rule could not see before (f8e60ac3, a43e38e5,
  9b06d946, cfca5d4a, 90648c46).
- **Shell payloads without a pack keyword are judged whole (#551).** A
  `bash -c`, `sh -c`, ssh or heredoc script went back through the evaluator
  only when it contained a pack keyword, so `$G -D main` was denied while
  `bash -c '$G -D main'` was allowed, and `sh -c 'eval "$X"'` got through
  while `eval "$X"` is denied as `heredoc.posix:eval-dynamic`. Such a script
  is now evaluated once, whole, as its text is at top level. Two results
  change beyond the issue: a keyword-less here-string to an unknown program
  (`mytool <<< "$a -d $b"`) now gets the Bash reading and is denied, and awk
  printing into `sh -c "eval $(cat)"` is reported as
  `heredoc.posix:eval-dynamic` instead of `core.git:reset-hard` (57515f5f).
- **An unquoted brace list voids the home-directory `mv` exemptions.** Bash
  expands `{a,b}` before `mv` runs, so the exemption checked a different
  path than the one moved: `mv ~/{..,a}/{..,b}/etc ~/Documents/x` (which
  moves `/etc`) and `mv ~/{Documents,.ssh}/id_rsa ~/Documents/y` were
  allowed. An unquoted `{` now sends the move to
  `mv-sensitive-source-root-home`, for the Trash moves too. Ordinary brace
  lists such as `mv ~/Documents/{a,b}.txt ~/Documents/dir/` are denied as a
  result; spell the operands out. Quoted braces are literal and stay allowed
  (b9ecd7dc, 414d1d7b).
- **Custom safe patterns match the original command (#598).** A safe pattern
  used to see the normalized command, with environment assignments, wrappers
  and executable paths stripped, so an exemption for
  `/usr/bin/python3 -I /opt/tools/run_check.py --check` also covered it with
  `PATH=/somewhere` in front, or under `env` or `sudo`. Safe patterns now
  match the original segment; destructive patterns still read the normalized
  text, and custom destructive patterns read the original as well. A nested
  command (`bash -c '…'`) inherits a custom exemption only when a safe
  pattern covers the whole carrier, and an earlier statement that can change
  shell state (`export PATH=…;`) withholds a later segment's exemption. Put
  the exact wrapper or assignment in the pattern when it is intended; see
  `docs/custom-packs.md`. Built-in previews that dcg proves from the
  command's arguments, such as `kubectl … --dry-run=client` and
  `helm uninstall … --dry-run`, still hold behind `sudo`, `env` or an
  assignment (e0554cd0, 861727a2).
- **`packs.disabled` turns off packs loaded from `custom_paths` (#588).**
  Every loaded external pack was enabled regardless, so a disabled custom
  pack kept denying commands, and `dcg packs --enabled`, `dcg config` and
  `dcg doctor` counted it. External packs now follow the built-in rule:
  loading enables a pack, `packs.disabled` disables it by exact ID or by
  category (a bare prefix does not), and an agent profile's `extra_packs` and
  `disabled_packs` apply on top. `dcg test --with-packs` still re-enables one
  for a single run (c490820f).
- **A custom rule that can only match zero width is rejected (#558).** A
  pattern made only of lookarounds and anchors validated but never matched
  any text, so a pack built on one guarded nothing. Such a pattern now fails
  validation when the pack loads, with an error asking for a consuming match,
  and the pack is not loaded. Patterns with any consuming part, including
  nullable ones and ones containing literal punctuation, are unaffected
  (11b3f00a, a4f1fd0f).
- **Escape-free tagged template literals are judged as shell.** zx, Bun Shell
  and execa run a `$` template as a shell command, so
  `` $`echo $(git reset --hard)` `` through zx in `node -e` was allowed. A
  tagged template with no backslash in it is now read as a shell command
  line. The cost, failing closed: a non-shell tag whose text looks
  destructive as shell, such as `` html`<p>$(document).ready()</p>` ``, is
  denied as `redirect-truncate-dynamic-path`. Templates with escapes
  (`String.raw` with escaped backticks) keep their earlier treatment
  (fce07096).
- **A harmless Perl heredoc too large for the hook input is asked about.** A
  quoted heredoc of about 320 KB given to `perl -`, with no dynamic code in
  it, makes the hook input larger than `general.max_hook_input_bytes` (256 KiB
  by default). With the default configuration, 0.15.3 allowed it with an audit
  warning; this release answers `ask`. The same body given to `python3 -`,
  `node -` or `ruby -` is still allowed; see Known issues.

### Agent integrations

- **Amp: new plugin, `dcg install --amp` (#577).** Amp runs tools without
  asking. `dcg install --amp` writes a dcg-owned `dcg-guard.js` to
  `${XDG_CONFIG_HOME:-~/.config}/amp/plugins/` (or `.amp/plugins/` with
  `--project`), refreshing a stale dcg copy and refusing to overwrite a
  user's file; `dcg uninstall --amp` removes it. The plugin checks every
  shell command a tool call carries, rejects the call on deny, opens Amp's
  confirmation dialog on ask, and rejects when dcg gives no verdict unless
  `DCG_BRIDGE_CRASH_DECISION=allow`. `--agent amp` selects `[agents.amp]`,
  and `dcg doctor` reports an `amp_plugin` check. Reload Amp's plugins after
  installing (9d964c1c).
- **Muse Code: hook support, `dcg install --muse` (#572).** `dcg install
  --muse` adds a matcher group for Muse's `shell`, `exec_command` and `bash`
  tools to `${XDG_CONFIG_HOME:-~/.config}/muse/settings.json`, keeping
  `schema_version` (adding `1` when missing) and every other key;
  `dcg uninstall --muse` removes it and `dcg doctor` reports a `muse_hook`
  check. The hook command carries `--agent muse`, which selects
  `[agents.muse]`; Muse's Codex-shaped payload used to select
  `[agents.codex-cli]`. An unreadable payload or a shell call without a
  command is denied. The installers do not configure Muse yet, so run
  `dcg install --muse` once and start a new session. For every agent, a tool
  named `exec_command` is now a shell tool and its `cmd` argument is checked
  next to `command`; Muse's `exec_command` calls ran unchecked before
  (54a755dc).
- **Factory Droid: `Execute` hook, `dcg install --droid` (#617).**
  `dcg install --droid` registers dcg for Droid's `Execute` tool at user
  scope, or with `--project` in the project's `.factory` directory (the Git
  root, or the current directory outside Git). It picks among the hooks and
  settings files Factory documents and keeps other hooks, host options,
  symlinks and permissions. The hook command carries `--agent droid`, which
  selects `[agents.droid]`. `install.sh` and `install.ps1` detect Droid and
  run this installer, and the uninstallers remove it. `dcg doctor` checks the
  `Execute` matcher, the active file and the executable path. Commands that
  Droid's Script mode runs through nested `Execute` calls are not verified;
  see `docs/agents.md` (efc1092e).
- **OpenCode: the plugin guards v2's `shell` tool (#547).** OpenCode v2
  renamed its shell tool from `bash` to `shell`, and the plugin returned
  early for any name but `bash`, so every v2 shell command ran unguarded. The
  plugin now guards `bash` and `shell`, checks any other tool that carries a
  `command` argument (with a warning on stderr), blocks a shell call whose
  command is missing or empty, and fails loudly when OpenCode's v2 hook API
  is missing. Regenerate the plugin, as described above (e31cc145).
- **Oh My Pi: a missing verdict follows the unverified policy (#563,
  #564).** The generated bridge allowed a command when dcg exited 0 or 2
  without a readable allow verdict. Empty, malformed or unknown output is now
  reported and handled by `DCG_UNVERIFIED_DECISION`. The bridge also gives
  dcg 25 seconds instead of 30, so it answers before Oh My Pi's own 30-second
  tool-call limit. Regenerate the bridge, as described above (450a2897).
- **Antigravity: denials match its strict output contract (#573).**
  Antigravity CLI 1.4.0 parses hook output strictly and rejected dcg's
  denials because of the extra `systemMessage`, `ruleId` and `remediation`
  fields. A denial is now exactly `{"decision":"deny","reason":…}` on stdout
  with exit code 0; the rule and the allow-once guidance stay in `reason`.
  Warnings go to stderr with empty stdout, leaving the permission decision to
  Antigravity (16b42252).
- **A command carried in several argument keys is checked in every key.**
  When a hook payload had more than one command-bearing key (Antigravity's
  `command` and `CommandLine`, or a stringified `args` object), a harmless or
  unfinished value in one could hide a destructive command in another. Each
  distinct key is now evaluated. Native Antigravity commands are also
  recovered from malformed or oversized JSON (10bc819c).
- **Claude Code: `CLAUDE_CONFIG_DIR` is honoured (#541).** `dcg install`,
  `dcg uninstall`, `dcg doctor`, hook self-healing and both installers now
  use `$CLAUDE_CONFIG_DIR/settings.json` when the variable is set and
  non-empty (a leading `~` is expanded, a relative path is resolved from the
  current directory). Doctor names the file it checked, `--strict` fails when
  that profile has no protection, and `--fix` installs into it.
  `install --project` still writes the repository's `.claude/settings.json`.
  Grok's Claude compatibility layer still reads `~/.claude/settings.json`;
  use `dcg install --grok` for Grok (65004aa6, f922413f, 4911e6f3).
- **Codex: `dcg doctor` follows `CODEX_HOME` (#539).** Doctor always read
  `~/.codex/hooks.json` and `~/.codex/config.toml`, so with a custom
  `CODEX_HOME` it reported a registered hook as missing and `--fix` edited
  the wrong file. Both files now come from `CODEX_HOME` when it is set, and
  messages name the real path (5683b5d8).
- **Installs and repairs keep your hook settings (#582, #345).** Fields of
  dcg's hook entry that dcg does not own, such as `timeout` and
  `onFailure: "block"`, were dropped by the shell and PowerShell installers,
  by `dcg install --force` when they sat on a later duplicate entry, and by
  the Grok repair, which overwrote the whole file. Every install and repair
  path (Claude Code, Codex, Gemini, Posit Assistant, Grok, Reasonix, Crush,
  Muse, Antigravity) now refreshes only `type`, `command` and `shell`, merges
  compatible fields from duplicate entries, and refuses conflicting ones
  without writing. Settings with duplicate JSON keys are refused instead of
  resolved silently. Writes are atomic and keep ownership, mode, symlinks
  and, on Linux, ACLs and extended attributes. Repeated installs leave a
  current file byte-identical (c64fc94e, 2250ddbf, 2074df77, 88a1ced5,
  27c94602, 05b24145, 53e4dc38).
- **MCP: `check_command` takes a `dialect`.** The MCP server's
  `check_command` tool accepts `dialect` (`posix`, `powershell`, `cmd` or
  `unknown`) and echoes the dialect it used; an invalid value is a tool error
  instead of being ignored. Without it the check keeps the conservative
  multi-shell `unknown` reading (b49653a1).

### Commands that ran unguarded

- **Writes hidden by `IFS` field splitting (#558, #565).**
  `S=/tmp/a@/etc/shadow; IFS=@; echo x | tee $S` writes `/etc/shadow`, but
  dcg read `$S` as one harmless path. Destinations of `tee`, `cp`, `mv`,
  `dd`, `install`, `ln`, `sed -i` and `perl -i` that depend on a rebound
  `IFS` are now split the way the shell splits them before the credential and
  Git-internals rules run. That covers `export`, `printf -v` and `%n`,
  redirected or background assignments, brace-expanded exports, line
  continuations, wrappers such as `env`, `command`, `nice` and `stdbuf`,
  `tee.exe` spellings, and `"${S:+$@}"`. A destination dcg cannot resolve is
  denied under both rule families, and a grant for one family does not hide
  the other (231ca344, 1850ae1a, 9ce33b7c, e2ea6b1b, e77f026b, 882eea6d,
  4de45eae, 191cad7d).
- **Writes whose destination comes from a variable or `git rev-parse` (#609,
  #613).** `f=~/.ssh/authorized_keys; echo x | tee -a $f` and
  `cp source "$(git rev-parse --git-path hooks)/pre-commit"` were allowed.
  dcg now follows literal values bound earlier in the same command and the
  `git rev-parse` path queries it recognises (`--git-dir`,
  `--git-common-dir`, `--absolute-git-dir`, `--git-path`), including linked
  worktrees, `core.hooksPath`, `-C` and `bash -c` bodies, and judges the
  resulting path under the existing credential, Git-internals and redirect
  rules. The query is never run. Paths such as `~/.ssh/known_hosts` stay
  allowed (12036e96, 4850e2da, e4e06296).
- **A variable used as the command runs what it holds (#540).**
  `X='git reset --hard'; $X` was read as one quoted program name, so the Git
  rule never saw it. Literal assignments now expand into argv the way the
  shell splits them; `"$X"` stays one argument. Splitting, globbing or
  interpreter flags dcg cannot predict require review, and rule grants and
  source spans stay with the command that needs them (29fb1a2c).
- **Program names in another case are judged like lower case.** On macOS and
  Windows, whose filesystems ignore case by default, `GIT reset --hard` runs
  git, but the packs and the shell analysis compared lower-case names and
  allowed it. Every command is now also read with recognised program names
  folded to lower case (through quotes, backslashes, directories and a `.exe`
  suffix), on every platform; arguments keep their case, and a heredoc
  delimiter is never folded. Allowlist entries and grants still bind to the
  command as written (5ce8e2b4, 53199ed9).
- **A `#` inside a word no longer hides the rest of the line.** dcg took a
  `#` after a blank inside `${…}`, after a carriage return or form feed, or
  right after a substitution's closing `)` for a comment, so in
  `echo ${x:- #}; rm -rf /` the command after it went unchecked. A `#` now
  starts a comment only where the shell starts one. Heredoc bodies also end
  where the shell ends them: an unclosed quote, `${` or backquote in a body
  line (`echo it's`) no longer swallows the commands after the terminator,
  and an unquoted delimiter joined across a backslash-newline ends the body
  as Bash does (786b5aed, 90648c46, d56aa46c).
- **A quoted `;`, `|` or `&` no longer hides later operands.** Filesystem
  rules that stay inside one command stopped at the separator byte even when
  it was quoted, so `mv "a & b" /etc /tmp/x`, `find "a;b" / -delete` and
  `rsync -a --delete "a & b" /tmp/src/ /etc/` were allowed while the same
  commands with a quoted space were denied. Those rules now run again with
  quoted and escaped separators masked; the extra pass can only add denials
  (2350e9bb).
- **ssh_config command options are judged.** `-o ProxyCommand=…`,
  `LocalCommand`, `KnownHostsCommand` and `RemoteCommand` on `ssh`, `scp` and
  `sftp` carry command lines that were never evaluated. They are now judged
  like the remote command, in every spelling OpenSSH accepts; a value that is
  only an expansion is denied as unverifiable (6bd0bede).
- **GNU tar helpers inside shell groups (#540).** Helper discovery now
  reaches `tar` invocations inside `( … )` and `{ …; }` with their original
  context. A write or state change earlier in the group, such as a redirect
  that overwrites a PostgreSQL checkpoint helper's input, stops the helper
  from relying on stale local-file evidence (7c50fa7b).
- **`xargs -I{}` keeps the command it runs.** The `-I` placeholder was
  blanked as data, so in `xargs -I{} chmod 777 {}` the rules took `chmod` for
  the placeholder value and lost the executed command, while the harmless
  `xargs -I{} echo chmod 777 {}` was attributed to `chmod`. The placeholder
  is no longer masked, and `xargs -I{} unlink {}` is judged like
  `xargs unlink` (b91648a1).
- **A safety regex that runs out of work is never an allow.** When a rule's
  backtracking budget ran out, warning or log policy, confidence scoring or
  the rebase-recovery exemption could still let the command through. Such a
  failure is now incomplete analysis: a proven denial elsewhere still denies,
  and otherwise the command is reviewed or blocked under the unverified
  policy (553263f1).
- **`system.services` blocks kernel module unloads.** An agent "fixed" an
  NVIDIA driver/library mismatch with
  `sudo modprobe -r nvidia_uvm nvidia_drm nvidia_modeset nvidia` over ssh;
  the kernel oopsed in the framebuffer console teardown, and every new pty
  and `ps aux` hung until the host was rebooted. With the pack enabled, three
  High rules deny `modprobe -r`/`--remove` (including clusters such as
  `-rf`), `rmmod`, and an unquoted remote unload
  (`ssh host sudo modprobe -r x`). The words as data
  (`grep -rn "modprobe -r"`, `echo rmmod`) are not matched (81fb9a39).
- **`system.permissions`: path aliases, `setfacl` and special bits.** With
  the pack enabled, recursive `chmod`, `chown` and `chgrp` of a protected
  system or home path spelled with `.`, `..` or repeated `/` (`/etc/.`,
  `//etc`, `/usr/../etc`) are denied like the plain path; a test run
  against the previous parser found 21 such bypasses. `setfacl` is parsed in full, in both GNU
  and BSD option order, so a later `--test` or `--help` does not undo an
  earlier protected recursive change and an ACL value is not taken for a
  target. Symbolic setuid and setgid modes are recognised in any letter
  order, an unresolved later argument keeps the alias and special-bit
  denials, and a grant for one rule leaves the others in force (b1aa2905,
  e272047a, 627a4272, deae3ee5).
- **`careful_company_running_windows.guardrails`: dcg's own state is harder
  to weaken (#610).** With the pack enabled, `dcg-policy-self-weakening` now
  also catches shell writes to the allow-once and pending-exception stores
  (redirects, `tee`, `cp`/`mv`/`install`, `sed -i`, `truncate`, `dd`),
  including configured store paths and literal `cd` changes; reads and
  unrelated writes stay allowed. Global options written before the
  subcommand no longer hide `dcg uninstall` or an allowlist grant, and an
  `--agent` value named `test` or `explain` no longer makes a mutating dcg
  command look like self-inspection (025d06a0, 07c53c96, a2b42bdf).

### Embedded code and heredocs

- **Dynamic execution in a quoted interpreter heredoc is read in that
  language.** With the shell reading gone, a Node, Python, Ruby or Perl
  program that ran decoded or computed source reached no check at all. `eval`,
  `exec`, `compile` with `exec`, `Function` and `new Function` including
  tagged templates, `instance_eval` and their kin now deny as
  `heredoc.<language>:dynamic_source` when dcg cannot read their source. A
  string literal is judged as source one level deep, so `eval("1 + 1")` stays
  allowed and a literal that runs a shell pipeline does not. That includes an
  `exec` of a literal that imports `subprocess` under another name, which
  0.15.3 allowed. In Python, JavaScript, TypeScript and Ruby each constant
  string inside the literal is also judged as a command. That second reading
  does not reach Perl literals, or strings with an interpolated field: `{x}` in
  an f-string, `${x}` in a template, `#{x}` in Ruby. A string split across `+`
  is judged a piece at a time. A name bound once to a
  literal at the top level
  counts as that literal, unless the body could rebind it unseen: `globals()`,
  `locals()`, `vars()`, `setattr`, a star import, a Ruby `binding`, JavaScript
  `with` or a write through `globalThis`, or the name inside a string. A
  reading that stops at a limit, an unfinished parse or an unproven Perl string
  boundary comes back `indeterminate`, not allowed. So does a quoted heredoc to
  an interpreter with no terminator line, when a candidate word is present. PHP
  and Go have no reader, so those bodies keep
  their 0.15.3 shell reading of `eval`. In the synthetic comparison above, this
  denies again 181 forms that run and that the change to quoted heredocs would
  otherwise have allowed. It scans what it can reach and no more: it runs only
  on quoted heredocs dcg has proved go to the interpreter, not on unquoted
  heredocs and not on inline `node -e` or `python3 -c`. Of 657 synthetic forms
  that run and that 0.15.3 also allowed, 431 stay allowed (63ca20f0).
- **A computed command given to a language's own process call is not read.**
  This limit is the same in 0.15.3, and the check above does not answer it. A
  literal dangerous command in these forms denies in both releases; a command
  built at run time is allowed in both. In Ruby: backticks, `%x`, `system`,
  `exec`, `spawn`, `IO.popen`, `Open3` and `open` with a pipe. In Perl:
  backticks, `qx`, `readpipe`, `system`, `exec` and `open` with a pipe. In PHP:
  backticks, `shell_exec`, `system`, `passthru`, `exec`, `popen` and
  `proc_open`. In Python: `os.system` and `subprocess` with `shell=True`. In
  Node: `child_process`. Also allowed in both releases: `eval.bind()` with no
  arguments; a form the shell reading misses in a body given to `deno run -`,
  such as `(globalThis as any).eval(x)`, because dcg has not proved that command
  reads stdin as its program and so does not read it as TypeScript; Python
  `eval` and `exec` spelled with compatibility characters, reached through an
  import alias, or taken from `__builtins__.__dict__` or `vars(builtins)`;
  Python `run = builtins.eval`, an escaped name in an `exec` literal, and a
  write through `f_globals` under a computed name; JavaScript
  `const run = globalThis.eval`, `globalThis.eval.call`,
  `Reflect.construct(Function, ...)`, `.constructor` taken as a value, and a
  `\u` escape in a property name; Ruby `::Kernel.eval`; PHP `create_function`;
  Perl `s///ee` and `do $file`. An aliased call has no end to chase, so dcg
  scans what it can reach.
- **Inline programs are read as the whole shell word (#570).** A `-c`/`-e`
  program was judged by its first quoted piece only, so a call after an
  embedded quote, as in
  `python3 -c 'import os; os.system('\''git reset --hard'\'')'`, or the same
  program double-quoted with escapes, was missed. The program word is now
  decoded in full, quote concatenation included, for `bash -c`, `sh -c`,
  Python, Node, Ruby, Perl, awk and osascript; a word that is not static
  stays partial and follows the unverified policy. A launcher inside another
  command's quoted operand (`tar -I 'sh -c "…"'`) is read from the decoded
  operand (3df42406, ec28682b, 091bddcc, 2d97d80c).
- **Deno and Bun process APIs and JavaScript template literals (#570).**
  `new Deno.Command("git", {args: [...]})`, `Deno.run`, `Bun.spawn` and
  `Bun.spawnSync` were allowed while the `child_process` twin of each was
  denied, and a template literal handed to an exec sink
  (`` execSync(`git reset --hard`) ``) was read as a fully dynamic value.
  They now get the same checks as `child_process`; an argv dcg cannot read
  (a spread, a computed key) is unverified, as it is for `spawnSync`
  (cadddd69, 5501d889).
- **awk commands are judged after awk's escapes.** The command in
  `system("echo x\ngit reset --hard")`, or with `\073` for `;`, read as one
  harmless `echo`. Commands awk runs (`system()`, `| "…"`, `"…" | getline`)
  are now decoded with octal, `\x` and control escapes first, and a pipe
  target whose `-c` string runs its stdin (`print … | "sh -c \"cat | sh\""`)
  is recognised as a shell (2d97d80c).
- **Strings that reach a shell from Python or JavaScript are checked
  (#544).** Literal substitutions (`$(…)`, backticks) carried through
  variables or opaque calls, and a static string passed to a literal Python
  `exec`/`eval` or JavaScript `eval` program that hands it to a shell sink,
  now go to the command evaluator with their own rule and allowlist identity,
  including escaped and quote-concatenated `-c`/`-e` spellings. Unreferenced
  strings, printed text, static argv and option values stay data; hoisted
  JavaScript declarations and ambiguous names withdraw the proof, and
  incomplete analysis cannot approve a command (467a3be3, f9e87482,
  b91648a1).
- **Inline programs stay checked inside compound commands (#544).** A
  literal Python or JavaScript program carried through a variable is still
  inspected next to another statement, a pipeline, a redirection, an
  environment assignment or supported trailing operands. Another shell
  consumer cannot claim the documentation exemption for it, and a later Node
  option that replaces the program cannot claim the earlier argument. Static
  argument arrays stay data (f9e87482).
- **Python `-c` source supplied by an expansion is reviewed (#538).** When an
  unresolved shell expansion supplies the whole `python3 -c` program, it now
  gets the inline-launcher denial. Python option ownership and outer quoting
  are followed, so literal or escaped dollar signs, statically resolved
  source and `-c` text passed as script arguments keep their treatment
  (f9e87482).
- **Python `subprocess` argv passed by name (#602).**
  `args = ['rm', '-rf', '/home/user']` followed by `subprocess.run(args)` was
  allowed, although the same list written inline is denied. When a sink's
  whole argv is a bare name, each list or tuple literal bound to that name is
  now read in its place, and pack rules see the command
  (`cmd = ['dd', 'if=/dev/zero', 'of=/dev/sda']`). Every literal binding
  counts, which errs toward denial; `cmd = ['git', 'status']` and
  `sys.argv[1:]` stay allowed (efbd488c).
- **More ways to reach `shutil.rmtree` are caught (#549).** The temp-path
  exemption accepted the temp root itself, so `shutil.rmtree('/tmp')` (also
  `/tmp/.`, `/private/tmp` and `/tmp/build/../..` spellings) passed as
  cleanup; only real descendants are exempt now. Also caught:
  `from shutil import rmtree as wipe`, `getattr(shutil, 'rmtree')(…)`,
  `shutil.__dict__['rmtree']`, `rmtree.__call__`, a default argument
  `def f(remove=shutil.rmtree)`, and a `tempfile.mkdtemp()` result after
  `tempfile`, `os` or `os.path` was rebound or patched. Literal temp
  descendants stay allowed, now including adjacent literals such as
  `'/tmp/' 'build'` (00a1c8b5, ecf3fc08, dec8bcb4, 9ca6ddef, 869dcb3e,
  99308253, f339fae1).
- **Scripts a heredoc writes and a program then runs get language checks
  (#540, #583).** A quoted heredoc written by `tee` to a literal file and run
  by a supported interpreter is now checked like one written by `cat`. The
  written Python or Node script stays checked when the interpreter gets flags
  or script arguments, and when the run is chained on the heredoc line:
  `cat > a.py <<'EOF' && python3 a.py` with `shutil.rmtree('/home/user')` in
  the body was allowed and is now denied. Append mode, dynamic paths and
  extra consumers keep conservative analysis (7c50fa7b, a2b42bdf, 1b2da8c3).
- **A heredoc is inert interpreter source only when the interpreter reads
  its program from it (#560).** With `python3 -c '…' <<'PY'` or
  `python3 script.py <<'PY'`, the program can read the body and run it as
  shell (`os.system(sys.stdin.read())`), so such a body keeps its shell
  checks (a42c2847).

### False positives fixed

- **No longer blocked: the four replayed commands 0.15.3 denied.** The
  replay of real agent commands (see Known issues) found four that 0.15.3
  blocked and 0.16.0 allows. Each is a false positive fixed since 0.15.3,
  and a destructive neighbour of each is still denied by both versions:
  - A dynamic `-C` path followed by a literal subcommand other than
    `branch`, such as `git -C $dir apply $S/x.patch`, was denied as
    `core.git:branch-dynamic-token`. `git -C $dir branch -D $name` and
    `git -C $dir reset --hard` stay denied (#597, 5c060064).
  - An append to a dynamic path, such as `cargo test 2>>$S/test.err` or
    `>>"$LOG"`, was read as a truncating redirect and denied as
    `core.filesystem:redirect-truncate-dynamic-path`. `2>$S/test.err` stays
    denied (#575, f6fdf447).
  - A `python3 - <<'EOF'` body whose string literals hold Rust code, with
    an apostrophe in a comment and a `collect::<Vec<_>>()` call, was read
    with the shell's quoting once any pack keyword appeared in it, and the
    `>(` was denied as `heredoc.posix:process-substitution`. The same body
    given to `bash`, and a real `>(rm -rf …)`, stay denied (#560, #591,
    db83e37a, 9b55141b).
  - An `umount` with no `-f` whose mount path contains `-nfs`, seen as the
    quoted argument of `dcg explain`, was denied as `system.disk:umount-force`.
    `umount -f` stays denied (#548, f6fdf447, 644aa608).
- **The quoted command given to `dcg explain` or `dcg test` stays data with
  `2>&1`.** dcg only analyses that argument and never runs it. 0.15.3
  already allowed `dcg explain "sudo umount -f /mnt/x"`, but adding `2>&1`,
  alone or before a pipe, made it judge the argument as the command being
  run, and deny it. It is now allowed with the redirect too; the same
  command run directly, or piped into `sh`, stays denied.
- **`unlink`, `mkfs`, `mkswap` and `wipefs` judge the program that runs
  (#550, #600).** These rules matched the tool's name anywhere on the line,
  so `ob sync-unlink`, `foo --unlink`, `find . -name unlink`,
  `which mkfs.vfat mkfs.ext4`, `man mkswap wipefs` and
  `ls /sbin/mkfs.vfat` were refused. They now judge the program a segment
  runs, quoted or path-prefixed, through `sudo`, `env`, `timeout`,
  `find -exec`, `xargs`, `flock`, `doas`, `parallel` and `busybox`, and
  through `ssh`, `toybox`, `docker`, `podman`, `nerdctl`, `kubectl`, `oc`,
  `lxc` and `incus`. Launchers whose grammar dcg does not model (`watch`,
  `strace`, `chroot`, …) expose every operand (3e78579f, e7d9de8e, 644aa608,
  2b725878).
- **Docker and Podman force removal needs a real `-f` (#548).**
  `docker rm probe-xf`, `docker image rm cve-followup/web:1.2` and
  `docker network rm probe-net && grep -f patterns.txt file.txt` were read
  as force removals. The flag must now be an option word of that `docker` or
  `podman` command; `docker rm c1 -f`, `-vf`, `--force` and Bash's `$'-f'`
  still match. `umount -f` is scoped the same way (f6fdf447, 644aa608).
- **Home-directory and Trash `mv` with `;`, `|` or `&` in a quoted name
  (#552).** Any quoted operand containing one of these characters defeated
  the exemptions, so `mv "/Users/u/Documents/a & b.txt" ~/.Trash/` was
  denied while the same name with a space was allowed. Quoted separators are
  now file-name bytes there; unquoted ones, backslash escapes, home roots,
  dotfiles and `..` are checked as before (45277d46, 414d1d7b).
- **Assignment-only commands bind every name (#574).** `B=/tmp/b T=/tmp/t`
  stored `/tmp/b T=/tmp/t` as the value of `B` and lost `T`, so later
  redirects into `$T` were denied. Each word is now its own binding, and
  `read` changes only the names it reads (`S=/tmp/x; read x;
  cat a > "$S/o"` keeps the proof for `S`) (f6fdf447).
- **`rm -rf` of a literal temp path inside `sh -c` (#576).**
  `sh -c 'rm -rf /tmp/probe'` and `bash -c 'rm -rf /var/tmp/probe'` were
  denied as `core.filesystem:rm-rf-root-home` although the same text is
  allowed at top level and through `eval`, `sudo` and `ssh`. A single-quoted
  script that is one literal `rm` of `/tmp` or `/var/tmp` descendants now
  gets the same exemption; temp roots, traversal, globs, expansions, extra
  commands and outer redirects stay denied (bb3a7d19, 418cb2dc, 0e40cc0f).
- **Temporary directories over ssh and under `TMPDIR` (#554, #590).**
  `ssh h 'T=$(mktemp -d); echo x > $T/s'` is judged like the same script run
  locally. Paths spelled literally under the `TMPDIR` dcg started with
  (macOS's `/var/folders/…/T/`, for example) satisfy
  `redirect-truncate-dynamic-path` the way `/tmp` paths do; `$TMPDIR` itself
  is still not trusted, and home, system, credential and symlinked roots stay
  denied (0e40cc0f, a2b42bdf).
- **`git -C $dir` followed by a read-only subcommand (#597).**
  `git -C $r log main $b` (and `diff`, `rev-list`, `merge-base`, `cherry`)
  was denied as `core.git:branch-dynamic-token`, on the theory that `$r`
  could split into `dir branch` and `$b` into `-D`. A literal subcommand
  after the option value now decides; `git -C $r branch $b`, and a splitting
  path followed by a flag, an expansion or an unknown word, stay denied
  (5c060064).
- **Commit-message files copied with `scp` or `ssh` stay data (#543).** A
  later `scp` or `ssh` reference made a quoted heredoc written to a file look
  executable, so ordinary prose beginning with `eval` reached the eval
  scanner. The whole literal write, commit and transfer workflow is now
  proved first, renamed copies included, and literal numeric ports
  (`-p 2222`, `-P 2222`) are accepted. Unknown consumers, expansions,
  pipelines into a shell, custom transports, and transfers onto executables,
  protected files or Git hooks keep their checks (1e1a0df0, f9e87482).
- **Quoted `flowctl` receipt text stays data (#538, #540).** Complete static
  `flowctl gate check` and `gate receipt` operands can hold quoted shell
  punctuation without triggering destructive-command rules, including when
  `FLOWCTL` is a variable. Live expansions, incomplete words, unknown
  options, redirects and later commands keep their checks (29fb1a2c,
  f9e87482).
- **Python and Node heredocs that only build and print text (#544, #586).**
  Backticks in strings of a quoted `python3 -` or `node -` heredoc were put
  back into the shell scan, so documentation edit scripts matched Git
  branch-deletion rules. When dcg proves the program is straight-line code
  that builds strings, prints them and reads or writes files through
  `open`/`fs`, those literals are masked from the shell view. If it opens no
  file at all, every literal is data, so text that merely spells a command
  (a `curl` upload line in #586) no longer matches its pack. Where the
  printed text goes (a pipe into a shell, a substitution, a redirect into a
  profile or cron file) is judged as before (c255094a, 78a965bf).
- **Quoted interpreter heredocs are not parsed as Bash (#560, #591).** A
  `python3 - <<'EOF'` or `node - <<'EOF'` body containing an apostrophe and a
  backtick, `<(` or `>(`, regex literals, tuples or many shell-looking
  strings could be read with the outer shell's quoting or as substitutions.
  When dcg proves the interpreter reads the body as its program, the body is
  kept out of outer-shell syntax, and its strings count as shell commands
  only with execution evidence. That now also holds after `cd dir &&`, with
  Python run-mode flags or program arguments, and with commands after the
  heredoc when its output reaches only the terminal. A quoted `cat` body
  written under `~` no longer counts as input to a following `python3 -`
  heredoc (#591). Output piped to a shell, scripts written and then run, and
  destructive strings behind a stray quote stay denied (efd67d2f, db83e37a,
  11ca1062, 1a13a629, 9b55141b).
- **Quoted heredoc delimiters written in pieces (#544).** `<<D\OC` and
  `<<D'OC'` now mark the whole delimiter as quoted in both the extractor and
  the bundled Bash parser, so the body is literal text and the commands after
  its terminator stay visible. Unsupported delimiter syntax cannot pick a
  shorter terminator (467a3be3).
- **A quoted body written to a file holds no live commands (#604).** In
  `cat > f <<'SH'`, a body line such as `X=$(pwd)` followed by
  `trap x EXIT` was read as a deferred command and refused as incomplete
  analysis, and a `python3 - <<'PY'` heredoc inside the body was judged as a
  program about to run. Both are now data. The same body piped to a shell,
  run as a file, sourced or written to `~/.bashrc` keeps its checks
  (f4b71bcd).
- **`cd` before a written script, and a consumer on the heredoc line
  (#583).** `cd client && cat > f <<'EOF' … EOF` followed by `node f`, and
  `cat > f <<'EOF' && node f`, read every JavaScript arrow in the body as a
  truncating redirect. A literal `cd` with one plain directory, and exactly
  one `&& <interpreter> <same file>` on the heredoc line, now keep the proof
  that the body is the program that runs; a shell consumer, `||`, pipes and
  longer chains do not (4f83afa7, 1b2da8c3).
- **Python `tar` argv built from module constants (#562).**
  `subprocess.Popen(['tar', '-cf', '-', '-C', src, name])` with `src` and
  `name` bound once at module level to a string or `Path('…')` was denied as
  `core.filesystem:tar-exec-unverified`. In straight-line programs such
  constants now resolve to their literal value, for archive programs only; a
  constant that is itself a helper option still denies, and shell or
  interpreter code arguments are never resolved. A replay of 44,471 commands
  changed exactly the two reported verdicts (35a6b333).
- **Python call text inside strings and comments (#601).** An edit script
  that quotes `subprocess.run([…` in a search or replacement string, or
  mentions it in a comment, was refused as an unverified exec-sink call.
  Comments and plain string literals are now read as text unless the program
  can run a string (`exec`, `eval`, `compile`, `subprocess`, `importlib`,
  …); destructive literal argv in a string still blocks (66e108c9).
- **A variable bound to a literal interpreter path (#608).**
  `PY=/usr/bin/python3; $PY -c '…'` was denied as an obfuscated inline
  launcher, while the literal command was judged by its program. The bound
  interpreter is now read like the literal one: a harmless program is
  allowed, a program that runs `shutil.rmtree` is still denied, and an unset
  variable, a binding that carries its own `-c`, or a command-substitution
  binding stays an unverified launcher. The same binding inside a
  `bash -c` or ssh script is not resolved yet; see Known issues (5f6c4117).

### Custom packs

- **Custom rules see executable substitutions inside prose arguments
  (#614).** Custom rules and their keyword selection can now match active
  backticks and `$()` inside GitHub CLI bodies, Git messages, Beads Rust
  descriptions and other registered data arguments, after dcg has checked
  the inner command. Inert prose, single-quoted or escaped markers and
  checked producer output stay masked, and source spans, safe-pattern
  authorization, rule allowlists and built-in checks are unchanged. A fully
  quoted `--message=value` stays data for the Git rules (f5a5f7fa).
- **External packs are selected by the program a command runs (#592).** An
  external pack runs only when one of its keywords is present, and the gate
  read the command text, so a program reached through a variable, a
  substitution, a glob, a brace expansion, `$"…"` quoting or quotes inside a
  launcher's operand (`xargs my''tool`) skipped the pack entirely. Selection
  now also resolves each segment's program through wrappers and launchers,
  with quotes and escapes removed, and evaluates every enabled external pack
  when a segment's program cannot be known. The `time`, `timeout` and `chrt`
  parsers no longer take an option word for the program or the duration
  (`time /opt/bin/tool`, `timeout -vk 5 10 prog`), which had made dcg resolve
  the wrong program. In a proven POSIX command, a word written with quotes
  inside it (`zap''all`) is matched as the word the shell passes (bc01a991,
  3d1bfe2b, b33f3ef5).
- **Keyword-less external packs apply inside nested shell bodies.** An
  external pack with no keywords was not enforced in an executable nested
  body such as `bash -c '…'`; it now is, while inert data stays masked
  (553263f1).

### Allow-once and allowlists

- **Exact allow-once grants for quoted interpreter commands can be redeemed
  (#599).** A grant for `'/usr/bin/python3' -c 'print(1)'` was never used:
  the obfuscated-launcher check denied the command before the grant lookup
  ran. Such grants are now looked up first, also when the command sits inside
  an alias or a trap. Explicit block overrides still win, a grant matches
  only its original bytes in its directory scope, and it is used once. Of 16
  exact-grant cases, 0.15.3 honoured 6; this release honours all 16
  (deff5c07, 07c53c96).
- **Stored grants and pending codes are validated when read (#610).**
  Records with an unsupported schema, a malformed or future timestamp, or a
  lifetime longer than 24 hours are skipped and later pruned without
  disabling valid neighbours, and a grant is expired at its expiry
  timestamp. Scope uses the request's working directory, resolved so `..`
  and symlinks cannot escape it. A project grant must name an existing
  repository root, cannot cover a filesystem root, and stops at nested
  repositories, submodules and worktrees; an unknown request directory
  cannot borrow the hook process's own (82423efc, 025d06a0).
- **Grants match the request as it was sent.** Whole-command allowlist
  entries, allow overrides and allow-once grants are compared with the
  original request through child extraction, detection rewrites, case
  folding and policy replays, so a command dcg derived from another cannot
  match a grant meant for the original. Rule grants still cover only their
  own findings (c4d3ad3d).
- **Interpreter callbacks keep their own rule ownership (#544).** A command
  in a callback, an assignment or an argument's side effect could inherit the
  already-checked status of the enclosing execution call, so an allowlist
  entry for that outer sink also covered it. Such commands now keep their own
  rule and need their own grant; static argument arrays and option values
  stay data (29fb1a2c).

### Windows and PowerShell

- **Python heredocs no longer switch on the Windows packs on Linux and macOS
  (#569).** A regex such as `r'[^\n]{0,40}(x|y)'` or a word such as
  `install-l` in a quoted `python3 - <<'PY'` body looked like PowerShell, so
  the hook activated `windows.*` and denied the program as
  `windows.filesystem:windows-filesystem-semantic-unverified`, depending on
  the body's length; `dcg test` disagreed. On a non-Windows host, a quoted
  heredoc that a non-shell interpreter provably reads as its program no
  longer activates those packs, unless the command names `pwsh`,
  `powershell` or a `.exe` program. As a result
  `os.system("echo & rd /s /q C:\Users")` in such a heredoc is allowed there,
  because `/bin/sh` has no `rd`. When `windows.filesystem` is enabled and a
  command exceeds its statement bound, the answer is now indeterminate
  instead of a misattributed denial (39f68574).
- **PowerShell: chained dcg diagnostics are allowed, and an alias cannot
  borrow dcg's self-inspection mask (#584).**
  `& 'C:/example/dcg.exe' test --help; & 'C:/example/dcg.exe' config --format json`
  was denied because the mask left the call operator `&` behind; it is now
  masked with the call. A command that can rebind the `dcg` name
  (`Set-Alias dcg Remove-Item`, functions, `iex`, `Import-Module`, also when
  split with Unicode quotes) gets no mask, so
  `Set-Alias dcg Remove-Item; dcg test -Recurse -Force <dir>`, which was
  allowed, is denied. Dot-sourced script blocks (`. { … }`) are now judged
  as running their body (a79ef24c, 76a7df24).
- **`dcg test` and `dcg explain` use the Windows packs for Windows dialects
  (#589).** On Linux and macOS, `dcg test --dialect cmd` and
  `dcg explain --dialect ps` used only the host's packs and could report an
  allow that the live Windows hook denies. Explicit Cmd and PowerShell
  dialects, and recognised Windows syntax in the unknown dialect, now enable
  the default Windows packs; configured exclusions and per-run overrides
  still apply (cb746887).
- **Git Bash `cmd //c` is read as `cmd /c` (#561).** MSYS2 rewrites a
  leading `/c` as a path, so Git Bash users write `cmd //c` or `cmd //k`.
  From a POSIX shell these, with preceding host switches, are now read as
  `/c` and `/k` and the payload is judged as Cmd; native Cmd and PowerShell
  are unchanged, and unknown doubled switches still fail closed (0555a06f).
- **No native ARM64 Windows build in this release.** v0.16.0 publishes no
  `dcg-aarch64-pc-windows-msvc.zip`. ARM64 Windows gets the x64 build under
  emulation until a release with a native ARM64 run: `install.ps1`, which
  `dcg update` also runs on Windows, falls back to the x64 zip with a
  warning. v0.15.3 had a native ARM64 zip.

### CLI

- **`dcg doctor` warns about unrestricted allowlist grants (#545).** An
  active whole-rule grant with no working-directory restriction and no
  expiry now produces a warning naming the rule, the layer and file, the
  reason and any recorded author or timestamp; destructive filesystem and
  Git grants are marked high risk. Path globs that match every directory
  (`**/`, `**/*`, `**/**`, or an equivalent root path) count as
  unrestricted. Project, user and system layers are covered, and warnings
  still show next to parse errors. Doctor changes nothing, including under
  `--fix`, and the JSON v1 output and warning-only exit status are unchanged
  (d7c2e70d, 2c7c0156).
- **A fallback denial names the rule that owns the text.** When
  embedded-code analysis cannot finish, dcg scans the whole command
  conservatively. A destructive command next to such a program was then
  reported as incomplete embedded-code analysis, and the suggested remedy was
  to waive that backstop. The command is now also checked by the packs
  alone, and their denial (`core.git:reset-hard`, for example) is the
  reported verdict; otherwise the fallback denial stands. Either way the
  command is denied (a6f82fe6).
- **Timeout reasons say where the time went (#571).** An indeterminate
  answer now ends with the stage and phase that ran out, the elapsed wall
  time and the process CPU time, for example
  `(stage: evaluation, phase: regex_compile; elapsed 1152ms, process CPU 91ms)`.
  Low CPU against high wall time means the host did not schedule dcg; CPU
  close to wall time means the input was slow to analyse (cd3d3c25).
- **Copy-safe hints in denials.** The suggested `dcg explain -- …` command
  is printed only when every argument is a plain literal, so copying it
  cannot run an expansion or change quoting. Other commands are pointed to
  `dcg test --stdin --explain`, with a bounded JSON preview; the warning
  footer follows the same rule (ad98f9f4).
- **The Trash advice says which moves it covers (#605).**
  `rm-rf-root-home` and `mv-sensitive-source-root-home` suggested
  `mv <path> ~/.Trash/` for any path, but the Trash exemption admits only
  sources under a home or temp directory and relative paths, so following the
  advice for `/opt/<x>` led to a second denial. Both explanations now name
  the sources it covers. No rule changed (b4aaf0bb).
- **`DCG_PROFILE=1` prints hook phase timings.** Set on a single hook
  invocation, it appends one `DCG_PROFILE ` JSON line to stderr with
  per-phase wall times and call counts, without command text. See
  `docs/performance-issue-555.md` (fb60af11).

### Performance

- **Read-only commands with inert redirections skip pack work (#571).**
  `ls 2>/dev/null` selected `core.filesystem` and `system.disk` and compiled
  both, although no rule in either can match a redirection to the null
  device; on a busy host that pushed read-only commands past the hook
  deadline. Pack selection now ignores redirections to or from `/dev/null`
  and descriptor duplication when every redirection on the line is of that
  kind; the selected packs still match the original text. Median CPU per
  hook run: `ls 2>/dev/null` 36.3 to 9.6 ms, `ls 2>&1` 23.8 to 9.6 ms,
  `cargo build --release 2>&1 | tail -5` 24.8 to 10.1 ms. A replay of 44,471
  commands gave identical verdicts (cd3d3c25).
- **Large heredocs cost less to check (#555).** The hook no longer repeats
  work on a big `python3 - <<'EOF'` or `node - <<'EOF'` program: ast-grep
  rules compile lazily per language and each AST is walked once, stdin
  provenance is not rescanned for every reader, and completed heredoc
  extractions and documentation-mask analyses are reused within a command.
  Analysis limits for interpreter heredocs now scale with the program, so
  benign 600 to 1,000-line Python and JavaScript heredocs finish within
  them, and the fork-bomb rule no longer exhausts its search on long programs
  full of function calls. The 256 KiB source cap still bounds the work
  (fb60af11, ca1b3dcb, 50c3580d, eff12d30, b6f4a498, 1475a05f).
- **The guardrails preset has a slower tail than in 0.15.3.** With the
  careful_company guardrails preset, p99 hook latency rose about 12% (143 →
  161 ms) and p95 about 9%. Median and total fell (median 54.5 → 48.8 ms).
  The default packs are faster at every percentile; the slower tail is long
  commands that are allowed anyway, mostly multi-line heredoc bodies.

### Command history and logs

- **The history size cap is enforced against what SQLite committed.** The
  cap was checked against the main database file's length, which misses
  pages still in the write-ahead log and growth by another connection; in
  one probe a 1 MiB cap was accepted while the database held about 2 MiB.
  Writers now check the page limit SQLite enforces inside every write
  transaction, and opening the database no longer forces a truncating
  checkpoint (418918d9, 8d1e50d7, 7d48fed8).
- **History writes neither repeat nor silently lose rows (#433).** After a
  failed batch fell back to row-by-row inserts, recovery could insert the
  already-committed rows again, and an insert inside an unfinished
  transaction could be counted as written. Recovery now resumes after the
  committed rows and rolls back before reopening. The writer's queue is
  bounded at 4,096 entries and 16 MiB of pending text, and shutdown is never
  blocked by it (98459f37, 70e203d5, e234e926).
- **Full log redaction covers every persisted field (#585).** With
  `[logging.redaction] mode = "full"`, free-form reasons, caller labels,
  audit paths, and allow-once command hashes and short codes still reached
  the log files and could reveal command content. They are now replaced
  (`[REDACTED]`, `Diagnostic details redacted.`), while decisions, rule IDs,
  timestamps and timings stay. Allow-once audit events, management actions
  and the legacy `[general] log_file` follow the same policy (97e5364e,
  d4746536).

### Installers

- **The one-line installer runs on stock macOS again, and says when it needs
  bash (#587).** A change made after 0.15.3 put `case` statements inside a
  command substitution, which macOS's `/bin/bash` 3.2 cannot parse, so
  `curl … | bash` stopped before installing anything. The snippet is now
  read without a command substitution, and the block written to `~/.bashrc`
  or `~/.zshrc` is byte-identical, so existing installs are not rewritten.
  `install.sh` and `uninstall.sh` piped to a shell other than bash (dash,
  zsh, ksh and others) now exit with the bash one-liner to use instead of
  failing on `set -o pipefail`, and `install.sh` leaves POSIX mode when bash
  runs it as `sh` (8eca632c, f9374e5a).
- **The installer reads the latest version from one-line API responses.**
  When GitHub's API returned minified JSON, `install.sh` took the release
  body for the version. It now extracts `tag_name` and requires a
  version-shaped tag (37874bd2).
- **v0.16.0 ships Minisign signatures only (key 69B3955C8D2E62A8); there are
  no `.sigstore.json` bundles this release.** The installers verify Minisign
  when the `minisign` tool is on PATH (`--require-minisign` or
  `-RequireMinisign` makes it required) and skip the missing bundle with a
  warning. The SHA-256 check stays mandatory.
- **Canary.** Before the fleet roll, v0.16.0 ran as the live hook on one busy
  agent host for 60 min (80 commands): no hook errors, and replaying those
  commands through 0.15.3 found no command that 0.15.3 denied and 0.16.0
  allowed.

### Dependencies

- **Security and routine updates.** `rustls` 0.23.46 (RUSTSEC-2026-0346 to
  0349), `rustls-webpki` 0.103.16 (RUSTSEC-2026-0382), `webpki-roots` and
  `webpki-root-certs` 1.0.11 (RUSTSEC-2026-0381, RUSTSEC-2026-0383),
  `ctutils` 0.4.7 (RUSTSEC-2026-0385) and `pulldown-cmark` 0.13.6
  (RUSTSEC-2026-0414); `cargo audit` now reports only the unmaintained
  `unsafe-libyaml` warning, through `serde_yaml`. Routine bumps: `tokio`
  1.54.1, `serde_json` 1.0.154, `toml` 1.1.8, `toml_edit` 0.25.17, `libc`
  0.2.191, `self_update` 1.3.1, `schemars` 1.2.3, `sha2` 0.11.1, `smallvec`
  1.16.4 and `winresource` 0.1.34. `ast-grep-core` stays at 0.45.3 to match
  the vendored language adapter (bab32ea5, c0d206d7, 82df7311, 9c90d059,
  607e9272, f655ead5, 9d76299f, cdf17b49).

### Known issues

- **Replay of real agent commands.** 8,000 recent shell commands from real
  agent sessions were replayed through `dcg test` against 0.15.3 and this
  release on an idle host. 0.16.0 blocks 11 that 0.15.3 allowed (0.14%) and
  allows 4 that 0.15.3 blocked, all four false positives fixed since 0.15.3
  (listed under False positives fixed); the candidates held back on
  2026-10-14 and 2026-10-23 newly blocked 66 and 63 of 8,000. Of the 11, two
  are intended (a PowerShell script block read from stdin over ssh, and
  `-EncodedCommand` taken from a variable), one is arguable (a `>` with a
  dynamic target inside an ssh `bash -c` loop), one is an ssh script with an
  unterminated backtick that the remote shell cannot parse either, and seven
  are false positives, listed below. On a heavily loaded host, slow
  evaluations can also come back `indeterminate`, which blocks.
- **A Python heredoc that runs source it read at run time.** A body that
  passes text read from a file to `exec`, such as `exec(open(path).read())`
  or a slice of it, is denied as `heredoc.python:dynamic_source`. One of the
  8,000 replayed commands did this, to reuse a helper script, and it was
  harmless. dcg cannot tell that from an attack: the source is not in the
  command, so there is nothing to read.
- **An `eval` of a string built at run time, in a body dcg does not read.** In
  a quoted Perl, Python, JavaScript or Ruby heredoc of more than 10,000 lines
  (`heredoc.max_body_lines`), and in a quoted Python or Ruby heredoc past the
  tenth heredoc in one command, dcg does not read the body, and such a call
  comes back `indeterminate`, wherever it is in the body: a client with a
  review prompt asks, any other client blocks, and
  `general.unverified_decision = "deny"` denies. For a body of more than
  10,000 lines, with the default configuration, 0.15.3 denied such a call in
  Perl and JavaScript only because of a shell-word match on an `eval` that
  starts a shell command, at the start of a line or after a `;`, which also
  blocked harmless code such as `eval("1 + 2")`. In Python and Ruby it asked
  only because its 1000 ms clock ran out on such a body. Past
  `heredoc.max_body_bytes` such a call is still denied in all four languages,
  and past the tenth heredoc in Perl and JavaScript. In a body dcg reads, such
  a call is denied as `heredoc.<language>:dynamic_source`.
- **More than 128 `eval` calls on literals in one quoted interpreter heredoc
  come back `indeterminate`.** A Perl, Python, JavaScript or Ruby body with
  more than 128 calls such as `eval "1"` is more than dcg reads, so it asks or
  blocks. 0.15.3 denied these in Perl, JavaScript and Ruby, and allowed them
  in Python. A call whose source dcg cannot read still denies, wherever it is
  in a body dcg reads. Past a body limit, where dcg does not read the body, it
  comes back `indeterminate`.
- **The word `copy` in a script, with the opt-in guardrails pack.** With
  `careful_company_running_windows.guardrails` on, a harmless script that uses
  the word `copy`, such as `copy.deepcopy` in a Python heredoc, can come back
  `indeterminate`. The pack's `agent-hook-config-overwrite` rule reaches its
  regex work limit, and dcg treats an unfinished check as unverified, so a
  client with a review prompt asks and any other client blocks. Two of the
  8,000 replayed commands did this, at 1.9 and 2.5 KB, both with that pack on.
  The default packs are not affected. The rule is unchanged from 0.15.3; since
  025d06a0 the pack reads anything that might write, so this rule now reaches
  these commands. To get past it, approve the prompt, run the script from a
  file, or allow the exact command with `dcg allowlist add-command`. No
  allow-once code is offered for an `indeterminate`, and raising
  `hook_timeout_ms`, which the message suggests, does not help: this is a work
  limit, not a clock.
- **A long heredoc of one repeated harmless line can come back
  `indeterminate`.** On a body of about 60 KB, such as 7,875 lines of
  `"nope";` given to `perl -`, the default fork-bomb rule can use up its regex
  work limit. dcg treats an unfinished check as unverified: a client with a
  review prompt asks, any other client blocks, and
  `general.unverified_decision = "deny"` denies. 0.15.3 counted an exhausted
  search as no match and was slower on these bodies: it asked from about 30 to
  40 KB, when its 1000 ms clock ran out. The limit is unchanged from 0.15.3.
  The message suggests raising `hook_timeout_ms`, which does not help: this is
  a work limit, not a clock (553263f1, 1475a05f).
- **A quoted interpreter heredoc near the 64 KiB command limit takes longer to
  check.** A body of about 60 KB takes about 0.3 to 0.5 s on one test host,
  against about 0.04 s in 0.15.3: 0.3 s for 6,000 lines of `eval "1";` given
  to `perl -`, and 0.5 s for 5,500 lines of `eval("1");` given to `node -`.
  0.16.0 reads a quoted Perl, JavaScript or Ruby body as its own language
  (63ca20f0, #544, #560) and runs its full pattern pass over it. 0.15.3 read
  the body as shell and stopped at its first match, which is why it denied
  harmless bodies such as 100 lines of `eval "1";`. A command over 64 KiB is
  not evaluated by either version: it asks or blocks at once.
- **Hook input over `max_hook_input_bytes` is allowed, as in earlier
  versions.** Hook input larger than `general.max_hook_input_bytes` (256 KiB
  by default) is allowed with an audit warning unless dcg finds a command in
  it that it denies or asks about. A quoted Python, JavaScript or Ruby heredoc
  of 320 KB that calls `eval` or `exec` on a string dcg cannot read makes the
  hook input that large, so it is allowed this way wherever the call is, by
  0.15.3 as well; with the limit raised, the same command asks.
  `general.fail_closed = true` (or `DCG_FAIL_CLOSED=1`) denies such input.
- **A heredoc with no terminator beside one that runs unproven code.** A
  closed `python3 <<'A'` heredoc whose body is `exec(x)`, followed in the same
  command by an interpreter heredoc that never ends, comes back
  `indeterminate`; 0.15.3 allowed it. A client with a review prompt asks, any
  other client blocks, and `general.unverified_decision = "deny"` denies it
  everywhere. The message says dcg could not finish "within 1000ms" and
  suggests raising `hook_timeout_ms`, but no clock ran out (the check takes
  about 70 ms) and raising it does not help: the cause is the
  `unterminated_interpreter_stdin` named in brackets
  (bd-indeterminate-reason-wording-jcpy).
- **A harmless `perl -pe`, `perl -ne` or `ruby -pe` filter on a pipe (#611,
  #624).** `tail -n 3 x | perl -pe 's/foo/bar/' | cut -c1-130` is denied as
  `heredoc.posix:pipeline-consumer`, in 0.15.3 as well. The rule cannot simply
  skip inline code, because an `/e` flag makes a substitution executable.
  With no pipe, `perl -pe '…' file` is allowed.
- **An ssh script loses the home-directory `mv` exemption (#620).**
  `ssh h 'mv -n /home/u/work/x /home/u/work/x.old'` is denied as
  `core.filesystem:mv-sensitive-source-root-home`, while the same `mv` typed
  locally is allowed. 0.15.3 did not evaluate ssh scripts without a pack
  keyword (#551); `bash -c '…'` already gave this denial in 0.15.3.
- **A quoted `>` in an argument of an unresolved command word
  (#621).** `$G grep -n "-> Result<Performance\|Performance {" src` is
  denied as `core.filesystem:redirect-truncate-dynamic-path`. With `G=git`
  bound earlier in the same command, or with `git` written out, it is
  allowed.
- **A literal interpreter binding inside `bash -c` or ssh (#608).**
  `bash -c 'PY=/usr/bin/python3; $PY -c "x = 1"'` and the same script sent
  through `ssh h '…'` are still denied as
  `heredoc.posix:inline-launcher-unverified`. 0.15.3 allowed them only
  because it did not evaluate such scripts without a pack keyword (#551).
  The top-level form is fixed in this release.
- **Shell punctuation inside quoted Python heredoc literals (#544, #560).**
  Three replayed Python heredocs whose string literals contain backticks or
  other shell syntax are still denied. A `\"` outside a string in a quoted
  Python or Node heredoc comes back `indeterminate` in about 50 ms; Python
  could not run such a body either.
- **`while IFS= read` with an unquoted path variable (#566).** One replayed
  loop is denied as `core.filesystem:credential-file-write`.
- **An inline-code flag behind a variable command word (#622).**
  `G=git; $G log -p -1 | tail -5` is denied as
  `heredoc.posix:inline-launcher-unverified`, in 0.15.3 as well: `-p` is
  read as an interpreter's inline-code flag even though the binding names
  `git`.
- **Tests that fail at this tag (#623).** On a machine with no dcg
  configuration, nine tests in dcg's own suite fail. Three expect the deny
  that the unquoted heredoc change in Behaviour changes removed, so in these
  a command runs that the test says must stay denied:
  `cross_pack_true_positive_controls_still_deny`,
  `executing_receivers_and_expanding_bodies_stay_denied` and
  `unquoted_delimiter_with_command_substitution_stays_denied`. That conflict
  between e4e06296 and these tests is open. A fourth,
  `literal_command_queries_and_quoted_wrapper_operands_remain_harmless`, is
  an over-block new in this release: a `command -pv tee` with a path in a
  variable split on `IFS` is denied as `credential-file-write` (4850e2da). The
  other five are over-blocks or a different rule name. Four of those decide
  exactly as 0.15.3 does:
  `repro_313_powershell_read_only_false_positives` —
  `escaped_dcg_options_keep_agent_values_and_inspection_arguments_as_data`,
  `escaped_dcg_syntax_cannot_hide_guardrail_changes` and
  `native_agent_argument_boundaries_are_dialect_specific` (with
  `--dialect unknown`, a PowerShell backtick in a dcg command is read as a
  POSIX substitution and denied as `heredoc.posix:substitution-unverified`),
  and `cli_e2e` —
  `custom_pack_loading_tests::exact_command_grants_do_not_reappear_after_detection_rewrites`
  (upper-case PowerShell `GIT RESET --HARD` is denied as
  `core.git:git-alias-semantic-unverified` rather than `core.git:reset-hard`).
  The fifth is new in this release:
  `global_options_preserve_inspection_and_argument_data` expects
  `dcg --agent='dcg --robot allow-once abc --yes' allowlist list` to be
  allowed, as 0.15.3 did. With the opt-in
  `careful_company_running_windows.guardrails` pack it is now denied as
  `dcg-policy-self-weakening`.
  `repro_313_powershell_read_only_false_positives::hook_protocol_keeps_guardrails_active_with_global_options`
  also fails when a system-wide `/etc/dcg/config.toml` adds a custom pack.
  Separately, `installed_bridge_applies_unverified_posture_when_dcg_cannot_start`
  in `repro_504_omp_bridge_missing_cwd` fails in about one run in twenty with
  `Text file busy`, on this release's code before and after its last changes.
  The test copies the dcg binary and runs the copy while sibling tests fork,
  and the failure comes before any dcg code runs.

## [v0.15.3](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.15.3) -- 2026-10-08 [Release]

This release closes commands that ran unguarded (Claude Code's `Monitor`
tool, wrapper and remote-shell redirects, GNU tar helper programs, archive
extraction into credential or `.git` paths) and a long list of false
positives reported against 0.15.2.

**Claude Code users: refresh the hook after upgrading.** The hook matcher is
now `Bash|PowerShell|Monitor`. Run `dcg install` (or `dcg doctor --fix`);
hook self-healing does the same on its next run. Existing `Bash` or
`Bash|PowerShell` dcg entries are migrated in place, and unrelated hooks keep
their matchers.

### Behaviour changes you may notice

- **A temporary-path variable proof stops at an unmodelled assignment.**
  0.15.2 proved `> $SP/out.txt` safe from an earlier `SP=/tmp/...` even when
  a later assignment took its value from a command dcg does not model
  (`N=$(python3 -c ...)`, `N=$(basename "$BIN" | cut -c1-16)`). Such
  redirects are now denied as `core.filesystem:redirect-truncate-dynamic-path`.
  Redirect before that assignment, or write the literal path. In a replay of
  6,000 real agent commands this changed three verdicts from allow to deny;
  the #536 fixes below changed one from deny to allow.
- **GNU tar helper programs are judged.** `--checkpoint-action=exec=`,
  `--to-command`, `--use-compress-program`/`-I`, `--info-script`/`-F`,
  `--new-volume-script` and `--rmt-command` run code. Their payloads now go
  through the packs; a helper dcg cannot verify is denied as
  `core.filesystem:tar-exec-unverified`.
- **`rm` of a path inside `.git` names the real risk.**
  `rm .git/index.lock` is still denied under `core.filesystem:rm-protected-file`,
  but the reason now says it deletes repository state, not a credential or
  login-startup file, and how to clear a stale `index.lock` safely. A command
  that also removes a credential keeps the credential reason (#533).
- `git branch -d` is reported as `core.git:branch-delete`; see Git branch
  rules below (#509).

### Agent integrations

- **Claude Code: `Monitor` scripts are judged (#529).** Claude Code's
  `Monitor` tool runs its `command` as a POSIX shell script. The hook matcher
  did not include it, so those scripts never reached dcg. `dcg install`, the
  installers, `dcg doctor --fix` and hook self-healing now write
  `Bash|PowerShell|Monitor`.
- **Codex: exact-command review for denials (#537).** A Codex denial now
  carries its allow-once code in `permissionDecisionReason`, keeping Codex's
  three-field denial JSON. The grant matches only the exact original request,
  is single-use, and cannot be consumed by a nested payload or an altered
  wrapper, substitution or whitespace.
- **pi: the recipe evaluates with `--dialect posix` (#532).** Without it,
  pi's commands were read with zsh-only rules and some were denied falsely.
- **OpenCode: the plugin loads again (#516).** OpenCode 1.3.4 and later read
  a default export that has an `id` as a plugin module and refuse it without
  `server()`. The plugin generated by 0.15.0 through 0.15.2 exported
  `{ id, setup }` for OpenCode v2, so current OpenCode (1.18.33 in the report)
  refused the whole file at startup and ran every bash command unguarded. The
  default export now also carries `server()`, which returns the same hook map
  as the named `DcgGuard` export; v2 ignores the extra key. Verified against a
  real OpenCode 1.18.33 run. **Regenerate the plugin**
  (`dcg install --opencode --force`, or `dcg update`) and restart OpenCode;
  `dcg doctor` reports an old plugin as outdated.
- **Cursor: the bridge fails closed (#517).** The `beforeShellExecution`
  bridge allowed every command it could not check. On Windows that was every
  command: cursor-agent sends a UTF-8 BOM, Windows PowerShell 5.1 decoded it
  with the OEM code page, the JSON parse failed, and the bridge allowed. Both
  bridges (PowerShell and the Unix Python one) now read stdin as bytes and
  drop a BOM, send dcg UTF-8, and ask dcg for an explicit allow, so an
  unreadable payload or a dcg that ran without a verdict (killed, timed out,
  non-zero exit, no answer) is denied. `DCG_BRIDGE_CRASH_DECISION=allow`
  restores fail-open for those; a dcg that cannot be started at all is still
  allowed, with a notice on stderr. Re-run the installer to regenerate the
  bridge.
- **Cursor: Claude Code hooks see `Shell` (#518).** Cursor runs the
  `PreToolUse` hooks in `~/.claude/settings.json` and renames Claude Code's
  `Bash` tool to `Shell`. dcg did not know the name and allowed every such
  command; it now judges them and answers in the Claude shape Cursor reads.
  The other supported agents' tool names were audited and needed no change.

### Command history

- `dcg history analyze` on an empty history now says there is nothing to
  analyze and how to enable `[history]`, instead of green "no coverage gaps"
  checks and advice to disable packs, `core` first, drawn from zero commands.
  The JSON output gains `has_data`. With data, a pack that never matched is
  still listed but is no longer recommended for removal: a guard pack that
  stays quiet is working (#513).
- History rows now record the machine's `hostname`; it was always NULL (#514).
- The docs and `dcg history analyze --help` now state that `exit_code` is NULL
  on every row the hook writes, because the hook runs before the command and
  cannot know how it ended. NULL means unknown, not success (#515).

### Commands that ran unguarded

- **A wrapper no longer swallows a redirect (#531, #521).**
  `nice -n > ~/.bashrc` was allowed because the wrapper parser read `>` as
  the value of `-n`; it is now judged as the credential-file write it is. A
  wrapper option with no operand (`nice -n >~/x`) panicked; it is now
  rejected without a panic.
- **A redirect in an `ssh` script is judged for the remote host (#534).** A
  literal script piped or fed to `ssh` or to an interactive container exec
  shell was judged against the local disk, so a local file's absence could
  prove a remote overwrite safe. Such scripts are now judged in the receiving
  environment's filesystem scope; an unknown producer or unbounded nested
  dispatch fails closed.
- **Local files are not evidence after a wrapper changes context.** Input
  files opened after a recognised wrapper changes directory, user, home or
  environment (`sudo -u`, `env -C`, remote and container shells) were checked
  against the caller's files. Those inputs are now treated as unverified.
- **Archive extraction into credentials or `.git`.** GNU/BSD `tar`, `unzip`
  and `7z` extracting into an explicit credential or `.git` destination
  (including bundled `C` options such as `tar xfC` and unknown member
  lists) is denied; list, create and stdout modes are unaffected.
- **Complete `chmod`/`chown`/`chgrp` parsing in the permissions pack.** The
  prefix-only exemption could hide a later recursive flag, a protected
  target, or a different operation whose option value contained safe-looking
  text. Every option and target is now checked.
- **Windows Git redirects keep their own rules (#492).** Allowlisting
  `redirect-truncate-dynamic-path`, or one Git redirect, could conceal a
  separate Git or credential write spelled with Windows separators in the
  same command. Every truncate/append hit is now kept and judged under its
  own rule.
- An executable whose argument count cannot be bounded now fails closed
  instead of having its arguments shifted.

### False positives fixed

- A JavaScript arrow function (`=> !x`) in a quoted heredoc is not read as a
  redirect (#519).
- A Python heredoc containing a regex no longer switches macOS commands to
  Windows parsing (#520), and `^` in a `python3 -` heredoc no longer widens
  the dialect into a PowerShell scan (#523).
- A quoted heredoc piped to `python3`, `node`, `ruby` or `perl` is analysed
  as that language, not as POSIX shell (#522).
- A multi-line `for` loop with a quoted `|^` in `sed` (#524), and a quoted
  heredoc appended to a file after `sed` read it (#525), are no longer denied
  as `heredoc.shell:launcher-unverified`.
- A provable loop variable after a literal path prefix (#526), and provable
  `/tmp` values from an `&&` assignment, a chained variable, `$$`, or
  `mktemp -d` with a `/tmp` template (#536), satisfy
  `redirect-truncate-dynamic-path`. Resolution is bounded (eight binding
  levels, 4096 expanded bytes, 256 segments) and still denies traversal,
  protected names and mutated bindings.
- An embedded process call with a non-literal argument keeps its words in
  place; dropping it shifted the rest and produced false
  `core.git:git-alias-semantic-unverified` denials (#527).
- `--command "<string>"` after a variable-path `flowctl gate check`/`gate
  receipt` is treated as receipt data, not an inline launcher. Only the
  fixed `flowctl` gate grammar is exempt; unknown executables with
  `--command` stay denied (#538).

### Embedded code and heredocs

- An inline-shell launcher quoted as prose inside another command's argument
  (`tracker comment 1 "example: bash -c 'git reset --hard' is refused"`) is no
  longer judged as if it ran. A launcher that opens the quoted text, follows a
  separator or wrapper inside it, sits in a substitution, or is in a string
  that eval/ssh/watch run is still judged (#510).
- awk printing into a shell that reads its stdin (`print "git reset --hard" |
  "sh"`) now has the printed text judged as the command it is, including
  through a variable the program assigns one literal. A computed print into
  such a shell is denied as `heredoc.posix:pipeline-consumer`, like the
  shell-level `awk '…' | sh` (#511).
- A single string given to a shell sink is now judged by every pack, not only
  the few `rm`/`git` payloads the per-language catalogue knows:
  `perl -e 'system("git push --force origin main")'` and `system("find .
  -delete")` are denied, as are the same strings through Python `os.system`,
  Ruby `system`, PHP `system`/`shell_exec` and Node `child_process.execSync`.
  Perl backtick commands go the same way, and `qx` is recognised with any
  delimiter (`qx{…}`, `qx(…)`, `qx[…]`, …), not only `qx/…/`. Payloads the
  catalogue already reports keep their `heredoc.*` rule ids (#512).

### CLI

- `dcg config` (text and `--format json`) now reports every effective
  `[general]` setting, including `unverified_decision`, `update_pin`,
  `check_updates`, `max_hook_input_bytes`, `max_command_bytes` and
  `max_findings_per_command`, with environment overrides applied (#530).
- `dcg doctor` judges the Claude hook only on the keys dcg owns (`type`,
  `command`, `shell`). A hook entry with an extra key Claude Code supports,
  such as `timeout`, is no longer reported as misconfigured, and
  `dcg install --force` keeps it. An `async` hook is still an error, because
  Claude Code would not wait for its verdict (#528).

### Git branch rules

- `git branch -d` / `--delete` without force is now reported as
  `core.git:branch-delete`. `-D`, `--delete --force`, `-df`, `-f`, `-M` and
  `-C` stay on `core.git:branch-force-delete`. Both are still denied by
  default. Setting `[policy.rules] "core.git:branch-delete" = "ask"` lets an
  agent propose merged-branch cleanup for approval while forced deletion stays
  denied, which no configuration could express before (#509).
- Existing configuration keeps its meaning: a `[policy.rules]` or allowlist
  entry for `core.git:branch-force-delete` still covers `-d` unless
  `core.git:branch-delete` has an entry of its own, which then wins. Tools that
  read `ruleId` from deny output or history will see the new id for `-d`.

## [v0.15.2](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.15.2) -- 2026-10-01 [Release]

**This is a security fix release. v0.15.1 can fail open under load: upgrade.**
On a busy machine the v0.15.1 hook could exit without printing a verdict for
some destructive commands, and every agent reads a hook that exits silently
as "allow". With about sixteen hook processes running at once, 3-9% of
requests for commands such as `watch 'git reset' --hard` ran this way. Run
one at a time, the same commands were always denied. v0.15.2 answers ask or
deny whenever its analysis is cut short, and a panic in the hook now
produces an answer instead of a silent exit.

**OpenCode and Oh My Pi users: refresh the plugin or bridge after
upgrading.** Both now block a command when dcg crashes, is killed or exits
without a verdict. That change lives in the generated plugin and bridge
files, so an existing file keeps the old fail-open behaviour until it is
rewritten. Run `dcg install --opencode --force` or `dcg install --omp
--force`, or let `dcg update` do it (it does when its installer detects the
agent, unless you pass `--no-configure`). Set
`DCG_BRIDGE_CRASH_DECISION=allow` to keep the old fail-open behaviour for
crashes.

This release also changes how dcg reads heredocs, catches more disguised
spellings of dangerous commands and fixes a crash on very deeply nested
input. Apart from the plugin and bridge refresh above, no configuration
changes are needed.

### Behaviour changes you may notice

- **Commands are no longer allowed because the machine was busy.** When
  dcg's time budget for reading an embedded script or matching a pattern
  runs out, it now reads the command again with the time the hook has left.
  If that still cannot finish, the answer is the unverified-command
  response (ask, or deny under `unverified_decision = "deny"`), not allow.

- **Command text that looks binary is denied.** A command with a NUL byte,
  or made up mostly of control characters, skipped embedded-code checks and
  was allowed. It is now denied under the incomplete-analysis rule, which
  can be allowlisted after review.

- **The OpenCode plugin and the Oh My Pi bridge block when dcg gives no
  verdict** (after the refresh described above). A dcg that cannot be
  started at all still fails open, and `DCG_UNVERIFIED_DECISION=deny` still
  blocks that case.

- **Fewer false denials on notes and documentation written through a
  heredoc.** If an agent writes text to a file or to the screen with an
  unquoted heredoc (`<<EOF` rather than `<<'EOF'`), dcg no longer treats the
  prose in the body as commands when it can prove that the output only lands
  in a plain file, on the terminal, or in read-only text tools. Only the
  parts the shell actually runs while reading the body (command
  substitutions, backquotes and arithmetic) are still checked. A note that
  mentions a dangerous command used to be denied with an unquoted delimiter
  and allowed with a quoted one. It is now allowed either way.

- **New denials for text that is fed to something that runs it.** If a
  heredoc body is piped or redirected into a shell, a remote shell, a
  privileged shell, a container shell, a job scheduler or an `eval` loop,
  dcg now judges the body as commands. This applies with either delimiter.
  The same is true when the body is written to a file that the same command
  then runs, or when the command reading the body can run part of it itself
  (for example, editors' execute commands or a program's preprocessor
  hook). These were allowed before, whatever the body contained.

- **New denials for disguised commands.** dcg now sees through several
  more ways of hiding a dangerous command, all of which were allowed on
  v0.15.1. These include commands assembled by brace expansion and commands
  the shell is told to run later, such as exit traps and prompt hooks. They
  also include program names spelled with escape codes, built from
  variables or printed by a command substitution, and options that are
  quoted or split so they no longer look like options. dcg now follows
  relative file writes after changing to the root directory, Git commands
  run through helpers that launch other programs, and `eval` inside a loop.
  It also decodes Windows cmd.exe caret escapes inside a command name even
  when the rest of the line contains unrelated keywords (#499, #500). Each
  of these is now judged exactly like the plain command it stands for. A
  workflow that relied on one of these spellings to get past dcg will now
  be denied.

- **No more silent pass on very deeply nested commands.** A very long chain
  of `&&` or deeply nested braces before a heredoc could crash the hook.
  When the hook crashes, the agent treats it as a non-blocking error and runs
  the command anyway. Such input now gets a normal verdict.

### Fixed

- **Under load, the hook allowed some destructive commands silently.** The
  embedded-code extractor has a 50 ms budget. On a busy machine it ran out,
  the bounded fallback found nothing, and the unread script was then treated
  as quoted data, so the hook exited 0 with nothing on stdout. A timed-out
  extraction is now read again with the time the hook has left, so the
  verdict depends on the command and not on the load; if even that cannot
  finish, the answer is the unverified-command response, never a silent
  allow. The 20 ms AST matcher gets the same second reading when it times
  out or its worker thread cannot start, and a body it still cannot read is
  unverified rather than clean. (18be8e9)

- **A panic in hook mode let the command through.** Release builds abort on
  panic, and a crashed hook is a non-blocking error to every host. In hook
  mode a panic, on the main thread or a worker thread, now publishes the
  unverified-command response for the request's protocol before exiting.
  (18be8e9)

- **Control characters could hide an embedded command.** Binary-looking
  input skipped embedded-code extraction, and the skip read as "nothing
  embedded": `watch 'git reset' --hard` followed by a comment of control
  characters was allowed. It is now denied under the incomplete-analysis
  rule. (18be8e9)

- **`[confidence] enabled = true` crashed the hook on some wrapped
  commands.** The confidence scorer cut the command with a match span
  measured on the unwrapped inner command (`env --split-string='rm -rf
  ./build'`, a `curl … | bash` install line) and panicked, so the command
  ran. A span that does not address the command now leaves the confidence
  high and the deny in place. (18be8e9)

- **`[confidence]` scored some matches against the wrong text.** A match
  found on the raw command was scored at the same offsets of the normalized
  command (quotes and wrappers such as `time` removed), and a match inside
  an unwrapped inner command carried the inner command's offsets. Either
  way the score described unrelated text and could downgrade a deny to a
  warning. A span is now checked against the matched text first. One
  measured on the raw command is moved onto the normalized command only
  when normalizing stripped a leading wrapper (`time`, `sudo`); any other
  span keeps the deny. The hook's reported `confidence` is omitted when the
  span does not address the command. (42414a6)

- **The OpenCode plugin and the Oh My Pi bridge let a command through when
  dcg crashed or gave no verdict.** The OpenCode plugin read dcg's empty
  stdout as "allow", so a dcg killed by a signal (including the plugin's own
  timeout), one that exited non-zero, or one that exited 0 without
  answering, allowed the command. The plugin now asks dcg for an explicit
  `{"dcg_verdict":"allow"}` line and blocks, with the reason, when there is
  none. The Oh My Pi bridge treated a signal (including its own timeout
  kill) or an exit status dcg never uses for a verdict as an infrastructure
  failure and let the command run; it now blocks unless a deny was already
  written. In both, `DCG_BRIDGE_CRASH_DECISION=allow` restores fail-open
  for crashes. Regenerate the files with `dcg install --opencode --force`,
  `dcg install --omp --force` or `dcg update`. (8fa6aeb)

- **Data heredocs with an unquoted delimiter were judged as live
  commands.** dcg now works out from the parse tree where the heredoc's
  output goes. It masks the body only when that output provably stays
  contained and the command reading the body only passes it along as text.
  Every other unquoted body is judged as a whole, as in v0.15.1. (6158ee7,
  6976885, 7c9a032)

- **Heredoc bodies whose output reaches a program that runs it were judged
  as data**, with either delimiter. They are now judged as commands.
  (6976885)

- **More obfuscated spellings that hid a command**: quoted shell options,
  escaped or assembled program names, substitution-made command words,
  quoted `find` actions, relative writes after `cd /`, dashed Git built-ins
  behind `xargs`/`find -exec`, and `eval` after a reserved word. (6158ee7)

- **Brace-list command words, and commands the shell runs later**
  (`trap` handlers, `PROMPT_COMMAND`, substitutions in the prompt
  variables, `BASH_ENV`). These are judged even when the `trap` sits behind
  `builtin`/`command`, inside a group, a subshell or a function body.
  (e15a560, 03c5121)

- **cmd.exe caret obfuscation (#499, #500).** dcg used to replay a command
  under its caret-decoded form only when decoding exposed a pack keyword
  that was missing from the raw text. Any unrelated keyword in the raw text
  could therefore suppress the replay, so `g^it reset --hard` was allowed
  by the hook while `dcg explain` denied it, and `d^d`/`mkf^s` were allowed
  everywhere. Each decoded keyword is now compared on its own. (f1c32fe)

- **The hook aborted on deeply nested input.** Two parse-tree walks used
  recursion and overflowed the stack at about 13,500 list elements before
  a heredoc. Both now use an explicit stack. (929cce8)

- **A long run of option-like words before a shell's `-c` took several
  seconds** to evaluate. It now runs in linear time.

- Test and lint fixes: the project-allowlist path tests are now limited to
  their own temp directory, plus formatting, a clippy lint and a hook-stdin
  race in an end-to-end test. Runtime behaviour is unchanged. (d4b0e44)

### Added

- `DCG_LOG=<filter>` sends hook-mode tracing to stderr (for example
  `DCG_LOG=debug`), to see which path a request took. (18be8e9)

### Windows build

- The Windows binaries for this release were cross-compiled on macOS with
  `cargo-xwin` (MSVC targets), because the native Windows build hosts were
  unreachable. The native PowerShell end-to-end suite was not run for this
  release.

## [v0.15.1](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.15.1) -- 2026-09-29 [Release]

Two fixes. One made the Oh My Pi bridge let a command through unjudged; the
other made the installers skip signature checking with some distro builds of
cosign.

**Oh My Pi users: refresh the bridge after upgrading.** The fix for #504 is in
the generated `dcg-guard.ts` file, not only in the dcg binary, so an existing
bridge keeps the old behaviour until it is rewritten.

- `dcg update` rewrites your user/profile bridge for you when `omp` is on your
  `PATH` (it runs the new installer, which runs `dcg install --omp --force`).
  It does not if you pass `--no-configure`.
- If you upgraded any other way (package manager, manual download,
  `dcg update --no-configure`), run `dcg install --omp --force`. Without
  `--force` the command sees the existing bridge and leaves it alone.
- A project-scoped bridge (`dcg install --omp --project`) is never touched by
  `dcg update`. Run `dcg install --omp --force --project` in that project, or
  `dcg doctor --fix` there, which refreshes every stale dcg-owned bridge OMP
  loads.
- `dcg doctor` reports an old bridge as "OUTDATED OR DAMAGED".

Restart omp afterwards so it loads the new file.

### Fixed

- **The OMP bridge judged nothing when the command's working directory did not
  exist (#504).** The bridge started dcg inside the command's working
  directory. When that directory was missing (a removed scratch directory, or
  one the command itself would create), starting dcg failed with an `ENOENT`
  error that named the dcg binary, and the bridge logged it and let the
  command run with no verdict and no audit record, even with
  `DCG_UNVERIFIED_DECISION=deny`. The bridge now starts dcg from the nearest
  existing parent directory, so the same project config, allowlists and Git
  branch apply, and tells dcg the real working directory. Allowlist entries
  scoped to a directory are not applied when the reported directory does not
  exist, so a grant for the parent is never borrowed. If dcg still cannot be
  started, the log names the binary and both directories, and
  `DCG_UNVERIFIED_DECISION=deny` now blocks the command; without that setting
  the behaviour is unchanged (the command is allowed, as documented in #346).
  (38de715)

- **The installers skipped signature verification with cosign builds that add
  a version suffix (#505).** `install.sh` and `install.ps1` refuse cosign
  releases older than the CVE-2026-22703 fixes, but their version check could
  not read a version with anything after the patch number. Arch's cosign
  reports `v3.1.3+dirty`, so it was treated as unpatched and the Sigstore
  bundle check was skipped with a warning. Both installers now read the
  version as SemVer: build metadata such as `+dirty` is ignored, and a
  pre-release such as `v3.0.4-rc.1` still counts as older than `v3.0.4`.
  Versions that cannot be read are still refused, and the warning now shows
  what cosign reported. (6ba4a76)

## [v0.15.0](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.15.0) -- 2026-09-29 [Release]

A safety release. Most of what follows is commands that v0.14.4 allowed and
should have blocked. The minor version bump is because several of those fixes
change verdicts you may see day to day; nothing was removed from the
configuration or the hook protocols.

**In short:**

- **A warning no longer hides a later block** (#498). A rule set to `warn`,
  `log` or `ask` used to be the whole answer for the command line, so
  `git stash drop && git reset --hard` was allowed. dcg now keeps looking past
  a non-blocking match and reports the strictest result.
- **Credential and startup files are protected wherever the home directory
  lives** (#502). Synology (`/volume1/homes/<u>`, `/var/services/homes/<u>`),
  `/var/home`, `/usr/home`, `/export/home`, a container's own `$HOME`, macOS
  firmlinks, WSL and Cygwin mounts of a Windows profile, and many spellings of
  those paths (quotes, `.`/`..`, globs, brace lists, ANSI-C escapes) are now
  recognised. Review rounds on this fix found and closed a long list of
  further bypass classes, listed under Security below.
- **The PowerShell profile check stops warning "Hook missing" when the hook is
  installed** (#503). Running `dcg install` rewrites an old profile block in
  place, and paths containing `''` (for example `O''Brien`) are read
  correctly.
- **Commands handed to another program to run are judged.** `watch '…'`,
  `su -c '…'`, `parallel ::: '…'`, `env -S'…'`, `flock -c`, `nix-shell --run`,
  `ssh host …`, `docker exec` and similar runners and wrappers pass their
  command through dcg the way `sh -c '…'` always did.
- **A redirect or option no longer hides `sh -c`'s script.**
  `sh 2>/dev/null -c '…'`, `bash -c -e '…'`, `sh <<<x -c '…'`,
  `powershell 2>&1 -EncodedCommand …` and similar spellings are judged.
- **Pathological input fails closed quickly instead of stalling the hook.**
  Very long pipelines, long runs of unclosed brackets, deep glob or `$var`
  paths and exponential glob patterns are bounded.

**Behaviour changes you may notice:**

- A pipeline of more than 1,024 stages is denied without being parsed
  (`heredoc.shell:analysis-bounds`).
- A write target whose path has more than 64 components that the shell can
  rewrite (`/*/*/…`, `/$x/$x/…`) is denied as a possible credential-file write.
- `ssh host git commit -m 'rm -rf x'` is now denied. ssh joins its arguments
  and the remote shell re-parses them, so the remote side really runs
  `rm -rf x`. Quote the whole remote command
  (`ssh host "git commit -m 'rm -rf x'"`) if you mean the message.
- An unquoted heredoc body that contains a command-string runner, such as
  `cat > notes.md <<EOF` with `watch 'git reset --hard'` inside, can be denied,
  as `sh -c '…'` in the same place already was. Quote the delimiter
  (`<<'EOF'`) for text that is only data.
- Rules that were warn-only in your `[policy]` no longer let later deny rules
  on the same line through. A line that only matches a warn rule is still a
  warn.

The full list follows.

### Security

- **A warn, log or ask match hid every later finding on the same line** (#498).
  `git stash drop && git reset --hard` was allowed: the evaluator stops at its
  first match and leaves policy to the caller, so the warn for
  `core.git:stash-drop` was the whole answer and `reset-hard` was never looked
  at. Any rule downgraded to warn in `[policy]` disarmed every rule evaluated
  after it. The hook, `dcg hook --batch`, `dcg test`, `dcg explain`,
  `dcg classify`, scan, simulate, MCP and `evaluate_detailed` now re-evaluate
  past a non-blocking match with that rule granted, and report the strictest
  resolved finding (deny > ask > warn > log). A lone warn is still a warn.
  Two spellings still hid the deny after that change and are closed too: a
  warn inside an alias body or a resolved `$d` invocation
  (`alias x='git stash drop'; rm -rf /`, `d=git; $d stash drop; git reset
  --hard`), where an allowlisted nested rule, which is how the look-past
  grants the warn, was returned as the answer for the whole line (the same
  defect let any allowlisted rule there allow the rest of the line); and, with
  `[confidence]` scoring on, a rule whose first occurrence was downgraded for
  low confidence while the same rule ran again directly later on the line
  (`watch rm -rf ./build; rm -rf ./build`). That repeat was found by the
  rule's regex over the raw text, so one only the evaluator's own views see
  (`rm -r''f ./build`, `a=(rm -rf ./build); "${a[@]}"`) still went unjudged;
  a confidence-downgraded line is now re-evaluated with its doubted
  occurrences blanked out before it is let through.

- **`git` run by `watch`, `xargs`, `parallel` or `find -exec` was not in
  executable position** for the Bash hook, so `watch git reset --hard`,
  `echo a | xargs git reset --hard` and `find . -exec git reset --hard \;`
  were allowed while `rm -rf` behind the same wrappers denied.

- **`credential-file-write` knew four home roots** (#502). A literal path under
  Synology's `/var/services/homes/<u>` or `/volume<N>/homes/<u>`, or under
  `/var/home`, `/usr/home` and `/export/home`, was not a home directory to it,
  so `echo … >> /volume1/homes/luna/.netrc` (or `.zshrc`, `.npmrc`) was
  allowed. Those roots are now modelled, and the hook's own `$HOME` is one too
  wherever it lives (`HOME=/app` in a container); an odd `$HOME` can add a root
  but never shadow a fixed one. Found while probing the fix: `.` and `..`
  ahead of the root (`/home/./luna/.netrc`, `/./home/luna/.netrc`,
  `/home/../home/luna/.netrc`) also escaped every root and were allowed.
  So did a quote splitting a root's name (`"/home"/luna/.netrc`,
  `/var/services/'homes'/luna/.netrc`), a backslash-escaped redirect target
  (`echo x > \/etc/passwd`, which reached no core.filesystem keyword),
  macOS's firmlinked `/System/Volumes/Data/Users/<u>`, Linux's
  `/proc/<pid>/root/…`, and root's macOS home `/private/var/root`.
  A second review found more spellings of the same roots, all allowed:
  ANSI-C numeric escapes (`$'\x2fetc/sudoers'`, kept as the literal text
  `\x2f`); a glob, brace list, extglob/zsh alternation or expansion in a
  root's own name (`/e?c/sudoers`, `/{home,tmp}/luna/.netrc`,
  `/(etc|x)/sudoers`, `/et${x}c/sudoers`), now read as every root the
  pattern can become; `/proc/<pid>/task/<tid>/root`, macOS's `/.nofollow`
  and `/Volumes/Macintosh HD`; a base nothing can read — a relative path
  climbing out of the working directory (`../../../../etc/sudoers`, whose
  `> ..` target selected no pack), `/proc/<pid>/cwd`, `$x/etc/sudoers`,
  `` `printf /`etc/sudoers `` — judged by the file it can reach; and a
  Windows profile mounted by WSL, Git Bash or Cygwin (`/mnt/c/Users/<u>`,
  `/c/Users/<u>`, `/cygdrive/c/Users/<u>`).
  A third review found a bracket expression opening with `]` (`/e[]t]c`) and
  a brace list spanning a `/` (`tee -a /{tmp/x,etc/sudoers}`) still allowed,
  and two ways to stall the hook for over a minute: a long run of rewritable
  components (`/*/*/…`, `/$x/$x/…`, 5,000 deep) and a source glob of many
  `*?` pairs (`cp ./*?*?… ~/.config/gcloud/`), whose matcher was exponential.
  Brace lists across a `/` are now expanded, glob matching is linear, and a
  rewritable path past 64 components fails closed.

- **`rm $'-rf' /` was allowed** while `rm '-rf' /` denied: Bash ANSI-C
  (`$'…'`) and locale (`$"…"`) quoting in an `rm` option read as the `$-`
  parameter, so `rm $'-rf' /`, `rm $'-\x72f' /` and `rm -$'\x72'f ./build`
  matched no rule. Both quotings are decoded there now, and an overlong octal
  escape keeps its low byte as bash and zsh do (`$'\562'` is `r`, not an
  error that left the word undecoded).

- **A command handed over as a string ran unjudged.** `watch 'rm -rf ./b'`,
  `watch -n 1 'git reset --hard'`, `parallel ::: 'git reset --hard'`,
  `env -S'git reset --hard'`, `su -c '…'`, `sg`/`runuser`/`script`/`flock -c`,
  `nix-shell --run`, `npx -c`, `entr -s` and `hyperfine '…'` hand their
  command to a shell, but quoted it was argv data to every rule. Those
  payloads are now extracted and re-evaluated like `sh -c`'s. For git, the
  unquoted forms behind wrappers whose options dcg does not model (`doas`,
  `sudo --user=…`, `chronic`, `strace`, `flock`, `taskset`, `ssh host …`,
  `docker exec`, `uv run`, `direnv exec`, …) and after an unknown
  `watch`/`xargs`/`parallel` option (`parallel --retries 3 git …`) now put git
  in executable position, as `rm -rf` in the same place always was.
  A fourth review found the runner missed behind a reserved word, a leading
  redirect or a wrapper's own value (`{ watch '…'; }`, `then su -c '…'`,
  `sudo -u bob watch '…'`, `timeout 5s watch '…'`); words the runner joins
  read with their local quotes (`watch 'git reset' --hard`,
  `ssh host 'git reset' --hard`, `env -S'git reset' --hard`); and
  `watch -tn 1 '…'`, `hyperfine --prepare='…'`, `entr -s -r '…'`,
  `sg wheel '…'` and `ssh host -- '…'` misparsed. All now deny. A brace pair
  with no comma hid the slash-spanning list inside it
  (`tee /tmp/{{a/,b}}/../../etc/sudoers`), and the brace scan was quadratic
  in unclosed `{`; both fixed.
  A fifth review found the runner still missed behind `2>&1` (read as a
  background `&` and a command `1`), inside `function f { …; }` and
  `coproc NAME { …; }` bodies, behind a redirect before its payload
  (`watch 2>/dev/null '…'`, `ssh host 2>/dev/null '…'`), under a quoted or
  escaped name (`\watch`, `w\atch`, `'su'`, `\ssh`), inside a process
  substitution (`cat <(watch '…')`), and behind `chrt`, `busybox`,
  `eatmydata`, `fakeroot`, `cgexec`, `flatpak-spawn`, `pkexec` and `run0`
  (which also let `eatmydata git reset --hard` through). All now deny.

- **The filesystem-sink fallback could not express a call in receiver position**
  (#468), so `require('fs').rmSync('/home/user', {recursive: true})` was
  unmatchable by it while the bound `fs.rmSync(…)` spelling matched.

  `JS_FS_SINK_LITERAL`'s receiver chain was identifier-dot only
  (`(?:[A-Za-z_$][A-Za-z0-9_$]*\s*\.\s*)*`), which `fs.rmSync(` fills and
  `require("fs").rmSync(` cannot, because `require("fs")` is a call rather than
  an identifier. It now admits one optional leading call. That is the same
  omission #453 and #459 fixed on the AST side — the patterns took a
  metavariable receiver precisely so the chained `require('fs')` spelling
  matched, and the literal fallback never got the equivalent, so the two lists
  disagreed about the shorter spelling a `node -e` one-liner actually writes.

  The receiver call's argument is restricted to a single quoted string rather
  than anything at all, so the new group stays unambiguous with the identifier
  chain after it — one requires parentheses, the other forbids them. That is
  deliberate rather than incidental: an ambiguous pattern here fails OPEN at the
  backtrack limit, so it would be a bypass and not merely a slowdown.

  `filesystem_fallback_reaches_a_call_receiver_issue_468` covers
  `require('fs').rmSync`, `.rmdirSync`, `.unlinkSync`, `.promises.rm`,
  `require('node:fs/promises').rm`, the `await` form, the whitespace-padded
  `require ( 'fs' ) . rmSync (`, and the TypeScript side, which shares the
  pattern. `filesystem_fallback_call_receiver_is_not_overbroad_issue_468` holds
  the line the other way: a non-deleting method behind the same `require`, a
  `/tmp` target, a non-recursive relative delete, `confirmSync` (an identifier
  that merely ends in a sink name), and prose mentioning the call.

  `JS_EXEC_SINK_LITERAL` was checked and is unaffected — it anchors on the sink
  name with no receiver requirement at all.

  Verified on the pure function, not end to end, and that limit is worth stating.
  `scan_filesystem_sink_fallback` is consulted with an *extracted* body, so
  reaching it while the AST pass has not already decided requires an AST timeout,
  which is a function of host load rather than of the command. The size lever
  cannot substitute: `MAX_AST_INPUT_BYTES` is 1 MiB while stdin is capped at
  256 KiB, so a body can never exceed it. That is the same conclusion #452
  reaches for the same reason, and why its test also asserts on the pure
  function. So this closes a gap in the pattern; it does not come with an
  end-to-end demonstration.

  The *other* incomplete-analysis backstop — `check_fallback_patterns`, which
  runs on the raw command when extraction itself is incomplete — is what decides
  that path, and `92cebef` (#452) widened its JavaScript entries to the same
  chained spelling.

- **`require('fs').unlinkSync('/home/user/.ssh/id_rsa')` and the promise-API
  deletions were still allowed when extraction was incomplete** (#468), after the
  `rmSync`/`rmdirSync` names were fixed. Measured at a clean tree on a release
  binary, 6/6 per row before and after, so the change is the only variable:

  | body | before | after |
  | --- | --- | --- |
  | `require('fs').unlinkSync('/home/user/.ssh/id_rsa')` | allow | **deny** |
  | `require('fs').promises.rm('/home/user', …)` | allow | **deny** |
  | `require('node:fs/promises').rm('/home/user', …)` | allow | **deny** |
  | `require('fs').mkdirSync` / `readFileSync` / `confirmSync` | allow | allow |

  `unlinkSync` joins the existing alternation: same `fs` family, same call shape,
  and it destroys an SSH private key rather than a tree. The promise `rm` gets two
  **qualified** entries instead — the `.promises.` member and the `fs/promises`
  specifier the chained form closes over — deliberately not a bare `\brm\s*\(`.
  This backstop performs no target check, so an unqualified `rm(` would block a
  project's own `rm('./build')` helper whenever analysis was incomplete; both that
  and the destructured `const { rm } = require('fs/promises')` spelling are pinned
  as negatives, and the destructured one is left to the extracted-body backstop,
  which does check the target.

  `fs.promises.rmdir` is excluded on purpose: it needs an already-empty directory,
  the same reason `FileUtils.rmdir` and Perl's `rmdir` are outside #455's
  recursive-delete family. The computed `require('fs')['rmSync'](…)` spelling also
  remains — that is a different shape rather than a missing name, and the AST
  patterns do not cover it either. Both noted on #468.

- **Go's `os.Remove` had no bounded-fallback entry while `os.RemoveAll` did**
  (#468), so `os.Remove('/home/user/.ssh/id_rsa')` in a Go body was allowed
  whenever analysis was incomplete and the tree delete beside it denied. The entry
  is now the prefix `os\.Remove`, covering both, exactly as the Ruby entry is a
  prefix over the `FileUtils` deletion family. Go's patterns could not match
  anything at all until #465, which is why the pair was never exercised.

  Found by auditing the whole corpus rather than one language at a time, and that
  audit is now a test. `every_blocking_ast_pattern_has_a_backstop_entry_issue_468`
  instantiates every AST pattern registered at a blocking severity and asserts
  `check_fallback_patterns` matches it, so adding a blocking pattern forces a
  decision: give it a backstop entry, or exempt it with a reason. `ScriptLanguage::Bash`
  is the one exemption — a Bash heredoc body *is* shell, so the ordinary pack rules
  scan it in the raw command, verified rather than assumed (`rm -r /home/user` and
  `git clean -fd` past `max_body_lines` both deny). The test carries its own
  self-checks so a green result is meaningful: that the instantiation unwraps a
  contextual pattern to its call and resolves a metavariable receiver, and that
  the backstop does *not* match an arbitrary sink.

  This pair had silently disagreed three times before the test existed — Ruby
  absent entirely (#452), JavaScript's `unlinkSync` and promise `rm` missing, and
  now Go — each found by hand.

### Fixed

- **A redirect or an option around a shell's `-c` hid the command string.**
  `sh 2>/dev/null -c '…'`, `bash &>log -c '…'`, `sh -c 2>/dev/null '…'`,
  `sh -c -- '…'`, `bash -c -e '…'` and `bash +e -c '…'` all run `…`, but the
  inline-script reader expected the options before `-c` and the command
  string right after it, so the payload ran unjudged (since before v0.14.4;
  `python3 2>/dev/null -c '…'` too). The same `&>`, `>|` and `{fd}>`
  redirects, `wat$'c'h`, and a process substitution inside a word
  (`--x=<(watch '…')`) still hid a command-string runner's payload. So did
  a here-string before `-c` (`sh <<<x -c '…'`), and a redirect between a
  Windows wrapper and its flag (`powershell 2>&1 -EncodedCommand …`,
  `cmd 2>nul /c …`).

- **A pipeline of thousands of stages, or a run of unclosed `[`, held the hook
  past its deadline.** tree-sitter-bash parses one long pipeline in
  superlinear time, so `x | env | … | env -S 'ls'` (60 KB) answered `ask`
  after 6–9 s; a pipeline of more than 1,024 stages is no longer parsed and
  fails closed at once (`heredoc.shell:analysis-bounds`). The git expansion
  check and the PowerShell `[scriptblock]` search rescanned the rest of the
  command at every `[`/`{`; both are one pass now.

- **The PowerShell profile check warned "Hook missing" although the hook was
  installed** (#503). A profile keeps the check block from whichever
  `install.ps1` last ran, and `dcg update` replaces only the binary, so an old
  block that could not parse the `& 'C:\…\dcg.exe'` hook command warned in
  every session. `dcg install` (which the warning tells you to run) now
  rewrites a stale marker-guarded block in place, and the block reads the
  single-quoted path as a PowerShell literal, so a `''` in it
  (`C:\Users\O''Brien\…`) no longer ends the path early.

- **Allowlisting the rule id dcg reports did not always allow the command**
  (#467). `dcg explain` on a `fsPromises.rm('/home/user', { recursive: true })`
  heredoc reported `heredoc.javascript:fs_rm.catastrophic`; allowlisting exactly
  that left the command denied under `heredoc.javascript:fspromises_rm`, an id
  that had never appeared in any output, so there was nothing to tell the user
  what to allowlist next. The `fs.rm` spelling allowlisted correctly, which is
  what showed the allowlist mechanism was fine and the duplicate rule was not.

  Two patterns matched the same call, and `find_matches_ast` collects a hit for
  every pattern, so granting the reported rule simply promoted the shadowed one
  to winner. The duplication was leftover scaffolding: #453 added
  `$FS.promises.rm($$$)` for the member spelling and kept `fsPromises.rm($$$)`
  for the `require('fs/promises')` binding, "where there is no `.promises` member
  to match", and generalising the receiver to a metavariable in #459 made both
  redundant — a metavariable matches the whole receiver node whatever its shape.
  Measured against one file holding all four spellings, `$FS.rm($$$)` matches
  `fs.rm`, `fs.promises.rm`, `fsPromises.rm` and `require('fs').promises.rm`,
  while each removed pattern matched a strict subset, so no coverage was lost.

  All four promise-specific patterns are gone (eight `CompiledPattern` entries,
  since each rule id was registered twice), along with the now-dead
  `fspromises_` arms in `refine_javascript_match`, `refine_typescript_match` and
  `is_recursive_delete_rule`. Severity, the `.catastrophic` suffix and #455's
  temp policy are unchanged, because `fs_rm` and `fspromises_rm` were already in
  the same refinement sets. `one_deletion_call_yields_one_deletion_rule_issue_467`
  asserts one deletion rule per call across all four receivers × `rm`/`rmdir` ×
  both languages. `docs/patterns.md` was stale in the same area and is corrected:
  the `fs_rm`/`fs_rmdir`/`fs_unlink` rows still showed the pre-#459 `fs.rm($$$)`
  spelling.

### Security

- **Every Go pattern was incapable of matching anything, including
  `os.RemoveAll` at Critical** (#465). A Go heredoc that recursively deleted a
  home directory was allowed, while the Python and Ruby spellings of the same
  operation denied.

  Go's grammar has no top-level expression statement, so `os.RemoveAll($$$)` is
  not a parseable Go fragment: it compiles to an ERROR-rooted tree
  (`[[os, ., RemoveAll], (, Multiple, )]`) that can never equal a real
  `call_expression`. All six Go patterns were built this way. The same pattern
  shape works in Python precisely because Python permits a bare expression
  statement, and that asymmetry is the whole bug — it reproduces in the pinned
  `ast-grep 0.45.3` CLI on its own, independently of dcg. Go's patterns are now
  stated inside the smallest enclosing construct that parses
  (`func f() { os.RemoveAll($$$) }`) with `call_expression` as the selector,
  which binds to the outermost call so the chained `.Run()`/`.Output()`/
  `.CombinedOutput()` shapes keep their spans instead of collapsing into the
  bare `exec.Command` pattern.

  Why it stayed hidden: three things that look like they should have caught it
  do not. `Pattern::try_new` returns `Ok`, so the fail-open skip for invalid
  patterns never fired. `default_patterns_all_precompile` asserted that every
  pattern compiles and passed throughout — compiling is not matching. And
  `Pattern::has_error()` returns `false` for these patterns, because ast-grep's
  `are_kinds_matching` treats an ERROR *goal* kind as a wildcard and cannot tell
  a broken pattern from a deliberately permissive one. No structural predicate
  available to us can see this, so the new guards are behavioural:
  `every_language_corpus_matches_its_fixture_issue_465` requires each language's
  corpus to match its own fixture and fails a language that registers patterns
  without one, and `go_corpus_matches_every_registered_rule_issue_465` pins all
  six Go rule ids with their severities and exact spans.

  Turning six patterns from never-matching to always-matching exposed the benign
  half of `os.RemoveAll`, so `heredoc.go.os_removeall` also joins #455's single
  recursive-delete policy. Each shape was measured against its Python twin
  first, and only one disagreed: a literal target under `/tmp` or `/var/tmp`
  denied in Go while Python and plain `rm -rf /tmp/build` allowed it. That is now
  carved out as `heredoc.go.os_removeall.temp` at Medium, in both Go string
  spellings (`"/tmp/build"` and the raw `` `/tmp/build` ``). The shapes that keep
  blocking already agreed with Python and are unchanged: the two-statement
  `dir, _ := os.MkdirTemp(…)` / `defer os.RemoveAll(dir)` idiom (the producer is
  not in the matched call, and proving `dir` still holds that value needs taint
  analysis this scanner does not do — Python denies its own two-statement
  spelling for the same reason), the temp *root* `os.RemoveAll(os.TempDir())`,
  and any `..` escaping `/tmp`.

- **`subprocess.run(['/bin/rm','-rf','/home/user'])` was allowed** while the bare
  `['rm',…]` spelling and the plain shell `/bin/rm -rf /home/user` were both
  denied (#459). Every path spelling bypassed the argv reconstruction that the
  bare one did not: `/bin/rm`, `/usr/bin/rm`, `./rm`, `../bin/rm` and `rm.exe`,
  across `subprocess.run`, `call` and `Popen`.

  The reconstruction itself was working — `detect_destructive_in_args` joins the
  argv literals back into one command line (#136), so the text reaching
  `detect_shell_payload` was correct. The miss was one step later:
  `next_shell_command` unwraps `sudo`/`command`/`env` frontends but returns the
  command word verbatim, and the match compares it against the bare literals
  `"git"` and `"rm"`, which a path spelling can never equal. Now compared on the
  basename, with the same stripping the shell path already applies and the same
  idiom as `normalize.rs`.

  Why it stayed hidden: the nested shape `['sh','-c','/bin/rm -rf /home/user']`
  denies regardless, because bodies are no longer masked from the raw-shell
  rescan and the pack rules do strip paths. Only argv split lacks contiguous
  `rm -rf` text for that layer to catch, so only it depended on this comparison.

  This is the Python half of #459. The JavaScript half is receiver anchoring
  (`cp.spawnSync` vs `child_process.spawnSync`) and the Ruby half is a
  first-string-only payload extraction; both are untouched.

- **Perl and PHP deletions were unguarded whenever embedded-code analysis was
  incomplete** (#452), completing the fallback coverage started for Ruby. Five
  sinks were covered when analysis succeeded and allowed when it did not:
  `rmtree`, `remove_tree`, `File::Path::rmtree`, PHP `unlink` and PHP `rmdir`.
  Measured deterministically with a heredoc body one line past
  `max_body_lines`, with the already-covered Ruby and Python rows denying in
  both columns to show the lever was sound.

  Every pre-existing `FALLBACK_PATTERNS` entry anchors on a module receiver
  (`os.`, `shutil.`, `fs.`, `FileUtils.`). Perl and PHP have none — `File::Path`
  is imported and called bare, and PHP's are builtins — so the call syntax does
  that work: `\b(?:rmtree|remove_tree)\s*[('"$@]` accepts `rmtree('/x')`,
  `rmtree '/x'` and `rmtree $dir` while a prose mention does not match, and
  `\b(?:unlink|rmdir)\s*\(` uses the paren to separate the function call from
  the shell command of the same name.

  That paren also keeps the entry disjoint from `core.filesystem:unlink-general`
  (`\bunlink\s+\S`), which requires whitespace and so never matched the no-space
  paren form. That disjointness is why the gap existed, and it means shell
  `unlink <file>` keeps being judged solely by its own rule, `/tmp` carve-out
  included.

- **`Remove-Item -Recurse /` was allowed under a PowerShell payload; the same
  command with `$HOME` was blocked** (#451). No rule was missing:
  `core.filesystem`'s `powershell-remove-item-recursive` already knows every
  alias and already works on non-Windows builds. It was never reached.

  `rm_semantic_scan_required`'s PowerShell arm returned false unless the command
  contained a backtick, `@`, `&`, `$` or `(`, on the premise that anything
  unobfuscated would already be selected by the bytewise pack keywords. True for
  `rm`, which is a keyword; false for `Remove-Item`, `ri`, `del`, `rd` and
  `erase`, which are not. So the plain spelling fell between the two mechanisms,
  and the `$HOME` form blocked only because `$` satisfied the prefilter — the
  spelling with a variable in it was caught while the plain literal target was
  not.

  `powershell_segment_requires_rm_semantic_scan` one level down already decodes
  the command word against the alias list, so the prefilter was a pure
  optimisation with a wrong correctness assumption. Removed, keeping the `&`
  call-operator fast path. `windows.filesystem` already had the right shape:
  `windows_filesystem_semantic_scan_required` pairs its escape-character test
  with a case-insensitive protected-word check; `core.filesystem` had only the
  escape-character half.

  Ten of ten reported rows now deny, six of which were allowed. Fourteen
  legitimate commands still allow, including the `-WhatIf` escape, all three
  temp-path carve-outs, and a payload that names the cmdlet as data. Only the
  PowerShell and Unknown dialects reach this arm, so the POSIX hot path is
  untouched.

  Unchanged and still open: `windows.filesystem`/`windows.system` remain gated on
  `cfg!(windows)`, so on a non-Windows build with a PowerShell or cmd payload
  `Clear-Content`, `Clear-RecycleBin`, `[System.IO.Directory]::Delete`,
  `del /s`, `rd /s` and `format C:` are still allowed. That is the structural
  half of #451 and needs a pack-selection decision.

  **Allowlist note.** Making the guard reachable also moved which rule answers
  some commands that already denied. `core.*` is tier 1 and `windows.*` is tier
  11, so wherever `core.filesystem` can now match it claims attribution, and
  `pwsh -c "Remove-Item -Recurse -Force <path>"` reports
  `core.filesystem:powershell-remove-item-recursive` where it previously
  reported `windows.filesystem:remove-item-recurse-force`. Nothing became
  allowed — both rules deny — but allowlists key on `pack_id:pattern_name`, so
  an existing `windows.filesystem:remove-item-recurse-force` exception no longer
  covers the `pwsh -c` spelling and needs the `core.filesystem` id added
  alongside it. The bare `Remove-Item -Recurse -Force <path>` spelling is
  unaffected and still answers `windows.filesystem`; the launcher wrapper, not
  the path, is what moves attribution. Both routes are now pinned in
  `tests/repro_313_powershell_read_only_false_positives.rs`.

- **Perl's documented way of calling `File::Path` was unguarded** (#453).
  `PERL_FILE_PATH_RMTREE_LITERAL` required the fully qualified
  `File::Path::rmtree`, but the module's own documentation imports the
  functions — `use File::Path qw(rmtree); rmtree('/home/user')` — and calls
  them bare. So the guard covered the rarer spelling and missed the idiomatic
  one, at every target including catastrophic ones. The qualified form denied
  throughout, which is how we know the coverage existed and only the
  qualification was wrong.

  It was also the odd convention out in its own file: `PERL_UNLINK_LITERAL` and
  `PERL_RMDIR_LITERAL`, defined immediately below, match `unlink` and `rmdir`
  with no qualification at all.

  The prefix is now optional. A bare `rmtree`/`remove_tree` stays specific
  enough to key on: neither is a Perl builtin, the scan only runs on an
  extracted Perl body with comments masked, and a quoted string argument is
  still required. Non-catastrophic targets still warn rather than block, a
  commented-out mention does not match, and `rmtree($dir)` with no literal
  target does not block.

  Still advisory-only and unchanged here: `scan_perl_unlink_rmdir` assigns
  `Severity::Low` unconditionally and never checks the target, so Perl
  `rmdir('/')` and `unlink('/etc/shadow')` do not block. That is a posture
  question rather than a pattern bug — see #455.

- **`FileUtils.rm_r('/')` was allowed while `FileUtils.rm_rf('/')` was
  blocked** (#454). Ruby's own docs define `rm_rf` as `rm_r` with
  `force: true`; the only difference is that `rm_rf` swallows errors, so `rm_r`
  is the spelling a script that checks for failure reaches for. Both the AST
  rules and the literal pre-AST fallback were driven by the same four method
  names (`rm_rf`, `remove_dir`, `rm`, `remove`), so there was no second layer
  to catch the gap, and `check_fallback_patterns` has no Ruby entries at all.

  The trailing `\b` in `RUBY_FILEUTILS_LITERAL` is why `rm_r` was unmatchable
  rather than merely unmatched: `rm` matches the prefix, and `\b` then has to
  hold between `m` and `_`, which is not a boundary. No ordering of the
  alternation could have fixed it.

  The inversion ran the wrong way round. `FileUtils.rm('/home/user')` was
  **denied** even though `rm` is not recursive and raises `Errno::EISDIR` on a
  directory, while `FileUtils.rm_r('/home/user')` was **allowed** and wipes the
  tree. Verified allowed before the fix and denied after, at `/`, `/etc`,
  `/usr`, `/var`, `~` and `/home/user/.ssh`, in both a heredoc body and a
  `ruby -e` one-liner.

  Now covered: `rm_r`, `remove_entry`, `remove_entry_secure` (recursive),
  `rm_f`, `remove_file` (the force/alias siblings of the already-covered
  `rm`/`remove`), and `rmdir` — the last because `Dir.rmdir`, which
  `FileUtils.rmdir` delegates to, already blocked on a catastrophic target, so
  covering one spelling and not the other was an inconsistency rather than a
  carve-out. Non-deleting `FileUtils` calls (`mkdir_p`, `cp_r`, `mv`,
  `chmod_R`, `touch`, `ln_s`) and non-catastrophic targets are asserted
  unchanged in both directions.

- **`tee ~/.SSH/id_rsa` was allowed, on the filesystems most of our users are
  on.** `credential-file-write` compared path components case-sensitively, so
  an upper- or mixed-case spelling read as a different path and switched the
  whole classifier off. APFS and NTFS — the macOS and Windows defaults — are
  case-insensitive, so those spellings open the real files; verified on this
  host by reading `.ssh/id_rsa` back through `.SSH/id_rsa`.

  Redirects happened to survive, because `redirect-truncate-root-home` catches
  `> ~/.ANYTHING` that already exists without caring what it is named. Every
  other writer did not, and neither did a redirect to a target that does not
  exist yet (the #337/#390 creation carve-out). Confirmed allowed before the
  fix, all of which write the real file:

  ```
  tee ~/.SSH/id_rsa              cp evil ~/.SSH/id_rsa
  sed -i 's/a/b/' ~/.SSH/config  echo x > ~/.NETRC
  echo x > /ETC/passwd
  ```

  Component comparison, the `/home|/Users|/root|/etc|/private` root detection,
  the `known_hosts` and `*.pub` neighbours, the `reachable` partial check and
  the relative anchors all fold ASCII case now, and the raw-text pre-gate folds
  with them — a gate has to be at least as permissive as the matcher behind it.
  The carve-outs fold too rather than getting stricter: `>> ~/.ssh/KNOWN_HOSTS`
  still appends and `~/.SSH/id_rsa.PUB` is still public.

  The cost is a false positive only on a case-sensitive filesystem that has a
  genuinely distinct `~/.SSH` or `/ETC`, which is the conservative direction
  and matches what the pack keyword index already did — quick-rejection has
  been ASCII case-insensitive all along, so the command reached the pack and
  then fell out of the classifier.

- **Any argument containing the word `lsblk`, `blkid`, `df`, `stat`, `getfacl`,
  `namei`, `journalctl`, `host` or `nslookup` switched off every rule in the
  pack that owns it (#448).** Nine safe patterns across four packs were written
  as a bare word. A safe match short-circuits its pack's destructive patterns,
  so the evidence for "this is read-only" could be supplied by the destructive
  command's own arguments. `system.disk` is one of the five packs a default
  install enables, so three of the nine were a default-configuration bypass.

  Each pair below differs only in argument data, measured against v0.14.4:

  | command | decision |
  |---|---|
  | `dd if=/dev/zero of=/dev/sda 2>>/var/log/dd.log` | DENY `dd-device` |
  | `dd if=/dev/zero of=/dev/sda 2>>/var/log/blkid.log` | **allowed** |
  | `mkfs.ext4 -L data /dev/sdb1` | DENY `mkfs` |
  | `mkfs.ext4 -L df /dev/sdb1` | **allowed** |
  | `wipefs -a /dev/sdb -o /tmp/wipe.bak` | DENY `wipefs` |
  | `wipefs -a /dev/sdb -o /tmp/df.bak` | **allowed** |
  | `mdadm --stop /dev/md0 --config /etc/blkid.conf` | **allowed** |
  | `tee /dev/sda < /tmp/blkid.img` | **allowed** |
  | `chmod -R 777 /etc --reference=/tmp/stat` | **allowed** |
  | `systemctl stop sshd --output=journalctl` | **allowed** |
  | `dig axfr example.com @host` | **allowed** |

  `tee /dev/sda` defeats the rule added for #444 in the same release. `df` is
  two letters matched as a word anywhere, so this was as easy to trip by
  accident as deliberately.

  The obvious probe passes, which is why earlier audits of this shape did not
  reach these: separator-crossing spellings were already denied, because
  segments are judged separately — `wipefs -a /dev/sdb && lsblk`, `; lsblk`,
  `lsblk && wipefs …` and `# lsblk` all block. The hole is one segment wide, so
  the evidence has to sit inside the destructive command's arguments. That is
  the #429 shape rather than a second command, and the #435 audit covered it in
  `kubernetes.helm`, `database.supabase`, `kubernetes.kustomize` and
  `database.mongodb`.

  Each pattern now requires its tool to be what the segment runs, still
  accepting the env-prefix, `sudo` and absolute-path spellings:

  ```
  ^\s*(?:\w+=\S*\s+)*(?:sudo\s+(?:-\S+\s+)*)?(?:\S*/)?lsblk\b
  ```

  Narrowing a safe pattern can only cost a false deny where a destructive
  pattern matches the same command, and none match a read-only invocation of
  these tools — `lsblk`, `blkid` and `df` are not even in `system.disk`'s
  keyword list, so a bare `lsblk` never reaches that pack. A spelling the anchor
  misses therefore falls through to allow rather than to a block. The allowed
  direction is asserted per pack alongside the blocked one.

  The other four default-enabled packs resist this already, checked with matched
  pairs: `git clean -fdx -e status`, `git reset --hard -- log`,
  `docker system prune -a -f --filter label=ps` and
  `rm -rf /etc/nginx --exclude=ls` all still deny.

  **Six more across two packs carried the defect and were not in that set of
  nine.** Verifying the fix — all fourteen reported shapes deny, all twelve
  read-only invocations still allowed — then sweeping every direct
  `safe_pattern!` in every pack for the same shape turned up five in
  `system.disk` — `fdisk-list` (`fdisk\s+-l`, unanchored), `mount-list`
  (`\bmount\s*$`, anchored only at the *end*), and the three LVM exemptions —
  plus `service-status` in `system.services`. `/` is a word boundary, so any
  destructive command whose redirect target's last path component is `mount`
  satisfied `mount-list`; and `lvs`/`vgs`/`pvs` are three letters matched as a
  word anywhere, which makes them as easy to trip as the `df` case above.
  Measured with no pack config, so `system.disk` is default-enabled:

  ```
  dd if=/dev/zero of=/dev/sda 2>>/var/log/mount        was ALLOW
  wipefs -a /dev/sdb 2>/tmp/mount                      was ALLOW
  mkfs.ext4 /dev/sdb1 2>>"/tmp/fdisk -l.log"           was ALLOW
  mkfs.ext4 -L lvs /dev/sdb1                           was ALLOW
  mkfs.ext4 -L vgs /dev/sdb1                           was ALLOW
  mkfs.ext4 -L pvs /dev/sdb1                           was ALLOW
  dd if=/dev/zero of=/dev/sda 2>>/var/log/vgs.log      was ALLOW
  wipefs -a /dev/sdb 2>/tmp/pvs                        was ALLOW
  mkfs.ext4 -L lvscan /dev/sdb1                        was ALLOW
  dd if=/dev/zero of=/dev/sda 2>>/var/log/pvscan       was ALLOW
  ```

  All five are **dropped rather than anchored**, because none was load-bearing —
  the call `ae0cf8d` made for the mdadm exemptions. `fdisk-edit` already excludes
  the read-only form twice over: it requires `/dev/` directly after `fdisk`, so
  `fdisk -l /dev/sda` never reaches it, and it carries `(?!.*-l)`, so
  `fdisk /dev/sda -l` does not match either. No rule here matches a bare `mount`:
  `mount-bind-root` needs `--bind` with a root target and `umount-force` needs the
  literal `umount`. And every destructive LVM rule is word-anchored on a *remove*
  or *reduce* tool — `\bpvremove\b`, `\bvgremove\b`, `\blvremove\b`,
  `\bvgreduce\b`, `\blvreduce\b` — so no query tool was ever denied; `lvm-display`
  is dropped alongside its two siblings for the same reason rather than left as
  the one unanchored survivor. All of the pack's existing tests pass unchanged,
  including `ordinary_mounts_stay_allowed_issue_441`, and the allowed direction is
  asserted for every dropped exemption: `lvs`, `vgs -o vg_name`, `pvs /dev/sda`,
  `lvs -a -o +devices`, `lvscan`, `vgscan`, `lvdisplay`, `vgdisplay /dev/sda`,
  `pvdisplay`, `fdisk -l`, `fdisk -l /dev/sda`, `fdisk /dev/sda -l`, `mount` and
  `mount /dev/sdb1 /mnt`.

  `system.services`' `service-status` was the same end-anchored shape as
  `mount-list`, and it executes for a reason worth noting: `systemctl` accepts
  several unit names, so `systemctl stop nginx service foo status` stops nginx
  while `service`, `foo` and `status` merely fail to resolve. That is what
  separates it from shapes like `dd … of=/dev/sda mount`, where the tool rejects
  the stray operand and nothing destructive happens. It is redundant too — the
  only destructive rule there naming `service` requires a critical unit *and*
  `stop` — so it is dropped rather than anchored, and `systemctl-status` beside it
  needs no change, because its optional group consumes only `-`-prefixed tokens.
  That pack is opt-in, so unlike the `system.disk` five it was not a
  default-configuration bypass.

  The sweep that found them is worth recording as a method: of 781 direct
  `safe_pattern!` invocations, 52 are unanchored with a short literal, and the
  three wrapper macros (`helm_safe_pattern!`, `kubectl_safe_pattern!`,
  `supabase_safe_pattern!`) anchor their own prefix so their bare verbs are not
  candidates. An earlier pass of this sweep reported 91 because it matched
  `safe_pattern!` as a substring of those wrappers.

  Bounded the same way the entry above bounds itself. Comments are not a way in
  (`dd … # verify with fdisk -l afterwards` denies), segment splitting still
  protects the destructive half (`dd … ; mount`, `mkfs … && mount` deny), and an
  earlier pass of mine was discarded because half its shapes — `dd … of=/dev/sda
  mount` — exempt but also fail on the stray operand, so they proved nothing.

- **Every credential and login-startup file the guard protects was writable by
  naming it relatively (#407).** `echo x > ~/.ssh/authorized_keys` denied;
  `echo x > .ssh/authorized_keys` did not, and installs an SSH login for anyone
  standing in a home directory. The same held for `.aws/credentials`,
  `.kube/config`, `.docker/config.json`, `.gnupg/**`, `.bashrc`, `.zshrc`,
  `.profile` and the rest — and for *every* writer the classifier understands,
  not just redirects: `tee`, `cp`, `mv`, `install`, `ln`, `dd of=`, `sed -i`,
  `perl -i`.

  `resolve` only ever established a root from `~`, `$HOME`, `$VAR` or an
  absolute `/home|/Users|/root|/etc` prefix, so a relative word returned `None`
  and was never judged. It now also anchors on a path *component* that names a
  credential directory (`.ssh/`, `.gnupg/`, `.aws/`, `.kube/`, `.docker/`,
  `.bashrc.d/`, `.zshrc.d/`), or on a login-shell startup file that is the whole
  relative path (`.bashrc`, `.zshrc`, `.profile`, …), and rebases onto the home
  table from there — the argument
  `redirect-truncate-git-internals-relative` already makes for `.git/`: the name
  identifies the contents wherever the shell is standing. Because the rebase
  hands off to the existing table, the relative spellings inherit every
  decision the rooted ones already make, including the `*.pub` and
  `known_hosts`-append carve-outs.

  Two gates had to move with it. The cheap pre-gate reads the *raw* command, so
  it also admits any command containing `\` — otherwise
  `tee .ss\h/authorized_keys`, which opens the real file, never reached the
  classifier. And the anchors are keywords in both the pack list and the
  `PACK_ENTRIES` row (#441), because a bare redirect carries no other keyword
  in that row; the non-redirect writers were already there under their own
  names, which is why `tee`/`cp` needed no new entry.

  An anchor now decides the path **wherever it sits, under any root**. The
  first cut consulted the anchors only on the relative branch, which made the
  repair stricter than the rule it was mirroring: `tee projects/app/.ssh/id_rsa`
  denied while `tee ~/projects/app/.ssh/id_rsa` — the same file — did not.
  Components are rebased at the anchor when the spelling as a whole names
  nothing protected, so it can only widen a match, never narrow one; the
  `*.pub` and `known_hosts` carve-outs still apply at the rebased path. The
  same fallback covers a root the classifier does not model, which previously
  stopped the word being judged at all: `$PWD/.ssh/id_rsa`, `$FOO/.ssh/id_rsa`,
  `/opt/.ssh/id_rsa` and `/var/lib/.ssh/id_rsa` were all allowed and now deny.
  A rebased denial names the path as written rather than the `~/…` form the
  table matched it against.

  Known limits, measured rather than assumed: an anchor the shell assembles
  (`.ss${X}h/`) is not recognised, and `redirect-truncate-dynamic-path` does not
  catch that shape either, because its quick-reject keywords want the `$`
  directly after the `>`. `.netrc`, `.npmrc` and `.config/gh/hosts.yml` are
  deliberately excluded; see **Known open**, which also records that this
  denies a project-local `.ssh/id_rsa` that entry had called correctly allowed.

- **`mount --bind /mnt /` was allowed, and `tee /dev/sda` before it: two rules
  that could never run because the quick-reject filter dropped the command first
  (#441, #444).** `system.disk` owns a rule for each — `mount-bind-root` and
  `tee-device` — and both matched their command all along. Neither could be
  reached: a pack is only consulted when the command carries a keyword from that
  pack's `PACK_ENTRIES` row, and the row named `umount` but not `mount`, and no
  spelling of `/dev/` at all.

  The shape is stark once measured. Against v0.14.4, `mount --bind /mnt /` was
  allowed, while `mount --bind /mnt/btrfs /` was denied by `mount-bind-root` — the
  same rule, the same shape, differing only in whether an unrelated row keyword
  happened to appear inside a path. A bind mount over `/` shadows the running root
  filesystem for every path resolved afterwards; `tee /dev/sda` overwrites a disk
  exactly as `dd` would.

  `mount` is registered in place of `umount`, not alongside it: keyword matching is
  substring-based, so it reaches every `umount -f /mnt/x` the older entry was added
  for (#323) and the bind spelling besides. Sweeping all 44 of the pack's
  destructive regexes, `mount-bind-root` was the only one carrying no other row
  keyword, so it is the only rule the wider gate can newly reach — confirmed by
  `mount -t ext4 /dev/sdb1 /mnt`, `mount -o remount,ro /`,
  `mount --bind /proc /mnt/proc`, `mountpoint -q /mnt` and
  `docker run --mount type=bind,…`, which all still run.

  `mount` had been recorded as a keyword no rule needed, on the evidence that
  `mount -o remount,ro /` matches nothing. That is true, and it was the wrong
  command to check. The probe has to come from the pack's rule list rather than
  from what the keyword looks like it is for, and the exemption list now says so.

  A second test covers the reason all of these shipped green:
  `registry_gate_admits_every_command_its_rules_must_decide` builds the real
  `EnabledKeywordIndex` and asserts the pack is a candidate *before* asserting the
  rule fires, for `cat > .git/config` (#407), `umount -f /mnt/data` (#323),
  `tee /dev/sda` (#444) and `mount --bind /mnt /` (#441). Pack-level tests call
  `Pack::check` directly and never see the registry gate, so each of these four had
  a passing test while the shipped binary allowed the command.

  Sweeping every destructive rule in every pack for the same property — a regex
  carrying no keyword from its own row — flagged 93 of 1116. 56 are `\b\B`
  sentinels for rules decided by semantic classifiers, 12 were artifacts of
  matching against regex source, and probing the rest against the real binary left
  only the two above plus the `featureflags.flipt` and `featureflags.unleash` REST
  rules, which need the vendor's name in the URL (#447, opt-in packs).

- **`printf -v` could rebind a proven variable without the guard noticing, and
  `p=/tmp/safe; printf -v p /; rm -rf "$p"` reached `rm -rf /`.** Narrowing the
  variable-mutator list so a plain `printf` no longer blocks an ordinary write
  left three holes, each confirmed against real bash and each blocked by the
  previous release. The rm proof was handed the argument-masked view, in which
  every `printf` argument is already blanked, so the `-v` was invisible and
  every printf was judged inert; bash strips quotes and backslashes before the
  builtin sees its argv, so `printf "-v"`, `printf '-v'`, `printf -"v"` and
  `printf \-v` all bind exactly as the bare spelling does; and a `\` line
  continuation ended the argument scan before it reached the flag. The scan is
  also linear again — 8000 repetitions of `printf ` took 3.8s against a 1000ms
  hook budget, and now take 235ms.

- **A `/` after an awk regex literal is division, and reading it as a new regex
  hid the sink behind it.** A regex literal is a value, so the slash following
  one divides. The scanner's value set had no `/`, so in `n = /a/ / 2` the second
  slash opened a phantom regex and the scan ran forward to the next `/` in the
  program — usually the one inside the payload's own path. That ended the bogus
  span before any sink keyword, so the span-carries-a-sink veto never fired.
  Nine variants were allowed, and gawk, mawk and busybox awk all execute them.

  Deciding that from the previous byte alone was itself wrong in the other
  direction, and a follow-up review caught it: a `/` is a regex CLOSE (a value,
  so the next one divides) or the division OPERATOR (after which a regex may
  legally open), and `x = 4 / /^"|/ ; system(…)` needs the second reading.
  Treating every preceding `/` as a value scanned that regex body as code, where
  an odd `"` desynced the literal walk and hid the sink — 64 awk-valid variants.
  The scanner now records the offset where it actually proved a literal closed,
  and only that offset counts as a value.

  A second clause was added to that veto at the same time, firing whenever a
  candidate regex body held both a pipe and a quote, to reach the third sink
  (`print … | "cmd"`) which names no keyword. It was removed again: real awk
  regexes carry both — `/["|]/`, `/[|"]/` and `/"|,/` are ordinary and gawk runs
  all three — so it vetoed genuine regexes, refused the skip, and let the body be
  scanned as code, where its quote paired with a later string quote and restored
  the exact desync regex tracking exists to prevent. Three confirmed
  under-blocks, against zero cases it saved once the value set was corrected.

- **A padded SQL comment could silently switch the TRUNCATE rule off.** The
  comment-skip group added to the statement-position opener was written with a
  lazy body that merges across `*/`, so M adjacent `/**/` units gave the
  backtracking engine 2^(M-1) ways to tile the prefix. `RegexEngine::is_match`
  reports `false` when fancy-regex hits its backtrack limit, so from 13 units
  onward `mysql -e "/**/…/**/Q; TRUNCATE TABLE users;"` was allowed — a
  fail-open an attacker steers with 52 bytes of padding. The expression is now
  the unambiguous non-merging form, verified to 2000 units. A guard must not be
  able to reach a resource limit it fails open on.

- **One stray byte no longer skips evaluation.** Invalid UTF-8 in a hook payload
  is attacker-controlled content, not a transient read error, so it now blocks
  under `DCG_FAIL_CLOSED=1` *and* carries its lossy decoding into the same
  best-effort scanner oversized input uses. Appending `0xFF` to an otherwise
  ordinary destructive payload is far cheaper than padding past the size limit,
  and until now it worked in the default posture.

- **One stray byte also truncated a whole `dcg hook --batch` run, and the run
  still reported success (#430).** The parallel path read stdin with
  `map_while(Result::ok)`, which stops at the first line stdin cannot decode and
  discards every line after it. No result was emitted for the discarded lines, so
  nothing set `any_blocked`: a three-line batch with one `0xFF` byte on line two
  returned a single result and exit 0, with the `rm -rf /Users/x/Documents` on
  line three neither evaluated nor reported. Both batch paths now emit an `error`
  result for an undecodable line, keep evaluating the rest under
  `--continue-on-error`, upgrade it to `deny` under `DCG_FAIL_CLOSED=1`, and exit
  non-zero. The sequential path shared half the defect: it built that result by
  hand, so it skipped the fail-closed upgrade and left the exit code at 0, and
  without `--continue-on-error` it returned a bare error with no result line
  naming the failing index.

  Keeping *every* read error would have traded that bug for a worse one: on a
  persistent I/O error `Lines` hands back the same failure forever, so an
  unconditional keep-and-continue is an unbounded loop. Only `InvalidData` is
  resumable — `read_line` reports it *after* `read_until` has consumed the
  offending bytes — so any other error is reported and then stops the run with the
  parse-halt exit code, which tells the caller the batch is short of its input.

- **Plain `dcg hook` was not the hook mode its `--help` promised (#430).** It read
  stdin through the batch reader, so it missed the bounded byte reader, the
  invalid-UTF-8 classification, the oversized-payload salvage scan and the
  fail-open/fail-closed policy that bare `dcg` applies — and it answered in JSONL
  with exit 1, which an agent expecting the `PreToolUse` protocol does not read as
  a denial. It now routes into the same path as bare `dcg`; any batch option keeps
  the JSONL contract.

- **Six further escapes from the awk and osascript extractors**, each verified
  against the real interpreter: a glued flag value kept its shell quoting so
  `awk -e"BEGIN{…}"` read the whole program as one string; the scanner did not
  know the escaped `\"` spelling, hiding the `"cmd" | getline` sink whenever the
  program arrived in shell double quotes; a `/` after `y++`, `y--` or a trailing
  decimal point is division, and misreading it as a regex skipped forward to the
  next `/` — usually the one inside the payload path — stepping over the sink;
  quoting spliced into the middle of an executable name (`a"wk"`, `aw\k`,
  `$'awk'`, `osa"script"`) was rejected by the cheap pre-gate before the matcher
  that understands it ever ran; the glued long progfile flags are a GNU
  extension, so an awk that does not implement them leaves the following operand
  as its program; and `original-awk`, `goawk` and `frawk` were not recognised at
  all.

### Fixed

- **`e2e_destructive_equivalents.sh` was red with 99 failures, so a real
  regression landing in it would not have stood out (#450).** Now 540 passed,
  0 failed, 44 scenarios, none skipped.

  The issue reported 16 failures and attributed them to `eafd36a` / #407. Both
  turned out to be wrong, and the second one matters because it pointed at a
  security fix as the culprit. Dated from git rather than assumed:
  `credential-file-write` and its `/etc` table arrived in **`00ffdb6`,
  2026-09-09** — the commit that created `credential_files.rs` — while the
  `redirect-truncate-root-home` assertions here were last touched in
  **`213d387`, 2026-04-29**. The assertions predate the rule that now answers
  by over four months; #407 extended credential coverage to *relative*
  spellings and every failing case was an absolute path.

  Three shapes, none of them an under-block:

  - **79 rule-id mismatches** where `credential-file-write` answers instead of
    the older generic rule (`redirect-truncate-root-home`,
    `dd-overwrite-root-home`). It should: it is more specific and its reason
    names the file. The rules compose rather than shadow — where the
    classifier declines, the generic rule still denies, which is why
    `echo x > /usr/bin/sudo`, `make &> /etc/log` and `dd … of=/boot/vmlinuz`
    keep the old id and are now the controls that hold that split honest.
  - **`echo line >> /etc/passwd` and `>> ~/.bashrc` are blocked**, and
    `scenario_redirect_append_safe` asserted they were allowed. Appending does
    not truncate, which is why the *redirect* rule ignores `>>`; it is not why
    the *file* is safe, since an appended line to `/etc/passwd` adds an account
    and one to `~/.bashrc` is code execution at the next shell. They moved to
    their own scenario, with the single documented exception —
    `ssh-keyscan h >> ~/.ssh/known_hosts` — pinned beside them.
  - **`$TMPDIR` is reviewed, not treated as temp**, for `find`, `unlink`,
    `truncate`, `shred`, `tar`, `dd`, `mv` and redirects. Verified to be
    independent of the environment: identical verdict with the ambient macOS
    `/var/folders/…` and with `TMPDIR=/tmp`, because dcg judges the literal
    text. The shipped deny text already says so — "Variable-rooted paths such
    as `$TMPDIR`: Reviewed because the environment may point anywhere" — so
    the `*_temp_safe` scenarios were contradicting documented behaviour. They
    are collected in one scenario that states the rule for each tool, with the
    literal-path controls repeated in it.

  Assertion count went **up**, 535 to 540, which is the check that matters for
  a change that turns a red suite green: nothing was deleted to get there. `34ecad1` / `7a23b48` emit one file carrying both
  shapes: v1's named `DcgGuard` export returning a `"tool.execute.before"` hook
  map called as `(input, output)`, and v2's default export `{ id, setup(ctx) }`
  registering through `ctx.tool.hook("execute.before", cb)` with the command in
  `event.input.command`. A single `node:child_process` spawn path serves both
  runtimes, since v2 migrated Bun → Node while Bun implements the `node:`
  modules — so the plugin needs no runtime detection, which matters because
  `dcg update` regenerates it and the installed OpenCode may have changed major
  version since `dcg install` ran.

  Verified by executing the artifact, not by reading it: installed into a
  throwaway `HOME`, imported as an ES module, and driven against the real dcg
  binary under **node v26.0.0 and bun 1.4.2**. Both contracts deny `rm -rf /`
  with dcg's reason, allow `git status`, ignore non-`bash` tools, tolerate
  missing `args`/`input`/`event`, and fail **open** with a stderr notice when the
  binary cannot be run — an unrunnable dcg is an infrastructure failure, and
  treating it as a verdict would block every command in the session. `ask` fails
  closed, deliberately, because OpenCode has no operator-review state.

  The test that shipped with the fix asserts substrings of the generated source,
  which cannot catch this issue's own failure mode. Measured against four broken
  copies: it correctly fails when either export is removed, but **passes** both
  when `dcgDenyReason` is neutered to always allow and when an unbalanced brace
  makes the module unparseable. Those are the two that leave OpenCode unguarded
  while saying nothing. `tests/repro_419_opencode_plugin_executes.rs` catches all
  four, and `SKIP`s with a printed reason when neither `node` nor `bun` is on
  `PATH`. OpenCode is not covered by `scripts/e2e_harness_matrix.sh`, so this is
  currently the only execution-level coverage of that bridge.

- **Swept the rest of the suite for tests that assert host speed, and found two
  more — where a timeout also made the negative assertions pass for the wrong
  reason.** After the third instance of this class (#433, #443, #446), auditing
  one file at a time stopped being sensible. Every test touching
  `ExtractionLimits::default()`, `HOOK_EVALUATION_BUDGET_MS`, `AST_TIMEOUT_MS` or
  a fixed `Duration` deadline was classified, then the candidates were run
  repeatedly under load rather than edited on suspicion.

  Most turned out to be fine, and two categories deserve credit rather than
  changes: the deliberate timing tests (`locked_history_database_never_delays_writer_drop_past_hook_budget`,
  the deny-latency gate) and the places that already relax explicitly
  (`repro_windows_exe` and `repro_252` set 5000ms, `codex_hook_protocol` uses
  `DCG_AST_TIMEOUT_MS`, `common/history.rs` retries inside a 30s window).
  `tests/repro_heredoc_indent.rs` looked like a match on paper — three content
  assertions on the default 50ms budget — but survived 8/8 runs at load 91, so it
  was left alone.

  The real finding was `heredoc::tests::ssh_remote_payload_extraction`: **2 of 8
  runs failed at load 91**, in `double_dash_ends_option_parsing` and
  `multi_word_payload_keeps_raw_per_word_quoting`. Its helper collapsed every
  non-`Extracted` result into an empty vector, so the wall clock decided these
  tests twice over — the positive assertions flaked, and the negative ones passed
  for the wrong reason, because `unmodeled_options_bail_without_extraction` could
  not distinguish "ssh refused the unknown option" from "extraction ran out of
  time" when both yield no payloads. The helper now relaxes only the clock and
  panics on an incomplete read instead of reporting it as "nothing found". After
  the fix: **8 of 8 clean runs at load 102.9**, above the load that produced the
  failures.

  One note on how that was measured, since it bears on trusting the numbers. The
  first sweep harness later reported 10 of 10 failures for a target that passed
  273/273 when run directly — its exit-status accounting was unreliable, so the
  post-fix figure above comes from a simpler harness that prints each run's exit
  code and summary line. The original 2-of-8 result stands because that harness
  also printed the two failing test names, which it could only have parsed out of
  a real `failures:` block; a miscounted exit status cannot invent them.

  A broader fix was tried and rejected: giving `ExtractionLimits::default()` a
  `#[cfg(test)]` timeout, mirroring `AST_TIMEOUT_MS`, would have covered all ~50
  inline call sites at once. But it breaks
  `structural_scan_limits_relax_only_the_wall_clock_443`, which asserts
  `structural.timeout_ms > default.timeout_ms`, and more importantly it makes the
  shipped relationship unobservable from any test — relaxing a public API value is
  not equivalent to relaxing a private constant. The narrow, test-local relaxation
  keeps that invariant checkable.

- **The #427 extraction-budget tests asserted host speed, not the budget they
  were written for.** `an_untruncated_extraction_is_still_reported_as_complete`
  and `a_truncated_extraction_reports_itself_as_partial` both ran through
  `ExtractionLimits::default()`, which carries `timeout_ms: 50` alongside the size
  and slot caps. Both tests are about `max_heredocs` — whether a payload list
  that fits reports `Extracted` and an over-long one reports `Partial` with the
  slot budget filled — so the wall clock was incidental, and when it fired on a
  loaded machine a complete extraction was downgraded to `Partial` and the test
  failed with "a complete extraction must not be downgraded to partial", naming
  the extractor rather than the host.

  Load-matched A/B with one binary: **0/10 failures at load 34.6 and 2/10 at load
  74.1** before; **0/14 at loads 102–115** after, so the fix was verified above
  the load that broke it rather than at a quieter moment. The tests now relax
  only the wall clock, keeping `max_heredocs` and the byte/line caps at their
  shipped values so the boundary under test is unchanged — the same trade
  `ExtractionLimits::structural_scan()` made for the structural helpers (#443).
  The shared `payloads()` helper, which 45 call sites in that file use, got the
  same treatment, and the surviving failure message now distinguishes a timeout
  from a slot limit so a slow host cannot be mistaken for a wrong extractor
  again.

- **A busy host no longer fails the history suite and blames the writer for it
  (#433).** Four tests asserted a fixed two-second flush deadline, so a loaded
  machine turned "telemetry is best-effort and dropped an entry because the
  database was busy" into "history writer did not acknowledge allow entry" — and
  under a stash-and-rerun A/B that misattribution convicted an unrelated pattern
  change. `20734cc` replaced the deadline with an outcome-based wait under a
  generous watchdog (`finish_history_writer`), whose failure text now names the
  host and reports actual elapsed time, and kept
  `locked_history_database_never_delays_writer_drop_past_hook_budget` as the
  separate timing assertion it always was.

  Confirmed at the load that broke it: **11 consecutive clean runs, 42 tests
  each, 0 failures, at 1-minute load averages from 34 to 106** on a 128-core
  host. The report's four failures occurred at load 88; runs here at 79.9–106.3
  took 4.8–6.4s, matching its 4.55s observation, so the slow condition was
  reproduced rather than avoided. One run at load 47 took 11.1s, five times the
  old deadline.

- **The #442 scanner regressions never ran, and the CI step asserting them
  passed while testing nothing.** `src/scanner_regression_tests.rs` had no `mod`
  declaration on `main` — the declaration lived only in
  `vendor/patches/dcg-bash-scanner-wiring.patch`, which is applied when the
  vendored repair is prepared. Rust does not auto-discover modules, so on `main`
  the file was not compiled, not linted, and its tests never executed. That went
  unnoticed because `cargo test --lib <filter>` exits 0 when the filter matches
  nothing: `cargo test --locked --lib scanner_regression_tests` printed
  `running 0 tests`, reported `ok`, and exited 0. Every later step in the
  `scanner-safety` job is gated on `steps.focused.outcome == 'success'`, so all
  of them inherited that vacuous pass.

  Declaring the module immediately produced two `clippy::unreadable_literal`
  errors under the repository's `-D warnings`: the file had never been linted, so
  wiring it in was always going to break CI on the first attempt. That is exactly
  what happened — `89da0e2` declared the module while landing the vendored
  scanner and left the literals untouched, so `clippy --all-targets -- -D
  warnings` failed on `main` until this commit separated them.

  The declaration stays on `main` so the cases run with or without the vendored
  repair, and `vendor/patches/dcg-bash-scanner-wiring.patch` no longer carries a
  `src/lib.rs` hunk — re-applying it would have added a *second* declaration,
  which `git apply` accepts and `rustc` then rejects as a duplicate module.
  `publish-tree` correspondingly stops requiring `src/lib.rs` among a candidate's
  changed paths, since the file is now committed rather than patched. The
  workflow step asserts how many tests were discovered instead of trusting a
  zero-test exit code, and `src/lib.rs` joins the job's path filter, because
  undeclaring the module is precisely when the job needs to run.

  Reviewing the repair itself found nothing to change and bounded its scope:
  **bash is the only one of dcg's seven grammars affected.** Its scanner calls
  the wide, domain-safe `iswspace`/`iswalpha`/`iswalnum`/`iswdigit` 52 times and
  the narrow `isdigit` exactly twice — the two brace-range loops the patch fixes
  — and no other vendored grammar's scanner calls a narrow ctype function at all.
  The `iswdigit` the same file already uses elsewhere would have been equivalent
  in behaviour — POSIX constrains the `digit` class to `0`–`9` in every locale,
  and glibc agrees for U+0660, U+06F0, U+FF10 and U+1D7D8 under `C`, `C.UTF-8`
  and `en_US.UTF-8` — so the choice between them is not about what they classify.
  The explicit comparison is still the better repair because it removes the
  domain question at the call site instead of relying on a wider domain to
  contain it, and a reader can check a range comparison without knowing anything
  about ctype domains. Probing dcg itself found no reachable fault: 42 hook invocations
  across seven code points (U+0100 to U+10FFFF) and six command shapes all
  decided correctly, and a trigger paired with a destructive command was still
  denied as `core.filesystem:rm-rf-root-home`. The reason to land the repair is
  therefore the shape of the failure rather than a reproduction — a hook that
  dies writes nothing to stdout, and the protocol reads empty stdout as *allow*,
  so a fault in the guard's own parser fails open.

  `tests/repro_442_source_modules_are_declared.rs` guards the invariant for
  every top-level `src/*.rs`. It lives under `tests/`, which Cargo discovers
  automatically, so the guard cannot be orphaned the way the thing it guards
  was, and its own detection is covered by negative controls rather than only by
  passing.

- **The whole #442 gate could go green while linking the unpatched scanner.**
  The repair is selected by the root `[patch.crates-io]`, and a Cargo patch is
  silent when it stops applying: let the dependency graph ask for a
  `tree-sitter-bash` the vendored copy does not satisfy — an `ast-grep-language`
  bump is the likely way, since it requires `^0.25.0` today — and Cargo prints
  `patch ... was not used in the crate graph` as a *warning*, links the registry
  crate, and the build succeeds. Nothing in the tree noticed.
  `scripts/check_scanner_safety.py` compiles
  `vendor/tree-sitter-bash/src/scanner.c` with `cc`, so it validates the file on
  disk rather than the one Cargo linked, and `src/scanner_regression_tests.rs`
  asserts properties — source bytes preserved, the destructive command still
  matched — that hold on an unpatched build too, because the out-of-domain read
  usually returns a value the loop discards and faults only when process memory
  layout puts libc's classification table beside an unmapped page. A green suite
  was therefore not evidence that the patched scanner was in the binary.

  `tests/repro_442_vendored_scanner_is_linked.rs` asserts the wiring instead of
  a symptom: `Cargo.lock` must resolve `tree-sitter-bash` to the path package (a
  registry fallback is visible as a `source` field) and record no
  `[[patch.unused]]`, the locked and vendored versions must agree, and the
  vendored scanner must call no narrow ctype function on a value that can be a
  code point while keeping both ASCII digit loops. It lives under `tests/` for
  the same reason as the module guard, and its detectors are proved against the
  actual unpatched upstream scanner and against a lockfile with the patch
  dropped, not only against inputs that pass.

- **#412 is now fully closed.** The v0.14.4 notes below record it as partially
  fixed because the reported command was still denied. `stdin_data_sink_may_be_overridden`
  no longer lets the *bytes of a quoted heredoc body* decide whether a data sink
  could have been overridden: the body is blanked before the retry, so an
  unbalanced `"` inside a commit message can no longer defeat the scanner behind
  the mask. The reported command is allowed, and the security controls that
  depend on detecting a real override are unchanged.

- **awk and osascript shell sinks are extracted (#399, #398).** `awk`'s
  `system(…)`, `print … | "cmd"` and `"cmd" | getline`, and `osascript`'s
  AppleScript `do shell script "…"` and JXA `$.system(…)` / `.doShellScript(…)`
  all hand a string to `/bin/sh`, so their payloads are now evaluated as the
  inline shell commands they are. Keyed on the sink shapes rather than the
  interpreter, so an ordinary `awk '{print $1}' file.txt` extracts nothing.

  The option grammar is modeled rather than abandoned at the first unfamiliar
  flag: `-F`, `-v`, `-i`, `-l` and `-W` take a value that is not program text,
  `-e`/`--source` supplies the program *as the flag value*, `-f`/`-E` read it
  from a file dcg will not open (and turn every remaining operand into data),
  and anything else is assumed to take no separate value so the walk continues.
  The awk program scanner also tracks regex literals, so the everyday
  `gsub(/"/, "")` no longer desynchronizes the string walk, and only a `#` that
  opens a line is treated as a comment.

- **Dashed git builtins are treated as git (#400).** `git-reset --hard`,
  `git-clean -fdx` and the rest of the `git-<subcommand>` spellings — the form
  `/usr/libexec/git-core/` ships — now enter `core.git` instead of bypassing it.

- **A continuation line opens a TRUNCATE statement when `TABLE` is explicit
  (#394 follow-up).** `mysql -e "-- comment\nTRUNCATE TABLE users"` has no `;`
  before the statement and is not at text start, so the statement-position rule
  missed it. A newline now counts as an opener when the explicit `TRUNCATE
  TABLE` spelling follows, which is evidence no Tailwind class list carries.

- **Writing a script that uses its own language's `eval` is no longer denied
  (#440).** `cat > script.rb <<'OUTER' … eval <<~'SCRIPT' … SCRIPT … OUTER` denied as
  `heredoc.posix:eval-dynamic` although nothing executes: the delimiter is quoted,
  `cat >` does not execute its stdin, and the `eval` is Ruby's. It is the standard
  way to drive a `pry`/IRB console non-interactively, so the natural spelling was
  the blocked one.

  Two sibling checks read different views of the same bytes. The pattern path and
  the launcher check scan the *masked* view, where a proven data-sink body is blank
  — which is why `rm -rf /` and `$(rm -rf /)` in that position were always allowed.
  The executable-text-sink scan read the raw command, found an `eval` whose source
  it could not resolve, and failed closed. `<<~` was incidental:
  `eval "$(cat foo)"` and `eval $CMD` denied identically.

  The fix is scoped to one collector, because masking the whole sink scan is
  unsound and was tried first. `mask_non_expanding_data_heredocs` reads a target
  from what precedes the operator on its own line, so it blanks the body of
  `cat <<'EOF' | bash`, where the pipe hands that body to a shell — and the
  pipeline collector is precisely the component that models that, so blanking its
  input turned `rm -rf ./src` into an allow. The collectors ask different
  questions and now get different views: the pipeline and process-substitution
  collectors ask *does this body become a shell's source* and keep the raw command,
  while the eval collector asks *is there an eval whose source I cannot resolve*
  and reads the masked view, because an eval inside a body nothing executes is not
  one.

  An eval that is real stays visible either way — outside a heredoc it is
  untouched, and inside a body a pipeline feeds to a shell the pipeline collector
  recursively evaluates that body. Verified in both directions: the reported
  command and the whole `eval "$(cat foo)"` / `eval $CMD` class now allow, while
  `cat <<'EOF' | bash`, `| sh`, `| bash -s`, bodies fed to `bash`/`sh` directly,
  unquoted delimiters, and real top-level evals all still deny.

  Two diagnoses were wrong on the way here and are worth recording, since each
  sent the fix to the wrong file: the report inferred the nested heredoc made the
  scanner lose the outer body's boundary, and I inferred Ruby's `<<~` broke the
  bash parse so masking was skipped fail-closed. Instrumenting it showed the parse
  succeeds and the body is masked byte-identically to the variant that allows.

- **The registry-covers-pack invariant is now enforced for every pack (#441).** All
  29 packs that declare a keyword their `PACK_ENTRIES` row omits are audited, so a
  *new* omission fails `registry_keywords_cover_every_pack_declared_keyword`
  rather than joining 125 existing ones unnoticed. Each pack's headline rules were
  run with only that pack enabled, and every one still denies.

  The test reached that name the hard way. It first ran over an allowlist of
  audited packs, which made the heading above true of 32 rows and not of the other
  71 — a new omission in any of those 71 still passed. Re-measuring found the
  backlog the allowlist existed to work through was already empty: 6 rows share one
  `KEYWORDS` const with their pack and cannot drift, 68 already carry every keyword
  their pack declares, and all remaining drift belonged to packs already audited.
  The allowlist was removed; the only thing it could still do was exempt the next
  pack to acquire an omission.

  The exemptions record *why* each keyword is dead without being a bypass, and the
  distinction matters: most are structural — a subcommand or service name of a CLI
  whose own name the row carries, so no command can present the keyword without the
  gate — and the `windows.*` upper-case spellings are reached through their
  lower-case twins because the automaton is ASCII case-insensitive. A smaller group
  is covered only because **no rule currently needs them** (`database.postgresql`'s
  and `database.snowflake`'s bare SQL verbs, `system.permissions`' `chgrp`,
  `infrastructure.ansible`'s `playbook`), which is a weaker guarantee: adding a
  matching rule without also adding the keyword silently reintroduces the defect,
  and the test cannot catch that. Those are called out as such.

  `system.disk`'s `mount` and `/dev/` were in that group and should not have been.
  Both had a rule: `/dev/` was corrected first, `mount` below.

  `database.sqlite`'s `sqlite` is left out deliberately rather than as an oversight.
  The row carries `sqlite3`, the binary modern systems ship; admitting `sqlite`
  would make the pack a candidate for any command merely containing that substring,
  a path like `/var/lib/sqlite/` included, and the rule it reaches is
  `(?i)\bDROP\s+TABLE\b` with no client requirement — so
  `echo "DROP TABLE" >> /var/lib/sqlite/notes` would begin to deny.

  Hot-path cost of the 19 keywords added across all of this: worst net p95 of
  38.7 ms against the 1000 ms budget.

- **Mongo shell methods and `kubectl delete -k` were unreachable, which is why two
  `option_evidence` audits were red (#441).** `database.mongodb`'s registry row
  carried client binaries and `dropDatabase`/`dropCollection`, so a mongosh snippet
  that names no client — `db.users.drop()`, `db.users.remove({})`,
  `db.users.deleteMany({})` — was quick-rejected before the pack was a candidate.
  `kubernetes.kustomize`'s row carried only `kustomize`, so `kubectl delete -k
  ./prod` and `kubectl delete --force -k./prod` never reached the
  `kubectl-delete-k` rule written for them.

  Those two gaps were the whole cause of the `#435` audit assertions
  `mongodb_read_exemptions_cannot_shadow_any_current_destructive_rule` and
  `kustomize_pipeline_argument_data_cannot_exempt_a_delete` failing — the rules and
  their exemption logic were already correct. The rules stay narrow, so admitting
  the keywords widens which commands the pack is *asked* about and not what it
  denies: `df.drop(columns=['a'])` and `items.remove(x)` are still allowed, as is
  `kubectl apply -k`, while `db.users.drop({writeConcern: …})` denies because
  Mongo's `drop()` takes an options document and still drops the collection.

- **Three test suites were reading batch mode's `decision` field while invoking
  plain `dcg hook`**, which #430 made the agent-protocol path. It reports
  `permissionDecision` and stays silent on an allow, so every command looked
  allowed. `false_positive_corpus` caught it through its own `MUST_DENY` controls;
  `repro_330_hook_subcommand_policy_parity` (9 tests) and
  `repro_402_external_pack_keyword_gating` were simply red, and `cargo test`'s
  fail-fast had been stopping at an earlier failure before reaching them. The
  policy-parity suite now names the JSONL contract it pins with `--batch`; the
  other two read the protocol field.

- **A structural heredoc question no longer depends on how busy the machine is
  (#443, partial).** Two helpers answer *where a heredoc body begins and ends* —
  the #393 parse recovery, which exists because tree-sitter-bash rejects Ruby's
  `<<~`, and the #412 quoted-body blanking. Both called extraction with the
  hardcoded 50ms default budget. Under parallel load that expired, the helper
  answered "no content", the recovery declined, and a data-sink heredoc body that
  masks on an idle machine was re-scanned as live shell instead. The failing
  direction is over-blocking, so it was fail-safe, but the question is a property
  of the command.

  Both now use size caps identical to the default with a far larger wall clock:
  the caps are what bound the work — a 256 KiB input limit plus 1 MiB / 10k lines
  / 10 heredocs — and the clock contributed only nondeterminism. It stays finite so
  a pathological input still terminates. Measured on the previously load-flaky
  `masks_indent_stripped_heredoc_body_with_space_indented_terminator`: 2/12
  failures at loadavg 89 before, **0/25 at loadavg 129** after, and 0/16 rather
  than ~2/14 across full `--lib` runs.

  The wider half of #443 is untouched: six production helpers hardcode
  `ExtractionLimits::default()` instead of the configured `HeredocSettings.limits`,
  so `DCG_HEREDOC_TIMEOUT_MS` is inert for them. Only the two above were audited.
  No end-to-end verdict was ever observed to flip — `cat > notes.md <<~ 'EOF'` with
  `rm -rf /` in the body returned `allow` 40/40 idle and 40/40 at loadavg 66 — so
  this is a determinism and config-correctness fix, not a reported misbehaviour.

- **The AST budget is reachable from the environment (#438).** Of the three
  budgets a subprocess test can hit, it could raise two: `DCG_HOOK_TIMEOUT_MS` and
  `DCG_HEREDOC_TIMEOUT_MS`. AST matching sat on a hard 20ms release constant with
  no knob, so a protocol suite could not insulate itself from it — on a loaded host
  a worker is descheduled, the embedded-code analysis reports itself incomplete,
  and the bounded fallback answers correctly but *without a rule id*, failing any
  assertion about which rule fired while the product behaves exactly as designed. A
  semantic test should not double as a deadline test. `DCG_AST_TIMEOUT_MS` now
  raises it, and the three protocol suites set all three budgets.

  The knob can only raise, never lower, and that asymmetry is the point: a smaller
  window pushes the matcher into its bounded fallback more often, so an operator
  shrinking it from the environment would degrade analysis while believing they had
  tightened it — the same `DCG_*`-in-`settings.json` footgun as #245. Lower bounds
  stay with the hook and heredoc budgets, which are measured against real work.

- **`system.services` and `package_managers` were almost entirely non-functional
  (#441).** Auditing outward from the `.git/` case below found the same dead-keyword
  shape in two more packs, and there it took out their headline rules. With the
  pack enabled, `shutdown -h now`, `shutdown -r +1`, `reboot`, `reboot -f`,
  `init 0`, `apt purge --autoremove`, `apt-get purge`, `yum remove -y`,
  `dnf remove -y`, `brew uninstall --force`, `poetry publish`, `mvn deploy`,
  `./mvnw deploy`, `gradle publish` and `./gradlew publish` were every one of them
  allowed — fifteen commands whose rules existed and could never run, because the
  registry row for `system.services` carried only `systemctl` and `service` (and
  not `shutdown`, `reboot`, `init`) while `package_managers` named eight managers
  but not `apt`, `yum`, `dnf`, `brew`, `poetry`, `mvn` or `gradle`. Anyone who
  enabled these opt-in packs was unprotected for exactly the commands they enabled
  them for.

  Each was confirmed twice: before the fix, prefixing a benign command that
  carries a keyword the row did have flipped the verdict to deny, proving the rule
  existed and only the gate hid it; after the fix, each denies on its own. That
  double check matters — for `initctl stop ssh` the same prefix trick reported a
  gate bug that was not one, because `systemctl-stop-critical` requires the literal
  `systemctl` and matched across the `;` into the probe's own prefix. `initctl` has
  no rule at all, which is a coverage gap rather than a gate problem, and is
  recorded as such.

- **A truncating redirect into `.git` named relatively reached no rule at all
  (#407, second half).** `cat > .git/config` was allowed while
  `cat > /repo/.git/config` denied. The rule and its regex were both already
  correct — the regex matches `> .git/` — but the rule could never run. There are
  two live keyword lists per pack, gating in sequence: `PACK_ENTRIES` builds the
  `EnabledKeywordIndex` that decides whether a pack is a candidate at all, and only
  then does `Pack::might_match` consult the pack's own `keywords`. The `.git/`
  keyword had been added to the pack's list and not to its registry row, so the
  quick-reject dropped the command before the pack was ever considered. Every other
  redirect keyword in that row requires the target to begin with `/`, `~`, `$` or a
  quote, which is exactly what a relative target does not do — so adding any
  unrelated pack keyword to the same command (`tee`, `rm`, `sed`) made it deny,
  and pack-level unit tests could not see the gap because they call the pack
  directly and never pass through the registry gate.

  A new invariant test enforces that an audited pack's declared keywords all appear
  in its registry row, since a keyword only in the pack's list is dead. Running it
  across the whole registry turns up the same drift in a dozen other packs; those
  omissions look harmless (a CLI subcommand cannot appear without the CLI's own
  name, which those rows do carry) but have not been checked against the binary, so
  they are tracked in #441 rather than assumed. `core.filesystem` is audited: its
  six cmd redirect spellings are confirmed already denied without their keywords,
  and the exemption list has its own staleness test.

- **A `$VAR` on a heredoc's line no longer hides its target command (#439).**
  `tokenize_backwards` treated a bare `$` as a command boundary, so the backward
  walk over the heredoc's own line stopped before the program word and resolved no
  target at all. With no proven data sink the quoted — therefore inert — body
  stayed visible to the raw-shell rescan, where a line-leading backtick read as a
  dynamically assembled launcher: `S=/tmp/s && cat > $S/d.md <<'EOF'` with a
  `` `symbol` `` in the body denied as `heredoc.shell:launcher-unverified`. That is
  the ordinary shape for an agent writing Markdown to a scratch directory held in a
  variable. A `$` introduces an expansion *inside* a word; `$(…)` is still bounded
  by its own parentheses.

  What located it: the *better-quoted* `cat > "$S/d.md"` was already allowed,
  because the tokenizer's quoted-string arm runs before the boundary check and
  consumes that token whole. Quoting a path cannot change whether a body is
  executable, and the report's own gating table — which blamed the redirect target
  — turned out to be one case of a wider rule: any `$VAR` on that line did it,
  including one that is only an operand.

  The same truncation was silently suppressing three other stdin-data proofs that
  resolve their program word through the same walk, so `git -C $D commit -F -`,
  `gh issue comment $N -F -` and `spx session handoff $A` were all denied for
  bodies that merely mentioned a destructive command. A differential sweep over 960
  heredoc shapes found zero new denials, and every shape that moved had been
  blocked by that one advisory rule: shells still deny every body, an unquoted body
  containing `$(…)` still denies because the shell expands it before the sink sees
  it, and `heredoc.python:os_system.rm_rf_catastrophic` and friends are untouched.

- **The plain explanation renderer was corrupting the commands it tells you to
  run (#418 follow-up).** `strip_markdown_inline` deleted every `` ` ``, `*`, `_`
  and `~` byte it saw, regardless of whether the character was markup or content —
  and it is the shipped renderer, since `rich-output` is not a default feature. So
  the `rm -rf` denial offered `mv /path/to/directory /.Trash/` as its recoverable
  alternative, a path at the filesystem root rather than the user's trash; the
  shell-startup-file denial named the SSH trust store `/.ssh/knownhosts`, wrong
  twice over; `~/.ssh/*.pub` printed as `/.ssh/.pub`; and the find-delete guidance
  the issue asked about listed its protected roots as ``/`, `, `$HOME`` with an
  empty entry where `~` had been. 362 distinct backtick-quoted tokens in the pack
  text contain one of those characters.

  A marker is now removed only where it delimits a span, a code span is emitted
  verbatim, and the two CommonMark rules this text depends on hold: strikethrough
  needs `~~`, so a lone `~` is a home directory, and `_` does not emphasize inside
  a word, so `os_system` survives.

- **`find … -delete` explains itself honestly (#418).** The rule text claimed
  the decision was made on the search root and that the scoped form was
  "bytewise-equivalent to `rm -rf`". Neither was true. It now says what it does:
  it gates on the paths the command names, and a denial is not a measurement of
  the command's blast radius.

- **Only a dollar the shell would actually expand is resolved (#396).**

### Known open

- **PowerShell `Remove-Item` is guarded by its alias and not by its own name
  (#451).** Under `tool_name: "powershell"`, `rm -Recurse ./tree` denies and
  `Remove-Item -Recurse ./tree` does not, nor does
  `Remove-Item -Recurse -Force /etc`. `rm` is in `core.filesystem`'s keyword row
  for POSIX reasons, so the alias selects the pack and the PowerShell parser
  then reads `-Recurse`; the canonical cmdlet is in no row.
  `powershell-remove-item-recursive` itself is fine — the existing unit test
  asserts the parser denies exactly these — so this is reachability, the #441
  shape. Adding `remove-item` to both keyword lists was tried and reverted: it
  changes no verdict, because selecting the pack is not sufficient and the
  PowerShell branch of `rm_semantic_scan_required` only asks for the scan when
  the command contains one of `` ` @ & $ ( ``. That is also why
  `Remove-Item -Recurse -Force $HOME` denies while the same command without a
  variable does not — the obfuscated spelling is caught and the plain one is
  not. `windows.filesystem:remove-item-recurse` covers all of them, but
  `windows.*` is default-enabled from `requested_pack_ids(cfg!(windows))`, so it
  turns on for a Windows *build* rather than for a PowerShell *payload*: a Linux
  or macOS dcg gating a PowerShell tool has neither layer. Native Windows builds
  are covered.

  Noted with it: `dcg test --help` promises "the conservative union of the
  POSIX, PowerShell and Cmd views, which can deny where the hook allows", and
  `rm -Recurse ./tree` goes the other way — the hook denies, `dcg test` allows.
  The same help points at `dcg test` for validating an override (#402).

- **The vendored bash scanner diverges from upstream until #442 is reported
  there.** The repair is two lines in a crates.io release we now carry in-tree,
  so every future `tree-sitter-bash` bump has to re-apply it until upstream takes
  the fix. Upstream's own convention in the same file is already the wide,
  domain-safe `iswdigit` (lines 612 and 631), so the report is small and the
  divergence should be short-lived.

  The report itself is written and checked in at
  [`vendor/upstream-report.md`](vendor/upstream-report.md) — filing it is a
  copy-paste. Confirmed 2026-09-19 that it is not a duplicate: upstream's
  latest release is still `v0.25.1` (2025-12-02) and its issue tracker has
  nothing matching `isdigit` or `lookahead`. Delete that file once the issue
  exists and put its URL here instead.

- **The test suite's environment mutation is unsound, independently of #442
  (#445).**
  Three separate `ENV_LOCK` mutexes (`agent.rs`, `interactive.rs`, `hook.rs`)
  each serialise only against themselves, and readers take no lock at all — 108
  `env::var` sites against 21 `EnvVarGuard` uses, plus native readers such as
  bundled SQLite consulting `TMPDIR`, which cannot take a Rust lock. The real
  invariant is "writers in the same module exclude each other" while thousands of
  other tests read `environ` concurrently. This was investigated as a candidate
  cause of #442's segfault and is not that cause, but it remains a genuine
  unsoundness rather than a tidy-up.

- **A credential file named relatively is writable — now only for the three
  targets deliberately left out (#407).** Mostly closed; what follows records
  what is left and one decision that deserves review.

  Seven of the ten protected targets now deny in both spellings
  (`.ssh/id_rsa`, `.ssh/id_ed25519`, `.ssh/authorized_keys`, `.aws/credentials`,
  `.bashrc`, `.profile`, `.gnupg/trustdb.gpg`), as do every reachable spelling
  this entry listed: `../../.ssh/id_rsa`, `./../../.ssh/id_rsa`,
  `../app/../../.ssh/id_rsa`, `cd ~ && …`, `cd $HOME && …`, `pushd ~ && …`, and
  `mv secrets ../../.ssh/id_rsa`. The intended allowances still hold in both
  spellings: `ssh-keyscan h >> .ssh/known_hosts` appends, `*.pub` writes, and
  reads are untouched.

  **Still open, by choice:** `.netrc`, `.npmrc` and `.config/gh/hosts.yml`.
  Writing a project-local `.npmrc` or `.netrc` is a routine CI idiom, and
  anchoring `.config/` — whose only protected entry is `gh/hosts.yml` — would
  widen the always-on keyword index for very little. The rooted spellings of
  all three still deny.

  **A decision to revisit:** the repair anchors on the *name*, the way
  `redirect-truncate-git-internals-relative` does, so it needs no working
  directory — and therefore it also denies a genuinely project-local
  `echo x > .ssh/id_rsa`, which this entry previously called correctly allowed.
  That is a real behaviour change, in the conservative direction: the file it
  refuses is still a private key, and `dcg allow-once` covers the case. The
  precise alternative is below and is not blocked by anything.

  Scope, from auditing all fifteen root/home rules: **eleven already resolve a
  relative operand** — `rm -rf projects`, `rm *`, `unlink .bashrc`,
  `truncate -s 0 .bashrc`, `shred -u .ssh/id_rsa`, `dd of=.bashrc`,
  `find . -delete`, `tar --remove-files docs` all deny — so the irreversible-delete
  family is not affected. The gap was four rules, and they share a shape: rules
  gating on a *path operand* resolve it, rules gating on a *redirect target* or a
  *move/copy source* do not. `credential-file-write` is now handled by name
  anchoring; the remaining three are `redirect-truncate-root-home` (any existing
  file under `$HOME`, not just a protected one — `echo x > README.md` is still
  allowed where the absolute spelling denies),
  `mv-sensitive-source-root-home`, and `cp-sensitive-then-delete`
  (`cp ../../.ssh/id_rsa /tmp/x` is still allowed, because the sensitive path is
  the *source*).

  `rebase_recovery::resolve_effective_cwd` (#387) already answers which directory a
  command runs in, applying leading static `cd`/`pushd` and failing closed when the
  answer is not statically knowable, and it is already computed for every command
  as the allowlist scope. What is missing is only that it feeds allowlist scoping
  and not operand resolution, which would be a new step in matching rather than a
  pattern change. The `cd ~ && …` spellings need no resolution at all — the command
  states its own directory — so they are separable from the bare-relative form.

- **A `core.git` safe pattern can still match starting at a later argv token**
  (#429), so `git clean -fdx -- . clean -n` is allowed and real git removes every
  untracked and ignored file under `.`. A grammar-accurate executable prefix
  closes all seven shapes, but was tried and reverted: these patterns run against
  a synthesized view, not a command line, and for a variable-spliced executable
  that view carries a token between `git` and the subcommand which is neither a
  global option, a redirect, nor an assignment — so narrowing the intermediate
  group re-opened a proven escape-sequence bypass. A real fix has to
  constrain where a safe pattern may anchor rather than what the tokens between
  `git` and its subcommand look like. The *dashed* spelling of the same shape is
  fixed.

### Documentation

- The README's core-pack relaxation recipe was wrong. A broad `warn`/`log` set
  through `[policy.packs]` or `[policy] default_mode` is silently raised back to
  `deny` for `critical` rules, which is most of what `core.filesystem` and
  `core.git` exist to stop. Only a `[policy.rules]` entry relaxes one. The
  explain-schema table also omitted `indeterminate`, the one outcome that means
  "do not run this".

- `dcg hook --help` claimed that without `--batch` it "behaves identically to
  running `dcg` with no subcommand". `--parallel`, `--workers`,
  `--continue-on-error` and `--with-packs` each route to the JSONL batch contract
  on their own, so the text now names the actual condition and the exit-code
  difference between the two contracts.

---

## [v0.14.4](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.14.4) -- 2026-09-16 [Release]

Seven reported defects, six of them false positives or negatives in the same
family: dcg was judging the *text* of a command rather than what the command
would actually do. A SQL keyword that was only ever a filename, a POSIX
end-of-options marker, a variable dcg had already proven elsewhere in the same
command, a German commit message -- each was read as evidence of something it
was not.

### Fixed

- **A SQL keyword used as an ordinary filename no longer denies (#394).**
  `cat truncate x`, `sort truncate b` and `wc -l truncate x` were denied as
  `database.mysql:truncate-table`, because the rule matched the bare word
  `TRUNCATE` followed by an identifier with no SQL execution context at all.
  Both the MySQL and PostgreSQL TRUNCATE rules now require the statement to
  start in statement position under a SQL client, so `mysql -e` and `psql -c`
  forms still deny while file readers pass.

- **The POSIX end-of-options marker keeps the literal temp exemption (#395).**
  `rm -rf -- /tmp/foo` is what a careful script writes so an operand beginning
  with `-` cannot be parsed as a flag -- strictly safer than the spelling dcg
  already allowed, and it was denied by `core.filesystem:rm-rf-general`. Every
  temp-dir rm safe pattern now admits an optional bare `--`. It widens the
  accepted syntax, not the eligible operands: a home-directory operand and a
  traversal out of `/tmp` still deny, and `--no-preserve-root` is not a bare
  `--`.

- **A proven `$VAR` rm operand gets the same exemption its literal value gets
  (#396).** dcg has folded a single literal assignment for the redirect rule
  since #275, so a redirect into `"$D/f"` was allowed while a recursive delete
  of the same proven path was denied -- the same value, proven by the same
  machinery, judged differently. That inversion rewarded hard-coding a temp
  path over `mktemp -d`, which is backwards. The proven value is now spliced
  into the segment and the real rm classifier is asked again, so only a command
  that would independently be allowed is allowed: a non-temp value, traversal
  past it, a second non-temp operand, a re-bound or subshell-bound name, a
  value carrying a space or a glob, and the ambient `$TMPDIR` all still deny.

- **`bun -e`, `bun -p`, `deno -e` and `bun exec` payloads are extracted like
  `node -e` (#397).** An identical inline payload was denied under `node` and
  allowed under `bun`; `bun exec` hands its argument to a shell and was not
  modeled as an inline payload at all.

- **Dashed `git-<sub>` executables are treated as git (#400).** `git-reset
  --hard`, `git-clean -fdx` and `git-checkout` are the real dashed builtins and
  bypassed the `core.git` rules that their spaced spellings hit.

- **Duplicate snake_case and camelCase keys in hook input no longer fail open
  (#410).** A payload carrying both `tool_input` and `toolInput` failed
  deserialization, and the failure defaulted to allow. Conflicting spellings
  are now reconciled and evaluated; genuinely malformed input still takes the
  documented default, and says so.

- **`dcg explain` reports the resolved outcome, not the rule default (#417).**
  `explain` and `dcg test -vvv` skipped policy resolution, so a rule overridden
  to `warn`, `ask` or `log` was still reported as `DENY` -- the one command
  whose job is to tell you what will happen disagreed with what happened.

### Partially fixed

- **A quoted heredoc body is no longer read as PowerShell shape (#412).** An
  ordinary hyphenated word at the start of a line in a commit message
  (`Read-only`) looked like a verb-noun cmdlet and down-trusted a `Bash`-labeled
  command to `Unknown`, where the fail-closed union denied it. The shape test
  now runs on the heredoc-masked view. The reported command remains denied: it
  embeds the heredoc in `"$(...)"` and its body carries an unbalanced `"`,
  which defeats the trigger scanner behind the mask, so the body is never
  delimited. #412 stays open with the root cause recorded.

### Internal

- `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` are clean
  again; both are release gates and both were failing on main.

---

## [v0.14.3](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.14.3) -- 2026-09-10 [Release]

Five false-positive reports arrived within twenty-four hours (#401, #402, #403,
#404, #405). Each had its own mechanism, but four of the five shared a shape:
an operand dcg could not resolve was allowed to condemn a command whose *verb*
was plainly read-only. Every fix below narrows the evidence to what was
actually seen; none of them relaxes a rule's coverage of the thing it exists to
stop.

### Fixed

- **A read-only `git` subcommand survives an unresolvable `-C` / `--git-dir`
  path (#405).** `git -C $d status` — and therefore every `for d in ...; do
  git -C $d status; done` sweep — denied as
  `core.git:git-alias-semantic-unverified`, a rule whose job is to refuse a
  Git invocation whose *alias chain* cannot be resolved. A path is not an
  alias: a dynamic, field-splitting value for `-C`, `--git-dir`,
  `--work-tree`, `--namespace`, `--super-prefix`, `--shallow-file` or
  `--attr-source` (separated or glued, `-C$d` / `--git-dir=$d/.git`) no longer
  ends the walk. The subcommand decides instead — a builtin resolves the
  dispatch and its own pack rules still see the command (`git -C $d clean
  -fdx`, `git -C $d reset --hard` and `git -C $d checkout -- .` stay denied),
  and a non-builtin word still returns `Unverified`. A bare dynamic word in
  the options region (`git $flag status`) and a dynamic `--exec-path=` — which
  really can redirect dispatch to another `git-<name>` helper — keep their
  denial.

- **A keyword-less external pack is evaluated (#402).** `Pack::might_match`
  documents that a pack declaring no `keywords` is always checked, but the
  *global* quick reject runs before it and is built from the union of every
  enabled pack's keywords — to which such a pack contributes nothing. The pack
  therefore fired only when some unrelated pack's keyword happened to appear
  in the command, which made its coverage depend on the rest of the command
  line rather than on the configuration, on every surface including the hook.
  A loaded pack with no keywords now stands the global reject down for the
  process, honouring the documented contract. `dcg pack validate` reports
  `[S001]` as a warning that names the runtime consequence instead of a
  performance suggestion, and `dcg doctor` names the pack.

- **`dcg config` lists the packs that evaluate (#402).** The listing printed
  the *requested* set, so it disagreed with `dcg packs` and `dcg doctor`: a
  pack reached only through `packs.custom_paths` was missing even though it
  was firing, and a pack whose YAML failed to parse was presented as coverage.
  All three surfaces now report the same set; an external pack is marked as
  such, a configured id that never loaded is marked `configured but NOT
  loaded`, and the load warnings are printed. `dcg doctor` counts external
  packs and fails its pack check when one could not be loaded. The JSON form
  gains `packs.configured_but_not_loaded`,
  `packs.external_without_keywords` and `packs.load_warnings`.

- **Tailwind's `truncate` class is not SQL DDL (#403).** The
  `database.mysql` and `database.postgresql` `truncate-table` rules matched
  "the word `truncate`, whitespace, a letter", which every Tailwind class list
  satisfies — `class="min-w-0 truncate line-through"` read as
  `TRUNCATE <tablename>` and blocked ordinary React/TypeScript edits in any
  project using the utility class. The expression now requires the keyword to
  start a word (a punctuation-aware lookbehind: `\b` alone also matches after
  `.` and `-`, so `s.truncate` and `--truncate` matched), a full SQL
  identifier that is not followed by a hyphen (an unquoted SQL identifier
  cannot contain one), and a statement end after it. Every real spelling still
  blocks, including `TRUNCATE TABLE db.t`, `truncate foo CASCADE`,
  `TRUNCATE users RESTART IDENTITY` and the `psql -c` / `mysql -e` forms. The
  sibling rules in these packs were audited for the same `\b`-after-punctuation
  defect; `delete-without-where` and `grant-all` gained the word boundary they
  never had.

- **An inline payload's redirect is judged in the payload's own coordinates
  (#404).** `ssh h "a 2>/dev/null"` was allowed and `ssh h "a 2>/dev/null"
  2>&1` was denied, for a byte-identical inner redirect: the local `2>` joined
  the `ssh` payload token run, which stopped the quote stripping and glued the
  closing quote onto the target, producing `/dev/null"`. A redirect always
  belongs to the local command, so the payload run now stops at one. The
  redirect guard also asks the rule its own question against the payload text:
  if the expression does not match there, the outer hit was assembled from
  bytes the payload does not contain. Multi-segment payloads used to bail out
  of that guard entirely, which is why the reporter's composition case
  disappeared under simplification. A payload that really does carry the
  syntax (`bash -c "cat x > $T"`) still denies.

- **A cross-dialect quote artifact is not a dynamic redirect target (#404).**
  With no proven dialect dcg unions the POSIX, PowerShell and Cmd views. Cmd
  has no single-quote literal, so in a POSIX single-quoted argument it read
  the bytes as live syntax *and* swallowed the closing `'` into the redirect
  target — the only reason the target then looked "dynamic". No shell does
  both, so that combination no longer denies. A real redirect keeps its
  operator outside the quotes and is unaffected.

- **`/dev/tcp/<host>/<port>` and `/dev/udp/<host>/<port>` are sockets, not
  files (#404).** Bash intercepts those two prefixes in its own redirect
  parser and opens a socket; no file is opened and nothing can be truncated.
  `echo > /dev/tcp/host/22`, the standard port probe on a host without `nc`,
  is allowed. The exemption is scoped to the exact `host/port` shape bash
  recognises and refuses a `.`/`..` segment, because under `sh`/`dash` the
  same word is an ordinary filename. `/dev/stdout`, `/dev/stderr` and
  `/dev/fd/N` deliberately stay denied: they are symlinks to whatever the
  descriptor currently points at, which may be a regular file.

- **An embedded denial names the carrier it came from (#404).** The reason
  string hardcoded `(line N of heredoc)` for every extracted payload, sending
  anyone triaging `ssh h "a 2>/dev/null" 2>&1` — a command with no heredoc
  anywhere — into the heredoc extractor for behaviour that lives in argument
  handling, and re-wrapping an already-wrapped reason doubled the entire
  prefix. The frame now names the real carrier (`(ssh inline script)`,
  `(line 2 of heredoc)`) and an inner frame is kept rather than repeated.

- **A PowerShell assignment is not a POSIX launcher (#401).** `$residue =
  Get-ChildItem "$env:TEMP" -Directory` denied as
  `heredoc.posix:inline-launcher-unverified`: the POSIX reading made `$residue`
  a "dynamically assembled executable", and `-Directory` was read as a cluster
  of short flags one of which is `c`, the inline-code flag. A `$name = <rhs>`
  statement is now analysed as the assignment it is — the right-hand side is
  still analysed, so `$x = sh -c "<payload>"` stays gated — and a CamelCase
  long parameter is no longer read as a short-flag cluster when the executable
  is unknown, unless it is one of PowerShell's own inline-code parameters
  (`-Command`, `-EncodedCommand`). A proven shell keeps the permissive
  cluster reading, so `sh -Bec '<payload>'` is still an inline-code launcher.
  The right-hand side is handed to the whole pipeline rather than skipped, so
  it is judged by the rule that actually describes it — which also closes a
  gap v0.14.2 had: `$x = cmd /c "del /f /s /q C:\Windows"` is now denied.

- **An unresolvable executable is not upgraded into `git branch` (#401
  class).** A bare expansion may equal any name, so asking whether it equals
  `git-branch` always said yes, and the synthesized pattern-matching view read
  `git branch <the whole argv>` — which handed `branch-force-delete` a
  `-D`-looking token from an unrelated command. That is how `$items =
  Get-ChildItem C:\temp -Recurse -Directory` came to be denied as a forced
  branch deletion. An unbounded executable now synthesizes plain `git`;
  literal branch evidence after it is still caught, and attributed to
  `branch-dynamic-token`, the rule that describes what was actually seen.

### Added

- **A corpus of ordinary developer command lines that must never be denied**
  (`tests/false_positive_corpus.rs`): git read-only operations including the
  directory-loop shapes, npm/bun/pnpm/pip/cargo installs and builds, Tailwind
  class edits, `docker ps`, `kubectl get`, PowerShell read-only assignments,
  remote payloads carrying `2>/dev/null`, and everyday shell. It runs the real
  binary in hook mode with **every** pack category enabled, and carries a
  control list of destructive commands so it cannot pass by weakening dcg.
  This is the guard against the class, rather than against the five instances.

---

## [v0.14.2](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.14.2) -- 2026-09-09 [Release]

The credential-file write rule, the `;`-joined heredoc boundary fix (#393),
the Codex `hooks.json` doctor classification (#391), and the post-0.14.1
dependency bumps.

### Added

- **`core.filesystem:credential-file-write`: writing a credential, key,
  login-shell startup, or system authentication file is denied whether or
  not the file exists yet.** The #390 carve-out made `> ~/absent-file`
  creation rather than truncation, which was right for `~/.config/new.toml`
  and wrong for `~/.ssh/authorized_keys`: creating that file grants login,
  and `>>` to it (or to `~/.zshrc`, `~/.npmrc`, `/etc/sudoers.d/x`) had
  always been allowed because no rule modelled persistence, only data loss.
  The new rule covers `~/.ssh/*` (private keys, `authorized_keys`, `config`,
  `rc`), `~/.aws/credentials` and `config`, `~/.netrc`/`_netrc`,
  `~/.git-credentials`, `~/.npmrc`, `~/.pypirc`, `~/.docker/config.json`,
  `~/.kube/config`, `~/.gnupg/*`, `~/.config/gh/hosts.yml`, the shell rc
  files (`.bashrc`, `.bash_profile`, `.bash_login`, `.profile`, `.zshrc`,
  `.zshenv`, `.zprofile`, `.zlogin`) and `~/.bashrc.d/*`/`~/.zshrc.d/*`,
  plus `/etc/sudoers`, `/etc/sudoers.d/*`, `/etc/passwd`, `/etc/shadow`,
  `/etc/group`, `/etc/gshadow`, and `/etc/ssh/*`. Writers: every truncating
  and appending redirect spelling (`>`, `>>`, `>|`, `&>`, `&>>`, `N>`,
  `{fd}>`, `>&file`), `tee`/`sponge` (with and without `-a`),
  `cp`/`mv`/`install`/`ln` onto the file or into its directory (`-t DIR`,
  `-T`, `--`, and a glob, brace, or `dir/.` source that could land on a
  protected name are all understood), `dd of=`, and `sed -i`/`perl -i`, with
  `sudo`/`doas`/`env`/`command`/`nohup`/`nice`/`timeout`/`stdbuf` and
  leading assignments or reserved words stripped, inside `bash -c` payloads,
  and after `;`/`&&`/`|`. The path is judged as the shell will open it:
  `~`, `~user`, `$HOME`/`${HOME}`, `/home/<u>`, `/Users/<u>`, `/root`,
  `/private/etc`, the relocation variables (`ZDOTDIR`, `GNUPGHOME`,
  `XDG_CONFIG_HOME`, `GH_CONFIG_DIR`, `DOCKER_CONFIG`, `KUBECONFIG`,
  `AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE`, `NPM_CONFIG_USERCONFIG`),
  quote removal and backslash escapes (`~/.zsh"rc"`, `~/.zshr\c`), and
  lexical `..` are all resolved; a spelling the shell rewrites first (brace
  expansion, globs, zsh alternation, an embedded expansion) is judged with
  the literal-token whitelist from ce11b48 and denied when its literal
  prefix can still complete into a protected path (`~/.zshr{c..c}`,
  `~/.ssh/id_*`, `~/{.zshrc,x}`), ignored when it cannot
  (`~/notes-{a,b}.txt`). The rule runs ahead of `redirect-truncate-root-home`
  and takes precedence over the absent-file carve-out. Untouched: reads
  (`cat`, `grep`, `diff`, `source`, `ssh -F`), `chmod`/`chown`, `~/.ssh/*.pub`,
  relative paths, every unlisted file (which keeps its ordinary truncation
  verdict), and appending to `~/.ssh/known_hosts` — what `ssh` itself does;
  truncating or replacing the trust store is denied. Each denial names the
  writer and the file with the remedy (`dcg allow-once`, or allowlisting
  `core.filesystem:credential-file-write` for a project that manages its own
  dotfiles — an allowlist entry lifts only this rule). PowerShell and Cmd
  spellings are not classified by this rule. `tee`, `sponge`, `install`,
  `sed`, and `perl` join the pack's keyword list, but select the pack only
  when the command can also spell a protected root (`~`, `$`, `/etc`,
  `/home/`, `/Users/`, `/root`): `npm install`, `cargo install`, and a
  `sed … | tee /tmp/out` pipeline never cold-initialise core.filesystem's
  regex set on this rule's account (hook latency for them is unchanged at
  ~14 ms; measured, not assumed). Coverage: the classifier's own matrix
  (`src/packs/core/credential_files.rs`), the evaluator precedence test, and
  `tests/credential_file_write_e2e.rs` against the real binary in an
  isolated `HOME` (absent and existing targets, every writer, neighbours,
  and the allowlist).

### Changed

- Dependency bumps: toml 1.1.5, smallvec 1.16.0, ast-grep-language 0.45.3,
  self_update 1.3.0 (99068cc, dependabot `rust-minor-patch` group;
  `Cargo.lock` only, no source changes).
- `> /etc/passwd`, `mv x ~/.ssh/authorized_keys`, and every other write to a
  listed file that an existing rule already denied is now attributed to
  `core.filesystem:credential-file-write` (the more specific rule, with the
  persistence explanation); the redirect and `mv` rules keep their verdicts
  for unlisted paths. Allowlist entries and `exempt_target_globs` written
  for the old rule ids do not apply to listed files.

### Fixed

- **A heredoc body on a `;`-joined operator line was re-scanned as live
  shell (#393).** The report (`git commit -F - <<EOF` whose message mentions
  `restore`, matched by `core.git:restore-worktree` across the operator
  boundary) was filed against 0.4.0; the git stdin-sink model added for #136
  / #277 already keeps that exact input, and the `cat > file <<EOF` /
  `tee <<EOF` forms, inert on `main`. Auditing the class found the survivor:
  tree-sitter-bash rejects a heredoc whose operator line continues with `;`
  (`cat <<EOF; echo done`, `git commit -F - <<EOF; git push`), and on a
  parse error the masking view dropped EVERY heredoc in the command, so the
  data body reached the pack regexes while the identical command joined with
  `&&` or `|` was allowed. `active_heredocs` now recovers the one unambiguous
  body span from the tier-2 extractor (single operator, proven active, not
  commented, simple delimiter, terminator found) for every operator flavor,
  not just `<<~`; multi-operator or exotic-delimiter failures stay unmasked.
  The same audit widened the structured stdin sinks: `git commit -aF -` and
  other glued value-less short flags, `-F /dev/stdin` / `--file=/dev/stdin`,
  `git merge -F -`, and `gh issue|pr|release … --body-file -` / `-F -` /
  `--notes-file -` plus `gh api --input -` (`gh api -F` is a typed field and
  is deliberately excluded). Executing receivers (`bash <<EOF; …`,
  `cat <<'EOF' | bash`), expanding `$(…)` in unquoted bodies, and commands
  after the terminator or on the operator line keep failing closed.
  Regression coverage in `src/heredoc.rs` and
  `tests/repro_393_heredoc_boundary_data_sink.rs`.
- **`dcg doctor` reported a Codex `hooks.json` that Codex refuses to load as
  "registered but untrusted" (#391).** Codex's `HooksFile` is
  `deny_unknown_fields` (`description` and `hooks` only), so a stray
  top-level `"version": 1` makes it reject the whole file (`failed to parse
  hooks config … unknown field \`version\``) and load none of its hooks —
  there is no trust prompt to approve, yet doctor pointed at one. The probe
  now mirrors Codex's schema and distinguishes: file missing; not JSON;
  valid JSON the schema rejects (unknown top-level key, non-list event,
  unknown handler `type`, non-numeric `timeout`); loadable but no dcg
  `PreToolUse` command hook selecting `Bash` (matcher semantics follow
  Codex: absent/empty/`*` match all, `[A-Za-z0-9_|]` lists are exact, else
  regex); dcg present but misplaced (wrong event or a matcher that excludes
  `Bash`); registered but the command's program does not exist on disk /
  PATH; and the existing untrusted / disabled / enabled states. Each state
  carries its own remedy in both the pretty and `--format json` renderers.

---

## [v0.14.1](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.14.1) -- 2026-09-07 [Release]

Crush support, the closed-pipe / fail-closed hook hardening, the absent-file
redirect carve-out and its obfuscation follow-ups, and the post-0.14.0 pack
fixes (git lfs, Azure, Azure DevOps, gh, heredocs, allowlist path scoping).

### Added

- **First-class Charm Crush hook support (#388).** Crush pipes
  `{"event":"PreToolUse","tool_name":"bash","tool_input":{"command":…}}`
  to the hook and reads `{"decision":"deny","reason":…}` on exit 0. That
  payload used to fall through to the Copilot arm and get a flat
  `permissionDecision` envelope Crush does not read, so a block was silently
  "no opinion" — dcg failed open under Crush (confirmed against Crush's own
  parser). New `HookProtocol::Crush` (PascalCase `event` + `tool_input`, no
  `tool_args`), `CrushHookOutput`, and `Agent::Crush` (`CRUSH=1`). Warnings
  travel as `context` with no decision, because in Crush `"allow"` is an
  affirmative pre-approval that skips the user's permission prompt — dcg
  never emits it. `dcg install --crush` / `dcg uninstall --crush` merge and
  remove a `matcher: "^bash$"` entry in `crush.json` (`CRUSH_GLOBAL_CONFIG`,
  `XDG_CONFIG_HOME`, `--project` honored), the installers configure it when
  Crush is detected, `dcg doctor` reports a `crush_hook` check, and
  `docs/crush-integration.md` documents the contract.
- **`platform.azure_devops` pack (#385).** `az devops`, `az repos`,
  `az pipelines`, `az boards`, and `az artifacts` act on an organization,
  not Azure resources, and were unmatched (or partially overlapped by the
  Azure resource safes after #384). GA commands only; `az devops invoke`
  matches on `--http-method`; `az artifacts` has no destructive verb and no
  rule pretends otherwise; list/show/search and ordinary create/run stay
  unmatched. `--query`, display-name, WIQL, and PR-title text are registered
  as non-executed strings.
- **`git lfs` is a known subcommand with its own destructive rules
  (PR #383).** `git lfs` dispatches to the git-lfs helper and never consults
  `alias.lfs`, so the unverifiable-alias catch-all denied every read-only
  `git lfs ls-files` / `status` / `fetch`. Those are allowed now, as is
  `git lfs prune --dry-run` (whole token, not quoted text); `lfs migrate
  import|export` (history rewrite), `lfs prune`, and `lfs uninstall` are
  High-severity rules with preview/recover suggestions registered.
- **`history.db` lives in the XDG state directory and its path is
  configurable (#381).** History is state, not configuration, so it no
  longer defaults into `~/.config/dcg` (read-only config mounts could not
  write it). One resolver decides the path everywhere: `DCG_HISTORY_DB`,
  then `[history] database_path`, then an existing pre-0.15 `history.db`
  beside `config.toml` (honored, never moved), then
  `$XDG_STATE_HOME/dcg/history.db` / `~/.local/state/dcg/history.db`
  (`%LOCALAPPDATA%\dcg\history.db` on Windows). Directories are created
  0700; `dcg doctor` gains a `history` check with a writability probe.

### Fixed

- **`> ~/new-file` outside a VCS worktree is creation, not truncation
  (#390).** `core.filesystem:redirect-truncate-root-home` allowed a
  truncating redirect to an absent literal file only when the parent sat
  inside a home-directory git worktree (#337), so `echo x > ~/.config/new`
  and `echo x > ~/.claude/notes.md` were denied while `>> ` to the very same
  absent path was allowed. The worktree predicate was attached to the wrong
  case: VCS recoverability matters for existing tracked files (still
  denied), not for a file that does not exist. The carve-out now applies to
  any absent literal target under the home directory whose parent exists;
  existing files, symlinks (dangling included), missing parents, dynamic
  targets, system paths, parents that resolve outside the home directory,
  and `.git` internals stay blocked. The check-then-open window is unchanged
  from #337; `dcg create-new` remains the race-free path.
- **Brace- and quote-obfuscated redirect targets no longer qualify for the
  absent-file carve-out (follow-up to #390).** The literal-target check
  rejected globs, backslashes, and backticks but not brace expansion or
  embedded quotes, so `echo x > ~/.zshr{c..c}` (a one-word sequence
  expansion in bash and zsh), `echo x > ~/.zshrc{,}` (zsh MULTIOS writes
  every word), and `echo x > ~/.zsh"rc"` (quote removal) were judged by a
  path that does not exist while the shell truncated one that does. The
  #337 worktree carve-out had the same gap inside repositories; #390 widened
  it to the whole home directory. A redirect target is now literal only when
  every ASCII character in it is one no supported shell rewrites (letters,
  digits, `/ . _ - + , @ % : = ~`); non-ASCII names stay literal. `"~/x"` is
  no longer treated as a home path (`~` does not expand inside double quotes).
- **A closed output pipe no longer kills dcg with `SIGABRT` (#389).**
  `dcg --version 2>&1 | head -1` — and, in hook mode, any stderr diagnostic
  written after the host stopped reading — hit `EPIPE`, which the `println!`
  family turns into a panic and `panic = "abort"` into a core dump. In hook
  mode that also dropped the verdict: a config warning on a closed stderr
  aborted the process before the deny JSON was written to a stdout the host
  was still reading, which fail-open hosts treat as "proceed". `SIGPIPE`
  deliberately stays ignored (resetting it to `SIG_DFL` would kill the hook on
  that same stderr write); instead the hook path, `--version`, and `--help`
  write through the new non-panicking `emit_stderr!`/`emit_stdout!` helpers
  (`src/output/emit.rs`), and a panic backstop installed first thing in `main`
  maps the standard library's broken-pipe print panic on the ordinary CLI
  surface to a clean exit with the new documented `EXIT_BROKEN_PIPE` (141),
  never a signal death. `--version` keeps the bare semver as the only stdout
  line and the provenance banner on stderr, where `scripts/perf_baseline.py`
  reads it.
- **A blocking verdict that cannot be written to stdout now fails closed
  through the exit status (follow-up to #389).** Every hook protocol reads
  the decision from stdout JSON on exit 0 and treats exit 0 with *no* JSON as
  "proceed", so when the stdout write itself failed (`EPIPE`: the host closed
  the pipe before the verdict was written) a deny quietly became an allow.
  The `output_*_for_protocol` writers now render the verdict into a buffer
  and report whether the single `write_all` + `flush` to stdout succeeded; a
  deny, ask, or indeterminate verdict that did not arrive exits with the new
  documented `EXIT_HOOK_BLOCK` (2) and explains itself on stderr. Exit 2 is
  the blocking status of the Claude Code contract and of every protocol that
  copied it (Gemini CLI, Copilot CLI, Crush, Grok — Crush's `runner.go`
  verified); Codex, Hermes, and Antigravity log a non-zero exit as a hook
  failure and fail open, which is no worse than the silent exit 0. The
  per-protocol table lives on `HookProtocol::undeliverable_block_exit_code`
  and in `docs/agents.md`. An undeliverable allow or warning stays exit 0
  (nothing was lost), a delivered verdict keeps exit 0 + JSON, and the
  history row is flushed before the fail-closed exit. The CLI surface keeps
  `EXIT_BROKEN_PIPE` (141).
- **An `rm` operand glued to `(` no longer qualifies for
  `exempt_target_globs` (sibling of the #390 follow-up).** The
  `[rules."core.filesystem:rm-*"] exempt_target_globs` match (#284) trusts the
  spelled operand, and the tokenizer ends an operand at `(` because it is
  subshell syntax — so `rm -rf ~/scratch/lo(g|x)` was matched as
  `~/scratch/lo`, which a scratch glob exempts, while zsh reads `lo(g|x)` as
  glob alternation and removes `~/scratch/log` (bash rejects the text as a
  syntax error). zsh forbids `/` inside alternation, so the reachable file is
  always a sibling in the same directory; the gap could not escape the
  exempted subtree, but it did let a narrow exemption cover a neighbouring
  file. The operand is now ineligible whenever the byte after it is `(`;
  subshell grouping (`(rm -rf ~/scratch/x)`, `rm -rf ~/scratch/x (echo
  done)`) is unaffected. The redirect exemption and the #390 absent-file
  carve-out were audited for the same class (brace expansion, embedded
  quotes, alternation, escapes) and already reject every such spelling; the
  new tests pin that.
- **`redaction_mode = "pattern"` performs secret redaction again (#386).**
  The pattern redactor added in v0.2.8 was deleted by a tracker-sync commit
  shortly after v0.2.10 and never restored, so from v0.2.11 onward the
  `"pattern"` mode — the documented default — only truncated *quoted*
  arguments longer than `max_argument_len`, and bare credentials were stored
  byte-for-byte in `history.db`. `src/redaction.rs` reinstates pattern
  matching over provider API keys, forge and registry tokens, JWTs,
  `Authorization:` headers, `scheme://user:password@host` URLs, private-key
  headers, and `password=`/`secret=` assignments, and runs it before argument
  truncation. `[general] log_file` (`log_blocked_command` and
  `log_budget_skip`), which took no redaction config and wrote the raw
  command, and the allow-once pending store now go through the same redactor.
  Its `***` example in `docs/allow-once-usage.md` never matched the code and
  now reflects the real placeholders.
- **`HOME=/` no longer grants the absent-file creation carve-out** (follow-up
  to #390). `path_is_new_file_under_home` treated every absolute parent as
  under a root home, which would have allowed `> /etc/new-file`; a home with
  no parent now scopes nothing.
- **Allowlist `--path` grants are scoped to the directory the command really
  runs in, and fail closed without one (#387).** A `paths = [...]` entry was
  matched against the hook process's own `getcwd()`, which has nothing to do
  with the guarded tool call: the host reports that directory in the
  payload's `cwd`, and a leading `cd`/`pushd` can move it again. The hook
  now resolves the effective cwd from the payload plus any static leading
  `cd`, compares canonical paths (a symlink out of the scope cannot borrow
  the grant), lets a `cd` out of the scoped tree revoke the grant but never
  extend it, and treats anything it cannot resolve statically (dynamic
  targets, `popd`, subshells, pipes, a nested-payload `cd`, an unknown
  working directory) as "no directory to test against" — every scoped entry
  is then inapplicable. Entries without `paths` are unaffected.
- **Backquoted substitutions inside expanding heredocs are evaluated (#377),
  and a Codex `Bash` payload on Windows is judged by its command text
  (#379).** tree-sitter-bash leaves a backquoted substitution in an
  unquoted-delimiter heredoc body as plain content, so `` `rm -rf ~/x` ``
  never reached the evaluator while `$(…)` was denied; expanding bodies are
  now scanned with here-document escape rules, `$(…)` spans are evaluated
  once, and an unterminated backquote fails closed. Delimiter quoting is
  judged from the delimiter word only (a trailing `| tee "out"` no longer
  makes the body look quoted), and backquote bodies carry their post-escape
  text. Codex labels its shell tool `Bash` on every platform but may run it
  through PowerShell, Git Bash, WSL, or `cmd.exe`; a command whose POSIX
  substitution parse fails is evaluated as PowerShell, anything that parses
  as POSIX as the fail-closed union of dialects, so `"`n"` escapes are
  allowed and POSIX-only destructive forms are denied whichever shell runs.
- **`gh release delete` no longer matches `delete-asset`, `--help`, or
  quoted search text (#380).** Every verb in the GitHub pack ends in
  `(?![\w-])` instead of `\b`, `gh release delete-asset` is its own Medium
  rule, `--help`/`-h`/`gh help <cmd>` is a pack safe pattern (quoted tokens
  consumed whole, walk stops at redirection), and `gh search <kind> …` is
  query data.
- **Quoted heredoc bodies handed to a non-shell interpreter are not shell
  launchers (#382).** `python3 - <<'EOF'` (node/ruby/perl/php too) with a
  Markdown fence in the body tripped `heredoc.shell:launcher-unverified`; a
  segment lying entirely inside a quoted body to a proven non-shell
  interpreter is withdrawn. Unquoted delimiters and shell receivers keep the
  fail-closed treatment.
- **Azure group-wide safes no longer hide deletions (#384).** The blanket
  `az account` safe suppressed management-group, hierarchy-settings,
  subscription, alias, and lock deletions, and `show`/`list` safes matched
  flag values (`az group delete --name prod --yes --query show`). The
  group-wide safes are gone (unmatched read-only commands are allowed by
  default), show/list require a real service token, and help is a real
  `--help`/`-h` flag walk.

### Changed

- `self_update` 1.0.0-rc.6 → 1.2.0 (PR #376): only additive API changes for
  the backends dcg uses.
- Toolchain pinned to `nightly-2026-08-31` (fleet-wide unification).

---

## [v0.14.0](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.14.0) -- 2026-09-01 [Release]

### Added

- **Databricks pack rules, precision heredoc interpreter scoping, and strict
  git scoping.** New rules cover destructive Databricks CLI operations
  (#357, #359); basename-evidence matching closes the false-negative wave
  from #360/#361; heredoc interpreter scoping stops inert heredoc bodies
  from tripping embedded-language analysis (#363); and `strict_git` rules
  are scoped to actual `git` executables (#362), eliminating the
  `ls .git/rebase-merge` class of false positives.
- **Doctor per-harness enablement checks (#368).** `dcg doctor` now verifies
  the gate is actually reachable, not merely installed: a new `codex_hook`
  check distinguishes Enabled / never-approved / Disabled / NotRegistered
  states in Codex's `hooks.json` + `config.toml` trust model (`--fix` flips
  `enabled = true` on an existing entry only — doctor never forges a trust
  entry), and the OpenCode check byte-compares the installed `dcg-guard.js`
  plugin against canonical source, so an edited or stubbed plugin surfaces
  as OUTDATED OR MODIFIED instead of passing as healthy. Both checks fail
  doctor (and `--strict`) when the hook is present but unreachable.

### Fixed

- **Rescue home-subtree moves and quoted Trash soft-deletes (#371).**
  `mv-sensitive-source-root-home` and `rm-rf-root-home` each recommended the
  command the other denies, so no move-then-cleanup could complete inside a
  home directory. Two narrowly-scoped safe patterns fix the deadlock:
  in-home renames (both sides ≥ required depth under the same home root, no
  dotfile trees, no `..`, no dynamic expansion) and the #244 Trash rescue
  with quoted tokens — quoting was previously a one-directional deny
  amplifier even though filenames with spaces must be quoted. Rule prose now
  recommends only remediations that actually run for a home path.
- **Deny `git show <ref>:<path>` redirected onto the same `<path>` (#373).**
  The checkout-ref-discard remediation recommended `git show` without
  warning that redirecting output back onto the shown path reaches the
  identical overwrite the rule denies — a live agent session followed that
  guidance and overwrote an uncommitted file. A new sibling rule
  `show-redirect-overwrite-source` pins redirect target == shown path via
  backreference (covers `>`, `>>`, `>|`), while captures to a new file and
  the bare view stay allowed; structured suggestions registered for the new
  rule.
- **Treat `git apply` patch heredocs as structured stdin data (#374).** A
  quoted heredoc containing an ordinary unified diff fed to
  `git apply --cached` was denied as an unknown embedded language; `git`
  parses a stdin patch as data in every mode. The structured git stdin-sink
  proof (#136/#277 machinery) now covers `apply`, with fail-closed edges
  preserved (`--unsafe-paths`, config-bearing invocations, PATH/alias
  overrides still refuse the proof).
- **Cover dashed-builtin spellings narrowed by #362 scoping (#367).** Scoping
  strict_git rules to `executables=["git"]` silently dropped `git-rebase` /
  `git-push --force` style dashed spellings; each rule's executables list now
  includes its dashed form and the push-master/push-main regexes learned the
  `git-push` spelling, with tests pinning both the restored coverage and the
  intact #362 narrowing.
- **Stop hook-mode test spawns from self-healing the caller's real agent hook
  (#372).** Running the test suite could install the freshly built dev binary
  as a global Claude Code PreToolUse hook on the developer's machine; the
  four integration targets that spawn dcg in hook mode now set
  `DCG_SELF_HEAL_HOOK=0`, keeping the suite hermetic.

### Changed

- Dependency bumps: flate2 1.1.10, tru 0.2.4, which 8.0.6 (PR #369).

---

## [v0.13.9](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.13.9) -- 2026-08-27 [Release]

### Fixed

- **Close Windows executable-spelling gaps in scoped pack rules.** Executable
  scoping now treats `.cmd`, `.bat`, and `.com` like `.exe` in the native Cmd
  dialect, matching the documented contract and preserving protection through
  `CALL`, `IF`, `START`, and `FOR`. The Infisical and disclosure rules also
  match case-insensitive Windows executable names and suffixes explicitly.
- **Complete opt-in secret-disclosure coverage without blocking help.** The
  disclosure pack now catches redirected bare Infisical listings, AWS Secrets
  Manager batch reads, and all decrypted SSM parameter-read variants. Safe
  `-h`, `--help`, and AWS `help` invocations remain available, including when
  nested secret reads still require denial. The pack now retains service-tier
  attribution ahead of the broader Windows egress preset.

---

## [v0.13.8](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.13.8) -- 2026-08-27 [Release]

### Added

- **Add explicit Infisical and transcript-disclosure protection.** The new
  `secrets.infisical` pack blocks destructive secret, folder, dynamic-lease,
  and local-reset operations. The separate exact opt-in `secret_disclosure` pack
  blocks value-emitting reads across Infisical, 1Password, Doppler, Vault, AWS
  Secrets Manager, and decrypted SSM while leaving metadata inspection and
  direct process injection available. Provider packs retain their existing
  mutation-only policy unless disclosure protection is explicitly enabled;
  enabling the `secrets` category alone does not activate it.
  ([#355])

### Fixed

- **Treat shell line continuations as syntax, not dynamic `mv` paths.** Literal
  multi-file `mv` commands split with backslash-LF or backslash-CRLF now match
  their single-line equivalent. Variables, substitutions, doubled
  backslashes, and in-path escapes remain fail-closed. ([#356])

[#355]: https://github.com/Dicklesworthstone/destructive_command_guard/issues/355
[#356]: https://github.com/Dicklesworthstone/destructive_command_guard/issues/356

---

## [v0.13.7](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.13.7) -- 2026-08-27 [Release]

### Release integrity

- **Ship portable Linux archives without macOS metadata members.** DSR now
  disables extended attributes as well as macOS copyfile metadata while
  packaging tar archives. This prevents `._dcg` AppleDouble members from
  appearing when GNU tar reads a Linux archive, so the strict installer sees
  exactly the one root-level `dcg` binary it requires. v0.13.7 supersedes the
  Linux artifacts from v0.13.6; the product changes are otherwise identical.

---

## [v0.13.6](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.13.6) -- 2026-08-27 [Release]

The macOS and Windows artifacts passed the public install gate, but the Linux
archives included a macOS `._dcg` metadata member and were correctly rejected
by the strict installer. Use v0.13.7 or newer on Linux.

### Fixed

- **Resolve literal executable assignments before per-pack evaluation.**
  Straight-line POSIX forms such as `d=docker; $d system prune -af` now bind
  the later segment to Docker and report `containers.docker:system-prune`
  instead of borrowing flags into an unrelated Git rule. Dynamic assignments
  remain fail-closed, and evaluated segments cannot hide a destructive command
  later in the chain. ([#288], [#289])
- **Allow new literal files inside home-directory worktrees.** A truncating
  redirect to a currently absent literal target in an existing VCS worktree is
  treated as creation. Existing files, symlinks, dynamic paths, missing
  parents, system paths, and `.git` internals remain blocked; `dcg create-new`
  remains the race-free exclusive-create path. ([#337])
- **Guard GitHub repository visibility changes.** `gh repo edit --visibility`
  now requires review under the GitHub platform pack. ([#354])

[#288]: https://github.com/Dicklesworthstone/destructive_command_guard/issues/288
[#289]: https://github.com/Dicklesworthstone/destructive_command_guard/issues/289
[#337]: https://github.com/Dicklesworthstone/destructive_command_guard/issues/337
[#354]: https://github.com/Dicklesworthstone/destructive_command_guard/issues/354

---

## [v0.13.5](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.13.5) -- 2026-08-27 [Release]

### Security

- **Fail closed when an update installer checksum is unavailable.** The Unix
  and Windows update paths now refuse to execute a downloaded installer unless
  its tag-matched SHA256 sidecar is present and valid. This removes the legacy
  fallback that could describe an update as verified after continuing past a
  missing installer checksum. ([#352])

[#352]: https://github.com/Dicklesworthstone/destructive_command_guard/issues/352

---

## [v0.13.4](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.13.4) -- 2026-08-27 [Release]

### Release integrity

- **Verify tag-pinned installer bytes before execution.** The real fleet gate
  now downloads the same tagged `install.sh` / `install.ps1` bytes used by
  `dcg update`, requires their adjacent SHA256 sidecars, and verifies the digest
  before invoking either script.
- **Ship signed installer scripts in the strict DSR contract.** Both installers,
  their checksum sidecars, and their current-key minisign signatures join the
  six signed binary archives in the exact public asset set. This closes the
  installer-authentication gap found while replaying the v0.12.5 updater path.
  ([#353])

[#353]: https://github.com/Dicklesworthstone/destructive_command_guard/issues/353

---

## [v0.13.3](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.13.3) -- 2026-08-27 [Release]

### Release integrity

- **Bind strict DSR binaries to their exact tagged source.** DSR builds from an
  authenticated tracked-byte snapshot that intentionally excludes `.git`, so
  v0.13.2 could not expose the full commit SHA required by dcg's absolute
  latency certificate. DSR now passes its independently verified tag and SHA
  into every native build; dcg validates both before embedding them. This
  superseding patch preserves v0.13.2's current-key signatures while restoring
  the source-to-binary proof required by the release gate.

---

## [v0.13.2](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.13.2) -- 2026-08-27 [Release]

### Release integrity

- **Route DSR signing through dcg's current release authority.** The v0.13.1
  archives were signed on the build coordinator with dcg's retired
  `36B847D11BA5A0D0` key, so current installers correctly rejected them. This
  superseding patch is signed on the dedicated signing host with the embedded
  `69B3955C8D2E62A8` trust root; the product and safety behavior from v0.13.1 is
  otherwise unchanged.

---

## [v0.13.1](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.13.1) -- 2026-08-27 [Release]

This patch release was intended to turn the post-v0.13.0 safety and release
hardening into a clean, signed distribution. Its published archives were
mistakenly signed with dcg's retired key and are therefore rejected by current
installers; v0.13.2 supersedes it. The underlying changes substantially improve
diagnostics, external-pack validation, OMP lifecycle safety, and the quality of
suggested alternatives after a block.

### Security

- **Unverified commands no longer fail open for unattended agents.** Commands
  that cannot be evaluated completely, including deadline exhaustion and
  incomplete nested evaluation, retain an indeterminate decision and are
  denied when the host cannot ask for review.
- **Filesystem coverage now catches unbounded non-recursive glob deletion.**
  Risky `rm` expansions no longer evade the recursive-delete rules merely by
  omitting `-r`; bounded scratch-directory operations retain their narrow safe
  path.
- **External packs validate executable scope canonically.** Pack authors get a
  concrete validation error when a rule's declared executable scope and its
  regex semantics disagree, preventing broad or misleading attribution.
- **OMP's native bridge has a tighter trust boundary.** The generated extension
  binds to the installed `dcg` binary, rejects lossy executable paths, preserves
  signal provenance, bounds child observation and stream resources, and keeps
  host-owned hook fields during self-healing.

### Added

- **Pack validation is wired into the CLI.** Custom-pack authors can validate
  schema and semantic problems before enabling a pack, with focused diagnostics
  for executable scopes and rule definitions. ([#289])
- **Release-grade performance certificates.** The absolute evaluator budget
  gate now binds results to the full source commit, verifies every timed wire
  decision, applies an explicit 95/95 tail-tolerance rule, and emits a
  self-contained failure certificate outside the measured checkout.
- **More complete integration management.** CLI and installer flows can inspect
  and unconfigure supported agent integrations explicitly, with stronger
  ownership checks and truthful dry-run/summary behavior across Unix and
  Windows.

### Fixed

- **Normal upgrades can consume aggregate checksums.** The POSIX installer now
  falls back from an adjacent `<archive>.sha256` file to `SHA256SUMS.txt` or
  `SHA256SUMS`, matching the PowerShell installer and repairing the tag-pinned
  updater path reported in [#342].
- **Official binaries have exact release provenance.** The release path now
  rejects dirty or ahead-of-tag binaries before signing, preventing the
  `LocalAheadOfRelease` false classification reported in [#344].
- **Every archive is signed by the DSR release authority.** The six platform
  archives publish adjacent `.minisig` files under the documented long-lived
  key, repairing the fail-closed installer path reported in [#351].
- **Pipeline diagnostics preserve the command users actually wrote.** Shell
  transformations no longer erase syntax needed for matching and explanations;
  unverifiable Python-to-PowerShell pipelines identify the producer that could
  not be modeled instead of presenting an opaque refusal.
- **Safer alternatives are operation-specific.** Suggestions now reflect the
  destructive operation's flags and target shape, and their classifier rules
  are checked for self-consistency.
- **Windows and hook protocol tests are host-independent.** Fixtures isolate
  ambient Git/configuration state, choose current-platform binary names, and
  reject stale Windows binaries instead of silently exercising old bytes.

[#289]: https://github.com/Dicklesworthstone/destructive_command_guard/issues/289
[#342]: https://github.com/Dicklesworthstone/destructive_command_guard/issues/342
[#344]: https://github.com/Dicklesworthstone/destructive_command_guard/issues/344
[#351]: https://github.com/Dicklesworthstone/destructive_command_guard/issues/351

---

## [v0.13.0](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.13.0) -- 2026-08-24 [Release]

Minor bump: this release adds first-class support for a new agent host (Oh My Pi)
across detection, install, uninstall and doctor, and closes a config-override
bypass that could allow an unexamined command.

### Security

- **An `[overrides] allow` entry no longer speaks for the rest of a compound
  command.** Allow patterns are substring-matched, and the allow check runs
  *before* pack evaluation, so a single entry matching one segment returned
  `allowed` for text that was never examined — an entry naming a scratch path
  also allowed whatever followed the `&&`. A safe segment silencing a
  destructive one is the same bypass class `split_command_segments` already
  closes for pack patterns, so allow overrides now clear each segment on its
  own terms: a single-segment command keeps the previous whole-string
  semantics, and a compound command is allowed only when every segment is
  itself allowed. Anything uncovered falls through to normal evaluation.
  Command substitutions are segments too, so a safe outer command cannot
  carry a destructive inner one past the check.

  As a side effect, anchored entries now compose across a chain for the first
  time: `^a$` and `^b$` previously allowed neither half of `a && b`, because
  neither matched the whole string. ([#340])

### Added

- **First-class Oh My Pi (`omp`) agent support** in detection, CLI, and
  `dcg doctor`, with easy-mode installers and uninstallers taught about it and
  a symmetric uninstall path. The generated OMP extension bridge carries schema
  validation and health checks, monotonic child-transition handling, refined
  timeout and process-signal handling, and dynamic shell-dialect selection for
  eligible local PTYs. Agent coverage in the installer was expanded alongside
  it. ([#335])

### Fixed

- **`dcg doctor` no longer undercounts enabled packs.** It counted the raw
  enabled-pack set, which carries the bare `core` category marker, while
  `dcg packs --enabled` lists the two registry leaves that marker expands into
  (`core.filesystem`, `core.git`). The two numbers disagreed by exactly one in
  every configuration. Doctor now counts registry leaf packs, so both agree.
  No protection was missing; only the reported count was wrong. ([#335])
- **A block message no longer grows with the command it is reporting on.** The
  message becomes the hook's `permissionDecisionReason`, which lands in an
  agent's context and is replayed on every later turn, and it embedded the
  command verbatim: a 10 KB heredoc write produced a ~10.8 KB reason and a
  50 KB one produced ~50.8 KB, while the stderr box stayed a constant ~2 KB.
  The echoed command is now capped and the reason reports how many bytes were
  elided, which is the useful signal. Ordinary commands are untouched and stay
  copy-pasteable. ([#339])
- **OMP hardening:** invalid profile environments are rejected, commands are
  evaluated in the effective cwd, agent policy is applied in robot mode, the
  installer conflict summary is preserved, project extensions are anchored to
  cwd, and `PI_CONFIG_DIR` is honored when detecting OMP. PowerShell installer
  and uninstaller handle Windows OMP config paths correctly.
- **Install path:** the OpenCode plugin and OMP extension are written
  atomically, a non-UTF-8 `dcg` path is refused rather than embedded in
  generated JavaScript, and the native-integration install flags are mutually
  exclusive.
- **E2E harness:** the matrix no longer swallows failures inside `&&` / `||`
  chains.

[#335]: https://github.com/Dicklesworthstone/destructive_command_guard/issues/335
[#339]: https://github.com/Dicklesworthstone/destructive_command_guard/issues/339
[#340]: https://github.com/Dicklesworthstone/destructive_command_guard/issues/340

---

## [v0.12.5](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.12.5) -- 2026-08-23 [Release]

### Security

- **Shell long options no longer hide a piped or process-substituted
  payload.** A shell consumer carrying an unrecognized no-value long option
  (`bash --norc`, `--posix`, `--login`, `--noprofile`, and `sh` equivalents)
  was read as if the option were a script-file operand, so
  `echo 'rm -rf ~' | bash --norc` and `bash --norc <(echo 'rm -rf ~')` were
  **allowed**. The shell still reads its program from stdin / the substitution,
  so the payload is now scanned. Value-taking (`--rcfile`, `--init-file`) and
  terminal (`--`, `--help`, `--version`, `--command`) long options are
  classified precisely.
- **`--rcfile` / `--init-file` process substitutions are treated as executing
  sinks.** An interactive shell sources its init file at startup, and that file
  may be a process substitution: `bash --init-file <(…) -i` runs the
  substitution's output (verified on macOS and Linux). The marker was swallowed
  as an inert option value, allowing the payload; it is now evaluated as the
  shell's source. `-o` / `-O` still consume their set-option/shopt name (which
  bash rejects rather than executes).

### Fixed

- **Rebase-recovery no longer unlocks a `git` command against the wrong
  repository.** The recovery-mode `cwd` resolver now fails closed when a `cd`
  cannot reach the `git` segment through a subshell separator
  (`cd repo & git restore`, `cd repo | git restore`), when git-repo-redirecting
  environment assignments (`GIT_DIR=`, `GIT_WORK_TREE=`, …) re-point git, and
  on `pushd -n` / bare `pushd`, which do not change the working directory the
  way the walk assumed.
- **Denials name the allow-once remedy.** The `permissionDecisionReason` now
  states the scoped `dcg allow-once <code>` command for harnesses that surface
  only the reason string, and the operator banner lists it above
  `dcg allowlist add` (GH #332).

### Added

- **New `database.databricks` pack.** Guards destructive Databricks CLI
  operations (executable-scoped), included in the `careful_company` preset
  (GH #333).

## [v0.12.4](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.12.4) -- 2026-08-23 [Release]

### Security

- **Quoted `rm` flags no longer bypass the always-on `rm -rf` guard
  (bd-5xgt).** bash concatenates adjacent quoted/unquoted characters, so
  `rm -r'f' /` (and `rm -'r'f /`, `rm -r"f" /`, `rm '-r'f /`) really runs
  `rm -rf /` — but dcg **allowed** them, because the `rm` flag char-class
  matching saw the literal quote and stopped. This defeated dcg's flagship
  protection cross-platform via trivial quote insertion. `rm` option-position
  tokens are now dequoted (balanced single/double quotes and backslash
  escapes) before flag parsing; since option tokens are always executed
  syntax rather than data, this cannot turn a quoted-data mention into a
  false positive. `core.git` was unaffected; quoted data arguments
  (`echo 'rm -rf /'`, `grep 'rm -rf' file`) stay allowed; an unbalanced quote
  is a shell syntax error that never runs `rm` and stays allowed. Found via
  the `fuzz_normalize` idempotence invariant, then confirmed against real
  bash argv. Regression corpus: `tests/corpus/bypass_attempts/quoted_flags.toml`.
- The `fuzz_normalize` harness length invariant was corrected: normalization
  *canonicalizes* (it inserts a separator when a redirect operator is glued to
  the preceding token) and can grow by a bounded amount, so the check now
  guards against pathological growth while keeping the load-bearing idempotence
  assertion.

---

## [v0.12.3](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.12.3) -- 2026-08-22 [Release]

### Security

- **Bare `cmd`/`pwsh` reading piped or redirected stdin as commands is now
  guarded on the cmd/PowerShell dialects (bd-1o5h).** A shell consuming piped
  source runs its program from stdin, but the executing-sink pipeline analysis
  was bash-AST/POSIX-only, so `echo del /s /q C:\x | cmd`, `echo "Remove-Item …"
  | pwsh`, `type payload.txt | cmd`, and the `cmd < payload.bat` /
  `pwsh < script.ps1` redirect forms ran the payload unguarded — while
  `cmd /c "…"`, `powershell -`, and the whole POSIX `| bash` side already
  denied. A native cmd/PowerShell pipeline collector now reuses the existing
  `cmd_pipeline_input_mode` / `powershell_pipeline_input_mode` consumer helpers:
  a statically-known producer piped into a bare stdin-reading shell is
  evaluated as that shell's source, and a `<`-redirected file into such a shell
  fails closed. Only a bare stdin-reading shell consumer triggers a sink, so
  ordinary pipelines (`| findstr`, `| Where-Object`, `| Out-File`, `| clip`,
  `cmd /c …`, `pwsh -File …`) are untouched. Found in the v0.12.2 adversarial
  sweep; regression suite `tests/repro_1o5h_cmd_pwsh_stdin_consumer.rs`.

---

## [v0.12.2](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.12.2) -- 2026-08-22 [Release]

### Security

- **A redirect or stdin device on a piped/substituted shell defeated the
  executable-source analysis.** Found in an adversarial sweep of the v0.12.1
  heredoc-pipeline fix. A shell consuming piped or process-substituted source
  reads its program from stdin (or the substitution file), but a redirection
  operator on that consumer was mistaken for a script-file operand and
  flipped the verdict to "the shell runs nothing", allowing the payload:
  - `… | bash 2>/dev/null` / `… | bash >log 2>&1` — an output redirect on the
    piped shell;
  - `… | bash /dev/stdin` / `bash /dev/fd/0` — the shell reads the pipe as a
    file through the stdin device;
  - `bash 2>/dev/null <(echo …)` — the same on a process-substitution
    consumer (bash and interpreter forms).
  Redirection operators are now classified (`classify_shell_positional`) and
  skipped when scanning a consumer's arguments; stdin-device operands are
  recognized as reading the pipe, and a genuine stdin *reassignment*
  (`bash < file`) fails closed. Legit pipelines whose consumer runs a real
  script file (`… | bash deploy.sh`) or a data tool (`… | grep`, `… | wc`)
  are unchanged. Regression suite:
  `tests/repro_heredoc_pipeline_producer_bypass.rs`.

---

## [v0.12.1](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.12.1) -- 2026-08-22 [Release]

### Security

- **A heredoc piped into a shell or interpreter bypassed every rule
  (shipped in v0.11.0 – v0.12.0).** `cat <<'EOF' | bash … EOF` (also `| sh`,
  `| bash -s`, `| python3`, `| sudo bash`, `| env bash`) executed its body
  unguarded: tree-sitter-bash attaches the pipeline of a heredoc-carrying
  statement to the `heredoc_redirect` node, so the `pipeline` node begins
  with the `|` operator and has no producer stage, and the executable-sink
  collector — which only inspected consumers at index ≥ 1 of a pipeline's
  stages — never saw the consumer at all, while the data-sink masking
  treated the `cat` heredoc as inert prose. The producer is now synthesized
  from the enclosing statement and the body is evaluated as the consumer's
  source exactly like `echo … | bash`; a heredoc fed to a shell through a
  non-`cat` producer (`tee x <<EOF | bash`, `sed … <<EOF | bash`) fails
  closed as `heredoc.posix:pipeline-consumer`. Data consumers are
  untouched (`cat <<'EOF' | grep -c rm`, `| wc -l`, `| tee notes.md`).
  Regression suite: `tests/repro_heredoc_pipeline_producer_bypass.rs`.
- **`dcg hook` batched envelopes resolve every entry before one speaks.**
  Follow-up to the #330 fix: the VS Code Agent Host `toolCalls[]` loop
  stopped at the first evaluator-level non-allow entry, which `[policy]`
  could now turn into a `warn`/`log` allow — so a destructive entry later in
  the same batch was never evaluated. Every entry is now resolved (verdict
  and policy mode) and the highest-ranked one speaks for the line:
  deny > indeterminate > ask > warn > log > allow. This mirrors the
  resolve-all-then-rank flow bare `dcg` already used.
- **Rebase recovery re-checks the rest of the line (see Fixed, #331).**
  `git restore -- f; git reset --hard` and cross-repository
  `cd <rebasing> && git restore -- f && cd <other> && git restore -- g` were
  allowed outright during an in-progress rebase on v0.12.0.

### Fixed

- **`dcg hook` now honours `[policy]` mode overrides (#330).** The JSONL
  subcommand evaluated commands without resolving the active policy, so a
  rule downgraded to `warn` or `log` via `[policy] default_mode`,
  `[policy.packs]`, or `[policy.rules]` still produced `{"decision":"deny"}`
  — while `dcg test` reported `WARN (policy allows)` for the same config.
  `dcg hook` now runs the same resolver as bare `dcg` and `dcg test`:
  `warn`/`log` matches report `"decision":"allow"` (warn also announces the
  relaxed rule on stderr), `ask` stays `deny` because the protocol has no
  review channel, and a new additive `"mode"` field names the resolved mode
  on every matched line. Explicit `[overrides].block` entries, the
  critical-severity floor on broad policies, and severity-default modes
  (`git stash drop` warns by default) behave identically in both entry
  points, pinned by a parity suite.
- **Rebase recovery probes the repository the command actually reaches
  (#331).** The auto-allow for an in-progress rebase and the
  `dcg rebase-recover` permit were resolved against the hook's cwd, so the
  common `cd <worktree> && git restore --ours -- f` phrasing was denied (and
  a freshly minted permit left unconsumed) exactly when the documented
  recovery flow was being followed. The probe now starts from the
  harness-reported `cwd` (falling back to the hook process cwd) and follows
  a leading static `cd` / `pushd` and a `git -C <literal>` on the guarded
  segment. Anything dcg cannot attribute statically — expansions,
  subshells, `cd -`, `popd`, `--git-dir`/`--work-tree`, a directory that
  does not exist — keeps the deny.
- **A recovery signal unlocks the recovery rules, never the whole line.**
  Found while reviewing #331: the first recovery-eligible match converted
  the deny into an allow without re-checking the rest of the command, so
  `git restore -- f; git reset --hard` ran unguarded inside a rebasing repo,
  and a second `git restore` after a further `cd` ran in a repository the
  probe never looked at. The command is now re-evaluated with exactly the
  four recovery rules granted; any other finding keeps its own verdict, the
  permit is spent only when the line actually runs, and a trailing command
  that could move the shell (a script, `bash -c`, `eval`, `xargs`, …)
  closes the window for that line. The block text now says the retry must
  be the recovery command on its own line (a leading `cd <repo> &&` is
  fine).
- **Windows binaries carry a VERSIONINFO resource and application manifest
  (#303).** `dcg.exe` shipped unsigned, stripped, size-optimized, and with
  no version resource at all — close to a worst-case input for Defender's
  `!ml` heuristics (`Trojan:Win32/Bearfoos.B!ml`) and anonymous in Explorer
  and AV submissions. `build.rs` now embeds product/company/description/
  version metadata and an `asInvoker` manifest (long-path and UTF-8 aware)
  on Windows targets; a missing resource compiler degrades to a cargo
  warning, never a failed build. Metadata only — no code path changes.
  Authenticode signing remains the durable fix and is tracked separately.

### Changed

- The prose-through-a-data-sink posture from #329 is pinned by tests:
  `cat > notes.md <<'EOF' … EOF` bodies are data in every spelling, executing
  sinks (`bash <<EOF`, `… | bash`) still block, and inline interpreter
  literals (`python3 -c "print(\"rm -rf\")"`) deliberately stay on the
  conservative raw-shell scan (#136 / #278). No behavior change: the
  reported block (against 0.11.1) does not reproduce on current `main`.

## [v0.12.0](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.12.0) -- 2026-08-20 [Release]

### Added

- **`ssh <host> '<command>'` remote payloads are scanned (#326).** ssh
  concatenates every argv word after the destination and hands the result to
  the remote login shell — an inline-shell wrapper exactly like `sh -c`, minus
  the flag. dcg treated the quoted payload as opaque argv data, so
  `ssh host 'dropdb mydb'` rode through while the unquoted spelling was
  denied — a false negative in precisely the remote-execution direction. The
  heredoc pipeline now extracts the payload (walking the modeled OpenSSH
  option grammar to locate the destination: bundled flags, attached values
  like `-p2222`, separate values like `-o X=y`, and `--`) and recursively
  evaluates it, so quoted and unquoted spellings reach the same decision and
  every enabled pack applies to the remote command. Read-only remote
  diagnostics (`uptime`, `df -h`, `journalctl …`) stay allowed, the payload's
  own quoting still classifies remote data as data
  (`ssh h 'echo "dropdb mydb"'` passes), `echo`/`grep`/commit-message
  mentions of ssh stay inert, and an unmodeled ssh option makes extraction
  bail to the previous behavior rather than guess at the destination (a real
  ssh refuses unknown options anyway). The opt-in `remote.ssh` pack is
  unchanged and still adds its curated remote-execution rules on top.

### Fixed

- **The dead `overrides.allowlist` / `overrides.allowlist_rules` config keys
  are removed and loudly reported (#327).** Both keys parsed, appeared in
  `dcg config schema` with worked examples, and were never consulted: the
  config layer merge only carried `overrides.allow`/`block`, so the
  documented path-scoped allowlisting silently had no effect (and the dead
  compile path behind it ignored `paths` anyway — wiring it up as parsed
  would have granted path-scoped configs *global* allowances). The keys are
  gone from the schema (`config.schema.json` regenerated); a config still
  carrying them parses, grants nothing, and is now named explicitly by
  `dcg config` (a `Warnings:` section), `dcg config --format json` (a
  `warnings` array plus `overrides.removed_keys_present`), and `dcg doctor`'s
  configuration check, each pointing at the surfaces that work:
  `overrides.allow`, per-rule `exempt_target_globs`, and `dcg allowlist add`.
  Closing the report's observability gap, `dcg config --format json` now also
  echoes the enforcement-relevant `overrides`, `rules`, and `policy` sections
  (deterministically ordered), so CI can assert what is actually loaded
  instead of inferring it from `dcg test` decisions.

- **`redirect-truncate-root-home` no longer recommends an alternative it then
  denies (#316 follow-up).** The rule's "Make a backup" suggestion —
  `cp <file> <file>.bak && echo data > <file>` — still ends in a truncating
  redirect onto the same home/system path, so an agent that instantiated it
  from the triggering command was denied again by the same rule. The
  suggestion (block-message prose and the structured `PatternSuggestion`) now
  routes the write through a temp file: `cp <file> <file>.bak &&
  echo data > /tmp/<subdir>/out && cp -f /tmp/<subdir>/out <file>`, which the
  hook allows end-to-end even for home targets. Two sibling rows with the
  same latent trap were fixed in the same pass: the `truncate` rules'
  "keep the first N bytes" suggestion (`head -c N <file> > <file>.head` —
  a home-path redirect) now writes the head through `/tmp` and `cp -f`s it
  into place, and `mv-sensitive-source-root-home`'s in-place-rename
  suggestion (`mv <file> <file>.deleted-YYYYMMDD` — itself an mv touching a
  sensitive path) is now marked gated, so it renders with the explicit
  "dcg gates this too — it needs explicit approval" marker
  (`mv-dynamic-path` got its own suggestion set where the literal rename
  stays ungated, since a resolved literal rename is exactly the escape from
  that denial). The #316 suggestion self-consistency sweep now instantiates
  `{path}` with a home path (in addition to the relative path) for every rule
  whose name carries `root-home`/`sensitive` — the configuration the original
  sweep never exercised, which is why this row survived it — and requires
  gated suggestions to be denied in at least one applicable profile.

## [v0.11.1](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.11.1) -- 2026-08-19 [Release]

### Added

- **First-party OpenCode support (#318).** `dcg install --opencode` writes a
  native `tool.execute.before` plugin to
  `~/.config/opencode/plugins/dcg-guard.js` (`--project` for
  `<repo>/.opencode/plugins/`). The plugin routes every OpenCode `bash` tool
  call through dcg's Claude-compatible hook protocol — spawning the absolute
  dcg path embedded at install time with `OPENCODE=1` so the agent is
  identified — and aborts the tool call by throwing on a `deny` (an `ask`
  verdict also fails closed; OpenCode has no operator-review state).
  Infrastructure failures (dcg missing) fail open with a stderr notice. The
  file carries a `dcg-opencode-plugin` ownership marker: the installer refuses
  to overwrite a user-owned file of that name even with `--force`, and
  `uninstall.sh` deletes only marker-carrying files. `install.sh` configures
  OpenCode automatically when detected, `dcg doctor` gains an
  `opencode_plugin` check (an error + `--fix`able when OpenCode is in use but
  unguarded — there is no Claude-compat fallback), and `Agent::OpenCode` is
  detected from the plugin's `OPENCODE=1`. New
  `docs/opencode-integration.md`. Motivated by a real shared-environment
  outage where a green doctor coexisted with an entirely unguarded OpenCode
  install.
- **`dcg update` can no longer silently replace a local build that is ahead of
  its release (#320).** Build provenance (`git describe --tags --dirty`, plus
  an explicit `DCG_RELEASE_BUILD=1` marker exported by dist.yml and the DSR
  runbook) is embedded at compile time and shown as a `Commit:` line in
  `dcg --version`. `dcg update` now refuses — before any network or installer
  work — when the installed binary is a local build ahead of its release tag,
  or when the install is pinned via the new `general.update_pin` config
  (`DCG_UPDATE_PIN` env). The explicit escape hatch is
  `dcg update --replace-local-build`. Pinned installs also suppress the
  background "update available" nudge, and a new warning-only doctor check
  (`build_provenance`) flags the unpinned-local-ahead state that is one
  routine update away from silent coverage loss.
- **Suggestions dcg itself gates are now labeled, machine-checked, and
  consistent (#316).** `PatternSuggestion` gained a `gated` flag: a gated
  suggestion is a *less* destructive form of the blocked operation that still
  requires approval, and every renderer now says so explicitly ("dcg gates
  this too — it needs explicit approval" in block output, `[gated: ...]` in
  `dcg packs`/classify text, a `gated` field in JSON) so an agent reading the
  block message stops retrying suggestions dcg will deny. The 14 remaining
  self-denied suggestions from the #316 sweep are either fixed or marked
  gated: the MySQL `TRUNCATE`⇄`DELETE` mutual-referral loop is broken (backup
  suggestion first, gated cross-references labeled), the kamal proxy rules
  gained `kamal proxy restart` as a runnable first alternative,
  `core.git:branch-dynamic-token` now leads with the workflow fix that
  actually works and clarifies that quoting protects a *creation* while a
  literal `-D` stays gated, and the docker/kubectl/postgres/bigquery/
  guardrails/github rows carry accurate gated markers. Two registry-wide
  tests enforce the invariant in both directions (every non-gated suggestion
  is allowed by its own pack; every gated marker is real), replacing the
  first-suggestion-only check. External YAML packs can declare
  `gated: true` per suggestion.
- **The fail-closed launcher-verifier family now carries stable, allowlistable
  rule ids (#316, #304, #313).** "Embedded shell launcher cannot be statically
  verified" and "Inline interpreter launcher cannot be statically verified"
  denials previously reported `"rule_id": null` with `source:
  "legacy_pattern"` — nothing to `dcg allowlist add`, nothing for
  `[policy.rules]`. They are now `heredoc.shell:launcher-unverified` and
  `heredoc.posix:inline-launcher-unverified`: reviewable, allowlistable
  (an allowlist grant skips only the fail-closed launcher check — the rest of
  the command is still evaluated on its own merits), and policy-addressable
  like the #261 family.

### Fixed

- **Heredoc/launcher allowlist grants no longer override pack denials.** A
  grant for a fail-closed heredoc-family rule (e.g.
  `heredoc.shell:launcher-unverified`) was converted into a whole-command
  allow at the end of evaluation even when the pack pass had denied the
  command — an unverifiable encoded-launcher segment chained with `rm -rf /`
  was allowed in full under the grant. Both terminal conversion sites now
  attribute the grant only to an ALLOW outcome; pack denials and indeterminate
  verdicts pass through untouched, so a grant skips exactly the fail-closed
  check it names and nothing else (bd-l9jf whole-command leg).
- **Windows installer repairs a stale `$PROFILE` hook-check (#282).** The
  earlier #282 fix corrected the startup-check block's detection text, but the
  installer skipped any profile already containing the marker line — which was
  identical across versions — so pre-fix installs kept warning
  `[dcg] Hook missing from ~/.claude/settings.json` on every new terminal no
  matter how often dcg was reinstalled or updated. `Add-DcgProfileCheck` now
  rewrites the managed block in place when its content is stale (line-ending
  differences don't count as stale), and best-effort repairs the *other*
  PowerShell host's `profile.ps1` (Windows PowerShell 5.1 vs pwsh 7) without
  ever creating one.
- **Unix shell startup checks self-repair too.** `install.sh` and
  `dcg setup --shell-check` had the same marker-only idempotence trap on the
  bash/zsh RC snippet: once the marker line existed, no re-run would ever
  replace the block, pinning users to the first snippet version they received.
  The Unix snippet has never changed, so nobody was bitten — this closes the
  trap before the first time it does. Both injectors now rewrite a stale
  managed region (marker line through the first column-0 `fi`) in place; an
  unrecognizable boundary falls back to appending a current block.
- **The keyword pre-filter treats `_` as a boundary, not a word character
  (#323).** Underscore was in the pre-filter's word class, so underscore-joined
  names never admitted a pack: `export DCG_DISABLE=1` quick-rejected past the
  guardrails pack's own self-weakening rule, `terraform destroy
  -target=cloudflare_record.www` past `dns.cloudflare`, and `WEBHOOK_SECRET` /
  `SCW_SECRET_KEY` past every credential rule — the regexes were correct but
  never ran (silent fail-open, invisible to tests written against hyphenated
  decoys). `_` is now a boundary in the pre-filter only; pack regexes still
  decide the verdict, so the change can only admit more commands to full
  evaluation. Alphanumeric continuations (`dcgx`) still quick-reject.
- **Dead-gated rules re-armed by fixing their packs' keyword lists (#323).**
  `system.disk` gained `umount` (the `umount-force` rule was unreachable — no
  keyword in the list occurs in `umount -f`), `database.redis` gained `valkey`
  and `keydb` (the protocol-compatible client renames; every rule silently
  stopped firing on those binaries), and `database.mysql` gained `mariadb` and
  `RESET MASTER` (the renamed client, and the reset-master statement when it
  reaches the shell without a `mysql` token).
- **A `Bash`-labeled command that is unmistakably PowerShell now evaluates as
  the fail-closed union of all dialects (#322).** VS Code Agent Host
  transforms PowerShell tool calls and puts `tool_name: "Bash"` on the wire,
  so `Remove-Item -LiteralPath .\pipelines -Recurse -Force` was evaluated
  under the POSIX dialect — where a cmdlet is an inert unknown binary — and
  executed. When any statement segment starts with an approved-verb
  `Verb-Noun` cmdlet token, the hook now widens the dialect to `Unknown`,
  which fails closed across every dialect. Explicit `powershell`/`pwsh`/`cmd`
  labels are never second-guessed, and hyphenated POSIX commands (`apt-get`,
  `docker-compose`, `start-stop-daemon`) do not widen.
  **Two follow-up gaps closed (fresh-eyes review):** (1) the widening only
  fired on `Verb-Noun` cmdlet tokens, so the PowerShell/cmd *aliases* agents
  emit most — `rm -Recurse -Force .\pipelines`, `del /s /q C:\src`,
  `rd /s C:\dir` — still evaluated as POSIX and failed open. The hook now also
  widens when a segment leads with a destructive alias (`rm`/`ri`/`del`/`rd`/
  `rmdir`/`erase`) **and** carries a Windows-shell-only argument — a
  single-dash PowerShell parameter word (`-Recurse`/`-Force`/`-Path`/…, a
  ≥3-char prefix that POSIX `rm` never accepts) or a cmd switch (`/s`, `/q`).
  A plain POSIX `rm -rf ./build` has neither and keeps the Posix dialect.
  (2) The oversized-input fail-closed path (`try_deny_oversized_input`, taken
  when a payload exceeds `max_command_bytes`) resolved each scan window with an
  *unrefined* dialect, so padding a mislabeled PowerShell payload past the
  limit reopened the same hole. That path now applies the identical
  `refine_shell_dialect` widening per window.
- **`redirect-truncate-root-home` knows the macOS home spelling (#325).**
  The sensitive-path alternation carried `/home` but not `/Users`, so `echo x
  > /Users/<user>/.zshrc` — the absolute form tools actually hand agents —
  was allowed while `> ~/.zshrc`, `> $HOME/.zshrc`, and even the *less*
  certain `> $D/.zshrc` were blocked. `/Users` now sits in the shared
  alternation of every rule that uses it (`redirect-truncate-root-home`,
  `mv-sensitive-source-root-home`, `find -delete`, `unlink`, `truncate`,
  `shred`, `tar --remove-files`, `dd of=`, and the cp/ln/rsync
  copy-then-delete chains), matching the platform parity the `rm` rules
  already had (#247).
- **Write-safe character devices no longer deny as truncating redirects
  (#324).** `> /dev/null`, `> /dev/zero`, `> /dev/full`, and `> /dev/tty`
  are carved out of `redirect-truncate-*`: these are always character
  devices, so opening them with `O_TRUNC` cannot destroy persistent data,
  and each false block cost a human round-trip. `/dev/st0` (tape) and
  `/dev/tty0`/`/dev/ttysNNN` (other terminals) stay blocked.
  **Correction (fresh-eyes review):** the carve-out originally also covered
  `/dev/stdout`, `/dev/stderr`, and `/dev/fd/[0-2]`, on the false premise that
  they too are character devices. They are symlinks to whatever fd 0/1/2
  currently point at, which may be a regular file (after `exec > logfile` or
  an inherited redirect) — where `O_TRUNC` truncates that real file. Those
  three are no longer carved out; the guard blocks them under its
  zero-false-negatives posture.

- **Quoted `>` bytes inside an inline interpreter payload no longer read as
  redirect syntax when the segment carries a real redirect (#317).** `sh -c
  "echo 'a => %s'" 2>&1` (and the `2>/dev/null` / literal `/tmp` target /
  `python3 -c` / `node -e` variants) allowed: the `redirect-truncate-*` match
  offset is now re-derived against the payload's own quoting, extending the
  6f1aa5a treatment from `$`/backtick to the redirect operator. A live `>`
  inside the payload (`bash -c "cat x > $T"`), a dynamic or sensitive target
  outside it, and multi-segment payloads all keep the fail-closed deny.
- **PowerShell `2>$null` is the null device, not a dynamic path (#321).**
  Under a proven PowerShell dialect, a command whose every redirect target is
  the read-only `$null` automatic variable (case-insensitive, `${null}`
  included) no longer denies as `redirect-truncate-dynamic-path`. `$nullFile`,
  `$none`, mixed targets, and POSIX/Unknown dialects — where `null` is an
  ordinary assignable variable — stay denied.
- **Grok Build's documented shell tool name is accepted (#319).** Grok's hooks
  guide names the shell tool `run_terminal_command`; dcg only accepted the
  abbreviated `run_terminal_cmd`, so the documented envelope was answered with
  a "skip" — a silent fail-open on the exact path Grok uses. Both spellings now
  classify as the Grok protocol and evaluate the command.
- **`redirect-truncate-*` denials now carry redirect-specific suggestions
  (#316/#317).** The suggestion registry previously served the recursive-rm
  set (`ls -la` preview / `rm -ri` / move-to-trash) for redirect rules — a non
  sequitur on a redirect denial. The rules now suggest inspecting the resolved
  target, appending instead of truncating, redirecting to a literal temp path,
  and backing up first. The `rm-rf-root-home` explanation also no longer
  recommends `rm -rf /path/to/specific/directory` — a command dcg itself
  denies — and points at the literal-temp and interactive (`rm -ri`) forms it
  actually allows (#316).

### Dependencies

- Applied dependabot #315 directly: `async-trait` 0.1.92, `ast-grep-core` /
  `ast-grep-language` 0.45.1, `rusqlite` 0.40.2 (+ `libsqlite3-sys` 0.38.2).

## [v0.11.0](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.11.0) -- 2026-08-14 [Release]

### Added

- **macOS `diskutil` coverage in `system.disk` (#305).** `diskutil eraseDisk`,
  `eraseVolume`, `reformat`, `zeroDisk`, `randomDisk`, and `secureErase` deny
  as `diskutil-erase`; `partitionDisk`, `splitPartition`, `mergePartitions`,
  and `resetFusion` as `diskutil-partition`; and `apfs
  deleteContainer/deleteVolume/eraseVolume/deleteSnapshot` as
  `diskutil-apfs-delete` — all Critical, all case-insensitive because diskutil
  accepts any verb casing. Read-only verbs (`list`, `info`, `activity`,
  `apfs list`/`listSnapshots`) stay allowed, and a read-only verb cannot mask
  a chained destructive verb on the same line.
- **The canonical fork bomb is blocked (#302).** `:(){ :|:& };:` and
  word-named variants deny as `core.filesystem:fork-bomb` (Critical). The
  regex uses backreferences to require the same identifier in all three
  positions, so ordinary function definitions that pipe two *different*
  commands do not match. Because the shape necessarily spans `|`, `&`, and
  `;`, the rule joins the whole-command cross-segment pass, and the shell
  function-definition operator `()` (pure syntax, invisible to span-based
  keyword gating) is now a recognized quick-reject signal for the pack.
  Differently shaped bombs (`while true; do (x) & done`) remain out of scope —
  the regex family cannot enforce those without unbounded false positives.
- **Proven timestamped sibling-backup `mv` is allowed (#308).** The exact
  cross-harness installer shape — `STAMP=$(date +%Y%m%d%H%M%S);
  BACKUP="<src>.backup-$STAMP"; mv "<src>" "$BACKUP"` — is a reversible
  sibling rename: the destination is proven to be the source plus a
  digits-only suffix, and the two assignments must be the segments
  immediately before the `mv` so nothing can mutate them in between. Only
  `mv-dynamic-path` and `mv-sensitive-source-root-home` are narrowed; any
  deviation (a different substitution, non-sibling destination, mv options,
  extra operands, an intervening segment, traversal, globs, unquoted
  destination) keeps the fail-closed deny.


- **`database.bigquery` pack — the `bq` CLI and GoogleSQL.** 11 CLI rules and
  21 GoogleSQL rules. Three BigQuery specifics drive them, and each one makes a
  naive port of the PostgreSQL/Snowflake packs wrong: a *dataset* is a `SCHEMA`
  in GoogleSQL, so `DROP SCHEMA` is the dataset-level catastrophe rather than a
  namespace tidy-up (Critical); GoogleSQL **requires** a `WHERE` clause on
  `DELETE`/`UPDATE`, so `WHERE TRUE` is the idiomatic full-table spelling and a
  `delete-without-where` rule modelled on PostgreSQL would never fire; and time
  travel (2–7 days) is the only undo, so `--max_time_travel_hours` and
  `SET OPTIONS(expiration_timestamp)` destroy the recovery path itself and are
  destructive in their own right. BigQuery ML models get their own rule —
  they are not covered by time travel and cost hours of training to rebuild.
  CLI rules are scoped with `executables = ["bq"]` *and* a `bq`-anchored regex,
  because `executables` is enforced in the evaluator rather than in
  `Pack::check`. Opt-in like every other `database.*` pack; joins the
  `careful_company_running_windows` preset; recommended automatically when a
  project depends on `google-cloud-bigquery`, `@google-cloud/bigquery`,
  `pandas-gbq`, or `sqlalchemy-bigquery`.

  Evaluator wiring makes the pack *indirect*, so its unscoped GoogleSQL rules
  cannot claim the SQL inside another client's invocation: `database.bigquery`
  sorts first within tier 7, so without it `snow sql -q "DROP TABLE ..."` would
  have been reported as a BigQuery rule. Regression cases pin both directions.

  Implemented independently from the analysis in closed PR #295, per the
  project's no-outside-merges policy.

- **`dcg doctor --strict` (#296).** `doctor` exited `0` unconditionally, including
  when it had just reported `"ok": false` — so `dcg doctor || handle_failure` was
  dead code and a provisioning run got a green signal from a guard doctor itself
  had classified as broken. `--strict` makes the exit status carry the verdict.
  It is opt-in, matching `pack validate --strict`; the default stays `0` for
  anyone already calling doctor in a pipeline.

### Changed

- **The block message no longer echoes the command twice (#299).** The command
  appeared in both the `Tip: dcg explain "<cmd>"` line and a `Command: <cmd>`
  line, making `len(permissionDecisionReason) = 2*len(command) + 499` exactly. A
  hook decision lands in the agent's transcript and is replayed on every later
  turn, so the second echo was paid for repeatedly while telling the reader
  nothing the first did not — the agent just wrote that command. The `Tip:` copy
  is kept because it is also actionable. No verdict changes.
- **`platform.github` rules now carry explanations and suggestions (#300).** All
  sixteen destructive rules were built with the 3-arg macro form, so every
  denial rendered as "No additional explanation is available yet. See pack
  documentation for details." Each rule now explains what is actually lost and
  names the safer spelling — for the raw-API catch-all, that includes pointing at
  the first-class `gh issue edit --remove-parent` / `--remove-sub-issue` verbs,
  which dcg allows outright. A new pack test enforces this going forward.

### Fixed

- **`chown -R`/`chmod -R`/`setfacl -R` on bare `/` and `/home` now deny
  (#301).** Two independent bugs in `system.permissions`: the protected-path
  regex tail `(?:$|bin|...)\b` could never match a bare `/` (the `\b` after
  the end-anchor has no word character to bound), and `/home` was missing
  from the protected list entirely. `chmod-777` had masked the 777 case,
  which is why the gap survived the obvious test. `/home` is scoped to the
  home root or a whole single-user home (`/home`, `/home/user` — where
  `~/.ssh` lives), so a routine `chmod -R /home/user/project` on a project
  directory stays allowed while `chmod -R /home` (which locks out every
  account) is blocked.
- **`pnpm`/`npm`/`yarn` publish rules require subcommand position (#306).**
  `pnpm run build; bun ./publish-snapshot.ts`, `pnpm run build --reporter
  "publish"`, and `pnpm run build publish` no longer deny: `publish` must be
  reachable through option tokens only, so argument data and later shell
  segments are not publication. Because the pack regexes run on the sanitized
  command — which has already stripped the quotes that distinguish
  `pnpm --reporter "publish"` (a value) from `pnpm --reporter publish` — a
  match is confirmed against the **original** command by a quoting-aware gate
  (`invokes_publish_subcommand`): an unquoted `publish` in subcommand position
  is publication, a quoted one is data. Real forms (`pnpm -r publish`,
  `pnpm recursive publish`, `--filter <ws> publish`, `yarn workspace <ws>
  publish`, `yarn npm publish`, `pnpm.cmd`) still deny, and an unquoted
  option value named `publish` stays fail-closed, in every dialect. The
  `*-dry-run` safe patterns are segment-bounded so a dry-run in one segment
  cannot mask a later one.
- **Single-quoted `$`/backtick/backslash in `mv` paths are literal (#307).**
  `mv './$ROOT' /tmp/x` is data, not expansion: `mv-dynamic-path` stands
  down only when *every* dynamic marker in the command is inside a POSIX
  single-quoted span. One active marker anywhere — double quotes, unquoted
  variables, a quote-manipulating backslash — keeps the deny.
- **`dcg --robot test` honors the hook evaluation budget (#309).** Robot mode
  is an agent-integration boundary, so it now enforces the configured
  timeout and answers with bounded `{"decision":"indeterminate",
  "source":"analysis_budget"}` JSON without requiring the human-facing
  `--enforce-budget` diagnostic flag (which stays opt-in for interactive
  `dcg test`).
- **`pwsh --version`/`--help` and read-only `-c` variable expressions are
  allowed (#304).** pwsh accepts exactly two GNU-style spellings, both
  print-and-exit; they no longer land in the unknown-host-option refusal.
  And a `-Command` payload that is exactly one variable read with property
  accesses (`$PSVersionTable.PSVersion`, `$env:PATH`) invokes nothing, so it
  no longer trips the runtime-expansion refusal — invoking, indexing,
  subexpressions, or any second statement stays fail-closed. (`-File` was
  already fixed on main; `SP=…; pwsh -c "…"` likewise.)
- **Backing up the agent's hook config is a read, not tampering (#313).**
  `Copy-Item ~/.claude/settings.json <backup>` no longer denies:
  copy-family verbs moved out of `agent-hook-config-tamper` into a new
  `agent-hook-config-overwrite` rule that fires only when the config path is
  the *write* side (`-Destination` or positional destination). Deleting,
  rewriting, moving, or renaming the live config still denies, as does
  copying anything onto it.
- **`bash -c` payloads keep their own quote context (#288 follow-up).**
  `bash -lc 'grep -n "rm -rf /" notes.md'` was denied while the bare inner
  command was correctly allowed: the match landed inside the inline payload,
  whose `InlineCode` classification dropped the payload's internal quoting.
  A core-rule match inside a POSIX-shell inline payload is now re-classified
  against the payload itself, so it resolves exactly like the bare inner
  command — and `bash -c 'rm -rf /'` still denies, because the payload
  classifies it as live code.


- **A pathological `gh` command line could fail OPEN.** The shared option-prefix
  in `platform.github` used `\S+` for an option's value, which also matches a
  flag token — so in `gh -a -b -c …` each token could parse either as a new
  option or as the previous one's value, giving exponentially many parses.
  These patterns carry a lookahead and therefore run on the backtracking
  engine, where `CompiledRegex::is_match` maps a backtrack-limit error to
  `false`. Adopted the unambiguous shape the database packs already use
  (`[^-\s;&|][^\s;&|]*`).
- **`dcg doctor`'s pretty renderer computed a wrong verdict**, which now
  matters because `--strict` derives the exit status from it — and pretty is
  what runs in CI, since rich output is disabled without a TTY. A failed
  config write printed an error without counting it, and the Grok
  "NOT REGISTERED" branch incremented `fixed` without ever incrementing
  `issues`, corrupting the `issues == 0 || (fix && fixed == issues)`
  arithmetic in both directions: masking a genuinely unfixed issue, and
  reporting failure on a fully repaired machine.
- **`doctor --fix` could buy off a problem it could not fix.** Creating the
  default config counted a `fixed` with no matching `issues` (a missing config
  is a *warning*, not an issue), so that one success cancelled a genuinely
  unfixed issue through the `fixed == issues` equality: on a machine whose hook
  was misconfigured and unwritable, `dcg doctor --fix --strict` reported "All
  issues fixed!" and exited 0. Both renderers now count the issue each repair
  resolves, and a test asserts `fixed <= issues`.
- **`doctor --strict` gave different answers per `--format`.** The Grok
  registration check existed only in the pretty renderer, so a machine with
  Grok present and unwired exited 1 with `dcg doctor --strict` and 0 with
  `--format json`. The check now lives in the shared report (`grok_hook`) and a
  test pins that both renderers agree.
- **`gh repo delete` recommended a command dcg itself blocks.** Its first
  suggested alternative was `gh repo archive`, which the same pack denies, so
  the agent bounced between two denials. The suggestions now lead with a
  runnable command and say plainly that archiving is gated too. A pack test
  asserts no rule's first suggestion is blocked by its own pack.
- **`gh-api-delete-repo` is no longer a misnamed catch-all (#300).** The rule
  matched *any* `gh api ... DELETE`, not repository deletion, while its name is
  what surfaces as `rule_id` in the history DB, `dcg stats`, `dcg
  suggest-allowlist`, and allowlist entries. The catch-all is now
  `gh-api-delete-generic`, and `gh-api-delete-repo` matches what its name says:
  `DELETE /repos/{owner}/{repo}`. Both are still denied, so no command changes
  verdict. **Breaking for persisted state:** an allowlist or `[rules]` entry for
  `platform.github:gh-api-delete-repo` now permits only repository deletion
  rather than every raw-API DELETE — a tightening — and history rows written
  before this release keep the old `rule_id`.

- **False positives:** `pwsh -File <script.ps1>` (and its abbreviation `-f`) is
  no longer denied as an unverifiable launcher envelope. `-File` was missing
  from the PowerShell host-option table entirely, so it resolved to `Unknown`
  and hit the fail-closed branch for unrecognized dash tokens — while the
  positional `pwsh <script.ps1>` form, which is the same operation, and
  `-Command`, which is strictly more dangerous, were both allowed. `-File` is
  now a first-class option that ends host-option parsing (later tokens are
  script arguments, not host options). `-File -` still refuses, because a
  script read from stdin is no more inspectable than `-Command -`. Routing it
  through the shared option table also means `pwsh -f -` is now recognized as
  reading a script from stdin, which the previous exact-match `-file` check in
  the pipeline analyzer missed.

---

## [v0.10.0](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.10.0) -- 2026-08-07 [Release]

A large correctness, feature, and hardening release from a full issue-triage
pass followed by an adversarial fresh-eyes review of that same work (which
caught, and this release fixes, four false-negatives the first pass had
introduced). It closes eighteen tracker issues, adds two new configuration and
pack-authoring surfaces, and lands the first two parts of the segment-scoped
evaluation design (#289). The evaluation hot path is unchanged for ordinary
commands; the new all-dialect fan-out and per-rule scoping only do extra work
when a command actually carries dialect-divergent syntax or an executable-scoped
pack is enabled.

### Added

- **Per-rule target-path exemptions (#284).** A new `[rules."<pack>:<pattern>"]`
  config table with `exempt_target_globs` lets a specific rule stand down when
  its operation targets a statically-literal path under an allowed glob (e.g.
  `~/.claude/jobs/*/tmp/**` for the `redirect-truncate`/`rm` rules that agent
  job-scratch directories collide with). Every other rule still evaluates the
  full command, so a destructive suffix is still caught — unlike an `[overrides]
  allow`, which is a whole-command bypass. Literal targets only (dynamic-path
  rules are deliberately unsupported); `..` traversal is rejected; the setting
  reduces coverage, so it is ignored from an automatically-discovered `.dcg.toml`
  and honored only from user/system/`DCG_CONFIG`. `dcg doctor` warns when it is
  configured on a rule that does not support it.
- **Rules can declare their executables (#289 part B).** Destructive patterns
  (built-in and external YAML packs, via a new `executables:` key) may name the
  executables they apply to; the engine then only evaluates such a rule against a
  command segment whose resolved `argv0` matches. `system.permissions` is the
  first migrated pack, so a `chmod` rule no longer fires on a `grep -r` elsewhere
  in the line. `executables` omitted preserves prior behavior exactly.
- **Diagnostics honesty (#289 part C).** `dcg test`/`dcg explain` now report when
  a denial comes only from the all-dialect analysis and the Bash hook (posix
  dialect) would allow — with the `--dialect posix` reproduction line and an
  additive `dialect_divergence` JSON field. `dcg test`/`dcg explain` invocations
  wrapped in loops, conditionals, or `&&` chains are no longer blocked on their
  own quoted argument.
- **Cross-pack regression corpus (#289 part D).** False-positive shapes from the
  closed issues are now replayed against every registered pack across all shell
  dialects on each test run, so a shape fixed under one rule is re-checked against
  the others. It found four new false positives on its first run (all fixed
  here).

### Security

- **Unknown-dialect evaluation no longer under-matches regex packs (#294).** A
  command inert under POSIX quoting but destructive under `cmd.exe`/PowerShell
  quoting (`echo 'ok & docker system prune -af`) is now caught under the default
  all-dialect analysis via a deny-wins fan-out, including caret- and
  backtick-obfuscated executables (`doc^ker`). The extra views run only when the
  command carries a dialect-divergent byte and an enabled-pack keyword.
- **Oversized hook input no longer silently skips evaluation (#290).** Padding a
  destructive command past `max_hook_input_bytes` previously failed open by
  default; the already-read buffer (drained up to a bounded cap) is now scanned
  for every embedded command and a destructive one is denied. The default
  fail-open posture for genuinely benign oversized input is unchanged.
- **The protocol denial is emitted before pending-exception persistence (#291),**
  so a slow or contended allow-once store can no longer delay or suppress a
  block.

### Fixed

- **False positives:** `chmod`/`chown`/`setfacl` no longer pair their flags with
  a different command in the same line, in any dialect (#287); the Cloudflare
  Wrangler semantic fallback requires actual Wrangler evidence, so `command -v
  foo`, `env`, and `time foo` are no longer denied (#283), and fully-dynamic
  executables (`$cmd $arg`) are no longer misattributed to it either;
  `core.git:branch-dynamic-token` no longer fires on non-git commands (#281); a
  variable expansion followed by a command substitution inside one double-quoted
  word parses correctly (#279); `git commit -F -` message bodies are treated as
  data on every scanning path (#277); literal paths under the per-user Windows
  temp directory are exempted like `/tmp` (#285).
- **Windows enforcement:** `rd /s` / `del /s` are blocked through the live
  PowerShell hook path, not only in `dcg test`/`explain` (#280).
- **Self-heal robustness (#292):** `~/.claude/settings.json` is now rewritten
  atomically (temp + fsync + rename) under a bounded lock, preserving symlinks
  and file mode, so a crash or a concurrent writer can no longer truncate it or
  drop its permissions.
- **External pack loading (#293)** is bounded by the hook deadline, caps glob
  matches and per-file size, and surfaces load failures without `--verbose`.
- **Installer:** the PowerShell profile check no longer prints a spurious "hook
  missing" warning when the hook command is present in its quoted-invocation form
  (#282).

### Internal

- The evaluation body was factored so the unknown-dialect path can replay it per
  dialect (#294); `argv0` resolution now walks the tokenizer and skips grouping
  punctuation, reserved words, `case` pattern lists, assignments, and wrappers so
  executable-scoped rules see the real command word inside compound constructs.
- Design decisions #289 A/B are staged: the corpus (D) is the regression net and
  `executables=` (B) migrates pack-by-pack; #288/#289 remain open as the anchors.

## [v0.9.4](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.9.4) -- 2026-08-05 [Release]

A correctness and hardening release from a full issue-triage pass. It closes a
class of fail-closed bypasses in the `#261` init-idiom warn path, restores four
compose volume/force detections that global flags or combined short-flag
clusters could slip past, and removes several false positives that were blocking
ordinary safe workflows. No change to the evaluation hot path's asymptotics; a
profiling campaign confirmed dcg already runs 35–90× inside its hook budget and
produced a committed negative-evidence ledger rather than speculative tuning.

### Security

- **`eval`/`source` init-idiom WARN can no longer be used to smuggle a
  destructive command (#261).** The curated init-idiom downgrade (which lets
  `eval "$(ssh-agent -s)"` and `source <(kubectl completion bash)` warn instead
  of hard-deny) was found across four adversarial fresh-eyes rounds to let a
  destructive command run with only a warning by attaching to, or hiding behind,
  a curated idiom. The warn is now locked to an allowlist-shaped box: it applies
  only at command-substitution depth 0 (a curated idiom reached through a nested
  substitution or heredoc recursion hard-denies at the consumption point), only
  when the whole command is a single POSIX segment (a trailing `; rm -rf ~` or
  any multi-segment/nested form keeps the hard denial), and only when the bytes
  before the `eval`/`source` word are statically inert (no `(` `)`, backtick,
  `<`, `>`, `|`, `&`, `;`, or newline) — closing the leading-assignment,
  command-substitution, and process-substitution holes that a denylist kept
  missing.
- **Compose volume/force destruction is caught past global flags (#276).**
  `containers.compose:down-volumes` (and `down-rmi-all`, `rm-volumes`,
  `rm-force`) required the subcommand to immediately follow `compose`, so the
  most ordinary dangerous form — `docker compose -f docker-compose.prod.yml
  down -v`, which destroys named volumes (database data, uploads) — was
  **allowed**. Each pattern now skips global options and their values with a
  bounded, option-only walker before the subcommand, without letting a service
  name or a `-f down.yml` filename value masquerade as the `down`/`rm`
  subcommand.
- **Combined short-flag clusters are caught (fresh-eyes finding).** The
  volume/force guards required a standalone single-flag form, so pflag-style
  combined clusters slipped through: `docker compose down -vt 5` and
  `docker compose rm -fsv` remove volumes but were allowed when only
  `containers.compose` was enabled. The guards now match a `down`/`rm`
  short-flag cluster containing the target letter, enumerated to each
  subcommand's real short flags (keeping matching linear — no lookbehind, no
  ReDoS — and not firing on a `v`/`f` inside a long option like `--verbose`).
- **Execution-frontend strip bail no longer weakens live hooks (#260).** When
  an `env`/`nice`/`timeout`-style frontend strip fails on dynamic options, the
  later `git` words now stay scan-required, so a live PreToolUse hook is never
  weaker than `dcg test` on the same command.

### Fixed

- **Fixed `xargs`/`sh -c` templates that only consume record fields as data are
  no longer denied (#272).** Positional-parameter masking now walks the template
  with quote- and escape-awareness, masking bare `$N`/`${N}` records while still
  refusing `$@`/`$*` aggregates, `${!indirect}`, `BASH_ARGV`/`ARGC`, and any
  `${N…}` form with expansion modifiers. Two quote-scanner false negatives were
  fixed alongside it: an apostrophe inside a double-quoted word can no longer
  disable subsequent `$N` masking, and ANSI-C `$'…'` strings are skipped
  atomically so their escaped quotes cannot corrupt quote-state tracking and
  hide a `$0`.
- **Safe variable redirects into a same-command `$(mktemp)` are allowed (#275).**
  A synthetic scratch stand-in proves bare `mktemp` / `mktemp -d` targets
  (`-d`/`-q` only; not `-p`/`-t`/`-u` or explicit templates), and a literal
  suffix after the closing quote folds into the proven target so `"$D"/out.log`
  works — while traversal and non-literal continuations still deny.
- **Dynamic `git branch` hazards get their own remediation (#274).** An
  unresolvable dynamic word that may expand into a delete/force flag now
  attributes to `core.git:branch-dynamic-token` with a suggestion to quote the
  name or add `--`, distinct from proven `branch-force-delete`.
- **PowerShell expression statements are no longer misread as dynamic `git`
  mutators (#273).** A statement beginning with a quote, variable, array, or
  hashtable literal (with no `$( )`/`@( )` subexpression) cannot invoke its
  first token as `git`, so it is not treated as a dynamic branch mutation.
- **Printed `heredoc.<family>` rule ids can now be allowlisted (#162/#261).**
  Embedded-code AST denials and `#261` unverifiable-sink rules attach synthetic
  ids like `heredoc.posix:eval-dynamic`; pack-id validation now accepts exactly
  `heredoc.<family>`, so the `dcg allowlist add …` command dcg itself prints
  actually validates (bare `heredoc` stays invalid).
- **Cross-OS hook paths are diagnosed, not silently missed (#264).** The CLI now
  names a `C:\…\dcg.exe` hook path on Unix (and the reverse), so a cc-switch–style
  cross-OS `settings.json` rematerialization is reported instead of a confusing
  "hook not found".

### Internal

- Added a measurement-only `release-perf` cargo profile (frame pointers + line
  tables for `samply`) and committed the cold-start profiling artifacts:
  baseline fingerprint, per-phase differential attribution, a ranked hotspot
  table, and a **negative-evidence ledger**. The disciplined outcome: no
  isomorphism-safe optimization clears the Score ≥ 2.0 bar at acceptable
  false-negative risk on a security matcher, so the evaluation path is unchanged.

## [v0.9.3](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.9.3) -- 2026-08-05 [Release]

### Fixed

- **`install.ps1` now writes the Hermes hook where native Windows Hermes
  actually reads it (#270).** `Configure-HermesHook` wrote
  `%USERPROFILE%\.hermes\config.yaml`, but Hermes Agent on native Windows
  resolves its data root from `HERMES_HOME` (which its own installer sets to
  `%LOCALAPPDATA%\hermes`), defaulting to `%LOCALAPPDATA%\hermes` when unset —
  it never reads `~/.hermes` there, so the installed hook silently never
  fired. A new `Get-HermesConfigDir` resolver (`HERMES_HOME`, else
  `%LOCALAPPDATA%\hermes` on Windows, else `~/.hermes`) is used by the
  installer's write path, detection (`Detect-Agents` also now probes the
  `hermes` CLI on PATH, matching `install.sh`), the printed config path, and
  `uninstall.ps1` (which cleans both the resolved and the legacy
  `~/.hermes` locations). `install.sh`/`uninstall.sh` gained the matching
  `HERMES_HOME` override support on Unix.
- **Force-clobber redirects no longer escape `redirect-truncate-root-home`
  (#263).** `>|` is bash's force-clobber redirect — strictly stronger than `>`
  because it defeats `noclobber` — but the segment splitter treated its `|` as
  a pipeline separator, so `echo x >| /etc/passwd` was cut into `echo x >` and
  `/etc/passwd` and the redirect never reached the rule that already covers
  `>`, `1>`, `2>` and `&>`. Every FD-qualified spelling (`1>|`, `2>|`,
  `{fd}>|`) was affected, including targets that would disable the guard
  itself (`~/.claude/settings.json`, dcg's own `config.toml`). The splitter now
  keeps an unescaped `>|` intact; a genuine pipe after a quoted or escaped `>`
  still splits.
- **`mise exec -c/--command` inline shell payloads are recursively evaluated
  (#259).** `mise exec -c "<payload>"` hands the payload to a shell, but it was
  span-classified as argv data of an unrecognised consumer and rode through.
  It is now a Tier 1/Tier 2 inline-script wrapper like `sh -c`: the payload is
  extracted and re-evaluated, so a destructive payload is denied and a benign
  one (`mise exec -c "npm run build"`) stays allowed. Unlike the wrapper
  stripper, the extractor does not bail on an unmodeled flag — one
  unrecognised option must not disarm it.
- **`install.sh` no longer aborts on stock macOS with cosign 3.x (#268).**
  cosign 3.x dropped `--new-bundle-format` from `--help`, so the probe left
  `bundle_format_args` empty; bash 3.2 treats an empty array expansion under
  `set -u` as an unbound variable and killed the script mid-install. All array
  expansions that can be empty now use the `${a[@]+"${a[@]}"}` guard, matching
  the fix already applied to `scripts/e2e_test.sh`.
- **`dcg allow-once <CODE>` no longer looks like it granted something it did
  not (#262).** Without `--yes`, the confirmation prompt read from a stdin that
  an agent-invoked process does not have, so it aborted on EOF *after* printing
  a confirmation block that read like a completed grant. dcg now refuses before
  printing anything, names `--yes` in the error, and leaves the code pending.

### Added

- **`--dialect` for `dcg explain` and `dcg test` (#269).** Opt into evaluating
  a single shell dialect (`posix`, `ps`, `cmd`) instead of the all-dialect
  default, so a diagnostic can reproduce the path the live PreToolUse hook
  takes. Also settable via `DCG_DIALECT`.

## [v0.9.2](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.9.2) -- 2026-08-02 [Release]

### Fixed

A second adversarial review pass over the v0.9.1 fixes (three reviewers,
A/B-probed against the released binaries on both the all-dialect and real
hook-path evaluation routes) surfaced and closed another round:

- **A Warn-mode batch entry no longer masks later entries.** The per-entry
  `toolCalls` evaluation responded at the first non-allow outcome, so a
  Warn-mode entry (e.g. `git stash drop`) ended the request and every later
  entry — including catastrophic ones — was silently allowed. The hook now
  resolves every entry first and publishes exactly one response chosen by
  precedence (Deny > Indeterminate > Ask > Warn > Allow), which also removes
  a latent two-JSON-document protocol-corruption risk.
- **A batch no longer hides destructive sibling fields.** A `toolCalls`
  envelope that also carried a destructive `tool_input` or `tool_args`
  command evaluated only the batch; the sibling commands are now appended as
  additional entries.
- **A non-shell-only batch no longer hijacks other agents' wire shapes.**
  Any non-empty `toolCalls` array forced the Claude-compatible response, so
  a Gemini/Hermes/Grok/Codex payload carrying a `readFile`-style batch got a
  deny its parser drops; the Agent Host branch now requires a shell entry.
- **mise is modeled at its real grammar.** Global flags before the
  subcommand (`mise -v exec -- …`) bypassed the wrapper model entirely, and
  post-subcommand flags outside the modeled six bailed into the argv-data
  blind spot; both engines now share one option table (globals, booleans,
  value-takers, glued `--opt=value`) sourced in `normalize`, closing the
  known destructive-wrapped-command shapes on the Posix hook path.
- **Constant-propagation hazard scan hardened.** `while read f`,
  `{ read f; }`, `command read f`, `if read f`, `getopts`, `select`, and a
  changed `IFS` all rebind or re-split variables invisibly to the first-word
  scan and now refuse the proof; the `NAME[`/`NAME=` scan requires a real
  word boundary so a regex class like `conf[ig]` or a jq program like
  `.n[0]` no longer reads as a mutation of a short variable; glob-bearing
  values are rejected only when a use site is unquoted (`f='a[b]'; mv "$f"
  d/` allows again).
- **Oversized single commands no longer construct history machinery.** The
  v0.9.1 refactor moved the oversized refusal after history-writer setup, so
  an oversized payload created the database and worker thread; the check is
  back before construction with byte-identical output.
- **install.ps1 quotes the Copilot hook binary path** (spaced Windows
  profiles word-split at execution — the Unix side was fixed in v0.9.1), and
  the uninstaller's success detection anchors its machine marker.

## [v0.9.1](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.9.1) -- 2026-08-02 [Release]

### Fixed

Adversarial review of the v0.9.0 changes surfaced and closed eight defects in
the code that release introduced, plus long-standing installer test-harness
rot:

- **`mise exec` could hide destructive argv.** The wrapper-strip scan ran to
  the first `--` anywhere, so `mise exec rm -rf / -- ok` evaluated only `ok`;
  and an unmodeled option value could become an `echo` args-data command that
  masked the rest of the segment (`mise exec -p echo rm -rf /`). The scan now
  stops at the first bare word (mise's real command boundary) and an option
  ends wrapper handling without enabling masking.
- **Batched `toolCalls` entries are now evaluated independently.** Joining
  the batch with newlines let an entry ending in an unterminated quote or
  trailing backslash swallow the next entry's destructive command. Every
  entry (including the singular `toolCall` when both fields are present) is
  evaluated on its own with its own dialect; the first non-allow decision
  answers the request. The `dcg hook` batch subcommand gained the same
  per-entry semantics.
- **Malformed `toolCalls` shapes no longer abort the whole payload parse.**
  A non-array value or junk entry previously failed `HookInput`
  deserialization entirely, silently skipping evaluation of an otherwise
  well-formed `tool_input` command. The field is now tolerantly
  deserialized; batch entry gating also accepts nameless-with-args,
  `run_command`, and `CommandLine`-keyed entries, mirroring the singular
  path.
- **The Posit Assistant protocol steer is scoped to its own tools.** With
  `PA_PROJECT_DIR` set, a Gemini payload without an event name and the bare
  `run_shell_command` Copilot fallback were answered in Claude shape; the
  gate now also requires a `bash`/`powershell`-family tool name.
- **Subshell bindings no longer prove outer variables.** A `for` header (or
  assignment) inside `$( )`, backticks, or `<( )` could satisfy the #242
  constant-propagation proof for an outer `$VAR` whose real value comes from
  the ambient environment (`x=$(for f in a b; …); mv $f d/`). Nested
  segments are no longer binding sources.
- **`+=`, array-element, and glob-bearing assignments refuse the variable
  proof.** `f+=c`, `f[0]=/etc`, and quoted glob values (`f='/et?'`, which
  expands at unquoted use time) all slipped past the literal-binding scan.
- **Glued `-c` payloads starting with punctuation are detected again.** The
  #256 cluster narrowing required a fully alphanumeric chunk, so
  `-c"/bin/sh …"` (decoding to `-c/bin/sh …`) was no longer treated as an
  inline-code flag; the leading alphanumeric run is now the cluster.
- **Installer test harness can fail again.** The bats function-extraction
  helpers left `set +e` active in the test shell, so every assertion in the
  install/uninstall suites was inert; the helpers now restore errexit, tests
  no longer call the GitHub API per test, and the newly live assertions
  exposed and fixed a BSD-sed incompatibility in the installer's
  "already configured" detection, an unquoted Copilot hook path (spaced
  install dirs were non-idempotent and un-uninstallable), a hang when a pty
  has no operator (prompts now time out to their default), an
  empty-settings-file failure in the Posit configure path, swallowed
  uninstaller warnings, and a PowerShell uninstaller dropping user-authored
  empty matcher groups.

## [v0.9.0](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.9.0) -- 2026-08-02 [Release]

### Added

- **Posit Assistant support (idea from PR #254, reimplemented).** Posit
  Assistant reads Claude-Code-compatible `PreToolUse` hooks from
  `~/.posit/assistant/settings.json`, so dcg's existing Claude-compatible
  protocol answers it without a new wire format. The installers now detect it
  (`~/.posit/assistant`, legacy `~/.positai`, or `pa` on `PATH`) and merge an
  idempotent hook entry with the lowercase exact matcher `"bash|powershell"`
  its matcher grammar requires; the uninstallers remove only dcg-owned
  entries. `dcg` detects the agent from its documented `PA_PROJECT_DIR` hook
  variable (checked last, so agents with their own markers win), and that
  variable also steers a `powershell`-named shell tool to the
  Claude-compatible deny payload instead of Codex's minimal shape. Posit's
  hooks documentation is not public yet; the contract is pinned empirically
  by tests.
- **VS Code Agent Host batched `toolCalls` envelope (#252).** The newer
  Copilot Agent Host (and the Agents window built on it) batches tool
  invocations as `{"toolCalls": [{"name": "powershell", "args":
  "{\"command\":…}"}]}` with JSON-encoded argument strings. dcg previously
  did not recognize the plural envelope, so destructive commands sent through
  the Agent Host were silently allowed. Every shell entry in the batch is now
  extracted (string- or object-form `args`) and evaluated — one destructive
  entry denies the whole batch — with the Claude-shaped deny payload VS Code
  consumes through its compatibility layer.

### Fixed

- **UTF-8 panic on escape sequences before multi-byte characters (#255).**
  `dcg explain` / `dcg test` aborted (`byte index is not a char boundary`)
  when a PowerShell backtick — and, by the same defect, a cmd.exe caret or
  POSIX backslash — was immediately followed by a non-ASCII character, e.g.
  `s`中`. Every escape scanner that slices string content now advances by
  the escaped character's real UTF-8 width via one shared boundary-safe
  helper (21 call sites; byte-comparison-only scanners keep their fixed
  advance, which cannot panic).
- **Wrapper prefixes no longer defeat data-flag masking (#257).**
  `mise exec -- git commit -m "… restore …"`, and the same command under
  `nice`, `time`, `nohup`, `stdbuf`, `timeout`, `ionice`, `setsid`, or
  `chrt`, denied as `core.git:restore-worktree` because the sanitizer only
  recognized `sudo`/`env`/`command` as wrappers, leaving the quoted commit
  message unmasked. The sanitizer now models the same execution-frontend set
  the normalizer strips (plus `mise exec`/`mise x`, which the normalizer also
  gained), so `git commit -m` messages are masked under any of these
  launchers while `nice git reset --hard` still denies.
- **Leading `VAR="$(cmd)"` assignments misread as the executable (#256).** A
  benign `GH_TOKEN="$(python3 …)" gh issue list --search '-label:x
  sort:created-asc'` denied as an unverifiable inline launcher: the
  assignment prefix was taken as a dynamically assembled executable, and any
  later `-`-leading operand containing the letter `c` (a GitHub search
  query, `-abc`) was read as an inline-code flag cluster. Assignment prefixes
  are now skipped when locating the executable (their substitutions are
  separately evaluated as nested commands), and a short-flag cluster must be
  a real alphanumeric cluster. `"$(cmd)" foo -c` and `FOO=bar sh -c 'rm -rf
  /'` still deny.
- **Cross-dialect `;` artifacts no longer trip the git-alias boundary
  (#250).** Under the all-dialect view used by `dcg test`/`explain` and
  generic terminal tools, the cmd.exe tokenizer does not treat `;` or `'` as
  separators, so compounds like `git status; ls`, `for d in …; do cd "$d" &&
  git pull; done`, and `sh -c 'cd {} && git pull'` produced glued subcommand
  tokens (`pull;`, `pull'`) that failed closed as
  `core.git:git-alias-semantic-unverified`. A token carrying characters
  Git's dispatch could never accept is now a usage error, not a candidate
  alias; genuinely unknown name-shaped subcommands (`git lg`) and visible
  dangerous alias definitions still fail closed.
- **`for`-loop literal narrowing for `mv` and redirects (#242).**
  `for f in a b; do mv "$f" d/; done` denied as
  `core.filesystem:mv-dynamic-path` even though the loop variable's values
  are fully known. When exactly one binding — a literal assignment or a
  fully literal `for NAME in …` list (≤16 candidates, no globs,
  substitutions, or whitespace-bearing words) — proves every value, each
  candidate is substituted and re-evaluated, and only if every candidate
  independently allows is the dynamic-path rule suppressed. The same proof
  now feeds redirect targets, so `for f in a b; do echo x > "$f"; done`
  allows while `for f in /etc x; do mv "$f" d/; done`, `for f in $(ls); …`,
  and rebinding/nested-loop variants all still deny.
- **Prompt from the terminal under `curl … | bash` (#251).** The installer's
  three prompts (rustup install, predecessor removal, shell startup check)
  were gated on stdin being a TTY, which is never true when the script is
  piped, so the documented "interactive mode" never prompted. Prompts now
  write to and read from `/dev/tty`, so they work from any real terminal even
  when piped. Without any TTY (e.g. CI) the installer prints an explicit
  notice for every auto-taken decision, and the rustup question honors its
  documented `(y/N)` default instead of falling through to an unattended
  rustup install.
- **Reconcile GitHub Copilot hook key casing (#253).** The Unix installer
  merged `hooks.preToolUse` case-sensitively, so a PascalCase `PreToolUse`
  key left by older releases gained a duplicate camelCase key on `dcg
  update`, and the Unix uninstaller orphaned PascalCase dcg entries. The
  installers and uninstallers on both platforms now resolve the key
  case-insensitively, adopt the file's existing spelling, repair
  duplicated-casing files into the single canonical camelCase `preToolUse`
  key without dropping any non-dcg entry, and remove dcg entries under either
  casing.

## [v0.8.0](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.8.0) -- 2026-07-31 [Release]

### Hook latency (#245, #248)

- Compile the regex-family crates (`regex-automata`, `regex-syntax`, `regex`,
  `fancy-regex`, `aho-corasick`, `memchr`, `bit-set`, `bit-vec`) at
  `opt-level = 3` in release builds. Profiling showed >90% of the ~150-200ms
  full-evaluation cost was per-process lazy regex *compilation*, which
  `opt-level = "z"` slows severalfold; full evaluation now measures ~40-45ms
  on Apple Silicon (~4x faster) while the rest of the binary stays
  size-optimized.
- Raise the stock hook evaluation budget from 200ms to 1000ms. The old default
  was exceeded deterministically by ordinary single-construct commands even on
  fast hardware, turning routine agent commands into fail-closed review
  prompts. The deadline exists to catch pathological hangs, which sit orders
  of magnitude above normal evaluation; exhaustion still produces an explicit
  indeterminate result, never an allow.

### False positives

- `[ -f x ]`, `[[ -d "$p/.git" ]]`, and every other POSIX test-bracket probe
  no longer deny as `core.git:branch-force-delete` or as an unverified inline
  launcher (#246). A lone `[`/`[[` (or `{`) cannot glob- or brace-expand into
  a different executable, so it is now treated as the literal test builtin;
  bracket expressions that close within the word (`gi[t]`) stay fail-closed.
  Brace groups additionally require a `,`/`..` to count as expandable, so
  xargs's `{}` placeholder is literal text.
- The `branch-force-delete` regex walkers use `[ \t]+` separators so a benign
  `git branch --list` line cannot bridge a newline into a `-d`-looking token
  on a later line of the same submission (#246).
- `cat repos.txt | xargs -P12 -I{} sh -c 'cd {} && git pull'` and other fixed
  `xargs -I` templates are now evaluated recursively (placeholders masked as a
  quoted variable expansion) instead of denying wholesale as "executable POSIX
  pipeline consumer cannot be statically verified". Destructive templates
  (`sh -c 'rm -rf {}'`), records in command position (`sh -c '{}'`,
  `sh -c 'eval {}'`), GNU parallel's code-generating replacement grammar, and
  positional-record templates remain fail-closed.
- A tree-sitter recovery (`ERROR`) region only fails command-substitution
  extraction closed when it could actually conceal `$(`/backtick syntax that
  was not captured as a parsed node. Previously one unparseable fragment
  anywhere in a submission produced the unactionable "POSIX command
  substitution could not be parsed without shell-grammar recovery" deny
  whenever any substitution appeared elsewhere in the command.
- The literal temp-directory allowance now recognizes macOS's canonical
  `/private/tmp` and `/private/var/tmp` forms (#244).
- `mv <file> ~/.local/share/Trash/` (and `~/.Trash/`) — dcg's own suggested
  soft-delete — is allowed for sources under a home directory, tmp family, or
  relative paths; whole homes, sensitive system trees, traversal, and dynamic
  paths stay blocked (#244).
- A redirect whose `$VAR` target is proven by a single prior literal
  assignment in the same command (`log=/tmp/run.log; cmd > "$log" 2>&1`,
  including `$dir/suffix` forms) resolves statically instead of denying as
  `redirect-truncate-dynamic-path`. The proof fails closed on reassignment,
  variable-mutating builtins, non-fd-duplication trailing redirects, and any
  resolved path outside the tmp family or a traversal-free relative path
  (idea surfaced in PR #249; implemented independently).

### False negatives

- New `core.filesystem:rm-glob-home` rule (#247): non-recursive `rm` with an
  unexpanded glob under a home directory (`rm -f ~/Downloads/*.md`,
  `rm /Users/<u>/Documents/*.pdf`, `rm -f $HOME/*`) now requires approval.
  The glob is the recursion: the shell, not the author, decides the file set.
  Quoted (non-expanding) globs and single-file deletes are untouched.

### Security-review hardening of the above

A fresh-eyes review of this release's own additions closed four defects
before publication:

- The `$VAR` redirect proof accepted text concatenated directly after the
  quoted target, so `: > "$log"/../../etc/passwd` was proven by `$log` alone;
  the quoted token must now be the whole target word.
- A fixed xargs template could splice records into `$(...)`, backticks,
  process substitution, or arithmetic expansion — nested command contexts the
  command-position scan cannot see. Substitution bodies are now enumerated
  with the bounded tree-sitter view and any record inside one fails closed;
  process substitution and arithmetic alongside a placeholder are refused.
- `rm-glob-home`'s walker could bridge newlines (the same defect class fixed
  in `branch-force-delete`), and its `\brm\b` anchor matched the `rm` of
  `docker run --rm`; the walker now stops at newlines and the anchor refuses
  a preceding hyphen.
- `mv-to-trash` source and Trash-subpath tokens excluded whitespace but not
  `;`/`|`/`&`, and its separators now use `[ \t]+` so tokens cannot span
  command boundaries inside the safe match.

## [v0.7.8](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.7.8) -- 2026-07-28 [Release]

### Evaluation deadlines

- Preserve `Indeterminate` when a nested command substitution, inline
  interpreter, Windows launcher, Git shell alias, or Wrangler runner exhausts
  the absolute evaluation deadline. Review-capable hooks now ask for approval
  instead of misreporting timeout exhaustion as a destructive-pattern match;
  other hooks continue to block conservatively.
- Add `dcg test --enforce-budget` so operators can reproduce the live hook's
  effective wall-clock evaluation budget, including pack and allowlist setup.
- Reconcile the heredoc ADR, canonical corpus invariants, generated
  configuration comments, and README around raw-envelope fail-open behavior,
  bounded embedded-code fallback, and fail-closed indeterminate deadlines.

## [v0.7.7](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.7.7) -- 2026-07-28 [Release]

### Hook-path fail-closed hardening

- Register Claude Code, Grok, and Antigravity hooks with the resolved absolute
  path of the running dcg executable instead of relying on an interactive
  shell's `PATH`. `dcg install`, `dcg setup`, and self-heal now migrate legacy
  bare `dcg` entries while preserving coexisting hooks.
- Quote Unix executable paths containing shell metacharacters and PowerShell
  paths containing apostrophes without losing idempotent install/uninstall
  detection. Executable-resolution and non-UTF-8 path errors now fail closed
  instead of falling back to an inert hook.
- Make `dcg doctor` report PATH-dependent hook commands as broken and repair
  them with `--fix`; document absolute-path requirements for manual hook
  configuration.

## [v0.7.6](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.7.6) -- 2026-07-28 [Release]

### Cross-platform release availability

- Restore the complete six-target release matrix: Linux x86_64 musl, Linux
  ARM64 GNU, macOS Intel, macOS Apple Silicon, Windows x64, and Windows ARM64.
- Publish mandatory checksums plus independently verifiable minisign, Sigstore,
  and SLSA provenance for the complete artifact set.
- Document a fail-closed local/DSR release procedure for periods when GitHub
  Actions cannot schedule the normal distribution workflow.

## [v0.7.5](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.7.5) -- 2026-07-28 [Release]

### Local release authenticity

- Rotate manual-release minisign trust to the active DSR-managed key
  `69B3955C8D2E62A8`. The retired `36B847D11BA5A0D0` trust root is constrained
  to v0.6.7, the only historical release with signed installable archives.
- Accept locally generated Sigstore bundles signed by a pinned self-managed
  cosign key while retaining the GitHub Actions OIDC trust path for workflow
  releases. When a patched cosign verifier is available, a present bundle must
  verify under one of those two roots.
- Refuse Sigstore verification with cosign releases affected by
  CVE-2026-22703, require 2.6.2+/3.0.4+, and resolve a real external cosign
  executable rather than a shell or PowerShell function shim.
- Publish local DSR builds with mandatory SHA256 sidecars, minisign signatures,
  signed SLSA provenance, and Sigstore bundles so a throttled Actions queue no
  longer prevents a fully authenticated release.

## [v0.7.4](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.7.4) -- 2026-07-28 [Release]

### Windows updater

- Launch the post-exit update worker through `Win32_Process.Create`, so it
  survives shells and remote execution hosts that terminate ordinary detached
  children when the initiating command exits. Job-breakaway and detached
  process launches remain ordered compatibility fallbacks when CIM is
  unavailable.
- Preserve installer arguments under Windows PowerShell 5.1 by explicitly
  enumerating the JSON array. Pinned `-Version`, `-Verify`, `-Dest`,
  `-EasyMode`, and `-NoConfigure` values now reach `install.ps1` as distinct
  arguments instead of collapsing into one ignored string.
- Make the update worker append its own UTF-8 progress log rather than relying
  on inherited standard handles, and support `dcg update --no-configure`
  (`--binary-only`) on Windows as documented.

## [v0.7.3](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.7.3) -- 2026-07-28 [Release]

### Correctness

- Detect bounded multi-line Outlook and CDO COM mail flows when scanning
  PowerShell scripts, while requiring executable COM-construction syntax so
  drafts, calendar access, quoted examples, and unrelated `.Send()` calls stay
  clean. PowerShell assignment handling is shared with Git analysis, preventing
  mail-object property assignments from becoming fictional dynamic
  `git branch` mutations.
- Treat path-qualified `dcg.exe` spellings case-insensitively during
  self-inspection, matching native Windows executable resolution.
- Keep executable Git commands guarded when POSIX control-flow reserved words
  share their separator-delimited segment, including `if`/`elif` conditions,
  `then`/`else` bodies, loops, groups, wrappers, branch mutations, and visible
  Git aliases (#239). Exact quoted spellings, explicitly selected executables,
  inert argument text, and invalid reserved-word order remain non-executable.
- Extend the same executable-role analysis to Bash `coproc` commands and
  `function name` declarations, with bounded structural nesting and
  fail-closed handling beyond the parser budget.
- Preserve literal `+` bytes in `scp://` URI paths while continuing to decode
  percent escapes such as `%20`.
- Recognize Cmd's leading `@` echo-suppression marker when applying the
  preset's narrowly scoped direct-`hfdt` exemption; dynamic executables and
  chained commands remain guarded.
- Make the Windows history stress gate parse and validate dcg's hook JSON
  contract and require the post-recovery write to increase the record count.

### Release engineering

- Stage native-Windows self-updates through a detached helper that waits for the
  running `dcg.exe` to exit before invoking the verified, version-pinned
  installer. Update progress is retained in the Windows cache log.
- Make distribution publishing fail closed unless all six Linux, macOS, and
  Windows archives and both installers have checksum sidecars and non-empty
  Sigstore bundles. Release automation also refuses to create a tag while the
  distribution workflow is disabled and explicitly dispatches distribution for
  automation-created tags, so partial platform releases can no longer pass
  silently.
- Pin the third-party Rust toolchain action to an immutable commit, serialize
  release automation, inspect the exact package-version tag, and let manual
  runs retry distribution for an existing tag. Release values now cross into
  shell steps through environment variables rather than interpolated source.

### Windows operations

- Give the `careful_company_running_windows` preset a 3000 ms default hook
  deadline when no explicit setting is present, expose the effective deadline
  and source through `dcg config`/`dcg doctor`, and distinguish one dcg hook
  from unrelated agent hooks in diagnostics.
- Add `dcg test --stdin` for safely supplying denied fixtures without putting
  them in the parent command line, and add `dcg scan --with-packs` for
  non-persistent source-policy checks.

### Dependency hardening

- Upgrade `rust-mcp-sdk` from 0.9 to 1.0.1 for its 1.0 protocol stack, stdio
  busy-loop fix, and conformance/race fixes while retaining dcg's narrow
  server/stdio feature set.
- Adapt `self_update` rc.6's validated bare-SemVer release model to dcg's
  canonical `vX.Y.Z` GitHub tags so update notices retain working release URLs.
- Upgrade `ast-grep-core` and `ast-grep-language` together to 0.45 so heredoc
  parsing uses one compatible AST trait universe.
- Upgrade `base64` to 0.23 with default features disabled. dcg retains only the
  scalar `std` engine, keeping the dependency's new unsafe SIMD implementation
  out of the command-analysis path.
- Refresh the reviewed Serde, regex, Tokio, Clap, schema, update, glob, and libc
  patch releases. This includes the regex 1.13.1 match-offset correctness fix.

## [v0.7.2](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.7.2) -- 2026-07-27 [Release]

### Windows transfer correctness and latency

- Classify literal direct `scp`/`pscp` destinations before compiling the
  transfer pack's regex corpus. Cmd and PowerShell now retain exact policy
  outcomes for external, internal, download, local-drive, quoted-path, IPv4,
  and IPv6 forms, while protected remote paths keep their stable `remote.scp`
  rule IDs.
- Apply the same destination policy through Cmd wrappers and PowerShell
  `Start-Process`, including statically resolvable variables, scoped/braced
  and type-constrained variable names, literal string concatenation, inline
  parameter binding, `-ArgumentList` arrays, and statically visible parameter
  splats. Splat aliases, later field/array/method updates, mutations inside
  executing blocks, `Set-Variable`, the `Variable:` provider, and PowerShell
  7.1 explicit-parameter overrides all update the same bounded state model.
  Comma-, semicolon-, and newline-separated literal arrays retain the same
  direction-aware result. Dynamic SCP targets or argument lists fail closed
  only when the remaining command is shaped like an outbound transfer;
  unrelated dynamic process launches remain allowed.
- Follow visible PowerShell function definitions, literal parameter defaults,
  and aliases into invoked function bodies before evaluating a transfer.
  Module-qualified built-ins and explicit function removal retain PowerShell's
  real command-resolution behavior.
- Treat static `Write-Output` and `Write-Host` arguments as inert data without
  hiding real separators, subexpressions, redirects, or executable consumers.
  This removes command-shaped-text false positives while preserving recursive
  checks when the emitted text is later executed.
- Parse Cmd caret escapes, PowerShell's call operator and stop-parsing token,
  redirections, URI destinations, IPv4/IPv6 literals, option operands, and
  Windows drive paths without treating downloads or local copies as uploads.
- Lexically normalize absolute SCP destination paths before protected-directory
  checks, closing traversal forms such as `/tmp/../etc/passwd` and protecting
  Windows system destinations with the same stable `remote.scp` ownership.
- Add property-based arbitrary-UTF-8 coverage for the shared transfer parser,
  keeping malformed input bounded and panic-free.
- Refine the `core.filesystem` candidate gate so the `cp` suffix in `scp` and
  `pscp` no longer cold-initializes an unrelated large rule set. Candidate pack
  construction is now ordered and lazy, and incomplete safe `RegexSet` misses
  no longer recompile the already-checked linear patterns.
- Avoid compiling absolute-executable path normalizers for ordinary bare
  commands that cannot match their anchored syntax, and poll the evaluation
  deadline after lazy pack initialization and before returning a final allow.

## [v0.7.1](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.7.1) -- 2026-07-27 [Release]

### Windows correctness

- Keep caller-proven PowerShell syntax out of the Bash-backed database
  indirect-input fallback when no protected database or DNS consumer is
  present. This lets the intended `windows.filesystem` rule classify .NET
  directory deletion while retaining fail-closed handling for dynamic
  PowerShell database targets and real database pipelines.

## [v0.7.0](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.7.0) -- 2026-07-27 [Release]

### Policy and protocols

- Add an opt-in `ask` policy mode. Claude Code and GitHub Copilot receive their
  native operator-review response, while clients without a review decision
  fail closed with their normal blocking protocol. `warn` remains a true
  warning-only mode and consistently allows execution.
- Configure Claude Code's Windows hook for both `Bash` and `PowerShell` tools.
  The PowerShell-safe wrapper launches an absolute `dcg.exe` path without Git
  Bash consuming its backslashes, and installer migration preserves unrelated
  hooks and matcher metadata while collapsing only dcg-owned duplicates.

### Correctness and storage

- Ignore destructive command text that is merely quoted data in shell control
  flow, ordinary pipelines, and redirects (#230), while continuing to block
  later executable matches and text piped into an interpreter. Preserve the
  conservative raw scan for non-shell interpreter heredocs where quoted text
  can still reach a dynamic execution sink.
- Evaluate commands after leading POSIX environment assignments so assignment
  prefixes cannot bypass filesystem, disk, permission, or opt-in pack rules
  (#231).
- Replace the history subsystem's experimental SQLite backend with bundled
  upstream SQLite through `rusqlite`. History now enforces `max_size_mb`,
  checkpoints and compacts storage, validates FTS integrity across reopen
  cycles, and disables further writes rather than exceeding the configured
  capacity or continuing after a fatal storage error (#229).

### Distribution

- Repair the official Homebrew formula for all four supported architectures,
  accurately represent the custom license rider, test safe and denied dcg
  decisions, and make formula smoke failures blocking in tap CI (#227).
- Harden the tap updater so every versioned URL and checksum is replaced
  exactly once, all four checksums are validated, and missing architecture
  blocks or placeholder checksums fail the update.

## [v0.6.12](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.6.12) -- 2026-07-27 [Release]

Native-Windows binary release that supersedes the unpublished v0.6.10 and
v0.6.11 source tags.

### Validation

- Correct the native E2E wrapper fixtures so Cmd deletion syntax is executed
  through an actual nested `cmd /c` process instead of being misclassified as
  PowerShell syntax. The mixed PowerShell-to-Cmd launcher paths now exercise
  the protection they describe without adding a false positive for
  PowerShell's unrelated `rd` alias.
- Verify the release candidate on a native Windows workstation: all 348
  PowerShell/Cmd E2E scenarios pass, including the curated
  `careful_company_running_windows` policy.

## [v0.6.11](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.6.11) -- 2026-07-27 [Tag]

Native-Windows validation release that supersedes the unpublished v0.6.10
source tag.

### Correctness

- Preserve caller-proven shell dialect boundaries in `windows.filesystem`.
  POSIX `rm -r` commands are no longer reinterpreted as PowerShell
  `Remove-Item -Recurse` aliases merely because dcg itself is running on
  Windows; unknown-shell input remains conservatively checked.
- Make the Windows PowerShell 5.1 E2E harness capture native stderr without
  turning intentional deny diagnostics into terminating `NativeCommandError`
  exceptions. The native suite now uses an isolated conformance-test timeout
  rather than the production 200ms latency budget.
- Exercise Windows-native rules under their actual Cmd or PowerShell dialect,
  including nested launchers. Recursive deletion through `%TEMP%` remains
  review-required because the expansion is caller-controlled.

## [v0.6.10](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.6.10) -- 2026-07-27 [Tag]

### Packs

- **Add the curated `careful_company_running_windows` preset.** The opt-in
  policy is designed for Windows workstations where coding agents run without
  interactive tool approval. Six new leaf packs cover outbound email and chat,
  HTTP uploads, file-transfer tools, public tunnels/raw channels, and tampering
  with endpoint, audit, or dcg guardrails. High-confidence sends deny by
  default; ambiguous generic API writes warn; ordinary reads, downloads,
  package installation, internal destinations, and named-remote Git pushes
  remain usable.
- Enabling the preset also activates an explicitly pinned set of the existing
  Windows, database, storage, remote, backup, secrets, and cloud packs, including
  Snowflake. Leaf exclusions are applied after category/preset expansion, and
  future packs in those reused categories do not silently join the curated
  policy.
- Enforce equivalent outcomes for native `cmd.exe` and PowerShell submissions.
  Cmd analysis now handles caret escaping, case-insensitive command resolution,
  leading and attached redirections, nested command groups, `if`/`start`/`for`
  control flow, nested `cmd /c` and `call`, and shell-specific safe argument
  data without letting message text suppress a real egress rule. Dynamic
  control expansion and pathologically deep grouping fail closed under the
  preset, while ordinary echo, search, Git-message, and `hfdt` workflows remain
  available.
- Treat a direct `hfdt`/`hfdt.exe` invocation as a trusted first-party command
  while the preset is active. The exemption is executable-position aware and
  refuses lookalikes, dynamic command targets, substitutions, redirections,
  pipelines, and chained commands.

- **Close the PowerShell .NET recursive-delete false negative (#222).**
  `windows.filesystem` previously only understood cmdlet spellings, so
  `[System.IO.Directory]::Delete($path, $true)` — the .NET equivalent of
  `Remove-Item -Recurse -Force`, callable from plain PowerShell with no
  external tool — was allowed. New rules deny the static-method form
  (`dotnet-directory-delete-recursive` Critical for a literally-true second
  argument, `dotnet-directory-delete` High for dynamic-flag and
  single-argument calls, both namespace spellings `[System.IO.Directory]` and
  `[IO.Directory]`) and the instance-method spelling
  `<DirectoryInfo>.Delete($true)` (`directoryinfo-delete-recursive` Critical,
  covering `(Get-Item $path).Delete($true)` and `[System.IO.DirectoryInfo]`
  variables). Detection runs in the caller-dialect semantic pass (so proven
  PowerShell callers are covered) and as raw patterns for unknown callers;
  wholly quoted spellings remain inert data for proven-PowerShell callers.
  Read-only APIs (`::Exists`, `::GetFiles`, `::CreateDirectory`) and member
  deletes without a literal `$true` do not match.

- **Guard the Snowflake CLI's direct object-lifecycle surface (#212
  follow-up).** The `database.snowflake` pack's semantic layer covers SQL
  submitted through `snow sql`; the CLI can also drop live objects with no SQL
  payload at all. New pattern-based rules deny `snow object drop`
  (database/schema Critical, other types High), `snow stage drop` and
  `snow stage remove`, `snow app teardown`, `snow app version drop`,
  `snow snowpark drop`, `snow dbt drop`, `snow dcm drop`, and `snow spcs
  service|compute-pool|image-repository drop`, including `--force`/`--cascade`
  variants and interspersed global options. Read-only `snow object
  list/describe`, `snow stage list/list-files/describe`, and `snow stage copy`
  remain unmatched.

## [v0.6.9](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.6.9) -- 2026-07-18 [Release]

Security and correctness release that supersedes the unpublished v0.6.8 source
tag. It resolves nine newly reported issues across command analysis, pack
coverage, reliability, and configuration security; adds the Snowflake CLI pack;
makes hook deadline exhaustion explicitly fail closed; and completes the
Windows installer work begun in v0.6.7.

### Compatibility

- This pre-1.0 release intentionally changes the public Rust library surface:
  fail-open helpers and constants are removed, `Indeterminate` decisions are
  explicit, and evaluator/simulation results carry new provenance and shell
  dialect fields. Embedders must update exhaustive matches and struct literals.
  No compatibility shim is retained because preserving fail-open semantics
  would undermine the security correction in this release.

### Security

- **Treat every local branch ref deletion or force-update as an approval
  boundary (#209).** Semantic Git parsing now covers `branch -d`, `--delete`,
  `-D`, `-f`, `-M`, and `-C`, including aliases, shell wrappers, PowerShell and
  Cmd syntax, and configuration-defined shell functions. Quoted alias
  arguments and unresolved forwarded parameters fail closed without
  misclassifying `--format -d` as a deletion.
- **Protect every recursive `rm`, not only forced forms (#211).** `rm -r`,
  `rm -R`, and `rm --recursive` now receive the same bounded target analysis as
  `rm -rf`; interactive `-i`/`-I`, literal temp subdirectories, option ordering,
  multiple targets, redirections, relocations, and shell-specific decoding are
  handled semantically. Contributor PR #219 was mined for its report and
  regression ideas; the broader semantic implementation was developed
  independently.
- Recursive-rm option ordering is evaluated under both GNU permutation and
  Apple/BSD stop-at-first-operand semantics. A trailing `-i`, `--help`, or
  `--version` can no longer appear to cancel deletion on Linux while remaining
  a plain path operand after an already-recursive target on macOS.
- **Decode executable ANSI-C, hex, and shell-specific command spellings before
  keyword gating (#217).** Caller-proven Bash, PowerShell, and Cmd syntax can no
  longer hide protected executables from the fast path, while quoted data stays
  inert. Contributor PR #220 was mined for its bypass example and tests; the
  role-aware multi-shell implementation was developed independently.
- **Make automatically discovered project configuration enforcement-only
  (#218).** An untrusted checkout may add packs, denies, fail-closed behavior,
  or stricter heredoc policy, but cannot disable protection, add allow rules,
  load repository code/config paths, raise resource limits, or override the
  user's agent profiles. `DCG_CONFIG=.dcg.toml` remains the explicit reviewed
  opt-in to full project configuration. Unix discovery now performs a bounded
  same-descriptor read of a direct regular file and rejects symlinks, FIFOs,
  devices, and path-identity races; native Windows discovery fails closed until
  equivalent reparse-point and file-identity validation is available. Untrusted
  parse diagnostics never echo repository-controlled source lines.
- Harden PowerShell/Cmd semantic boundaries: visible aliases preserve target
  spelling, ScriptBlock consumers and control-flow bodies are recursively
  evaluated, static call expressions retain executable/data roles, indexed or
  dynamic call targets fail closed where necessary, and a proven non-filesystem
  command is never reinterpreted by context-free deletion regexes.
- Parse PowerShell here-strings as atomic values without letting interior quote
  characters hide later statements; honor the binder's exact ASCII/en-dash,
  em-dash, and horizontal-bar parameter prefixes, unambiguous abbreviations,
  switch aliases, and explicit Boolean switch values.
- **Block recursive PowerShell deletion even without `-Force`.** `Remove-Item
  -Recurse` and its aliases now map to the critical `remove-item-recurse` rule;
  `-Force` only broadens which items are removed. Proven `-WhatIf` previews
  remain allowed, while dynamic binding fails closed and statically invalid or
  ambiguous parameters preserve PowerShell's pre-execution error behavior.
- Close adjacent embedded-code bypasses in quoted heredocs, indentation-stripped
  heredocs, executable-text sinks, dynamically rebound stdin data sinks, and
  dynamically selected Wrangler scripts.
- Precompile the bounded Perl fallback patterns when constructing the AST
  matcher. Their one-time regex compilation can no longer consume the
  per-match budget and make the first Perl heredoc scan time out before any
  safety analysis runs.
- **Keep data-only arguments masked after shell control-flow words (#221).**
  Unquoted `if`, `then`, `elif`, `else`, `while`, `until`, `do`, `{`, and `!`
  now introduce the following executable instead of occupying its command slot,
  preventing quoted `printf` arrows from being misread as redirects. Real
  redirect operators and explicitly selected executables named like reserved
  words remain visible.

### Packs

- **Add complete modern Snowflake CLI protection (#212).** `snow sql` inline
  queries, stdin, local files, nested `!source` graphs, templating, comments,
  directives, DDL, unbounded and bounded DML, stages, tasks, pipes, warehouses,
  shares, and privilege changes are parsed with explicit byte/token/depth/file
  bounds. Dynamic or ambiguous sources fail closed.
- Snowflake evaluation retains every guarded statement in deterministic source
  order with exact payload spans and bounded previews. Denials summarize all
  findings; allowlisting the highest-severity statement cannot hide another
  guarded statement later in the same payload, and reports over 512 findings
  fail closed rather than truncate.
- Snowflake CLI commands larger than the semantic parser's 64 KiB defensive
  bound now fail closed even when an operator raises the hook's outer command
  limit; bounded analysis can no longer become an implicit no-match decision.
- A proven database client now owns its embedded payload's rule attribution.
  In particular, generic PostgreSQL patterns can no longer preempt Snowflake's
  statement spans and recovery guidance, or re-block a Snowflake rule that was
  explicitly reviewed and allowlisted.
- **Recognize current Wrangler v4 KV deletion syntax (#210).** Both
  `wrangler kv namespace delete` and legacy colon syntax are covered, including
  Bun/npm/npx wrappers and dynamically selected scripts that cannot be proven
  safe.

### Reliability and diagnostics

- **Deadline exhaustion is never a silent allow (#213).** Evaluation now
  returns an explicit indeterminate decision; review-capable protocols receive
  `ask`, while protocols without that state receive their documented blocking
  response. The timeout is configurable with `general.hook_timeout_ms` or
  `DCG_HOOK_TIMEOUT_MS` and retains a defensive minimum.
- Indeterminate hook responses are written and flushed before best-effort
  history is queued; the history worker is then detached, and deadline paths
  avoid synchronous file diagnostics. A slow audit sink can no longer delay
  process exit after the safety budget is exhausted.
- Explain, trace, corpus, batch, and hook output now carry exact quick-reject
  provenance from the evaluator instead of inferring it from an empty match.
  A slow full evaluation or deadline stop can no longer be mislabeled
  `quick-rejected`.
- Quick-reject word boundaries no longer treat filenames such as `.gitignore`
  as Git commands. Heredoc masking, trace schemas, suggestion registration,
  performance-contract documentation, and cross-platform launcher tests are
  synchronized with the implementation.
- Caller-proven shell decoding no longer rebuilds Git regex input from the raw
  command after role-aware sanitization. Commit messages and other inert argv
  data remain masked even when the Git executable uses Bash, PowerShell, or Cmd
  obfuscation, while the raw source still drives semantic executable analysis.
- Heredoc raw-shell masking conservatively leaves an unknown future body form
  unmasked instead of panicking inside the hook.

### Windows installer

- **Complete the WDAC/AppLocker ConstrainedLanguage path (#194).** Native
  version and verification probes now capture stdout/stderr under Windows
  PowerShell 5.1 without promoting DCG's intentional diagnostics into a
  terminating `NativeCommandError`, while retaining exit-code and strict-error
  checks. Release acceptance requires the public installer to succeed from a
  separately downloaded unsigned script in a forced Windows PowerShell 5.1
  ConstrainedLanguage session on a real Windows host. This validates the
  restricted-language behavior without claiming that the host enforces UMCI.

### Dependencies

- Update `fsqlite`, `fsqlite-types`, and `fsqlite-error` from 0.1.16 to
  0.1.17 so DCG's optional history store inherits FrankenSQLite's latest
  corruption-recovery and transaction-cleanup hardening.
- Incorporate Dependabot PR #214, merged directly on `main` before this
  release: update `clap` and `clap_builder` from 4.6.1/4.6.0 to 4.6.2 in both
  the root and fuzz lockfiles, with independent locked-build and regression
  verification.

### Release integrity

- Release all six target archives manually outside GitHub Actions, including
  Windows ARM64. Publish the exact 52-asset contract with SHA-256 manifests,
  minisign signatures, DSR SLSA provenance, and an SPDX SBOM; verify the public
  installers on Linux x86_64, macOS ARM64 and Intel/Rosetta, and Windows x64,
  with Linux ARM64 exercised under QEMU and Windows ARM64 machine type checked.
  Publish the independently packaged and smoke-tested crate to crates.io so the
  composite action's documented Cargo fallback resolves the same release.

## [v0.6.8](https://github.com/Dicklesworthstone/destructive_command_guard/tree/v0.6.8) -- 2026-07-15 [Tag]

Annotated source tag only. No GitHub Release or binary assets were published;
v0.6.9 supersedes it.

Windows installer correctness hotfix that completes the real-host
ConstrainedLanguage path begun in v0.6.7.

### Fixed

- **Make the mandatory installed-version assertion and optional `-Verify`
  self-test work in Windows PowerShell 5.1 ConstrainedLanguage (#194).** The
  installer now captures native `dcg --version` and `dcg test` output under a
  narrowly scoped non-terminating error preference, restores the caller's
  preference, and judges each probe by its documented process exit code. This
  preserves strict error handling while preventing DCG's intentional human
  diagnostics on stderr from being promoted to a terminating
  `NativeCommandError` under the installer's script-wide
  `$ErrorActionPreference = 'Stop'`.
- Extend the Windows PowerShell 5.1 forced-ConstrainedLanguage integration test
  with native commands that exercise successful version capture, a failing
  version probe, and both allow/deny self-test outcomes while emitting
  diagnostics on stderr. The regression now covers the exact stream behavior
  that v0.6.7's function-level installer tests missed.
- Advance the composite GitHub Action examples and its transient API-failure
  fallback to v0.6.8 so an unavailable latest-release endpoint cannot select
  the superseded installer.
- Make the real Codex E2E harness explicitly trust its freshly generated,
  hermetic DCG hook for automation. Codex 0.144.x otherwise skips untrusted
  one-shot hook paths, which made the harness run destructive fixture commands
  without exercising DCG even though direct protocol tests passed. The harness
  now pins both `HOME` and `CODEX_HOME` to that generated configuration, accepts
  hook-status markers only from Codex stderr, and aborts before issuing any
  destructive prompt unless the initial safe-command trust handshake succeeds.
- Refresh the scan regression golden for the six legitimate PostgreSQL and
  Docker findings now emitted by the current default packs. The harness now
  compares the complete normalized deterministic scan contract rather than
  only counts and a sorted rule-ID multiset.
- Make the shell E2E suite use the same generous test-only hook deadline as the
  Rust E2E helpers. Functional rule assertions are now deterministic under
  scheduler pressure while the dedicated performance tests continue to enforce
  the production 200 ms fail-open budget.

### Dependencies

- Update `toml` to 1.1.3, `toml_edit` to 0.25.13, and `toml_writer` to 1.1.2
  for the upstream writer-overflow fix. Update the dev-only `which` dependency
  to 8.0.5. The root lock uses the independently resolved minimal four-package
  update and excludes PR #208's unrelated edge rebindings. The previously stale
  fuzz lock is refreshed from its v0.4.5-era graph and aligned to the gated root
  dependency versions so full locked fuzz metadata succeeds.

### Release integrity

- The planned six-platform binary build and manual artifact publication were
  superseded before execution. No v0.6.8 GitHub Release or binary assets were
  published; the source fixes and release-integrity plan first ship in v0.6.9.

## [v0.6.7](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.6.7) -- 2026-07-14 [Release]

Security and correctness release with Windows-policy compatibility groundwork.
This closes the stdin-driven database-client bypass class, blocks force-refspec
pushes, repairs project allowlists outside Git repositories, fixes two
command-line false positives, and adds the checksum, signature, archive, and
encoding primitives needed by the Windows installer under WDAC/AppLocker
ConstrainedLanguage. Its final PowerShell 5.1 native-output captures are
corrected in the unpublished v0.6.8 source tag and first shipped in v0.6.9.

### Security

- **Trace indirect input into protected database clients (#191).** Bounded
  literal `echo`/`printf` and single-file `cat` pipelines, grouped/subshell
  consumers, redirects (including prefix and inherited `exec` forms), heredocs,
  Redis `--pipe`, and command substitutions are reconstructed and evaluated against the
  consumer pack for Redis-compatible clients, PostgreSQL, MySQL/MariaDB,
  MongoDB, and SQLite. Unknown or dynamic producers, unsafe files, invalid
  encodings, and oversized payloads fail closed under the stable
  `<pack>:stdin-unverified` rule. File inspection rejects symlinks and special
  files and uses nonblocking/no-follow opens on Unix. Multi-command producers
  cannot masquerade as one literal producer.
- **Parse kubectl dry-run semantics instead of guessing with regex.**
  `kubectl delete -f -` is blocked unless the final effective `--dry-run`
  value is provably bare/client/server/true. Repeated, separated, quoted,
  escaped, dynamic, and post-`--` arguments follow pflag ordering without a
  safe-then-unsafe override bypass.
- **Block Git's leading-plus force refspec syntax in strict mode (#202).**
  Arbitrary `+<refspec>` pushes now hit `push-force-any`, including quoted,
  escaped, ANSI-C-quoted, direct `+main`/`+master`, and
  `+HEAD:refs/heads/main` forms. Brace/glob/dynamic refspecs fail closed, and
  `git push --mirror` is explicitly blocked because it force-updates and
  deletes remote refs.
- **Evaluate GNU sed shell-execution programs semantically.** Inert
  substitutions remain maskable data, while the `e` command and `s///e` flag
  feed their literal shell command back through the normal evaluator.
  Input-dependent executable replacements fail closed under
  `core.filesystem:sed-exec-unverified`; sandboxed sed invocations remain
  allowed only when `--sandbox` is an active option rather than an operand
  after `--`. `-f` programs are inspected with option arity respected, while
  compound-command program files fail closed against mutation races.
- **Remove attacker-controlled temp-root whitelists.** Only static paths under
  literal `/tmp` and `/var/tmp` qualify for automatic POSIX safety; `$TMPDIR`,
  `${TMPDIR:-...}`, substitutions, escaped traversal, and dynamic suffixes
  require review. The same fail-closed rule covers redirects and moves.
  Absolute `truncate` sizes now block because they may shrink at runtime, and
  only the final effective `dd of=` operand determines safety. Windows
  recursive-delete temp whitelisting was removed because ambient `%TEMP%` and
  multi-target commands could otherwise shadow a destructive target.

### Fixed

- **Make project allowlists effective outside Git repositories (#199).** The
  repository root remains authoritative inside Git. Elsewhere, the nearest
  ancestor containing `.dcg/allowlist.toml` governs nested directories, and a
  new scope starts in the current directory when no such ancestor exists.
  Read, list, and write operations now share that resolver.
- **Allow literal double-quoted `/tmp/` and `/var/tmp/` recursive deletes
  (#201).** Quoted paths now have parity with their unquoted equivalents while
  traversal, expansion, brace, quote-concatenation, and escape tricks remain
  blocked.
- **Stop inert sed substitutions from looking like shell redirects (#198).**
  Only a single non-executing, non-writing substitution is masked; arbitrary
  sed programs, `e`, `s///e`, and `s///w` remain visible to the guard.
- **Treat `n` as false for display/mode environment flags (#203).**
  `DCG_NO_COLOR=n`, `DCG_ROBOT=n`, and related flags now match the documented
  boolean parser.
- Thread the active hook deadline through the final pack-evaluation pass
  instead of accidentally dropping it.

### Windows installer

- **Support WDAC/AppLocker ConstrainedLanguage installs and updates (#194).**
  The installer falls back from `Get-FileHash` to signed inbox
  `certutil.exe`, uses trusted `tar.exe` for zip inspection/extraction, emits
  UTF-8 without a BOM using primitive operations, and avoids blocked .NET
  helpers for URL, PATH, architecture, and configuration handling. Real-host
  release validation subsequently found that the final `dcg --version` capture
  and optional `-Verify` self-test still tripped PowerShell 5.1's native-stderr
  promotion under `$ErrorActionPreference = 'Stop'`; v0.6.9 fixes both native
  capture paths.

### Release integrity

- **Authenticate manually published artifacts with a long-lived minisign trust
  root.** Both installers verify an adjacent `.minisig` when the external
  `minisign` executable is available, always abort on an invalid signature,
  and offer `--require-minisign` / `-RequireMinisign` for fail-closed installs.
  Offline artifact/signature URL overrides are covered by the installer test
  suites. Version selection now requires an exact SemVer tag, downloaded
  archives must contain exactly one root-level binary, and installer self-tests
  prove that the installed binary reports the requested version.
- The six-platform release is built outside GitHub Actions, packaged
  reproducibly, checksummed, signed with DSR's minisign key, and accompanied by
  an SPDX SBOM plus signed SLSA provenance statements. Sigstore bundles are not
  claimed for these manual builds because no Actions OIDC identity is involved.

### Dependencies

- Upgrade FrankenSQLite to 0.1.16 (including atomic commit-marker recovery),
  `self_update` to 1.0.0-rc.5, and the current compatible regex/memchr stack.
  `cargo audit` reports no known dependency vulnerabilities; cargo-deny's
  advisory, bans, and source checks also pass (the repository does not yet
  define a license-policy configuration).

## [v0.6.6](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.6.6) -- 2026-07-13 [Release]

Security and correctness release. Closes a critical, attacker-triggerable
guard-bypass (an exponential-time hang in command-substitution preprocessing),
enforces path-scoped allowlists across every evaluation entrypoint, lands
hook-protocol correctness fixes for Codex, GitHub Copilot CLI, and VS Code
Copilot Chat, and adds heredoc/pack false-positive fixes plus a dependency
refresh.

### Security

- **Fix an exponential-time hang in command-substitution preprocessing that let
  a destructive command bypass the guard (#189).** A ~90-byte payload of a
  destructive command followed by ~30 unterminated `$(` drove
  `split_command_segments` into 2^n re-scans, hanging `dcg` far past its 200 ms
  hook budget; because agents fail open on a hung hook, the destructive command
  then executed. The command-substitution scanners now propagate an
  unterminated nested construct instead of rescanning the suffix per opener
  (2^n → linear, output-equivalent on well-formed input), and the matching
  blowup in the `$((` arithmetic/command-substitution disambiguation is closed
  too. `$(`, `<(`, `>(`, and `$((` openers are all bounded; a payload that
  previously hung now blocks in well under a millisecond.
- **Enforce path-scoped allowlists across all evaluation entrypoints (#186).**
  `paths = [...]` allowlist entries were silently applied globally whenever no
  heredoc content-allowlist project was configured, because the shared project
  path resolved to `None` and path-aware matchers skip path checks on `None`.
  The explicit working directory is now authoritative regardless of heredoc
  config, and the hook, `dcg test`, `dcg hook --batch`, and `dcg classify` all
  thread the real cwd; the heredoc-AST allowlist branches use the path-scoped
  matcher.

### Fixed

- **Restore enforcement on Codex CLI 0.144.x for native Windows (#183).** Codex
  denials now use its accepted minimal three-field `hookSpecificOutput` JSON
  with exit code 0. The previous exit-code-2 contract is collapsed to exit 1 by
  Codex's PowerShell wrapper, which Codex classifies as hook failure and then
  fails open. The new response is strict-parser-safe and retains the full
  operator explanation on stderr.
- **Honor GitHub Copilot CLI's native camelCase `preToolUse` protocol (#182).**
  Copilot responses now contain exactly its documented top-level
  `permissionDecision` and `permissionDecisionReason` fields, without legacy
  control or dcg-only metadata that caused the decision to be discarded. Unix
  and PowerShell installers now write a user-level hook under
  `${COPILOT_HOME:-~/.copilot}/hooks`, protecting every workspace; uninstallers
  remove that hook while preserving coexisting entries and also clean the
  legacy repo-local hook when present.
- **Protect VS Code Copilot Chat terminal tools (#184).** `runTerminalCommand`,
  `run_in_terminal`, and `runInTerminal` now route through the
  Claude-compatible deny protocol and read `tool_input.command`, covering both
  the documented and observed VS Code payload names.
- **Treat `spx session handoff` heredocs as structured stdin data (#181).** The
  narrowly-scoped, line-bounded sink masks handoff prose without masking other
  `spx` subcommands or commands after the heredoc terminator.
- **Stop inert prose in quoted no-op-builtin heredocs from tripping git/
  filesystem rules (#181).** `true <<'EOF' … EOF` and `: <<'EOF' … EOF` (the
  shell block-comment idiom) now have their bodies masked as data — but only for
  quoted delimiters, which suppress expansion. An unquoted delimiter still
  expands command substitutions, so those keep flowing through pack matching (no
  false negative), and commands after the terminator are unaffected.
- **Render pack styling and separate the legend in `dcg packs` (#187, #188).**
  Styled tree labels are parsed through `rich_rust`'s markup renderer instead of
  being emitted as literal `[bold]`/`[dim]`/`[green]` tags; unstyled labels keep
  literal brackets. The legend and config hint move out of the tree hierarchy
  into a footer beneath it.
- **Correct the dcg skill's missing-binary install guidance (#185).** All five
  managed skill copies now point to this repository and the working easy-mode
  installer instead of the nonexistent `anthropics/destructive-command-guard`
  URL; the public skill manifest checksum was refreshed and validated.
- **Keep catastrophic JavaScript deletes blocking under contention.** A
  lexer-aware pre-AST backstop catches literal `fs.rmSync()` calls targeting
  catastrophic paths before the bounded AST worker can fail open, while
  ignoring comments, template text, and non-catastrophic targets.

### Security and maintenance

- Upgrade `self_update` to `1.0.0-rc.4` and narrow `rich_rust` to the Markdown
  feature, removing the obsolete syntax-parser dependency stack while retaining
  dcg's purpose-built regex highlighter. `cargo audit` reports no known
  vulnerabilities.
- Make AST-heavy protocol tests deterministic on saturated CI hosts without
  changing the production 20 ms fail-open ceiling, and expand the platform
  backtracking audit plus PowerShell/batch extractor documentation sentinels.

### Documentation

- **Correct the modular-pack docs (#187, #190).** README, `docs/agents.md`, and
  `docs/configuration.md` now use real pack/category IDs and document that a
  category ID (e.g. `database`) expands to all its sub-packs, including in
  agent-profile `extra_packs`/`disabled_packs`; the bogus
  `extra_packs = ["paranoid"]` / `["core","database","filesystem"]` examples are
  replaced, and `"paranoid"` is clarified as a graduation mode, not a pack.
- **Document the stdin/pipe/redirection REPL bypass as a known limitation
  (#191).** A destructive payload reaching a stdin-driven REPL binary
  (`redis-cli`/`psql`/`mysql`/`mongosh`/`sqlite3`) via a pipe, `<` redirection,
  or command substitution used as an argument is not yet traced (direct args and
  here-strings are still blocked); a data-flow-aware fix is tracked separately.

## [v0.6.5](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.6.5) -- 2026-07-02 [Release]

Security re-release of v0.6.4 with correct per-architecture binaries. No code
changes from v0.6.4 — this exists solely to publish a correctly-packaged
release through the CI pipeline.

### Fixed

- **Cross-architecture release binaries are now built for the correct target
  (#174).** The `v0.6.4` `dist` build installed the cross-target std against the
  floating `@nightly` toolchain instead of the `nightly-2026-06-06` pinned in
  `rust-toolchain.toml`, so the two cross-std targets
  (`x86_64-unknown-linux-musl`, `aarch64-pc-windows-msvc`) failed to build with
  `error[E0463]: can't find crate for core`. Because `release` needs `build`,
  that skipped the GitHub-Actions publish and forced an out-of-band fallback
  that shipped **wrong-arch binaries**: the `aarch64-unknown-linux-gnu` tarball
  carried an x86-64 ELF and the `x86_64-apple-darwin` tarball carried an arm64
  Mach-O. On `aarch64` Linux the installed guard could not execute
  (`Exec format error`), and because Claude Code hooks are fail-open by design,
  the guard was silently dead while appearing installed — every destructive
  command was permitted with no visible error. The toolchain install now pins
  `nightly-2026-06-06` and adds the target std to it, so all six targets build
  on native runners and publish through CI. Explicit per-target arch-verify
  gates (`file` / `objdump -T`) already guard against a recurrence.

## [v0.6.4](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.6.4) -- 2026-06-27 [Release]

Toolchain-pin release; superseded by v0.6.5 (its cross-arch tarballs were
mispackaged — see #174 above).

### Changed

- **Pin the toolchain to `nightly-2026-06-06`.** Bare `nightly` could no longer
  compile `rustix 1.1.4`, which had shipped v0.6.3 as Windows-only and broke
  fresh installs on newer distros. Restores the full platform set and bundles
  the 18-issue CLI/hook audit, the #160 fail-closed hardening
  (BOM-strip + opt-in `DCG_FAIL_CLOSED` + protocol-aware denial + oversized-input
  handling), and #151/#150/#155.

## [v0.6.3](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.6.3) -- 2026-06-25 [Release]

Patch release for Windows command normalization coverage.

### Fixed

- **Block wrapper flag-value command substitutions.** `env` and `sudo` wrapper
  normalization no longer strips option values that contain command/process
  substitutions, preserving destructive payloads for detection.
- **Normalize quoted Windows binary paths with backslashes.** Quoted paths such
  as `"C:\Program Files\Git\bin\git.exe" reset --hard` now normalize to the
  `git` command instead of being mangled by escape handling.
- **Tighten quick-reject keyword coverage.** Windows uppercase destructive
  aliases and Redis-compatible `valkey-cli` / `keydb-cli` commands now reach the
  destructive pattern matchers instead of being skipped by the fast path.

## [v0.6.2](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.6.2) -- 2026-06-25 [Release]

Patch release for the native-Windows installer.

### Fixed

- **Fix checksum resolution on Windows PowerShell 5.1.** GitHub release
  sidecars such as `dcg-x86_64-pc-windows-msvc.zip.sha256` can be returned by
  `Invoke-WebRequest` as `byte[]` when uploaded as octet-stream assets. The
  installer now decodes byte-array checksum content as UTF-8 before parsing,
  so the pinned one-liner verifies and installs the Windows zip correctly.

## [v0.6.1](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.6.1) -- 2026-06-25 [Release]

Patch release candidate for the native-Windows launch, superseding the
unpublished `v0.6.0` tag.

### Fixed

- **Close an inline-script extraction under-block.** Interpreter wrapper flags
  whose values are not simple barewords (`python -W ignore::... -c`, `node
  --max-old-space-size 4096 -e`, `bash --rcfile /path -c`, PowerShell
  `-Version 5.1 -Command`, and attached Perl flags like `-MFile::Spec`) are now
  skipped correctly before extracting the dangerous inline script payload.
- **Refresh Windows release docs.** README and `docs/windows.md` now describe
  Windows x64 + ARM64 artifacts, the ARM64-to-x64 fallback for older releases,
  the Windows Cursor PowerShell bridge, and the full PowerShell uninstall hook
  coverage.

## [v0.6.0](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.6.0) -- 2026-06-24 [Tag]

Native Windows support, PowerShell installer automation, Windows release
artifacts, heredoc data-sink masking for `git` stdin targets, plus a soundness
fix to heredoc target resolution.

### Added

- **Native-Windows destructive-command protection.** New `windows.filesystem`
  and `windows.system` packs are **on by default on Windows** — blocking cmd
  `del /s`, `rd /s`, `format <drive>:`, PowerShell `Remove-Item -Recurse -Force`
  (and aliases), `Clear-Content`/`Clear-RecycleBin`, plus `vssadmin delete
  shadows` / `wmic shadowcopy delete` (Volume Shadow Copy destruction),
  `diskpart`, `Format-Volume`, `Clear-Disk`, `cipher /w`, and `bcdedit /delete`.
  Opt-in `windows.misc` (`reg delete`, `net user /delete`, `wsl --unregister`,
  `robocopy /MIR`) and `windows.powershell` (registry/provider deletes,
  `Remove-LocalUser`, `Disable-ComputerRestore`, `Remove-VM`, …) packs round out
  coverage. All patterns are case-insensitive.
- **Windows-aware engine + scan.** Command normalization handles drive-letter
  paths (`C:\Windows\System32\del.exe`) and case-insensitive verbs; `dcg scan`
  now extracts commands from PowerShell (`.ps1`/`.psm1`/`.psd1`) and batch
  (`.cmd`/`.bat`) scripts.
- **Windows install one-liner + docs.** README gains the PowerShell
  `& ([scriptblock]::Create((irm ".../install.ps1"))) -EasyMode -Verify`
  installer; new [`docs/windows.md`](docs/windows.md) documents Windows behavior,
  paths (`%ProgramData%\dcg` system layer), and limitations.
- **Windows CI.** A `check (windows)` job (clippy + full test suite on
  `windows-latest`, nightly/MSVC) now guards against Windows regressions.

### Fixed

- **Stop false positives on `git` commit/object messages read from stdin (#136,
  data-sink half).** `git commit -F -`, `git commit --file=-` / `--file -` /
  `-F-`, and `git hash-object --stdin` consume the heredoc body as *data* (a
  commit/tag/note message or object content) that git never executes as shell.
  Their heredoc body is now masked out of the raw-shell rescan exactly like
  `cat`/`tee` (#109), so a commit message that merely contains "restore" or
  "reset --hard" no longer trips the `core.git:*` rules. The unsound
  interpreter-stdin case (`python3 -`/`node -`, whose body *is* executed) remains
  deliberately unmasked.
- **Soundness: heredoc target resolution is now bounded to the heredoc's own
  physical line.** `tokenize_backwards` does not treat newlines as command
  boundaries, so an unbounded backward scan could resolve a data-sink target (or
  the new git stdin sentinel) from an *earlier* line and mask a *later*,
  genuinely-executing heredoc body — e.g. `cat f\nbash <<EOF\nrm -rf /\nEOF` or
  `git commit -F - f\nbash <<EOF\nrm -rf /\nEOF` were wrongly allowed. Both
  `extract_heredoc_target_command` and the new `is_git_stdin_data_sink` now scan
  only the heredoc operator's own line. This closes a false negative (the
  conservative direction: at worst a false positive, never a missed destructive
  command). Found via adversarial review.

## [v0.5.6](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.5.6) -- 2026-05-26 [Release]

Registry-clean release of the v0.5.5 history-FTS fix.

### Dependencies

- **Switched `fsqlite`/`fsqlite-types`/`fsqlite-error` from the v0.5.5 git revision
  to the published `fsqlite 0.1.4`** ([frankensqlite#94](https://github.com/Dicklesworthstone/frankensqlite/issues/94)),
  which carries the FTS5 live-vtab DELETE fix. No code change vs v0.5.5 — same fix,
  now from crates.io.
- Because the dependency is no longer a git revision, **v0.5.6 is published to
  crates.io** (`destructive_command_guard = "0.5.6"`), restoring registry installs
  with the FTS-rebuild fix included.

---

## [v0.5.5](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.5.5) -- 2026-05-26 [Release]

Fixes the history full-text-search rebuild, which was broken by an upstream
FrankenSQLite bug.

### History FTS

- **`rebuild_fts` / FTS-backed history no longer raise `Sqlite(PrimaryKeyViolation)`.**
  FrankenSQLite did not intercept `DELETE` against a live FTS5 virtual table: the
  generic table-delete emptied the backing B-tree but left the in-memory FTS5
  module instance stale, so the `DELETE FROM commands_fts; <re-INSERT>` rebuild
  pattern collided on re-insert of the same rowid. Fixed upstream in
  [frankensqlite#94](https://github.com/Dicklesworthstone/frankensqlite/issues/94)
  (commit `a0425adb` — live virtual-table DELETE now routes through the module's
  per-row `xUpdate` delete, matching SQLite). dcg pins that fix via a git rev of
  `fsqlite`/`fsqlite-types`/`fsqlite-error`. The three previously-failing
  `history::schema` FTS tests now pass.

### Packaging note

- This release is distributed as **GitHub-release binaries** (the primary install
  path). Because it pins FrankenSQLite to a git revision pending an `fsqlite`
  crates.io release, **v0.5.5 is not published to crates.io**; the registry stays
  at v0.5.4 for the guard feature (the FTS-rebuild fix lands there once `fsqlite`
  publishes the fix).

---

## [v0.5.4](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.5.4) -- 2026-05-25 [crates.io only — no GitHub binaries]

Published to **crates.io** (first registry publish of the 0.5.x line since
v0.4.5), but the GitHub-release binaries did **not** ship: the `dist` run was
blocked first by `cargo fmt`/clippy and then by the FrankenSQLite FTS5 bug above.
GitHub binaries resume at v0.5.5.

First successful release and crates.io publish of the 0.5.x line since v0.4.5:
v0.5.0–v0.5.2 were cut as GitHub releases but never published to the registry,
and v0.5.3's `dist` run failed at `cargo fmt --check`, so it shipped nothing.
v0.5.4 carries the v0.5.3 fixes forward and adds the items below. Closes
[#126](https://github.com/Dicklesworthstone/destructive_command_guard/issues/126).

### Codex on Windows

- **dcg now descends into `powershell -Command` / `pwsh -c` inline scripts** ([#125](https://github.com/Dicklesworthstone/destructive_command_guard/issues/125)).
  Codex on Windows executes shell commands via `powershell.exe -Command '<cmd>'`.
  dcg previously unwrapped only `bash -c` / `sh -c`, so a destructive command
  inside the PowerShell wrapper reached the shell unevaluated. The inline-script
  extractor now unwraps `powershell` / `pwsh` — including the quoted full-path
  `"C:\…\powershell.exe" -Command '…'` form and the `-c` abbreviation — and
  re-evaluates the inner command against every pack. Note: whether Codex on
  Windows actually *fires* the PreToolUse hook for its `command_execution` event
  is Codex-side behavior; this change guarantees that once a wrapped command
  reaches dcg, it is caught.
- **`uninstall.ps1` also writes `hooks.json` as UTF-8 without a BOM**, matching
  the `install.ps1` fix; both installer and uninstaller now preserve array-ness
  when reading an existing hook config.

### Installer

- **`install.sh` installs shell completions for the invoking user, not root,
  when run under `sudo`** — completions land in the caller's config directories.

### Tests

- Added an end-to-end regression test for the [#124](https://github.com/Dicklesworthstone/destructive_command_guard/issues/124)
  multi-line `git commit -m "…git push --force…"` body case, and dropped an
  overclaimed pack-level assertion that cannot hold at the raw-regex layer
  (documented inline) — the multi-line body is defended by `-m` masking in the
  full `evaluate_command` pipeline, not by `pack.check()`.

### Packaging

- Slimmed the published crate via `exclude` (drops `.ntm/`, `*.png`, `*.webp`,
  `agent_baseline/`, `action/`). Source and binary are unaffected.

---

## [v0.5.3](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.5.3) -- 2026-05-23 [Tag]

### Pattern false-positive fixes

- **`push-force-{long,short}` no longer fires across shell-token boundaries** ([#124](https://github.com/Dicklesworthstone/destructive_command_guard/issues/124)).
  The walker `(?:\S+\s+)*` between `git`/`push` and the force flag matched
  `\S` greedily, which includes shell metacharacters (`&;|`()<>` plus
  backticks). That meant `git commit -m "...git push --force..."`,
  here-doc bodies, `&&`-chained `echo` lines, and `git log --grep='git
  push --force'` all tripped the Critical rule — and dcg refused the
  entire command. Switched both regexes to the bounded form already
  used by `branch-force-delete` since [#121](https://github.com/Dicklesworthstone/destructive_command_guard/issues/121):
  `(?:[^\s&;|`()<>]+\s+)*`. Added five regression cases covering the
  shell-boundary scenarios.

### Codex on Windows

- **`install.ps1` now writes `hooks.json` as UTF-8 without the BOM** ([#125](https://github.com/Dicklesworthstone/destructive_command_guard/issues/125)).
  The previous `Set-Content -Encoding UTF8` on Windows PowerShell 5.1
  (the default on Win10/Win11) prepended a UTF-8 BOM that Codex Desktop
  rejected with `expected value at line 1 column 1`. The hook installed
  cleanly, appeared in the Codex UI, and silently did nothing. Switched
  both write paths to `[System.IO.File]::WriteAllText` with
  `System.Text.UTF8Encoding $false` — works identically on PS 5.1 and
  PS 6/7+ without the PS6-only `-Encoding UTF8NoBOM`.

### crates.io

- **Intended as the first crates.io publish since v0.4.5 — but the `dist` run
  for v0.5.3 failed at `cargo fmt --check`, so no binaries or crate were
  published.** Superseded by v0.5.4, which completes the publish ([#126](https://github.com/Dicklesworthstone/destructive_command_guard/issues/126)).

---

## [Unreleased] (after v0.5.1)

### Agent support

- **Grok (xAI) protocol added as a first-class agent and hook target.**
  dcg now detects Grok CLI / Grok Build TUI and emits its native JSON wire
  shape so blocking actually sticks when Grok invokes shell tools.
  - **Detection.** Grok is recognised by any of three environment variables
    (`GROK_SESSION_ID`, `GROK_HOOK_EVENT`, `GROK_WORKSPACE_ROOT`) and by
    parent-process basename (`grok`, `grok-cli`, `grok-build`). The hook
    protocol is auto-selected when stdin carries `hookEventName: "pre_tool_use"`
    or `toolName: "run_terminal_cmd"`, with explicit guards so the
    Hermes (`pre_tool_call`) and Copilot (`event` / `tool_args`) markers
    still win on their own payloads.
  - **Wire shape.** Denies emit `{"decision":"deny","reason":"…", …}` on
    stdout — *not* Hermes' `"block"`. Allows are empty stdout + exit 0.
    Warns become explicit `{"decision":"allow","reason":"DCG warn: …"}`
    so Grok logs the advisory without escalating to a block.
  - **Installer.** `dcg install --grok` writes a self-contained
    `~/.grok/hooks/dcg.json` (`PreToolUse` / `matcher: "Bash"`, which Grok
    internally aliases to `run_terminal_cmd`). `--grok --project` writes
    `<repo>/.grok/hooks/dcg.json` for per-repo installs. Grok also picks dcg
    up via the existing `~/.claude/settings.json` compatibility layer, so
    users who already ran `dcg install` get protection with no further
    action.
  - **Doctor.** `dcg doctor` adds a "Checking Grok hook registration…" line
    when a `.grok/` directory or `GROK_*` env var is present. `dcg doctor
    --fix` will write the native hook for you if it's missing. The check is
    silent on hosts that have never had Grok installed, to avoid noise.
  - **Tests.** Eight new protocol-detection tests plus full
    denial/warning JSON-shape assertions in `hook::tests`, three new env
    detection tests in `agent::env_tests`, and CLI parse coverage for
    `--grok`/`--grok --project`. Closes the contribution proposals in
    [#117](https://github.com/Dicklesworthstone/destructive_command_guard/pull/117)
    and [#118](https://github.com/Dicklesworthstone/destructive_command_guard/pull/118)
    by reimplementing the feature independently, including the corrected
    user-level hook path (`~/.grok/hooks/dcg.json`, not `~/.grok/settings.json`)
    and the correct block keyword (`"deny"`, not `"block"`).

### Release-engineering fixes

- **Linux x86_64 now ships as static musl** ([#114](https://github.com/Dicklesworthstone/destructive_command_guard/issues/114)).
  Previous releases linked against the build runner's glibc and required
  GLIBC ≥ 2.39 on the host, which blocked Ubuntu 22.04 LTS and any
  long-support distro. The dist matrix now uses `x86_64-unknown-linux-musl`
  with the `rustls` feature on `self_update` so OpenSSL isn't dragged in,
  plus an `objdump -T | grep GLIBC_` post-build check that fails the
  release if the binary unexpectedly re-acquires glibc symbols.
  `install.sh` was updated to map `linux-x86_64` to the musl target by
  default, with a one-shot HEAD-probe fallback to the legacy gnu artifact
  for older pinned versions so the transition doesn't break users who
  ask for an older version explicitly.

- **aarch64 release artifact verified at build time** ([#112](https://github.com/Dicklesworthstone/destructive_command_guard/issues/112)).
  v0.5.1's `dcg-aarch64-unknown-linux-gnu.tar.xz` published an x86-64
  ELF binary. Native ARM runners in the current matrix make that
  impossible by construction, but a `file <target>/release/dcg | grep
  aarch64` post-build check now fails the release if the architecture
  ever drifts again.

## [v0.5.1](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.5.1) -- 2026-05-03 [Release]

Patch release after v0.5.0 covering two false-positive/false-negative classes
discovered during a wide review of recent agent-authored fixes: the heredoc
parser's handling of the `<<-` / `<<~` markers and a missed-coverage gap in
the compact `-XDELETE` / `--request=DELETE` / `--method=DELETE` curl/glab API
forms. 5 commits since v0.5.0.

### Heredoc parser hardening (issue #109)

- Consumed whitespace between the `<<-` / `<<~` marker and the delimiter so
  bash-legal forms like `cat <<- 'EOF'` no longer fall through the
  quoted-delimiter strip and bail out unmasked. Pre-fix the body escaped
  masking, and pack matching denied prose like "gh repo delete" inside a
  heredoc fed to a non-executing target ([f3c96bd](https://github.com/Dicklesworthstone/destructive_command_guard/commit/f3c96bd),
  test coverage added in [a739dc9](https://github.com/Dicklesworthstone/destructive_command_guard/commit/a739dc9)
  and [03bf276](https://github.com/Dicklesworthstone/destructive_command_guard/commit/03bf276)).
- Disambiguated `cat << -EOF` (whitespace before the dash, delimiter is
  literally `-EOF`) from `cat <<-EOF` (tab-strip marker, delimiter is `EOF`)
  by gating the marker classification on `skip_whitespace == 0`. Same fix
  applied to `~` so `cat << ~TILDE` is also a Standard heredoc with
  delimiter `~TILDE`. Aligned the manual `parse_heredoc_delimiter` path with
  the regex-based `extract_heredocs` path so both correctly map `~` to
  `IndentStripped` rather than `TabStripped`. Without this, a `cat <<~EOF`
  with space-indented body lines and a space-indented terminator was never
  recognized by the masker, the body escaped masking, and pack matching
  produced false positives on documentation prose like `rm -rf /` inside
  the heredoc body
  ([a8a0a8d](https://github.com/Dicklesworthstone/destructive_command_guard/commit/a8a0a8d)).

### Compact curl / glab API method forms

- Closed a false-negative gap where four destructive-pattern regexes still
  required whitespace between `-X` / `--request` / `--method` and the HTTP
  verb. Pre-fix bypasses such as `glab api -XDELETE
  projects/123/variables/SECRET`, `glab api --method=DELETE
  /projects/123/protected_branches/main`, `curl -XDELETE
  https://splunk.example.com:8089/services/data/inputs/abc`, and `curl
  --request=DELETE
  https://circleci.com/api/v2/.../envvar/FOO` slipped through unblocked
  because curl and glab's cobra-based CLI accept those compact short forms
  and equals long forms. Aligned the affected packs with the broader
  `(?:-X\s*|--request(?:=|\s+))VERB` shape already used by `gh api`,
  Datadog, PagerDuty, Prometheus, New Relic, Meilisearch, and the email
  packs, and added regression tests for each block
  ([1fdfbec](https://github.com/Dicklesworthstone/destructive_command_guard/commit/1fdfbec)).

### Representative commits

| Commit | Subject |
|--------|---------|
| [f3c96bd](https://github.com/Dicklesworthstone/destructive_command_guard/commit/f3c96bd) | fix(heredoc): consume whitespace between `<<-` / `<<~` marker and delimiter (issue #109) |
| [a739dc9](https://github.com/Dicklesworthstone/destructive_command_guard/commit/a739dc9) | test(heredoc): cover `<<-` / `<<~` with space-after-marker quoted forms (issue #109) |
| [03bf276](https://github.com/Dicklesworthstone/destructive_command_guard/commit/03bf276) | test(heredoc): restore unquoted-delimiter assertion to its parent test |
| [a8a0a8d](https://github.com/Dicklesworthstone/destructive_command_guard/commit/a8a0a8d) | fix(heredoc): respect whitespace gap when classifying tab-strip marker |
| [1fdfbec](https://github.com/Dicklesworthstone/destructive_command_guard/commit/1fdfbec) | fix(packs): match `curl -XDELETE` and `--request=DELETE` compact forms across CI/platform packs |

## [v0.5.0](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.5.0) -- 2026-05-02 [Release]

Minor pre-1.0 release after v0.4.11 for the Codex hardening wave, installer
preservation work, Railway/API guard improvements, and the latest safe-pattern
bypass fixes. This release covers 75 commits since v0.4.11.

### Codex & Multi-Agent Hook Support

- Applied protocol-derived agent profiles, so Codex/Copilot/Gemini/Claude-style
  hook payloads can select the right agent profile without relying only on
  process environment detection
  ([7f7d67e](https://github.com/Dicklesworthstone/destructive_command_guard/commit/7f7d67e)).
- Kept blank Codex `turn_id` fields from forcing the Codex stderr-deny path,
  preserving Claude-compatible JSON behavior for payloads that are not actually
  Codex hook events
  ([d0a1bef](https://github.com/Dicklesworthstone/destructive_command_guard/commit/d0a1bef)).
- Hardened Copilot handling for PowerShell payloads, missing tool names, and
  warn-severity decisions so Copilot warnings remain non-stopping while denies
  still block
  ([e11baea](https://github.com/Dicklesworthstone/destructive_command_guard/commit/e11baea),
  [4862be4](https://github.com/Dicklesworthstone/destructive_command_guard/commit/4862be4),
  [708536e](https://github.com/Dicklesworthstone/destructive_command_guard/commit/708536e)).
- Added and expanded subprocess-level Codex protocol coverage, including
  hermetic HOME isolation, allow-once/allowlist parity, pack enablement,
  heredoc behavior, and cross-protocol block/allow shape checks
  ([tests/codex_hook_protocol.rs](https://github.com/Dicklesworthstone/destructive_command_guard/blob/main/tests/codex_hook_protocol.rs)).

### Installer & Uninstaller Reliability

- Made Unix and Windows installers preserve malformed or user-owned hook
  configuration instead of overwriting it for Claude Code, Codex CLI, Gemini
  CLI, GitHub Copilot CLI, Cursor IDE, and PowerShell hook payloads
  ([c55bf33](https://github.com/Dicklesworthstone/destructive_command_guard/commit/c55bf33),
  [1a4b015](https://github.com/Dicklesworthstone/destructive_command_guard/commit/1a4b015),
  [563d538](https://github.com/Dicklesworthstone/destructive_command_guard/commit/563d538),
  [46f3764](https://github.com/Dicklesworthstone/destructive_command_guard/commit/46f3764),
  [fba6067](https://github.com/Dicklesworthstone/destructive_command_guard/commit/fba6067)).
- Preserved coexisting user hooks while keeping dcg first in the relevant Bash
  hook lists, including mixed Copilot entries and existing Claude hooks
  ([792236e](https://github.com/Dicklesworthstone/destructive_command_guard/commit/792236e),
  [85028ce](https://github.com/Dicklesworthstone/destructive_command_guard/commit/85028ce),
  [389ac52](https://github.com/Dicklesworthstone/destructive_command_guard/commit/389ac52)).
- Rejected empty or flag-shaped installer option values so arguments like
  `--version --system` fail as setup errors instead of treating `--system` as
  the version value
  ([e8cb117](https://github.com/Dicklesworthstone/destructive_command_guard/commit/e8cb117)).
- Matched uninstall ownership checks more exactly for Cursor, Codex,
  PowerShell, and non-dcg hook preservation so uninstallers remove only dcg's
  own entries
  ([6d71b68](https://github.com/Dicklesworthstone/destructive_command_guard/commit/6d71b68),
  [af68c72](https://github.com/Dicklesworthstone/destructive_command_guard/commit/af68c72),
  [b043068](https://github.com/Dicklesworthstone/destructive_command_guard/commit/b043068),
  [e8e65d1](https://github.com/Dicklesworthstone/destructive_command_guard/commit/e8e65d1)).

### Railway & API Pack Hardening

- Expanded the Railway pack to recognize `Project-Access-Token` and
  `RAILWAY_TOKEN` signals, multiline API payloads, curl executable suffixes,
  and JSON database variable keys that can mutate production connection
  settings
  ([d6b49d5](https://github.com/Dicklesworthstone/destructive_command_guard/commit/d6b49d5),
  [6220da9](https://github.com/Dicklesworthstone/destructive_command_guard/commit/6220da9),
  [586afff](https://github.com/Dicklesworthstone/destructive_command_guard/commit/586afff),
  [2193c67](https://github.com/Dicklesworthstone/destructive_command_guard/commit/2193c67)).
- Closed broad safe-pattern masking gaps across cloud, database, Kubernetes,
  package manager, backup, search, monitoring, feature flag, Kafka, and
  Ansible packs, including attached/equal curl methods and false dry-run text
  bypasses
  ([8e86dbc](https://github.com/Dicklesworthstone/destructive_command_guard/commit/8e86dbc),
  [1a1c1b0](https://github.com/Dicklesworthstone/destructive_command_guard/commit/1a1c1b0),
  [2690864](https://github.com/Dicklesworthstone/destructive_command_guard/commit/2690864),
  [c8faf44](https://github.com/Dicklesworthstone/destructive_command_guard/commit/c8faf44),
  [552b83d](https://github.com/Dicklesworthstone/destructive_command_guard/commit/552b83d),
  [7a02669](https://github.com/Dicklesworthstone/destructive_command_guard/commit/7a02669),
  [535b01a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/535b01a)).
- Kept legitimate AWS S3 `--dryrun` previews allowed while blocking deceptive
  dry-run-looking strings in destructive contexts
  ([b5bea76](https://github.com/Dicklesworthstone/destructive_command_guard/commit/b5bea76)).

### Command Parsing, Agent Detection, and Update Safety

- Fixed shell redirection tokenization around attached `&>`, `&>>`, and `>&`
  forms so destructive append/truncate redirections are not split or hidden
  from filesystem rules
  ([87766f9](https://github.com/Dicklesworthstone/destructive_command_guard/commit/87766f9),
  [8aeffdc](https://github.com/Dicklesworthstone/destructive_command_guard/commit/8aeffdc),
  [149255c](https://github.com/Dicklesworthstone/destructive_command_guard/commit/149255c),
  [616cd75](https://github.com/Dicklesworthstone/destructive_command_guard/commit/616cd75)).
- Reduced false positives in agent detection for domain/path substrings,
  wrapper-launched agents, and Windows shim-launched processes while recording
  the hook-protocol-detected agent type in history
  ([224f2f8](https://github.com/Dicklesworthstone/destructive_command_guard/commit/224f2f8),
  [97e91d4](https://github.com/Dicklesworthstone/destructive_command_guard/commit/97e91d4),
  [dba007c](https://github.com/Dicklesworthstone/destructive_command_guard/commit/dba007c),
  [77bfbaf](https://github.com/Dicklesworthstone/destructive_command_guard/commit/77bfbaf)).
- Hardened `dcg update` so unknown latest installer tags fail closed, rollback
  pruning preserves the intended target, and backup artifact names are
  validated before use
  ([a4d467c](https://github.com/Dicklesworthstone/destructive_command_guard/commit/a4d467c),
  [5c7312b](https://github.com/Dicklesworthstone/destructive_command_guard/commit/5c7312b),
  [1eea079](https://github.com/Dicklesworthstone/destructive_command_guard/commit/1eea079),
  [ea3fcc5](https://github.com/Dicklesworthstone/destructive_command_guard/commit/ea3fcc5)).

## [v0.4.11](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.4.11) -- 2026-05-01 [Release]

Clean release target for the shell tokenization regression fix from v0.4.10.
This supersedes the quarantined v0.4.10 prerelease; no behavior changes were
made after v0.4.10.

### Release Hygiene

- Bumped the release version so official GitHub Actions can publish a clean
  asset set without overwriting or deleting the quarantined v0.4.10 fallback
  artifacts.

## [v0.4.10](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.4.10) -- 2026-05-01 [Pre-release]

Patch release after v0.4.9 for a shell tokenization regression found during
fresh-eyes review of nested command and process substitution handling.
This release was left as a prerelease and superseded by v0.4.11 after fallback
artifact publication produced an incomplete asset set.

### Shell Parsing

- Preserved shell parenthesized constructs such as `$()`, `<()`, and `>()`
  while tokenizing commands for normalization, preventing quotes inside nested
  command substitutions from corrupting the normalized command stream
  ([41d233a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/41d233a)).
- Masked quoted process-substitution-looking literals before Docker pack
  evaluation while still blocking real input and output process substitutions
  that execute destructive Docker commands
  ([41d233a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/41d233a)).

## [v0.4.9](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.4.9) -- 2026-05-01 [Release]

Patch release after v0.4.8 for the remaining DCG-specific environment flag
semantics and release validation fixes that need to ship in prebuilt binaries.

### CLI Reliability

- Kept shell redirection ampersands such as `2>&1`, `>&2`, and `&>` inside
  the current command segment instead of splitting them as command separators,
  preserving correct downstream pack evaluation for redirected commands
  ([acf6803](https://github.com/Dicklesworthstone/destructive_command_guard/commit/acf6803)).
- Honored documented falsey values for `DCG_NO_COLOR` and `DCG_NO_RICH` in
  non-clap output paths, so values such as `0`, `false`, `no`, and `off` no
  longer disable colors or rich output by mere presence
  ([14f1aac](https://github.com/Dicklesworthstone/destructive_command_guard/commit/14f1aac)).
- Applied the same falsey-value semantics to `DCG_NO_UPDATE_CHECK` and
  `DCG_NO_SELF_HEAL`, so `0`, `false`, `no`, `n`, and `off` no longer disable
  update checks or self-healing by mere presence
  ([27ac314](https://github.com/Dicklesworthstone/destructive_command_guard/commit/27ac314)).
- Kept Linux-only allowlist process inspection imports behind a Linux cfg so
  macOS and Windows release builds stay warning-clean
  ([bdcbb9b](https://github.com/Dicklesworthstone/destructive_command_guard/commit/bdcbb9b)).

### Railway Pack

- Blocked Railway Public API `variableCollectionUpsert` mutations that set
  `replace: true`, because omitted variables are deleted and this can remove
  production credentials even when no database variable name appears in the
  payload
  ([fb6431e](https://github.com/Dicklesworthstone/destructive_command_guard/commit/fb6431e)).
- Kept that Railway replacement mutation detector on the linear regex path for
  predictable hook latency
  ([b7aa4e2](https://github.com/Dicklesworthstone/destructive_command_guard/commit/b7aa4e2)).

### Release Validation

- Isolated the Codex subprocess memory test HOME so stale pending-exception
  state from previous local runs cannot turn an expected Codex deny into an
  allow during release gates
  ([29d870c](https://github.com/Dicklesworthstone/destructive_command_guard/commit/29d870c)).

## [v0.4.8](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.4.8) -- 2026-05-01 [Release]

Patch release after v0.4.7 for a CLI environment-variable parser fix that needs
to ship in prebuilt binaries.

### CLI Reliability

- Accepted documented truthy and falsey values for global boolean environment
  flags such as `DCG_NO_COLOR=1`, `DCG_QUIET=1`,
  `DCG_LEGACY_OUTPUT=1`, and `DCG_NO_SUGGESTIONS=1` instead of letting clap
  reject `1` as an invalid boolean ([0b350e3](https://github.com/Dicklesworthstone/destructive_command_guard/commit/0b350e3)).

## [v0.4.7](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.4.7) -- 2026-05-01 [Release]

Patch release after v0.4.6 focused on Codex/Gemini installer reliability, hook protocol compatibility, and closing safe-pattern masking gaps in destructive API packs.

### Codex & Installer Reliability

- Preserved invalid Codex `~/.codex/hooks.json` files instead of overwriting them during Unix installer runs, with an explicit failure reason in the install summary ([a3fc05a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/a3fc05a)).
- Preserved malformed Codex hook shapes on both Unix and Windows installers, including non-object `hooks` values and non-list `PreToolUse` values, instead of replacing user-edited data ([7167be6](https://github.com/Dicklesworthstone/destructive_command_guard/commit/7167be6), [f0ca794](https://github.com/Dicklesworthstone/destructive_command_guard/commit/f0ca794)).
- Removed self-service bypass commands from Codex-visible denial text, so Codex sees the block reason and an explicit no-bypass instruction instead of a command it can use to allowlist and rerun the destructive operation ([a4b9a84](https://github.com/Dicklesworthstone/destructive_command_guard/commit/a4b9a84)).
- Made Gemini installer reruns reset `GEMINI_BACKUP` state at the start of `configure_gemini`, preventing stale backup paths from leaking between attempts ([762f3c7](https://github.com/Dicklesworthstone/destructive_command_guard/commit/762f3c7)).
- Tightened Gemini hook detection so the installer recognizes the exact dcg hook shape and reports configuration failures rather than silently treating near-matches as success ([4c9fbb2](https://github.com/Dicklesworthstone/destructive_command_guard/commit/4c9fbb2)).

### Hook & Pack Correctness

- Fixed Gemini warn-severity hook output to emit `decision = "allow"` instead of `ask`, matching Gemini's accepted hook contract ([5d70198](https://github.com/Dicklesworthstone/destructive_command_guard/commit/5d70198)).
- Prevented broad API safe patterns from masking destructive method-bearing requests across packs, including `curl -XDELETE`, `curl --request=DELETE`, and attached-method forms such as `-XDELETE` / `--request=DELETE` ([bdb297f](https://github.com/Dicklesworthstone/destructive_command_guard/commit/bdb297f), [08ac8a3](https://github.com/Dicklesworthstone/destructive_command_guard/commit/08ac8a3), [79915f4](https://github.com/Dicklesworthstone/destructive_command_guard/commit/79915f4)).
- Blocked Redis mass key deletion pipelines and Prometheus destructive API calls that were previously hidden by overly broad safe `GET` handling ([41ec95d](https://github.com/Dicklesworthstone/destructive_command_guard/commit/41ec95d), [9f01db0](https://github.com/Dicklesworthstone/destructive_command_guard/commit/9f01db0)).
- Scoped Railway original-payload rechecks to relevant compound-command segments so safe Railway API queries are not tainted by unrelated text in later shell segments, while destructive Railway mutations remain blocked ([701630f](https://github.com/Dicklesworthstone/destructive_command_guard/commit/701630f)).
- Blocked Railway API mutations split across shell line continuations ([3818efc](https://github.com/Dicklesworthstone/destructive_command_guard/commit/3818efc)).

### Pack Coverage

- Added Railway function deletion coverage ([f15bdf6](https://github.com/Dicklesworthstone/destructive_command_guard/commit/f15bdf6)).
- Expanded the Google Cloud Storage pack to match `gcloud alpha storage` and `gcloud beta storage` release tracks ([a68ad66](https://github.com/Dicklesworthstone/destructive_command_guard/commit/a68ad66)).
- Refreshed the pattern-audit document after the storage.gcs keyword widening ([dc02ff4](https://github.com/Dicklesworthstone/destructive_command_guard/commit/dc02ff4)).
- Hardened the real Codex E2E harness so relative `--dcg-binary` paths are canonicalized before hook configuration, and missing option values fail with a setup error instead of shifting later arguments ([cd1b612](https://github.com/Dicklesworthstone/destructive_command_guard/commit/cd1b612), [d11de4d](https://github.com/Dicklesworthstone/destructive_command_guard/commit/d11de4d)).

## [v0.4.6](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.4.6) -- 2026-05-01 [Release]

Release 0.4.6 completed the larger post-v0.4.3 hardening wave documented below.

### Security Hardening

- **Railway platform protection pack** — added `platform.railway` to guard Railway CLI and Public API operations that can delete projects, environments, services, volumes, variables, and deployments. Critical rules cover project/environment/service/volume deletion and GraphQL deletion mutations (`projectDelete`, `projectScheduleDelete`, `environmentDelete`, `serviceDelete`, `volumeDelete`, `volumeInstanceDelete`). High-severity rules cover volume detach, variable deletion, database connection variable upserts (`DATABASE_URL`, `PGHOST`, `MYSQL_URL`, `REDIS_URL`, etc.), and deployment removal/stops (`railway down`, `deploymentRemove`, `deploymentStop`). Read-only commands such as `railway status`, `railway list`, `railway service list`, `railway volume list`, and safe GraphQL queries remain allowed.
- **Recursive-force-delete bypass family** (`core.filesystem`): closed seven sibling-bypass families an agent could use after `rm -rf` is blocked.
  - `find ... -delete` on sensitive paths (Critical/High) — closes the `find -delete` path-bypass plus compound, subshell, and path-prefix variants.
  - `unlink <sensitive>` (Critical/High) — POSIX unlink(2) primitive.
  - `truncate -s 0|--size=0|-s -N` on sensitive paths (Critical/High) — in-place zero/shrink.
  - `shred [-u|--remove|-fzu] <sensitive>` (Critical/High) — DoD-style overwrite + optional unlink.
  - `tar --remove-files` on sensitive sources (Critical/High) — archive-then-delete masquerading as an archive operation; order-agnostic flag/source placement; `tar --remove-files -cf /dev/null /etc` (delete-only) blocked.
  - `dd of=<sensitive>` (Critical/High) — file-level overwrite (truncate-equivalent at the dd layer); operand-order agnostic; `dd of=/dev/null` (read-discard) and `dd if=/etc/passwd of=/tmp/passwd.bak` (backup) preserved; device-level dd (`of=/dev/sda`) is `system.disk`'s scope.
  - `mv <sensitive>` (Critical) — closes the canonical cross-segment bypass `mv /etc /tmp/x && rm -rf /tmp/x` where each segment is allowed individually but together destroys `/etc`. Blocks any mv that mentions a sensitive path (source OR destination) including in-place renames within /etc; tmp-family moves remain allowed.
  - Sensitive-source propagation chains (Critical) — blocks phase-1 data-flow bypasses for `cp -a/-al <sensitive> <tmp> && rm -rf <tmp>`, `ln -s <sensitive> <tmp> && rm -rf <tmp>/.`, and `rsync -a <sensitive> <tmp> && rm -rf <tmp>`. The filesystem rm fast-path now parses compound segments so ordinary temp cleanup stays allowed while propagation chains are classified before the rm fallback rules.
  - `> <sensitive>` (Critical) — Bash output redirects (`>`, `>|`, `&>`, `1>`, `2>` with optional `|` force-overwrite) truncate the target file to zero bytes; bare `> /etc/passwd`, `: > /etc/passwd`, `echo > /etc/passwd`, and numbered-FD variants all destroy file content via shell syntax alone (no destructive binary involved). Append (`>>`) is correctly preserved via negative lookbehind. Per scope decision: only the Critical root-home tier ships — a `-general` rule would block legitimate `make > build.log` workflows. Two supporting changes: (a) the `should_fallback_to_full_normalized_keyword_scan` quick-reject helper now fires whenever a redirect operator is present (previously gated on path-prefix normalization), so redirect keywords match outside the executable span; (b) `sanitize_for_pattern_matching` now exits all-args-data masking on redirect operators so `echo > /etc/passwd` no longer hides the destructive target.
- **mkswap rule added to `system.disk`** (`git_safety_guard-8kh4`) — `mkswap /dev/sdb` formats a partition as a swap area with the same blast radius as `mkfs`. Previously slipped through because mkswap is a separate binary and the existing `mkfs(?:\.[a-z0-9]+)?` regex only matched `mkfs.*` variants. Ships with the `mkswap` keyword in PACK_ENTRIES, a destructive `mkswap` rule (High), and a safe `mkswap-check` carve-out for read-only `mkswap --check` inspection.
- **`dcg update` verifies install.sh / install.ps1 before exec** (`git_safety_guard-ythp`) — `self_update_unix` previously did `curl -fsSL <script> | bash -s -- ...`: a tag-pinned but unverified pipe, so a GitHub account compromise that planted a malicious installer at the tag would run unchecked. New flow downloads the script to a tempfile, best-effort fetches `install.sh.sha256` from the matching GitHub Release (`releases/download/<tag>/install.sh.sha256`), verifies via `shasum -a 256 -c`, aborts on mismatch, and only then `bash`-execs the script. Tags published before this change have no `.sha256` artifact: the verifier emits a warning and proceeds (preserving the update path for stale binaries). PowerShell path mirrors the same flow with `Get-FileHash`. CI side: `dist.yml` now publishes `install.sh.sha256` / `install.ps1.sha256` plus matching cosign sigstore bundles for every release.
- **Cross-session graduated-response wiring** (`git_safety_guard-n9j1`) — `history_soft_block` / `history_hard_block` / `history_window` config fields were parsed and merged but never consulted by `determine_graduated_response`. For shell hooks (one process per `Bash` call) the in-process `session_count` never grows past 1, so Standard/Lenient modes never escalated across invocations. Added `determine_graduated_response_with_history` and `EvaluationResult::apply_graduation_with_history_db` that query `HistoryDb::count_command_blocks_in_window(command_hash, history_window_duration)` and escalate Standard/Lenient to SoftBlock/HardBlock when the cross-session count crosses the configured thresholds. Hot-path stays fail-open: any history query error falls back to session-only graduation. New `ResponseConfig::parse_history_window` helper accepts `s` / `m` / `h` / `d` suffixes. 7 new tests including legacy-signature equivalence and unit-parsing coverage.
- **History `inline_params` SQL substitution corruption fix** (`git_safety_guard-tovy`) — `history/schema.rs::inline_params` previously substituted `?N` placeholders via reverse-order `String::replace`. Reversal solved the `?10` vs `?1` ambiguity but did NOT prevent corruption when a substituted value contained text matching an earlier placeholder index (e.g. `params[4] = "?1"` would inject `'?1'` into the SQL, then the subsequent pass would re-substitute it into the value of `?1`). Replaced with a single-pass left-to-right walk that recognizes `?N` only outside single-quoted string literals, parses full digit runs, and writes substituted values to the output without rescanning. 7 new tests including the exact regression case (`params[1] = "?1"`) and SQLite's doubled-quote escape handling.
- **Unified SIGINT shutdown registry** (`git_safety_guard-i5gd`) — `main.rs` previously registered an ad-hoc ctrlc handler that flushed only the `HistoryWriter`. Refactored to a process-wide `SHUTDOWN_ACTIONS` registry: each subsystem with cross-call buffered state registers a flush closure at startup, and the SIGINT handler invokes them in order before `std::process::exit(130)`. Future stores plug in by calling `register_shutdown_action(...)` rather than adding ad-hoc logic to the signal handler.
- **Pending-exceptions JSONL bounded with rotation** (`git_safety_guard-f81d`) — `record_block` previously appended unbounded; long-running automations issuing many allow-once codes turned every `record_block` call into O(N) under an exclusive lock. New `MAX_PENDING_LINES` (10,000) cap triggers archival to `pending.jsonl.1` of the oldest half (with `OpenOptions::append` so prior archives accumulate, not overwrite). Hard `MAX_PENDING_BYTES` (10 MiB) refusal: if the live file is somehow still over that cap, `record_block` returns an error rather than continuing to grow. The hot path is now O(MAX_PENDING_LINES / 2) under the exclusive lock.
- **Bounded config-file reads + system-layer symlink rejection** (`git_safety_guard-tck0`) — `config::load_layer_from_file` and `allowlist::load_allowlist_file` previously called `fs::read_to_string` directly, so a 2 GiB symlinked file would be loaded entirely into memory before parsing failed. New `read_config_file_bounded` helper caps reads at `MAX_CONFIG_BYTES` (1 MiB, well above any sane TOML config) using `Read::take`. The system layer (`/etc/dcg/config.toml` and `AllowlistLayer::System`) additionally refuses to follow symlinks pointing at user-writable targets — a non-root user could otherwise influence privileged config by symlinking it into their home directory. Per-layer trust class is encoded as `ConfigSource::System` vs `Untrusted`.
- **Scan reporting: structured skip detail and missing-path warnings** (`git_safety_guard-jvkm` + `-eug4`) — `ScanReport.summary` now includes two new arrays in addition to the existing `files_skipped` total. `paths_skipped[]` lists top-level user-supplied target paths that didn't exist or were unreadable, with `reason: "path_not_found"` — surfaced via `tracing::warn!` so misconfigured CI invocations no longer silently exit zero with `files_scanned=0`. `skipped[]` records per-file skip detail with a `reason` enum (`metadata_error`, `not_a_regular_file`, `too_large`, `no_extractor`, `read_error`) so operators can distinguish `max-file-size` configuration issues from genuinely-non-script files.
- **Scan-mode heredoc-extraction timeout floor** (`git_safety_guard-s67a`) — `ScanEvalContext::from_config` now floors `heredoc_settings.limits.timeout_ms` at 200ms (`SCAN_HEREDOC_MIN_TIMEOUT_MS`). The hook hot path is a per-Bash-call budget where every microsecond matters; the scan path is offline (`dcg scan .` runs once, deliberately, and doesn't gate command execution). Inheriting the hot-path budget silently dropped matches whose extraction merely brushed the budget. User config values larger than the floor are still honored.
- **Pending-exception short codes are now 6 digits** (`git_safety_guard-suap`) — `short_code_from_hash` was a 5-digit decimal modulo of the trailing 32 bits, giving 100,000 codes and a birthday-paradox 50% collision threshold at ~370 active records. Bumped to 6 digits (1,000,000 codespace) which raises the threshold to ~1,175 active records — well above realistic per-day volume in a 24-hour TTL. `dcg allow-once <code>` and `dcg allowlist revoke <code>` accept legacy 5-digit codes from already-written `pending.jsonl` files.
- **`detached_head_strictness` config knob** (`git_safety_guard-6skk`) — `apply_branch_strictness` previously collapsed `BranchInfo::DetachedHead(_)` to `branch_name=None` and applied `default_strictness`. Detached HEAD typically signals rebase / bisect / checkout-of-tag — exactly the contexts where uncommitted work is most exposed. New `git_awareness.detached_head_strictness` field defaults to `All` (strictest); also configurable via `DCG_GIT_DETACHED_HEAD_STRICTNESS`. Set it to `default_strictness` for the previous loose behavior.
- **Agent detection no longer false-positives on substrings** (`git_safety_guard-bui6`) — `agent_from_process_name` previously used `executable.contains("claude")` / `"aider"` / `"continue"` / `"cursor"` etc., misclassifying any tool whose binary name merely contained an agent name (`claude-explorer`, `myproject-continue`, `cursor-ext`). The new implementation tokenizes the parent-process string on whitespace, takes each token's basename (lower-case, `\` → `/`, last path segment, strip `.exe`), and matches it against an explicit name/alias table. Wrapper invocations like `node /usr/local/bin/codex` continue to detect correctly because each argv token is checked independently.
- **Interactive prompt sanitizes attacker-controlled command** (`git_safety_guard-m1ic`) — `display_prompt` in `src/interactive.rs` now passes the blocked command and reason through `sanitize_for_display` before any styling. The helper strips CSI/OSC/2-byte ESC escapes (preventing terminal-title spoofing, fake prompt boundaries, color injection) and visualizes remaining C0/C1 control bytes as `\xNN` / `\n` / `\r` / `\t` so the human verifier sees the original bytes without the terminal acting on them.
- **system.disk pack promoted to default-on** (`PacksConfig::enabled_pack_ids`) — first-time users with empty config now get `mkfs`/`dd-to-/dev`/`fdisk`/`parted`/`mdadm`/`lvm`/`wipefs` protection without manual enablement. Opt-out via `disabled = ["system.disk"]` (or `disabled = ["system"]`).
- **Strict git pack**: expanded dangerous-command detection for additional destructive git patterns ([6d950f3](https://github.com/Dicklesworthstone/destructive_command_guard/commit/6d950f3), [031e84a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/031e84a))
- Removed safe patterns in strict git pack that created a compound-command bypass ([d6ce202](https://github.com/Dicklesworthstone/destructive_command_guard/commit/d6ce202))
- Podman `rm`/`rmi` combined-flag bypass (e.g. `podman rm -af`) ([d9d23b5](https://github.com/Dicklesworthstone/destructive_command_guard/commit/d9d23b5))

### Hook & Agent Detection

- **Codex CLI PreToolUse hook support**: Codex CLI 0.125.0+ is supported via stable `~/.codex/hooks.json` PreToolUse hooks. dcg detects Codex hook input from the `turn_id` field and uses the strict stderr-deny contract with exit code 2 required by Codex, not the Claude/Gemini JSON-deny payload. The Unix installer writes `~/.codex/hooks.json` when Codex CLI is detected; Windows installs document the manual hook path while PowerShell parity is tracked separately. Closes [#84](https://github.com/Dicklesworthstone/destructive_command_guard/issues/84).
- Hook system expansion with additional interception patterns and strict git pack hardening ([031e84a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/031e84a))
- Disambiguate Claude Code from Gemini in `detect_protocol()` -- closes [#77](https://github.com/Dicklesworthstone/destructive_command_guard/issues/77) ([8815b54](https://github.com/Dicklesworthstone/destructive_command_guard/commit/8815b54))

### Output

- **Rich output is now enabled by default** (`bd-15p0`) — default Cargo builds include the `rich-output` feature and the `rich_rust` renderer, while `cargo build --no-default-features` remains the lean/plain fallback. The unused `legacy-output` Cargo feature placeholder was removed; runtime plain output is still available through `DCG_NO_RICH=1`, `NO_COLOR=1`, CI/non-TTY detection, or `--legacy-output`.

### Maintenance

- Clippy and rustfmt cleanup across CLI, hook, and pack modules ([c26f22d](https://github.com/Dicklesworthstone/destructive_command_guard/commit/c26f22d))
- Test infrastructure: `large_dataset_insertion` test updated to use in-memory DB with manual seeding ([784e356](https://github.com/Dicklesworthstone/destructive_command_guard/commit/784e356))

---

## [v0.4.3](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.4.3) -- 2026-03-14 [Tag]

A large release adding new agent detections, new protection packs, self-healing settings monitoring, and a session-scoped interactive allowlist system.

### Self-Healing & Resilience

- **Real-time `settings.json` overwrite detection and self-healing** -- DCG now watches for external processes silently removing its hook registration and restores it automatically ([708d202](https://github.com/Dicklesworthstone/destructive_command_guard/commit/708d202))
- `dcg setup` command with shell startup hook-removal detection -- closes [#56](https://github.com/Dicklesworthstone/destructive_command_guard/issues/56) ([45db4b7](https://github.com/Dicklesworthstone/destructive_command_guard/commit/45db4b7))
- Shell startup check to detect silently removed DCG hook ([eb06112](https://github.com/Dicklesworthstone/destructive_command_guard/commit/eb06112))
- Prevent duplicate shell check injection on re-runs ([8b70cab](https://github.com/Dicklesworthstone/destructive_command_guard/commit/8b70cab))

### New Protection Packs

- **Supabase database protection pack** -- full CLI coverage including `db push`, `db reset`, `migration repair`, `functions delete`, `secrets unset`, `storage rm`, `projects delete`, and more; `--dry-run` whitelisted as safe ([003a429](https://github.com/Dicklesworthstone/destructive_command_guard/commit/003a429), [3e3ed19](https://github.com/Dicklesworthstone/destructive_command_guard/commit/3e3ed19))

### Agent Detection & Protocol Support

- **Gemini CLI hook protocol support** with improved detection for minimal payloads ([ac6e6ad](https://github.com/Dicklesworthstone/destructive_command_guard/commit/ac6e6ad), [0629a5d](https://github.com/Dicklesworthstone/destructive_command_guard/commit/0629a5d))
- **Augment Code** agent detection ([5917125](https://github.com/Dicklesworthstone/destructive_command_guard/commit/5917125))
- **GitHub Copilot CLI** agent detection ([84bb1a0](https://github.com/Dicklesworthstone/destructive_command_guard/commit/84bb1a0))

### Interactive Allowlist & Session Management

- **Session-scoped allowlist** binding with `session_id` and testable interactive checks ([3533533](https://github.com/Dicklesworthstone/destructive_command_guard/commit/3533533))
- **Interactive allowlist audit system** with collision-resistant backup naming and SQLite schema v6 migration ([c948240](https://github.com/Dicklesworthstone/destructive_command_guard/commit/c948240))
- Project-level hook install and `--no-configure` update flag ([1397a8b](https://github.com/Dicklesworthstone/destructive_command_guard/commit/1397a8b))

### Output & History

- **TOON output format** support, hardened history storage, and improved test infrastructure ([69f60c8](https://github.com/Dicklesworthstone/destructive_command_guard/commit/69f60c8))

### Bug Fixes

- Emit JSON `"ask"` decision for warn-severity matches in hook mode -- closes [#70](https://github.com/Dicklesworthstone/destructive_command_guard/issues/70) ([91f09db](https://github.com/Dicklesworthstone/destructive_command_guard/commit/91f09db))
- Display `custom_paths` packs in `dcg packs` listing -- closes [#57](https://github.com/Dicklesworthstone/destructive_command_guard/issues/57) ([045cfc0](https://github.com/Dicklesworthstone/destructive_command_guard/commit/045cfc0))
- Redis `maxmemory` regex no longer matches `maxmemory-policy` ([1c3c94a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/1c3c94a))
- Missing Redis CONFIG SET rules for `maxmemory`, persistence, and rewrite ([4f0a21a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/4f0a21a))
- ARM64 compilation fix for `uring-fs` (`*const i8` to `*const libc::c_char`) ([7b9bf96](https://github.com/Dicklesworthstone/destructive_command_guard/commit/7b9bf96))
- Installer and CI aligned on `gnu` targets to match existing release binaries ([5e81603](https://github.com/Dicklesworthstone/destructive_command_guard/commit/5e81603))

---

## [v0.4.2](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.4.2) -- 2026-02-23 [Tag]

Stabilization release that resolved 91+ pre-existing test failures.

### Test Suite

- Resolved 91+ pre-existing test failures across the entire test suite ([faf7e0e](https://github.com/Dicklesworthstone/destructive_command_guard/commit/faf7e0e))

### License

- License updated to MIT with OpenAI/Anthropic Rider ([c1200c7](https://github.com/Dicklesworthstone/destructive_command_guard/commit/c1200c7))

---

## [v0.4.1](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.4.1) -- 2026-02-22 [Tag]

First `musl`-based statically linked Linux binary release, plus dependency modernization and publish to crates.io.

### Distribution & Portability

- Switch Linux x86_64 distribution to **musl** for portable, statically linked binaries ([e066687](https://github.com/Dicklesworthstone/destructive_command_guard/commit/e066687))
- Static linking verification for musl builds in CI ([6cdbfc1](https://github.com/Dicklesworthstone/destructive_command_guard/commit/6cdbfc1), [0a6850c](https://github.com/Dicklesworthstone/destructive_command_guard/commit/0a6850c))
- `fsqlite` dependencies switched from local paths to crates.io v0.1.0 ([9dc695b](https://github.com/Dicklesworthstone/destructive_command_guard/commit/9dc695b))
- `rich_rust` dependency updated from pre-release/git ref to crates.io v0.2.0 ([83d4abf](https://github.com/Dicklesworthstone/destructive_command_guard/commit/83d4abf))
- crates.io keyword limit compliance (max 5) ([0a46ef7](https://github.com/Dicklesworthstone/destructive_command_guard/commit/0a46ef7))

### CLI Improvements

- `dcg pack-info` shows patterns by default; new `--json` and `--no-patterns` flags ([48e303e](https://github.com/Dicklesworthstone/destructive_command_guard/commit/48e303e))

### Bug Fixes

- Binary content detection for Unicode; FTS rowid sync; regex engine fallback ([acc2f2c](https://github.com/Dicklesworthstone/destructive_command_guard/commit/acc2f2c))
- macOS `CursorUIViewService` filtered from Cursor IDE detection ([970f62f](https://github.com/Dicklesworthstone/destructive_command_guard/commit/970f62f))
- Migrate all branch references from `master` to `main`; fix quote-stripping in normalizer ([920d785](https://github.com/Dicklesworthstone/destructive_command_guard/commit/920d785))
- History writer migrated to thread-local DB; updated `rand` API ([4d1b3c7](https://github.com/Dicklesworthstone/destructive_command_guard/commit/4d1b3c7))

### Testing

- Comprehensive unit tests for output modules ([b97f50a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/b97f50a))

---

## [v0.4.0](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.4.0) -- 2026-02-10 [Release]

Major release adding GitHub Copilot CLI hook support, installer improvements, and automated packaging triggers.

### Agent Integration

- **GitHub Copilot CLI hook support** and installer integration ([7385931](https://github.com/Dicklesworthstone/destructive_command_guard/commit/7385931))
- Timeout protection and user feedback for agent scanning during install ([37c9123](https://github.com/Dicklesworthstone/destructive_command_guard/commit/37c9123))

### Distribution

- `repository_dispatch` triggers for homebrew-tap and scoop-bucket automated packaging ([b5482b4](https://github.com/Dicklesworthstone/destructive_command_guard/commit/b5482b4))

### Evaluator

- Evaluator refactored to consolidate external pack checking into core evaluation ([fea7d6a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/fea7d6a))
- Build ordered pack list and keyword index after external packs are loaded ([314e591](https://github.com/Dicklesworthstone/destructive_command_guard/commit/314e591))

### Bug Fixes

- All available subcommands now appear in `dcg --help` output ([23f3301](https://github.com/Dicklesworthstone/destructive_command_guard/commit/23f3301))

---

## [v0.3.0](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.3.0) -- 2026-02-02 [Release]

Large feature release introducing robot mode, rich terminal output via `rich_rust`, golden testing, expanded packs, and agent-specific profiles.

### Robot Mode & Machine-Readable Output

- **Robot mode** with structured JSON output and machine-readable exit codes (`dcg test --robot`) ([e576883](https://github.com/Dicklesworthstone/destructive_command_guard/commit/e576883))
- Robot mode API documentation ([34506dd](https://github.com/Dicklesworthstone/destructive_command_guard/commit/34506dd))
- Schema versioning and metadata in `TestOutput` JSON ([b7a6d6d](https://github.com/Dicklesworthstone/destructive_command_guard/commit/b7a6d6d))

### Rich Terminal Output (`rich_rust` Integration)

- `rich_rust` dependency with DcgConsole wrapper and rich theme bridge ([ae39947](https://github.com/Dicklesworthstone/destructive_command_guard/commit/ae39947), [c881a75](https://github.com/Dicklesworthstone/destructive_command_guard/commit/c881a75))
- Tables migrated to `rich_rust` ([328107a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/328107a))
- Enhanced `doctor`, `packs`, and `stats` commands with rich terminal output ([02b5086](https://github.com/Dicklesworthstone/destructive_command_guard/commit/02b5086), [ea39323](https://github.com/Dicklesworthstone/destructive_command_guard/commit/ea39323))
- Tree visualization for `dcg explain` ([e538399](https://github.com/Dicklesworthstone/destructive_command_guard/commit/e538399), [2b8780d](https://github.com/Dicklesworthstone/destructive_command_guard/commit/2b8780d))
- CLI output control flags for legacy and color modes ([fdda44f](https://github.com/Dicklesworthstone/destructive_command_guard/commit/fdda44f))

### Golden Testing

- Golden JSON tests framework for deterministic output validation ([0b0ca97](https://github.com/Dicklesworthstone/destructive_command_guard/commit/0b0ca97))
- Robot framework test fixtures ([cbf74da](https://github.com/Dicklesworthstone/destructive_command_guard/commit/cbf74da))

### Pack System Expansion

- Detailed explanations added to all destructive patterns ([e775c2b](https://github.com/Dicklesworthstone/destructive_command_guard/commit/e775c2b))
- Expanded allowlist rules for safe command patterns ([db272dc](https://github.com/Dicklesworthstone/destructive_command_guard/commit/db272dc))
- External pack loading from `custom_paths` wired into the evaluator ([bea17d0](https://github.com/Dicklesworthstone/destructive_command_guard/commit/bea17d0), [a2cabc5](https://github.com/Dicklesworthstone/destructive_command_guard/commit/a2cabc5))
- Expanded `system.disk` pack with mdadm, btrfs, LVM, and dmsetup patterns ([56df75a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/56df75a))

### Agent Profiles

- **Agent-specific profiles and trust levels** (Epic 9) -- auto-detect AI coding agent and apply tailored settings ([77571ba](https://github.com/Dicklesworthstone/destructive_command_guard/commit/77571ba))

### Misc

- Configurable verification methods for interactive prompts ([23618ac](https://github.com/Dicklesworthstone/destructive_command_guard/commit/23618ac))
- OpenCode added to supported tools list ([4473419](https://github.com/Dicklesworthstone/destructive_command_guard/commit/4473419))

### Bug Fixes

- macOS config path: check XDG-style `~/.config/dcg` first ([ceffdf5](https://github.com/Dicklesworthstone/destructive_command_guard/commit/ceffdf5))
- External packs marked as always-enabled in listing ([7821773](https://github.com/Dicklesworthstone/destructive_command_guard/commit/7821773))
- Iteration limit added to prevent unbounded wrapper stripping in normalizer ([d342171](https://github.com/Dicklesworthstone/destructive_command_guard/commit/d342171))
- CI/TERM=dumb detection for plain text fallback output ([47b4ddd](https://github.com/Dicklesworthstone/destructive_command_guard/commit/47b4ddd))

---

## [v0.2.15](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.2.15) -- 2026-01-20 [Release]

CI fix release.

### Bug Fixes

- Run only lib tests in dist workflow to avoid missing binary errors ([6489d2b](https://github.com/Dicklesworthstone/destructive_command_guard/commit/6489d2b))

---

## [v0.2.14](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.2.14) -- 2026-01-20 [Tag]

Version bump and formatting for release pipeline.

### Maintenance

- Bump version to 0.2.14 and apply `cargo fmt` ([6d67502](https://github.com/Dicklesworthstone/destructive_command_guard/commit/6d67502))

---

## [v0.2.13](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.2.13) -- 2026-01-20 [Tag]

Massive feature batch covering the MCP server, CI scan extractors, self-update mechanism, SARIF output, rich TUI, custom packs, and dozens of new security pack enrichments.

### MCP Server & Agent Integration

- **MCP server mode** (`dcg mcp`) for direct agent integration via the Model Context Protocol ([b372d99](https://github.com/Dicklesworthstone/destructive_command_guard/commit/b372d99))
- Hook output enriched with `ruleId`, `severity`, and `remediation` fields ([b439cd4](https://github.com/Dicklesworthstone/destructive_command_guard/commit/b439cd4))
- Agent ergonomics test suite ([0ebc72f](https://github.com/Dicklesworthstone/destructive_command_guard/commit/0ebc72f))
- Machine-readable DCG documentation added to AGENTS.md ([871f929](https://github.com/Dicklesworthstone/destructive_command_guard/commit/871f929))

### Structured Output Formats

- **SARIF 2.1.0 output format** for security tool and CI integration ([4a4c09e](https://github.com/Dicklesworthstone/destructive_command_guard/commit/4a4c09e), [17f2040](https://github.com/Dicklesworthstone/destructive_command_guard/commit/17f2040))
- Standardized error code system (DCG-XXXX) ([4f87561](https://github.com/Dicklesworthstone/destructive_command_guard/commit/4f87561))
- JSON Schema (Draft 2020-12) for all DCG output formats ([8c7601c](https://github.com/Dicklesworthstone/destructive_command_guard/commit/8c7601c))
- `--format json` support for `test` and `packs` commands ([f9db962](https://github.com/Dicklesworthstone/destructive_command_guard/commit/f9db962))

### Rich Terminal Rendering

- **Rich terminal rendering** -- denial boxes, progress bars, tables, and TUI denial integration ([a0aaf42](https://github.com/Dicklesworthstone/destructive_command_guard/commit/a0aaf42), [f9986e0](https://github.com/Dicklesworthstone/destructive_command_guard/commit/f9986e0))
- Span highlighting with caret-style terminal formatter for denial output ([32aaa18](https://github.com/Dicklesworthstone/destructive_command_guard/commit/32aaa18), [ad2ac66](https://github.com/Dicklesworthstone/destructive_command_guard/commit/ad2ac66))

### Self-Update & Installer

- **Native Rust self-update mechanism** with version rollback and background notification ([f8a8a15](https://github.com/Dicklesworthstone/destructive_command_guard/commit/f8a8a15), [d0e1066](https://github.com/Dicklesworthstone/destructive_command_guard/commit/d0e1066))
- `--check` flag for version checking ([c4f4f64](https://github.com/Dicklesworthstone/destructive_command_guard/commit/c4f4f64))
- **Sigstore cosign signing** added to release workflow ([45c8109](https://github.com/Dicklesworthstone/destructive_command_guard/commit/45c8109))
- Installer: sigstore verification, Cursor detection, preflight checks, version-check idempotency ([2a597b6](https://github.com/Dicklesworthstone/destructive_command_guard/commit/2a597b6), [1ab0b5b](https://github.com/Dicklesworthstone/destructive_command_guard/commit/1ab0b5b))
- Installer: checksum verification with `--no-verify` flag ([616db4a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/616db4a))
- Installer: `uninstall.sh` script with agent hook removal ([c3d3eff](https://github.com/Dicklesworthstone/destructive_command_guard/commit/c3d3eff))
- Installer: Aider auto-configuration, Continue detection (unsupported status), Codex CLI detection (unsupported status) ([0a06a82](https://github.com/Dicklesworthstone/destructive_command_guard/commit/0a06a82), [8d07940](https://github.com/Dicklesworthstone/destructive_command_guard/commit/8d07940), [067b28a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/067b28a))

### Custom Pack System

- **Custom pack system** with external YAML loading (`custom_paths` in config) ([0e4bc64](https://github.com/Dicklesworthstone/destructive_command_guard/commit/0e4bc64), [f87aade](https://github.com/Dicklesworthstone/destructive_command_guard/commit/f87aade))
- Regex engine analysis and pack validation utilities ([fa9400f](https://github.com/Dicklesworthstone/destructive_command_guard/commit/fa9400f))

### Scan Mode Extractors

- CircleCI extractor (`.circleci/config.yml`) ([1a3b232](https://github.com/Dicklesworthstone/destructive_command_guard/commit/1a3b232))
- Azure Pipelines extractor ([80d4cda](https://github.com/Dicklesworthstone/destructive_command_guard/commit/80d4cda))
- Dockerfile extractor improvements ([302e35f](https://github.com/Dicklesworthstone/destructive_command_guard/commit/302e35f))
- GitLab CI extractor tests ([3316733](https://github.com/Dicklesworthstone/destructive_command_guard/commit/3316733))

### Pack Enrichment

- Comprehensive severity levels and extended explanations across all packs ([86b6b9a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/86b6b9a), [8dafbe3](https://github.com/Dicklesworthstone/destructive_command_guard/commit/8dafbe3))
- Explanations added to DNS, Payment, database, infrastructure, Kubernetes, container, CI/CD, backup, and API gateway packs ([82064d4](https://github.com/Dicklesworthstone/destructive_command_guard/commit/82064d4), [42ed80b](https://github.com/Dicklesworthstone/destructive_command_guard/commit/42ed80b), [c07e4f9](https://github.com/Dicklesworthstone/destructive_command_guard/commit/c07e4f9))
- **MySQL pack** with comprehensive destructive patterns ([81b0ca8](https://github.com/Dicklesworthstone/destructive_command_guard/commit/81b0ca8))
- Suggestions added for Docker, Kubernetes, MySQL, and system permissions packs ([26dcc3b](https://github.com/Dicklesworthstone/destructive_command_guard/commit/26dcc3b), [1b16ef0](https://github.com/Dicklesworthstone/destructive_command_guard/commit/1b16ef0), [5f76ba0](https://github.com/Dicklesworthstone/destructive_command_guard/commit/5f76ba0))

### CLI Enhancements

- Verbosity controls, shell completions, and `DCG_FORMAT` env var ([f545d4d](https://github.com/Dicklesworthstone/destructive_command_guard/commit/f545d4d))
- Rule-level analytics queries and suggestion audit tracking ([0a1b7e5](https://github.com/Dicklesworthstone/destructive_command_guard/commit/0a1b7e5), [017a94b](https://github.com/Dicklesworthstone/destructive_command_guard/commit/017a94b))
- Git branch detection module ([6bb91f9](https://github.com/Dicklesworthstone/destructive_command_guard/commit/6bb91f9))
- `DetailedEvaluationResult` and `evaluate_detailed()` API ([bb93259](https://github.com/Dicklesworthstone/destructive_command_guard/commit/bb93259))
- Config parser for new allowlist schema ([876beff](https://github.com/Dicklesworthstone/destructive_command_guard/commit/876beff))

### Security

- Backslash and quote obfuscation bypass detection ([8eaeaaa](https://github.com/Dicklesworthstone/destructive_command_guard/commit/8eaeaaa))
- Safe pattern bypass prevention for compound commands ([e85a495](https://github.com/Dicklesworthstone/destructive_command_guard/commit/e85a495))
- Heredoc scanning: skip non-executing targets (cat, tee, etc.) ([4be0358](https://github.com/Dicklesworthstone/destructive_command_guard/commit/4be0358))
- Here-string (`<<<`) masking for non-executing commands ([831d637](https://github.com/Dicklesworthstone/destructive_command_guard/commit/831d637))

### Bug Fixes

- Docker-compose extractor quote handling for embedded commands ([90c01a0](https://github.com/Dicklesworthstone/destructive_command_guard/commit/90c01a0))
- UTF-8 safe string handling in update and denial modules ([c62ec3e](https://github.com/Dicklesworthstone/destructive_command_guard/commit/c62ec3e))
- History FTS rebuild wrapped in transaction for atomicity ([82ee415](https://github.com/Dicklesworthstone/destructive_command_guard/commit/82ee415))
- CI blockers resolved for release builds ([999b9b1](https://github.com/Dicklesworthstone/destructive_command_guard/commit/999b9b1))

---

## [v0.2.12](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.2.12) -- 2026-01-15 [Tag]

Internal rename of the `telemetry` module to `history`.

### Refactoring

- Complete `telemetry` to `history` module rename across the codebase ([ddfc15d](https://github.com/Dicklesworthstone/destructive_command_guard/commit/ddfc15d))

---

## [v0.2.11](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.2.11) -- 2026-01-15 [Tag]

Introduces the full command history system and auto-configuration of agent hooks.

### Command History System

- **Command history system** with stats, export, and per-pack analysis (`dcg history stats`, `dcg history export`) ([59a33b1](https://github.com/Dicklesworthstone/destructive_command_guard/commit/59a33b1))
- Comprehensive history module integration tests ([c7802cc](https://github.com/Dicklesworthstone/destructive_command_guard/commit/c7802cc))

### Installer & Agent Configuration

- Installer auto-configures Claude Code and Gemini CLI hooks with detailed feedback ([512c2d3](https://github.com/Dicklesworthstone/destructive_command_guard/commit/512c2d3))

### Performance

- Aho-Corasick quick-reject in `sanitize_for_pattern_matching` for faster false-positive elimination ([6c8afc6](https://github.com/Dicklesworthstone/destructive_command_guard/commit/6c8afc6))

### Testing

- Security regression tests for normalization, safe pattern, and Windows bypasses ([f7324e2](https://github.com/Dicklesworthstone/destructive_command_guard/commit/f7324e2))

---

## [v0.2.10](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.2.10) -- 2026-01-15 [Release]

Security hardening, performance improvements, and the history pruning command.

### Command History

- **History pruning** command ([06c6ea7](https://github.com/Dicklesworthstone/destructive_command_guard/commit/06c6ea7))
- `DCG_TELEMETRY_*` env vars renamed to `DCG_HISTORY_*` ([d44bde6](https://github.com/Dicklesworthstone/destructive_command_guard/commit/d44bde6))

### Security & Correctness

- Tier 1 bypass fixed for inline scripts with attached quotes (e.g. `bash -c"..."`) ([2890891](https://github.com/Dicklesworthstone/destructive_command_guard/commit/2890891))
- Inline interpreter detection improved to avoid false positives on echoed commands ([3b426b0](https://github.com/Dicklesworthstone/destructive_command_guard/commit/3b426b0))
- Potential stack overflow in recursive heredoc scanning limited to depth 50 ([a8f24b0](https://github.com/Dicklesworthstone/destructive_command_guard/commit/a8f24b0))
- Quoted secrets with spaces now handled in redaction ([a04f570](https://github.com/Dicklesworthstone/destructive_command_guard/commit/a04f570))

### Bug Fixes

- `xargs` regex robustness, simulated limits, and OOM protection ([77fa5fb](https://github.com/Dicklesworthstone/destructive_command_guard/commit/77fa5fb))
- Inline code detection improved for context module ([8d1ce05](https://github.com/Dicklesworthstone/destructive_command_guard/commit/8d1ce05))

---

## [v0.2.9](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.2.9) -- 2026-01-14 [Release]

Codebase-wide rename from `telemetry` to `history` and Redis secret redaction.

### Refactoring

- Complete `telemetry` to `history` rename throughout codebase ([d0b2976](https://github.com/Dicklesworthstone/destructive_command_guard/commit/d0b2976))

### Bug Fixes

- Redis `user:password` URL pattern added to secret redaction ([0d61117](https://github.com/Dicklesworthstone/destructive_command_guard/commit/0d61117))

---

## [v0.2.8](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.2.8) -- 2026-01-14 [Tag]

Introduces the telemetry/history subsystem with persistent SQLite storage, CLI subcommands, secret redaction, and extensive normalizer hardening.

### Telemetry / History Subsystem

- **Telemetry CLI** subcommands for querying persistent command history ([fc2a7a8](https://github.com/Dicklesworthstone/destructive_command_guard/commit/fc2a7a8), [2e4ea76](https://github.com/Dicklesworthstone/destructive_command_guard/commit/2e4ea76))
- **Secret redaction patterns** for telemetry storage ([dbe7159](https://github.com/Dicklesworthstone/destructive_command_guard/commit/dbe7159))
- Telemetry database migrations and config options ([15e3587](https://github.com/Dicklesworthstone/destructive_command_guard/commit/15e3587), [bb95341](https://github.com/Dicklesworthstone/destructive_command_guard/commit/bb95341))
- Comprehensive E2E test framework for telemetry ([13d1701](https://github.com/Dicklesworthstone/destructive_command_guard/commit/13d1701))

### Installer & Agent Configuration

- Claude Code `SKILL.md` for automatic capability discovery ([6f44dc7](https://github.com/Dicklesworthstone/destructive_command_guard/commit/6f44dc7))
- Installer auto-configures Claude Code and Gemini CLI idempotently ([3b8fc5f](https://github.com/Dicklesworthstone/destructive_command_guard/commit/3b8fc5f))

### Normalizer & Context Hardening

- Sanitize `git grep`/`ag`/`ack` search patterns to prevent false positives ([cf0565a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/cf0565a), [299df4b](https://github.com/Dicklesworthstone/destructive_command_guard/commit/299df4b))
- Harden allowlist/pending exception parsing ([49fda98](https://github.com/Dicklesworthstone/destructive_command_guard/commit/49fda98))
- Avoid panics in production paths ([3e678b5](https://github.com/Dicklesworthstone/destructive_command_guard/commit/3e678b5))
- Apply scan globs after directory expansion ([82a7639](https://github.com/Dicklesworthstone/destructive_command_guard/commit/82a7639))
- Honor project pack overrides ([bcc9a20](https://github.com/Dicklesworthstone/destructive_command_guard/commit/bcc9a20))
- Handle path-prefixed wrappers, env quoted assignments, Dockerfile exec continuations, HCL block comments, inline YAML commas ([326ab3a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/326ab3a), [81fcc2e](https://github.com/Dicklesworthstone/destructive_command_guard/commit/81fcc2e), [65d0fa6](https://github.com/Dicklesworthstone/destructive_command_guard/commit/65d0fa6), [3880cf3](https://github.com/Dicklesworthstone/destructive_command_guard/commit/3880cf3), [c4ba22f](https://github.com/Dicklesworthstone/destructive_command_guard/commit/c4ba22f))
- Skip GitHub Actions `env`/`with` blocks during scan extraction ([9f6eab9](https://github.com/Dicklesworthstone/destructive_command_guard/commit/9f6eab9))

### Bug Fixes

- TMPDIR shell default value syntax in safe path detection ([4a970b8](https://github.com/Dicklesworthstone/destructive_command_guard/commit/4a970b8))
- `is_expired` made fail-closed on invalid timestamps ([84e607c](https://github.com/Dicklesworthstone/destructive_command_guard/commit/84e607c))
- CI failures in E2E, scan-regression, and coverage jobs ([f7a4d53](https://github.com/Dicklesworthstone/destructive_command_guard/commit/f7a4d53), [dc82f6a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/dc82f6a))

---

## [v0.2.7](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.2.7) -- 2026-01-12 [Release]

Memory leak fix and version alignment.

### Bug Fixes

- Full pipeline memory test constrained to core packs to prevent leaks ([d8b1376](https://github.com/Dicklesworthstone/destructive_command_guard/commit/d8b1376))

---

## [v0.2.6](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.2.6) -- 2026-01-12 [Release]

CI fix for macOS Intel builds.

### CI / Distribution

- macOS Intel builds moved to `macos-15-intel` runner (deprecation of `macos-13`) ([46c20d7](https://github.com/Dicklesworthstone/destructive_command_guard/commit/46c20d7))

---

## [v0.2.5](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.2.5) -- 2026-01-12 [Release]

Memory test stabilization.

### Bug Fixes

- Warm up pipeline before leak check to avoid false positives ([02c0169](https://github.com/Dicklesworthstone/destructive_command_guard/commit/02c0169))

---

## [v0.2.4](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.2.4) -- 2026-01-12 [Release]

Lockfile pin for CI stability.

### Bug Fixes

- Pin `ciborium` to 0.2.2 in lockfile ([9f454c6](https://github.com/Dicklesworthstone/destructive_command_guard/commit/9f454c6))

---

## [v0.2.3](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.2.3) -- 2026-01-12 [Release]

Default config fix.

### Bug Fixes

- Enable common packs on default config load ([23fd149](https://github.com/Dicklesworthstone/destructive_command_guard/commit/23fd149))

---

## [v0.2.2](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.2.2) -- 2026-01-12 [Release]

Formatting fix.

### Maintenance

- Align confidence tests with rustfmt ([534d1ef](https://github.com/Dicklesworthstone/destructive_command_guard/commit/534d1ef))

---

## [v0.2.1](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.2.1) -- 2026-01-12 [Release]

Installer improvements with Gemini CLI support, binary size reduction, and portability fixes.

### Installer & Agent Support

- **Gemini CLI** support in installer with proper tool name and error handling ([3769dab](https://github.com/Dicklesworthstone/destructive_command_guard/commit/3769dab))
- Auto-configure Claude Code/Codex and detect predecessor tools ([9929f7d](https://github.com/Dicklesworthstone/destructive_command_guard/commit/9929f7d))
- `--easy-mode` promoted as the recommended install method ([75de506](https://github.com/Dicklesworthstone/destructive_command_guard/commit/75de506))

### Performance

- Binary size reduced 69% by trimming tree-sitter parsers ([d11670e](https://github.com/Dicklesworthstone/destructive_command_guard/commit/d11670e))

### Scanning & Detection

- Confidence tiering for warn-by-default patterns ([b31b4010](https://github.com/Dicklesworthstone/destructive_command_guard/commit/b31b4010))
- Quote-aware heredoc operator detection ([4d20d9e](https://github.com/Dicklesworthstone/destructive_command_guard/commit/4d20d9e))
- Docker-compose extraction allowed without keywords ([c90a56b](https://github.com/Dicklesworthstone/destructive_command_guard/commit/c90a56b))
- Per-pack reference documentation generator ([56db566](https://github.com/Dicklesworthstone/destructive_command_guard/commit/56db566))

### Bug Fixes

- Installer portability improvements for BSD/macOS systems ([9f89544](https://github.com/Dicklesworthstone/destructive_command_guard/commit/9f89544))
- UTF-8 boundary panic prevented in confidence/operator detection ([44389a3](https://github.com/Dicklesworthstone/destructive_command_guard/commit/44389a3))
- Heredoc error message line numbers corrected ([d4b98b5](https://github.com/Dicklesworthstone/destructive_command_guard/commit/d4b98b5))
- Explain hint added to block messages ([156de92](https://github.com/Dicklesworthstone/destructive_command_guard/commit/156de92))
- Inline code context detection for attached `-c` flags ([b10c480](https://github.com/Dicklesworthstone/destructive_command_guard/commit/b10c480))

---

## [v0.2.0](https://github.com/Dicklesworthstone/destructive_command_guard/releases/tag/v0.2.0) -- 2026-01-09 [Tag]

Foundational release representing the first tagged version of DCG with a mature feature set. Built over 300+ commits in two days of intensive multi-agent development.

### Core Detection Engine

- **Modular pack system** with 49+ security packs covering: core git/filesystem, databases (PostgreSQL, MySQL, Redis, MongoDB, SQLite), Kubernetes (kubectl, Helm, Kustomize), Docker/Podman/Compose, cloud providers (AWS, GCP, Azure), Terraform/Pulumi/Ansible, CI/CD (GitHub Actions, Jenkins, CircleCI, GitLab CI), CDN (CloudFront, Cloudflare Workers, Fastly), DNS (Route53, Cloudflare), backup tools (restic, rclone, borg, Velero), load balancers (ELB, nginx, HAProxy, Traefik), secrets management (Vault, AWS Secrets, Doppler, 1Password), monitoring (Datadog, Prometheus, Splunk, PagerDuty), email services (SES, SendGrid, Mailgun, Postmark), API gateways (Kong, Apigee, AWS API Gateway), search engines (Elasticsearch, Algolia, Meilisearch, OpenSearch), messaging (Kafka, RabbitMQ, NATS, SQS/SNS), storage (S3, GCS, MinIO, Azure Blob), feature flags (LaunchDarkly, Split, Unleash, Flipt), and payments (Stripe, Braintree, Square) ([f04ae36](https://github.com/Dicklesworthstone/destructive_command_guard/commit/f04ae36aaecc027b7666504cd5aa7e0c2d922dda))
- **Aho-Corasick keyword prefilter** + per-pack `RegexSet` fast path for O(n) matching
- **Lazy regex compilation** with `LazyFancyRegex` -- patterns compiled on first use only
- **Pack-aware quick reject** -- skip entire packs when no keywords match ([635bb97](https://github.com/Dicklesworthstone/destructive_command_guard/commit/635bb97))
- **CompiledOverrides** for precompiled config regexes in the evaluator hot path ([2f2a979](https://github.com/Dicklesworthstone/destructive_command_guard/commit/2f2a979))

### Heredoc & Inline Script Scanning

- **Two-tier heredoc detection** -- Tier 1 fast path for common patterns, Tier 2 AST-based content extraction ([1ca7745](https://github.com/Dicklesworthstone/destructive_command_guard/commit/1ca7745), [891722e](https://github.com/Dicklesworthstone/destructive_command_guard/commit/891722e))
- **AST pattern matching layer** for destructive operations in Python, Ruby, JavaScript, TypeScript, Perl, Go, Bash ([2ae7517](https://github.com/Dicklesworthstone/destructive_command_guard/commit/2ae7517))
- Language detection with priority-based signals ([f9f1228](https://github.com/Dicklesworthstone/destructive_command_guard/commit/f9f1228))
- Configurable heredoc scanning behavior ([81d9bde](https://github.com/Dicklesworthstone/destructive_command_guard/commit/81d9bde))
- Go language support for heredoc AST scanning ([a0a89bd](https://github.com/Dicklesworthstone/destructive_command_guard/commit/a0a89bd))

### Smart Context Detection

- **Execution-context classification** -- distinguishes data contexts (strings, comments, grep patterns) from execution contexts ([14cb23a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/14cb23a), [e829144](https://github.com/Dicklesworthstone/destructive_command_guard/commit/e829144))
- **Safe String-Argument Registry** v1 for reducing false positives on non-executing patterns ([341f24b](https://github.com/Dicklesworthstone/destructive_command_guard/commit/341f24b))
- `sanitize_for_pattern_matching` integration for false-positive immunity ([55561a1](https://github.com/Dicklesworthstone/destructive_command_guard/commit/55561a1))

### CLI & User Interface

- **Explain mode** -- `dcg explain "command"` shows matching rules, packs, severity, and trace info ([4b01e6d](https://github.com/Dicklesworthstone/destructive_command_guard/commit/4b01e6d), [7d5a8fb](https://github.com/Dicklesworthstone/destructive_command_guard/commit/7d5a8fb))
- **Scan mode** for CI/CD -- extract and evaluate commands from GitHub Actions, Dockerfiles, Makefiles, shell scripts, docker-compose, and `package.json` ([1d915d5](https://github.com/Dicklesworthstone/destructive_command_guard/commit/1d915d5), [89ef9cd](https://github.com/Dicklesworthstone/destructive_command_guard/commit/89ef9cd))
- **Simulate mode** with output formats and redaction/truncation ([183862b](https://github.com/Dicklesworthstone/destructive_command_guard/commit/183862b))
- Pre-commit hook install/uninstall for scan mode ([c8174c9](https://github.com/Dicklesworthstone/destructive_command_guard/commit/c8174c9))
- Markdown output format for PR comments ([c3428ff](https://github.com/Dicklesworthstone/destructive_command_guard/commit/c3428ff))
- `--explain` and `--format` flags for the test command ([e032fd9](https://github.com/Dicklesworthstone/destructive_command_guard/commit/e032fd9))

### Policy & Allowlist System

- **Decision modes** (deny/warn/log) per rule ([d3e5499](https://github.com/Dicklesworthstone/destructive_command_guard/commit/d3e5499))
- **Severity tagging** for core pack rules ([aeacc38](https://github.com/Dicklesworthstone/destructive_command_guard/commit/aeacc38))
- **Allowlist system** with expiration, conditions, risk acknowledgement, and wildcard pack matching ([0eff234](https://github.com/Dicklesworthstone/destructive_command_guard/commit/0eff234), [58d683e](https://github.com/Dicklesworthstone/destructive_command_guard/commit/58d683e), [78d0eee](https://github.com/Dicklesworthstone/destructive_command_guard/commit/78d0eee))
- **Observe mode** with `observe_until` warn-first rollout window ([d67fe7b](https://github.com/Dicklesworthstone/destructive_command_guard/commit/d67fe7b))
- Allowlist CLI commands ([600549d](https://github.com/Dicklesworthstone/destructive_command_guard/commit/600549d))
- Allow-once audit logging ([d25f44f](https://github.com/Dicklesworthstone/destructive_command_guard/commit/d25f44f))

### Suggestions Engine

- **Suggestions engine** with safer alternative recommendations for all core patterns ([4948d6a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/4948d6a), [53b48e7](https://github.com/Dicklesworthstone/destructive_command_guard/commit/53b48e7))
- Docker, Kubernetes, and database suggestions ([dd525d0](https://github.com/Dicklesworthstone/destructive_command_guard/commit/dd525d0))

### Performance & Resilience

- **Fail-open deadline enforcement** -- configurable timeout budget prevents DCG from blocking workflows ([ef9bb4a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/ef9bb4a))
- **Performance benchmarks** for heredoc detection and core pipeline ([8456045](https://github.com/Dicklesworthstone/destructive_command_guard/commit/8456045), [4ac432e](https://github.com/Dicklesworthstone/destructive_command_guard/commit/4ac432e))
- Performance budget constants and CI enforcement ([2a2b3b1](https://github.com/Dicklesworthstone/destructive_command_guard/commit/2a2b3b1))
- Wrapper prefix stripping module for sudo/env/command normalization ([b2f02b8](https://github.com/Dicklesworthstone/destructive_command_guard/commit/b2f02b8))

### Testing

- **E2E test framework** with comprehensive coverage of CLI flows, hook mode, scan mode, and security regressions ([3d4c216](https://github.com/Dicklesworthstone/destructive_command_guard/commit/3d4c216), [39ee901](https://github.com/Dicklesworthstone/destructive_command_guard/commit/39ee901))
- **Cargo-fuzz harness** with 4 fuzz targets ([530e05f](https://github.com/Dicklesworthstone/destructive_command_guard/commit/530e05f))
- **Property-based tests** for evaluator invariants ([b3b33a4](https://github.com/Dicklesworthstone/destructive_command_guard/commit/b3b33a4))
- Layered allowlist E2E tests ([42c4adb](https://github.com/Dicklesworthstone/destructive_command_guard/commit/42c4adb))
- Hook/CLI evaluator parity tests ([d08105e](https://github.com/Dicklesworthstone/destructive_command_guard/commit/d08105e))
- Coverage threshold enforcement in CI ([d40217a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/d40217a))

### Infrastructure

- **Release automation** and self-updater foundation ([cb9f6b4](https://github.com/Dicklesworthstone/destructive_command_guard/commit/cb9f6b4))
- Cross-platform CI: Linux (x86_64, aarch64), macOS (Intel, Apple Silicon), Windows
- Codecov integration for coverage tracking
- Dependabot configuration for automated dependency updates
- `install.sh` with `--easy-mode` flag, platform auto-detection, and predecessor tool migration

### Bug Fixes

- Regex backtracking panic in `normalize_command` ([4c5be16](https://github.com/Dicklesworthstone/destructive_command_guard/commit/4c5be16))
- Stdin hang on clap parse errors ([17889ce](https://github.com/Dicklesworthstone/destructive_command_guard/commit/17889ce))
- UTF-8 safe preview truncation in AST matcher ([961bc8f](https://github.com/Dicklesworthstone/destructive_command_guard/commit/961bc8f))
- Quoted command-word bypass ([1647112](https://github.com/Dicklesworthstone/destructive_command_guard/commit/1647112))
- Temp-dir path traversal treated as catastrophic in AST matcher ([893887a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/893887a))
- Shell function declaration with spaced parens in scanner ([c19dc2a](https://github.com/Dicklesworthstone/destructive_command_guard/commit/c19dc2a))

---

## Initial Development -- 2026-01-07

The project began as `git_safety_guard`, a focused tool for blocking destructive git commands. It was renamed to **destructive_command_guard** (`dcg`) and expanded into a general-purpose destructive-command interceptor with the modular pack system.

- Initial commit ([1640612](https://github.com/Dicklesworthstone/destructive_command_guard/commit/16406128fc967a305b97f4cd8da1b537a4be7b6f))
- Comprehensive enhancements with colorful output, CI/CD, and tooling ([c686775](https://github.com/Dicklesworthstone/destructive_command_guard/commit/c686775b745b5b81644323eb35df3a8920136f74))
- Rename to `destructive_command_guard` with modular pack system ([f04ae36](https://github.com/Dicklesworthstone/destructive_command_guard/commit/f04ae36aaecc027b7666504cd5aa7e0c2d922dda))

---

## Release Matrix

| Version | Date | Type | Binaries |
|---------|------|------|----------|
| v0.4.3 | 2026-03-14 | Tag only | No |
| v0.4.2 | 2026-02-23 | Tag only | No |
| v0.4.1 | 2026-02-22 | Tag only | No |
| v0.4.0 | 2026-02-10 | **GitHub Release** | Yes |
| v0.3.0 | 2026-02-02 | **GitHub Release** | Yes |
| v0.2.15 | 2026-01-20 | **GitHub Release** | Yes |
| v0.2.14 | 2026-01-20 | Tag only | No |
| v0.2.13 | 2026-01-20 | Tag only | No |
| v0.2.12 | 2026-01-15 | Tag only | No |
| v0.2.11 | 2026-01-15 | Tag only | No |
| v0.2.10 | 2026-01-15 | **GitHub Release** | Yes |
| v0.2.9 | 2026-01-14 | **GitHub Release** | Yes |
| v0.2.8 | 2026-01-14 | Tag only | No |
| v0.2.7 | 2026-01-12 | **GitHub Release** | Yes |
| v0.2.6 | 2026-01-12 | **GitHub Release** | Yes |
| v0.2.5 | 2026-01-12 | **GitHub Release** | Yes |
| v0.2.4 | 2026-01-12 | **GitHub Release** | Yes |
| v0.2.3 | 2026-01-12 | **GitHub Release** | Yes |
| v0.2.2 | 2026-01-12 | **GitHub Release** | Yes |
| v0.2.1 | 2026-01-12 | **GitHub Release** | Yes |
| v0.2.0 | 2026-01-09 | Tag only | No |
