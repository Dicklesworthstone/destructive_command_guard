#!/usr/bin/env bats
# Unit tests for agent configuration functions in install.sh
#
# Tests:
# - Claude Code configuration (configure_claude_code)
# - Gemini CLI configuration (configure_gemini)
# - Configuration idempotency
# - Existing settings preservation

load test_helper

setup() {
    setup_isolated_home
    setup_test_log "$BATS_TEST_NAME"
    extract_install_functions
    extract_uninstall_functions

    # Set default DEST for configuration
    DEST="$TEST_TMPDIR/bin"
    mkdir -p "$DEST"

    # Create mock dcg binary for path references
    cat > "$DEST/dcg" << 'MOCKEOF'
#!/bin/bash
echo "dcg 1.0.0"
MOCKEOF
    chmod +x "$DEST/dcg"
}

teardown() {
    log_test "=== Test completed: $BATS_TEST_NAME (status: $status) ==="
    teardown_isolated_home
}

# ============================================================================
# Claude Code Configuration Tests
# ============================================================================

@test "Claude config directory: install and uninstall honor absolute relative tilde empty and unset" {
    for form in absolute relative tilde home empty unset; do
        case "$form" in
            absolute) export CLAUDE_CONFIG_DIR="$TEST_TMPDIR/absolute config"; expected="$CLAUDE_CONFIG_DIR" ;;
            relative) export CLAUDE_CONFIG_DIR="relative config"; expected="$PWD/relative config" ;;
            tilde) export CLAUDE_CONFIG_DIR='~/alternate config'; expected="$HOME/alternate config" ;;
            home) export CLAUDE_CONFIG_DIR='~'; expected="$HOME" ;;
            empty) export CLAUDE_CONFIG_DIR=''; expected="$HOME/.claude" ;;
            unset) unset CLAUDE_CONFIG_DIR; expected="$HOME/.claude" ;;
        esac
        extract_install_functions
        [ "$(claude_config_dir)" = "$expected" ]
        [ "$CLAUDE_SETTINGS" = "$expected/settings.json" ]
        mkdir -p "$expected"
        printf '%s\n' '{"theme":"dark","hooks":{"PreToolUse":[{"matcher":"Read","hooks":[{"type":"command","command":"unrelated"}]}]}}' > "$expected/settings.json"
        configure_claude_code "$CLAUDE_SETTINGS" "0"
        grep -q 'dcg' "$expected/settings.json"
        extract_uninstall_functions
        unconfigure_claude_code
        ! grep -q 'dcg' "$expected/settings.json"
        grep -q 'dark' "$expected/settings.json"
        grep -q 'unrelated' "$expected/settings.json"
    done
}

make_claude_installer_artifact() {
    CLAUDE_FIXTURE_PAYLOAD="$TEST_TMPDIR/claude-installer-payload"
    CLAUDE_FIXTURE_ARTIFACT="$TEST_TMPDIR/claude-installer.tar"
    mkdir -p "$CLAUDE_FIXTURE_PAYLOAD"
    cat > "$CLAUDE_FIXTURE_PAYLOAD/dcg" <<'EOF'
#!/bin/bash
case "${1:-}" in
    --version) printf 'dcg 9.9.9\n' ;;
    completions) exit 1 ;;
esac
EOF
    chmod +x "$CLAUDE_FIXTURE_PAYLOAD/dcg"
    COPYFILE_DISABLE=1 tar -cf "$CLAUDE_FIXTURE_ARTIFACT" -C "$CLAUDE_FIXTURE_PAYLOAD" dcg
}

run_claude_fixture_installer() {
    run env DCG_SELF_HEAL_HOOK=0 SHELL=/bin/false \
        bash "$INSTALL_SCRIPT" \
            --version v9.9.9 \
            --artifact-url "file://$CLAUDE_FIXTURE_ARTIFACT" \
            --dest "$HOME/.local/bin" \
            --offline --no-verify --no-gum "$@"
}

@test "installer: easy-mode retains fail-closed hook settings through repair and updates (#582)" {
    command -v python3 >/dev/null || skip "python3 not available"
    make_claude_installer_artifact
    mkdir -p "$HOME/.claude"
    cat > "$HOME/.claude/settings.json" <<'EOF'
{
  "theme": "dark",
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "shell-audit", "timeout": 7}]},
      {
        "matcher": "Bash|PowerShell|Monitor",
        "customField": "canonical metadata",
        "hooks": [{"type": "command", "command": "/retired/bin/dcg", "timeout": 15, "onFailure": "block", "statusMessage": "Checking command safety", "async": false}]
      }
    ],
    "PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "post-audit"}]}]
  }
}
EOF
    chmod 600 "$HOME/.claude/settings.json"
    cp "$HOME/.claude/settings.json" "$TEST_TMPDIR/operator.snapshot"

    local pass
    for pass in repair forced installed; do
        case "$pass" in
            repair) run_claude_fixture_installer --easy-mode ;;
            forced) run_claude_fixture_installer --easy-mode --force ;;
            installed) run_claude_fixture_installer --easy-mode --artifact-url "file://$TEST_TMPDIR/not-an-artifact" ;;
        esac
        [ "$status" -eq 0 ]
        python3 - "$HOME/.claude/settings.json" "$TEST_TMPDIR/operator.snapshot" "$HOME/.local/bin/dcg" <<'PY'
import json
import os
import stat
import sys

settings_file, original_file, command = sys.argv[1:]
with open(original_file) as f:
    expected = json.load(f)
entries = expected["hooks"]["PreToolUse"]
guard = entries.pop(1)
guard["hooks"][0]["command"] = command
entries.insert(0, guard)
with open(settings_file) as f:
    actual = json.load(f)
assert actual == expected, actual
assert actual["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"] == "block"
assert stat.S_IMODE(os.stat(settings_file).st_mode) == 0o600
PY
        if [ "$pass" = repair ]; then
            cp "$HOME/.claude/settings.json" "$TEST_TMPDIR/repaired.snapshot"
        else
            cmp -s "$TEST_TMPDIR/repaired.snapshot" "$HOME/.claude/settings.json"
        fi
    done
}

@test "configure_claude_code: current operator hook fields never trigger rewriting (#582)" {
    command -v python3 >/dev/null || skip "python3 not available"
    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"
    cat > "$CLAUDE_SETTINGS" <<EOF
{"hooks":{"PreToolUse":[{"matcher":"Bash|PowerShell|Monitor","hooks":[{"type":"command","command":"$DEST/dcg","timeout":15,"onFailure":"block","statusMessage":"operator guard","async":false,"futureField":{"enabled":false,"count":0,"optional":null,"labels":["one","two"]}}]}]}}
EOF
    cp "$CLAUDE_SETTINGS" "$TEST_TMPDIR/operator.snapshot"
    configure_claude_code "$CLAUDE_SETTINGS" "0"
    [ "$CLAUDE_STATUS" = already ]
    [ -z "$CLAUDE_BACKUP" ]
    cmp -s "$TEST_TMPDIR/operator.snapshot" "$CLAUDE_SETTINGS"
    configure_claude_code "$CLAUDE_SETTINGS" "0"
    [ "$CLAUDE_STATUS" = already ]
    cmp -s "$TEST_TMPDIR/operator.snapshot" "$CLAUDE_SETTINGS"
}

@test "configure_claude_code: repair preserves host fields and refreshes only DCG identity (#582)" {
    command -v python3 >/dev/null || skip "python3 not available"
    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"
    local matcher
    for matcher in Bash 'Bash|PowerShell' 'Bash|PowerShell|Monitor'; do
        python3 - "$CLAUDE_SETTINGS" "$matcher" "$DEST/dcg" <<'PY'
import json
import sys

command = sys.argv[3] if sys.argv[2] == "Bash|PowerShell|Monitor" else "'/old installation/dcg.exe'"
with open(sys.argv[1], "w") as f:
    json.dump({"hooks": {"PreToolUse": [{
        "matcher": sys.argv[2], "customField": "legacy metadata", "hooks": [
            {"type": "prompt", "command": command, "shell": "powershell",
             "timeout": 15, "onFailure": "block", "statusMessage": "operator guard",
             "futureField": {"enabled": False, "count": 0, "optional": None, "labels": ["one", "two"]}},
            {"type": "command", "command": "legacy-audit", "timeout": 7}
        ]
    }]}}, f)
PY
        configure_claude_code "$CLAUDE_SETTINGS" "0"
        [ "$CLAUDE_STATUS" = merged ]
        python3 - "$CLAUDE_SETTINGS" "$DEST/dcg" "$matcher" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    entries = json.load(f)["hooks"]["PreToolUse"]
desired = {
    "type": "command", "command": sys.argv[2], "timeout": 15, "onFailure": "block",
    "statusMessage": "operator guard",
    "futureField": {"enabled": False, "count": 0, "optional": None, "labels": ["one", "two"]}
}
sibling = {"type": "command", "command": "legacy-audit", "timeout": 7}
expected = [{"matcher": "Bash|PowerShell|Monitor", "hooks": [desired]}]
if sys.argv[3] == "Bash|PowerShell|Monitor":
    expected[0]["customField"] = "legacy metadata"
    expected[0]["hooks"].append(sibling)
else:
    expected.append({"matcher": sys.argv[3], "customField": "legacy metadata", "hooks": [sibling]})
assert entries == expected, entries
PY
        cp "$CLAUDE_SETTINGS" "$TEST_TMPDIR/repaired.snapshot"
        configure_claude_code "$CLAUDE_SETTINGS" "0"
        [ "$CLAUDE_STATUS" = already ]
        cmp -s "$TEST_TMPDIR/repaired.snapshot" "$CLAUDE_SETTINGS"
    done
}

@test "configure_claude_code: duplicate registrations retain all nonconflicting operator fields (#582)" {
    command -v python3 >/dev/null || skip "python3 not available"
    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"
    cat > "$CLAUDE_SETTINGS" <<EOF
{
  "permissions": {"allow": ["Read"]},
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash|PowerShell|Monitor", "customField": "canonical metadata", "hooks": [{"type": "command", "command": "$DEST/dcg", "timeout": 15}]},
      {"matcher": "Bash", "customField": "legacy metadata", "hooks": [{"type": "command", "command": "dcg", "onFailure": "block"}, {"type": "command", "command": "legacy-audit", "timeout": 7}]},
      {"matcher": "Bash|PowerShell", "hooks": [{"type": "command", "command": "/old/dcg", "timeout": 15, "statusMessage": "operator guard"}]},
      {"matcher": "Write", "customField": "custom metadata", "hooks": [{"type": "command", "command": "/other/dcg", "async": false}, {"type": "command", "command": "write-audit"}]},
      {"matcher": "Monitor", "hooks": [{"type": "command", "command": "/opt/dcgrep/bin/scan"}, {"type": "command", "command": "dcg-helper"}, {"type": "command", "command": null}, {"type": "command", "command": 42}, {"type": "command", "command": ["opaque"]}, {"type": "command", "command": {"opaque": "keep"}}]}
    ],
    "PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "post-audit"}]}]
  }
}
EOF
    configure_claude_code "$CLAUDE_SETTINGS" "0"
    [ "$CLAUDE_STATUS" = merged ]
    python3 - "$CLAUDE_SETTINGS" "$DEST/dcg" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    actual = json.load(f)
assert actual == {
    "permissions": {"allow": ["Read"]},
    "hooks": {
        "PreToolUse": [
            {"matcher": "Bash|PowerShell|Monitor", "customField": "canonical metadata", "hooks": [{
                "type": "command", "command": sys.argv[2], "timeout": 15, "onFailure": "block",
                "statusMessage": "operator guard", "async": False
            }]},
            {"matcher": "Bash", "customField": "legacy metadata", "hooks": [{"type": "command", "command": "legacy-audit", "timeout": 7}]},
            {"matcher": "Write", "customField": "custom metadata", "hooks": [{"type": "command", "command": "write-audit"}]},
            {"matcher": "Monitor", "hooks": [{"type": "command", "command": "/opt/dcgrep/bin/scan"}, {"type": "command", "command": "dcg-helper"}, {"type": "command", "command": None}, {"type": "command", "command": 42}, {"type": "command", "command": ["opaque"]}, {"type": "command", "command": {"opaque": "keep"}}]}
        ],
        "PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "post-audit"}]}]
    }
}, actual
PY
    cp "$CLAUDE_SETTINGS" "$TEST_TMPDIR/repaired.snapshot"
    configure_claude_code "$CLAUDE_SETTINGS" "0"
    [ "$CLAUDE_STATUS" = already ]
    cmp -s "$TEST_TMPDIR/repaired.snapshot" "$CLAUDE_SETTINGS"
}

@test "configure_claude_code: conflicting duplicate policies fail without replacing valid settings (#582)" {
    command -v python3 >/dev/null || skip "python3 not available"
    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"
    local conflict
    for conflict in onFailure timeout nested boolean-number; do
        python3 - "$CLAUDE_SETTINGS" "$DEST/dcg" "$conflict" <<'PY'
import json
import sys

left = {"type": "command", "command": sys.argv[2], "onFailure": "block"}
right = {"type": "command", "command": "/stale/dcg", "onFailure": "block"}
key, first, second = {
    "onFailure": ("onFailure", "block", "continue"),
    "timeout": ("timeout", 15, 30),
    "nested": ("futureField", {"policy": "strict"}, {"policy": "relaxed"}),
    "boolean-number": ("futureField", False, 0),
}[sys.argv[3]]
left[key], right[key] = first, second
with open(sys.argv[1], "w") as f:
    json.dump({"theme": "dark", "hooks": {"PreToolUse": [
        {"matcher": "Bash|PowerShell|Monitor", "hooks": [left]},
        {"matcher": "Bash", "hooks": [right]}
    ]}}, f)
PY
        cp "$CLAUDE_SETTINGS" "$TEST_TMPDIR/operator.snapshot"
        configure_claude_code "$CLAUDE_SETTINGS" "0"
        [ "$CLAUDE_STATUS" = failed ]
        [ "$AUTO_CONFIGURED" -eq 0 ]
        [ -n "$CLAUDE_FAILURE_REASON" ]
        cmp -s "$TEST_TMPDIR/operator.snapshot" "$CLAUDE_SETTINGS"
    done
}

@test "configure_claude_code: malformed owned hooks fail while preserving operator bytes (#582)" {
    command -v python3 >/dev/null || skip "python3 not available"
    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"
    local shape
    for shape in root hooks pretool canonical legacy duplicate-key nonfinite invalid-utf8; do
        python3 - "$CLAUDE_SETTINGS" "$DEST/dcg" "$shape" <<'PY'
import json
import sys

if sys.argv[3] == "duplicate-key":
    with open(sys.argv[1], "w") as f:
        f.write('{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/old/dcg","onFailure":"block","onFailure":"continue"}]}]}}')
    raise SystemExit(0)
if sys.argv[3] == "nonfinite":
    with open(sys.argv[1], "w") as f:
        f.write('{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/old/dcg","onFailure":"block","timeout":NaN}]}]}}')
    raise SystemExit(0)
if sys.argv[3] == "invalid-utf8":
    with open(sys.argv[1], "wb") as f:
        f.write(b'{"theme":"\xff"}')
    raise SystemExit(0)
guard = {"matcher": "Bash|PowerShell|Monitor", "hooks": [{
    "type": "command", "command": sys.argv[2], "timeout": 15, "onFailure": "block"
}]}
fixtures = {
    "root": [],
    "hooks": {"hooks": None},
    "pretool": {"hooks": {"PreToolUse": {"guard": guard}}},
    "canonical": {"hooks": {"PreToolUse": [guard, {"matcher": "Bash|PowerShell|Monitor", "hooks": None}]}},
    "legacy": {"hooks": {"PreToolUse": [guard, {"matcher": "Bash", "hooks": {"bad": "shape"}}]}},
}
with open(sys.argv[1], "w") as f:
    json.dump(fixtures[sys.argv[3]], f)
PY
        cp "$CLAUDE_SETTINGS" "$TEST_TMPDIR/operator.snapshot"
        configure_claude_code "$CLAUDE_SETTINGS" "0"
        [ "$CLAUDE_STATUS" = failed ]
        cmp -s "$TEST_TMPDIR/operator.snapshot" "$CLAUDE_SETTINGS"
    done
}

@test "configure_claude_code: atomic repair preserves a symlink and target permissions (#582)" {
    command -v python3 >/dev/null || skip "python3 not available"
    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    local managed_settings="$TEST_TMPDIR/managed settings.json"
    mkdir -p "$HOME/.claude"
    printf '%s\n' '{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/old/dcg","timeout":15,"onFailure":"block"}]}]}}' > "$managed_settings"
    chmod 640 "$managed_settings"
    ln -s "$managed_settings" "$CLAUDE_SETTINGS"
    cp "$managed_settings" "$TEST_TMPDIR/operator.snapshot"
    configure_claude_code "$CLAUDE_SETTINGS" "0"
    [ "$CLAUDE_STATUS" = merged ]
    [ -L "$CLAUDE_SETTINGS" ]
    [ "$(readlink "$CLAUDE_SETTINGS")" = "$managed_settings" ]
    cmp -s "$TEST_TMPDIR/operator.snapshot" "$CLAUDE_BACKUP"
    python3 - "$managed_settings" "$DEST/dcg" <<'PY'
import json
import os
import stat
import sys
with open(sys.argv[1]) as f:
    entries = json.load(f)["hooks"]["PreToolUse"]
assert entries == [{"matcher": "Bash|PowerShell|Monitor", "hooks": [{
    "type": "command", "command": sys.argv[2], "timeout": 15, "onFailure": "block"
}]}], entries
assert stat.S_IMODE(os.stat(sys.argv[1]).st_mode) == 0o640
PY
    cp "$managed_settings" "$TEST_TMPDIR/repaired.snapshot"
    configure_claude_code "$CLAUDE_SETTINGS" "0"
    [ "$CLAUDE_STATUS" = already ]
    [ -L "$CLAUDE_SETTINGS" ]
    cmp -s "$TEST_TMPDIR/repaired.snapshot" "$managed_settings"

    # An unresolved managed link is not an absent configuration to replace.
    CLAUDE_SETTINGS="$HOME/.claude/dangling.json"
    local missing_settings="$TEST_TMPDIR/missing operator settings.json"
    ln -s "$missing_settings" "$CLAUDE_SETTINGS"
    configure_claude_code "$CLAUDE_SETTINGS" "0"
    [ "$CLAUDE_STATUS" = failed ]
    [ -L "$CLAUDE_SETTINGS" ]
    [ "$(readlink "$CLAUDE_SETTINGS")" = "$missing_settings" ]
    [ ! -e "$missing_settings" ]
}

@test "configure_claude_code: repair and creation quote an unsafe installation path (#582)" {
    command -v python3 >/dev/null || skip "python3 not available"
    DEST="$TEST_TMPDIR/"'install dir "quoted" $(touch escaped-command)'
    mkdir -p "$DEST" "$HOME/.claude"
    local registration
    for registration in stale exact fresh; do
        CLAUDE_SETTINGS="$HOME/.claude/$registration.json"
        if [ "$registration" != fresh ]; then
            python3 - "$CLAUDE_SETTINGS" "$DEST/dcg" "$registration" <<'PY'
import json
import sys
command = sys.argv[2] if sys.argv[3] == "exact" else "/old/dcg"
with open(sys.argv[1], "w") as f:
    json.dump({"hooks": {"PreToolUse": [{"matcher": "Bash|PowerShell|Monitor", "hooks": [{
        "type": "command", "command": command, "timeout": 15, "onFailure": "block"
    }]}]}}, f)
PY
        fi
        configure_claude_code "$CLAUDE_SETTINGS" "0"
        if [ "$registration" = fresh ]; then
            [ "$CLAUDE_STATUS" = created ]
        else
            [ "$CLAUDE_STATUS" = merged ]
        fi
        python3 - "$CLAUDE_SETTINGS" "$DEST/dcg" "$registration" <<'PY'
import json
import shlex
import sys
with open(sys.argv[1]) as f:
    entries = json.load(f)["hooks"]["PreToolUse"]
assert len(entries) == 1, entries
assert entries[0]["matcher"] == "Bash|PowerShell|Monitor"
hook = entries[0]["hooks"][0]
assert shlex.split(hook["command"]) == [sys.argv[2]], hook
if sys.argv[3] != "fresh":
    assert hook["onFailure"] == "block"
    assert hook["timeout"] == 15
PY
        [ ! -e "$PWD/escaped-command" ]
        cp "$CLAUDE_SETTINGS" "$TEST_TMPDIR/repaired.snapshot"
        configure_claude_code "$CLAUDE_SETTINGS" "0"
        [ "$CLAUDE_STATUS" = already ]
        cmp -s "$TEST_TMPDIR/repaired.snapshot" "$CLAUDE_SETTINGS"
    done
}

@test "configure_claude_code: read and publication failures leave the previous valid file intact (#582)" {
    command -v python3 >/dev/null || skip "python3 not available"
    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"
    printf '%s\n' '{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/old/dcg","timeout":15,"onFailure":"block"}]}]}}' > "$CLAUDE_SETTINGS"
    chmod 600 "$CLAUDE_SETTINGS"
    cp "$CLAUDE_SETTINGS" "$TEST_TMPDIR/operator.snapshot"
    export DCG_TEST_REAL_PYTHON
    DCG_TEST_REAL_PYTHON="$(command -v python3)"
    cat > "$TEST_TMPDIR/bin/python3" <<'EOF'
#!/bin/bash
exec "$DCG_TEST_REAL_PYTHON" -c '
import builtins
import os
import sys
sys.argv = sys.argv[1:]
if os.environ["DCG_TEST_SETTINGS_FAILURE"] == "read":
    real_open = builtins.open
    def fail_read(path, mode="r", *args, **kwargs):
        if os.fspath(path) == sys.argv[1] and "r" in mode:
            raise OSError("injected settings read failure")
        return real_open(path, mode, *args, **kwargs)
    builtins.open = fail_read
else:
    def fail_replace(*args, **kwargs):
        raise OSError("injected settings publication failure")
    os.replace = fail_replace
exec(compile(sys.stdin.read(), "<installer-config>", "exec"))
' "$@"
EOF
    chmod +x "$TEST_TMPDIR/bin/python3"
    hash -r
    export DCG_TEST_SETTINGS_FAILURE
    for DCG_TEST_SETTINGS_FAILURE in read publication; do
        configure_claude_code "$CLAUDE_SETTINGS" "0"
        [ "$CLAUDE_STATUS" = failed ]
        [ "$AUTO_CONFIGURED" -eq 0 ]
        [ -n "$CLAUDE_FAILURE_REASON" ]
        cmp -s "$TEST_TMPDIR/operator.snapshot" "$CLAUDE_SETTINGS"
        "$DCG_TEST_REAL_PYTHON" - "$CLAUDE_SETTINGS" <<'PY'
import json
import os
import stat
import sys
with open(sys.argv[1]) as f:
    hook = json.load(f)["hooks"]["PreToolUse"][0]["hooks"][0]
assert hook["onFailure"] == "block"
assert hook["timeout"] == 15
assert stat.S_IMODE(os.stat(sys.argv[1]).st_mode) == 0o600
PY
    done
}

@test "configure_claude_code: backup failure cannot overwrite the previous valid settings (#582)" {
    command -v python3 >/dev/null || skip "python3 not available"
    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"
    printf '%s\n' '{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/old/dcg","timeout":15,"onFailure":"block"}]}]}}' > "$CLAUDE_SETTINGS"
    cp "$CLAUDE_SETTINGS" "$TEST_TMPDIR/operator.snapshot"
    cat > "$TEST_TMPDIR/bin/cp" <<'EOF'
#!/bin/bash
printf '%s\n' 'injected settings backup failure' >&2
exit 1
EOF
    chmod +x "$TEST_TMPDIR/bin/cp"
    hash -r
    configure_claude_code "$CLAUDE_SETTINGS" "0"
    [ "$CLAUDE_STATUS" = failed ]
    [ "$AUTO_CONFIGURED" -eq 0 ]
    [ -n "$CLAUDE_FAILURE_REASON" ]
    cmp -s "$TEST_TMPDIR/operator.snapshot" "$CLAUDE_SETTINGS"
}

@test "installer: CLAUDE_CONFIG_DIR creates active settings and reconfigures an installed version" {
    command -v python3 >/dev/null || skip "python3 not available"
    make_claude_installer_artifact
    mkdir -p "$HOME/.claude"
    printf '%s\n' '{"sentinel":"default","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/default/dcg"}]}]}}' > "$HOME/.claude/settings.json"
    cp "$HOME/.claude/settings.json" "$TEST_TMPDIR/default.snapshot"

    export CLAUDE_CONFIG_DIR="$TEST_TMPDIR/active Claude"
    run_claude_fixture_installer
    [ "$status" -eq 0 ]
    [[ "$output" == *"Created $CLAUDE_CONFIG_DIR/settings.json"* ]]
    grep -qF '"matcher": "Bash|PowerShell|Monitor"' "$CLAUDE_CONFIG_DIR/settings.json"
    grep -qF "$HOME/.local/bin/dcg" "$CLAUDE_CONFIG_DIR/settings.json"
    cmp -s "$TEST_TMPDIR/default.snapshot" "$HOME/.claude/settings.json"
    cp "$CLAUDE_CONFIG_DIR/settings.json" "$TEST_TMPDIR/active.snapshot"

    # The installed version is reused without reading another artifact. Hook
    # configuration must still run, including when the active directory changes.
    run_claude_fixture_installer --artifact-url "file://$TEST_TMPDIR/not-an-artifact"
    [ "$status" -eq 0 ]
    cmp -s "$TEST_TMPDIR/active.snapshot" "$CLAUDE_CONFIG_DIR/settings.json"

    export CLAUDE_CONFIG_DIR="$TEST_TMPDIR/opted-out Claude"
    run_claude_fixture_installer --no-configure --artifact-url "file://$TEST_TMPDIR/not-an-artifact"
    [ "$status" -eq 0 ]
    [ ! -e "$CLAUDE_CONFIG_DIR/settings.json" ]

    export CLAUDE_CONFIG_DIR="$TEST_TMPDIR/second active Claude"
    run_claude_fixture_installer --artifact-url "file://$TEST_TMPDIR/not-an-artifact"
    [ "$status" -eq 0 ]
    grep -qF "$HOME/.local/bin/dcg" "$CLAUDE_CONFIG_DIR/settings.json"
    cmp -s "$TEST_TMPDIR/default.snapshot" "$HOME/.claude/settings.json"

    export CLAUDE_CONFIG_DIR="$TEST_TMPDIR/"$'active-newline\n'
    run_claude_fixture_installer --artifact-url "file://$TEST_TMPDIR/not-an-artifact"
    [ "$status" -eq 0 ]
    grep -qF "$HOME/.local/bin/dcg" "$CLAUDE_CONFIG_DIR/settings.json"
    [ ! -e "$TEST_TMPDIR/active-newline" ]
}

@test "installer and uninstaller: Claude directory forms preserve settings and unrelated hooks" {
    command -v python3 >/dev/null || skip "python3 not available"
    make_claude_installer_artifact
    local -a directories=(
        'relative Claude'
        '~/tilde Claude'
        '~'
        ''
        '~someone/$(touch should-not-execute)'
        $'trailing-newline\n'
    )
    local -a settings_paths=(
        "$PWD/relative Claude/settings.json"
        "$HOME/tilde Claude/settings.json"
        "$HOME/settings.json"
        "$HOME/.claude/settings.json"
        "$PWD/~someone/\$(touch should-not-execute)/settings.json"
        "$PWD/"$'trailing-newline\n/settings.json'
    )
    local index settings
    for index in "${!directories[@]}"; do
        export CLAUDE_CONFIG_DIR="${directories[$index]}"
        settings="${settings_paths[$index]}"
        mkdir -p "${settings%/*}"
        printf '%s\n' '{"sentinel":"keep settings","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/other-hook"}]}],"Stop":[{"hooks":[{"type":"command","command":"/stop-hook"}]}]}}' > "$settings"

        run_claude_fixture_installer
        [ "$status" -eq 0 ]
        python3 - "$settings" "$HOME/.local/bin/dcg" <<'PY'
import json
import sys
with open(sys.argv[1]) as f:
    settings = json.load(f)
commands = [hook["command"] for entry in settings["hooks"]["PreToolUse"] for hook in entry["hooks"]]
assert commands.count(sys.argv[2]) == 1, commands
assert commands.count("/other-hook") == 1, commands
assert settings["sentinel"] == "keep settings"
assert settings["hooks"]["Stop"][0]["hooks"][0]["command"] == "/stop-hook"
PY

        unconfigure_claude_code
        python3 - "$settings" <<'PY'
import json
import sys
with open(sys.argv[1]) as f:
    settings = json.load(f)
commands = [hook["command"] for entry in settings["hooks"]["PreToolUse"] for hook in entry["hooks"]]
assert commands == ["/other-hook"], commands
assert settings["sentinel"] == "keep settings"
assert settings["hooks"]["Stop"][0]["hooks"][0]["command"] == "/stop-hook"
PY
    done
    [ ! -e "$PWD/should-not-execute" ]
}

@test "installer: source build configures relative CLAUDE_CONFIG_DIR from invocation cwd" {
    make_claude_installer_artifact
    export CLAUDE_CONFIG_DIR='source-build Claude'
    export RUSTUP_INIT_SKIP=1
    export MOCK_DCG_SOURCE_BINARY="$CLAUDE_FIXTURE_PAYLOAD/dcg"
    export MOCK_DCG_BUILD_CWD="$TEST_TMPDIR/build-cwd"
    cat > "$TEST_TMPDIR/bin/git" <<'EOF'
#!/bin/bash
[ "$1" = clone ] || exit 91
for destination in "$@"; do :; done
mkdir -p "$destination"
EOF
    cat > "$TEST_TMPDIR/bin/cargo" <<'EOF'
#!/bin/bash
[ "$*" = 'build --release' ] || exit 92
printf '%s\n' "$PWD" > "$MOCK_DCG_BUILD_CWD"
mkdir -p target/release
cp "$MOCK_DCG_SOURCE_BINARY" target/release/dcg
EOF
    chmod +x "$TEST_TMPDIR/bin/git" "$TEST_TMPDIR/bin/cargo"

    run_claude_fixture_installer --from-source
    [ "$status" -eq 0 ]
    [ -f "$MOCK_DCG_BUILD_CWD" ]
    [ "$(cat "$MOCK_DCG_BUILD_CWD")" != "$PWD" ]
    grep -qF "$HOME/.local/bin/dcg" "$PWD/source-build Claude/settings.json"
    [ ! -e "$HOME/.claude/settings.json" ]

    export CLAUDE_CONFIG_DIR='source-build opted-out Claude'
    run_claude_fixture_installer --from-source --force --no-configure
    [ "$status" -eq 0 ]
    [ ! -e "$PWD/source-build opted-out Claude/settings.json" ]
}

@test "installer: CLAUDE_CONFIG_DIR preserves the default predecessor when invoked from HOME" {
    make_claude_installer_artifact
    local default_script="$HOME/.claude/hooks/git_safety_guard.py"
    local project_script="$TEST_WORKDIR/.claude/hooks/git_safety_guard.py"
    mkdir -p "$HOME/.claude/hooks"
    printf 'print("default predecessor must survive")\n' > "$default_script"
    printf '%s\n' '{"sentinel":"default","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/default/dcg"}]}]}}' > "$HOME/.claude/settings.json"
    cp "$default_script" "$TEST_TMPDIR/default-predecessor.snapshot"
    cp "$HOME/.claude/settings.json" "$TEST_TMPDIR/default-settings.snapshot"

    export CLAUDE_CONFIG_DIR="$TEST_TMPDIR/active Claude"
    cd "$HOME" || return 1
    run_claude_fixture_installer
    [ "$status" -eq 0 ]
    cmp -s "$TEST_TMPDIR/default-predecessor.snapshot" "$default_script"
    cmp -s "$TEST_TMPDIR/default-settings.snapshot" "$HOME/.claude/settings.json"
    grep -qF "$HOME/.local/bin/dcg" "$CLAUDE_CONFIG_DIR/settings.json"

    # A genuinely separate project hook remains eligible for the existing
    # predecessor migration; only an alias of the inactive default is excluded.
    mkdir -p "${project_script%/*}"
    printf 'print("project predecessor")\n' > "$project_script"
    cd "$TEST_WORKDIR" || return 1
    run_claude_fixture_installer
    [ "$status" -eq 0 ]
    [ ! -e "$project_script" ]
    cmp -s "$TEST_TMPDIR/default-predecessor.snapshot" "$default_script"
    cmp -s "$TEST_TMPDIR/default-settings.snapshot" "$HOME/.claude/settings.json"
}

@test "configure_claude_code: creates settings.json when directory missing" {
    log_test "Testing Claude Code configuration with missing directory..."

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"

    # Directory doesn't exist yet
    [ ! -d "$HOME/.claude" ]

    configure_claude_code "$CLAUDE_SETTINGS" "0"

    log_test "Settings file exists: $([ -f "$CLAUDE_SETTINGS" ] && echo yes || echo no)"
    log_test "Settings content: $(cat "$CLAUDE_SETTINGS" 2>/dev/null || echo 'N/A')"

    [ -f "$CLAUDE_SETTINGS" ]
    grep -q "dcg" "$CLAUDE_SETTINGS"
}

@test "configure_claude_code: creates settings.json with correct hook structure" {
    log_test "Testing Claude Code hook structure..."

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"

    configure_claude_code "$CLAUDE_SETTINGS" "0"

    log_test "Settings content: $(cat "$CLAUDE_SETTINGS")"

    # Check for required structure
    grep -q "PreToolUse" "$CLAUDE_SETTINGS"
    grep -qF '"matcher": "Bash|PowerShell|Monitor"' "$CLAUDE_SETTINGS"
    grep -q "dcg" "$CLAUDE_SETTINGS"
}

@test "configure_claude_code: preserves existing settings" {
    log_test "Testing Claude Code existing settings preservation..."

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"

    # Create existing settings with other content
    cat > "$CLAUDE_SETTINGS" << 'EOF'
{
  "theme": "dark",
  "fontSize": 14,
  "someOtherSetting": true
}
EOF

    log_test "Initial settings: $(cat "$CLAUDE_SETTINGS")"

    configure_claude_code "$CLAUDE_SETTINGS" "0"

    log_test "Final settings: $(cat "$CLAUDE_SETTINGS")"

    # Should have dcg hook
    grep -q "dcg" "$CLAUDE_SETTINGS"

    # Should preserve existing settings (python3 merge should keep them)
    # Note: This depends on python3 being available for merge
    if command -v python3 &>/dev/null; then
        grep -q "theme" "$CLAUDE_SETTINGS"
        grep -q "dark" "$CLAUDE_SETTINGS"
    fi
}

@test "configure_claude_code: is idempotent" {
    log_test "Testing Claude Code config idempotency..."

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"

    # Create settings with dcg hook already present under the canonical matcher
    cat > "$CLAUDE_SETTINGS" << EOF
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Monitor",
        "hooks": [
          {"type": "command", "command": "$DEST/dcg"}
        ]
      }
    ]
  }
}
EOF

    local before
    before=$(cat "$CLAUDE_SETTINGS")
    log_test "Before: $before"

    configure_claude_code "$CLAUDE_SETTINGS" "0"

    local after
    after=$(cat "$CLAUDE_SETTINGS")
    log_test "After: $after"

    # CLAUDE_STATUS should be "already"
    [ "$CLAUDE_STATUS" = "already" ]
    [ "$after" = "$before" ]
}

@test "configure_claude_code: migrates both legacy shell matchers (#226, #529)" {
    log_test "Testing Claude Code legacy matcher migration..."
    command -v python3 &>/dev/null || skip "python3 not available"

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"

    # Both historical registrations must migrate, even when their dcg path
    # is current and first. Sibling hooks retain their original scope.
    local legacy_matcher
    for legacy_matcher in 'Bash' 'Bash|PowerShell'; do
        cat > "$CLAUDE_SETTINGS" << EOF
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "$legacy_matcher",
        "customField": "keep-metadata",
        "hooks": [
          {"type": "command", "command": "$DEST/dcg"},
          {"type": "command", "command": "atuin history start", "timeout": 7}
        ]
      }
    ]
  }
}
EOF

        configure_claude_code "$CLAUDE_SETTINGS" "0"

        log_test "Matcher: $legacy_matcher CLAUDE_STATUS: $CLAUDE_STATUS"
        log_test "After: $(cat "$CLAUDE_SETTINGS")"

        # A legacy entry must be migrated, never reported as already current.
        [ "$CLAUDE_STATUS" = "merged" ]

        python3 - "$CLAUDE_SETTINGS" "$DEST/dcg" "$legacy_matcher" <<'PY'
import json
import sys

settings_file, dcg_path, legacy_matcher = sys.argv[1:4]
with open(settings_file, "r") as f:
    settings = json.load(f)

entries = settings["hooks"]["PreToolUse"]
commands = [
    hook.get("command")
    for entry in entries
    for hook in entry.get("hooks", [])
    if isinstance(hook, dict)
]

# Exactly one dcg hook, hoisted first, including Monitor script coverage.
assert commands.count(dcg_path) == 1, commands
assert entries[0]["matcher"] == "Bash|PowerShell|Monitor", entries
assert entries[0]["hooks"][0]["command"] == dcg_path, entries
# The user's own hook keeps its matcher, entry metadata, and hook metadata.
legacy_entries = [e for e in entries if e.get("matcher") == legacy_matcher]
assert len(legacy_entries) == 1, entries
assert legacy_entries[0]["customField"] == "keep-metadata", entries
assert legacy_entries[0]["hooks"] == [
    {"type": "command", "command": "atuin history start", "timeout": 7}
], entries
PY

        # Re-running settles: the migrated shape is now current.
        local before
        before=$(cat "$CLAUDE_SETTINGS")
        configure_claude_code "$CLAUDE_SETTINGS" "0"
        [ "$CLAUDE_STATUS" = "already" ]
        [ "$(cat "$CLAUDE_SETTINGS")" = "$before" ]
    done
}

@test "configure_claude_code: collapses mixed current and legacy dcg registrations (#529)" {
    log_test "Testing Claude Code duplicate matcher migration..."
    command -v python3 &>/dev/null || skip "python3 not available"

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"
    cat > "$CLAUDE_SETTINGS" << EOF
{
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash|PowerShell|Monitor", "hooks": [{"type": "command", "command": "$DEST/dcg"}]},
      {"matcher": "Bash|PowerShell", "hooks": [{"type": "command", "command": "/opt/old/dcg"}]},
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "dcg"}]},
      {"matcher": "Monitor", "customField": "keep-monitor", "hooks": [{"type": "command", "command": "monitor-audit"}]},
      {"matcher": "Write", "hooks": [{"type": "command", "command": "write-audit"}]}
    ],
    "PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "post-audit"}]}]
  },
  "theme": "dark"
}
EOF

    configure_claude_code "$CLAUDE_SETTINGS" "0"
    [ "$CLAUDE_STATUS" = "merged" ]
    python3 - "$CLAUDE_SETTINGS" "$DEST/dcg" <<'PY'
import json
import sys

with open(sys.argv[1], "r") as f:
    settings = json.load(f)
entries = settings["hooks"]["PreToolUse"]
assert entries == [
    {"matcher": "Bash|PowerShell|Monitor", "hooks": [{"type": "command", "command": sys.argv[2]}]},
    {"matcher": "Monitor", "customField": "keep-monitor", "hooks": [{"type": "command", "command": "monitor-audit"}]},
    {"matcher": "Write", "hooks": [{"type": "command", "command": "write-audit"}]},
], entries
assert settings["hooks"]["PostToolUse"] == [
    {"matcher": "Bash", "hooks": [{"type": "command", "command": "post-audit"}]}
], settings
assert settings["theme"] == "dark", settings
PY

    configure_claude_code "$CLAUDE_SETTINGS" "0"
    [ "$CLAUDE_STATUS" = "already" ]
}

@test "configure_claude_code: does not duplicate hooks" {
    log_test "Testing Claude Code no duplicate hooks..."

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"
    echo '{}' > "$CLAUDE_SETTINGS"

    # Configure twice
    configure_claude_code "$CLAUDE_SETTINGS" "0"
    configure_claude_code "$CLAUDE_SETTINGS" "0"

    log_test "Final settings: $(cat "$CLAUDE_SETTINGS")"

    # Count dcg occurrences in command fields
    local dcg_count
    dcg_count=$(grep -o '"command".*dcg' "$CLAUDE_SETTINGS" | wc -l)
    log_test "dcg command count: $dcg_count"

    # Second call should detect already configured
    [ "$dcg_count" -le 1 ]
}

@test "configure_claude_code: reorders current dcg hook to first" {
    log_test "Testing Claude Code reorders existing dcg hook to first..."
    command -v python3 &>/dev/null || skip "python3 not available"

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"

    cat > "$CLAUDE_SETTINGS" << EOF
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Monitor",
        "hooks": [
          {"type": "command", "command": "atuin history start"},
          {"type": "command", "command": "$DEST/dcg"}
        ]
      }
    ]
  }
}
EOF

    configure_claude_code "$CLAUDE_SETTINGS" "0"

    log_test "CLAUDE_STATUS: $CLAUDE_STATUS"
    log_test "After: $(cat "$CLAUDE_SETTINGS")"

    [ "$CLAUDE_STATUS" = "merged" ]
    python3 - "$CLAUDE_SETTINGS" "$DEST/dcg" <<'PY'
import json
import sys

settings_file, dcg_path = sys.argv[1:3]
with open(settings_file, "r") as f:
    settings = json.load(f)

commands = [
    hook.get("command")
    for entry in settings["hooks"]["PreToolUse"]
    for hook in entry.get("hooks", [])
    if isinstance(hook, dict)
]

assert commands[0] == dcg_path, commands
assert commands.count(dcg_path) == 1, commands
assert "atuin history start" in commands, commands
PY
}

@test "configure_claude_code: does not treat dcg substring commands as installed" {
    log_test "Testing Claude Code exact dcg command detection..."

    command -v python3 &>/dev/null || skip "python3 not available"

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"

    cat > "$CLAUDE_SETTINGS" << 'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/opt/dcgrep/bin/scan"}
        ]
      }
    ]
  }
}
EOF

    configure_claude_code "$CLAUDE_SETTINGS" "0"

    log_test "CLAUDE_STATUS: $CLAUDE_STATUS"
    log_test "After: $(cat "$CLAUDE_SETTINGS")"

    [ "$CLAUDE_STATUS" = "merged" ]
    python3 - "$CLAUDE_SETTINGS" "$DEST/dcg" <<'PY'
import json
import sys

settings_file, dcg_path = sys.argv[1:3]
with open(settings_file, "r") as f:
    settings = json.load(f)

commands = [
    hook.get("command")
    for entry in settings["hooks"]["PreToolUse"]
    for hook in entry.get("hooks", [])
    if isinstance(hook, dict)
]

assert dcg_path in commands, commands
assert "/opt/dcgrep/bin/scan" in commands, commands
assert commands.count(dcg_path) == 1, commands
PY
}

@test "configure_claude_code: no-python fallback ignores dcg substrings" {
    log_test "Testing Claude Code no-python fallback exact detection..."

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"

    cat > "$CLAUDE_SETTINGS" << 'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/opt/dcgrep/bin/scan"}
        ]
      }
    ]
  }
}
EOF

    local no_python_path="$TEST_TMPDIR/no-python-bin"
    mkdir -p "$no_python_path"
    local tool
    for tool in dirname mkdir cp date grep sed tr rm mv cat; do
        ln -s "$(command -v "$tool")" "$no_python_path/$tool"
    done

    local old_path="$PATH"
    PATH="$no_python_path"
    local rc=0
    configure_claude_code "$CLAUDE_SETTINGS" "0" || rc=$?
    PATH="$old_path"

    log_test "CLAUDE_STATUS: $CLAUDE_STATUS rc=$rc"
    log_test "After: $(cat "$CLAUDE_SETTINGS")"

    [ "$rc" -eq 1 ]
    [ "$CLAUDE_STATUS" = "failed" ]
    grep -qF '/opt/dcgrep/bin/scan' "$CLAUDE_SETTINGS"
    ! grep -qF "$DEST/dcg" "$CLAUDE_SETTINGS"
}

@test "configure_claude_code: no-python fallback recognizes exact dcg hook" {
    log_test "Testing Claude Code no-python fallback exact already-configured state..."

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"

    cat > "$CLAUDE_SETTINGS" << EOF
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Monitor",
        "hooks": [
          {"type": "command", "command": "$DEST/dcg"}
        ]
      }
    ]
  }
}
EOF

    local no_python_path="$TEST_TMPDIR/no-python-bin"
    mkdir -p "$no_python_path"
    local tool
    for tool in dirname mkdir cp date grep sed tr rm mv cat; do
        ln -s "$(command -v "$tool")" "$no_python_path/$tool"
    done

    local old_path="$PATH"
    PATH="$no_python_path"
    local rc=0
    configure_claude_code "$CLAUDE_SETTINGS" "0" || rc=$?
    PATH="$old_path"

    log_test "CLAUDE_STATUS: $CLAUDE_STATUS rc=$rc"

    [ "$rc" -eq 0 ]
    [ "$CLAUDE_STATUS" = "already" ]
}

@test "configure_claude_code: no-python fallback recognizes minified dcg hook" {
    log_test "Testing Claude Code no-python fallback with minified JSON..."

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"
    printf '{"hooks":{"PreToolUse":[{"matcher":"Bash|PowerShell|Monitor","hooks":[{"type":"command","command":"%s"}]}]}}\n' "$DEST/dcg" > "$CLAUDE_SETTINGS"

    local no_python_path="$TEST_TMPDIR/no-python-bin"
    mkdir -p "$no_python_path"
    local tool
    for tool in dirname mkdir cp date grep sed tr rm mv cat; do
        ln -s "$(command -v "$tool")" "$no_python_path/$tool"
    done

    local old_path="$PATH"
    PATH="$no_python_path"
    local rc=0
    configure_claude_code "$CLAUDE_SETTINGS" "0" || rc=$?
    PATH="$old_path"

    log_test "CLAUDE_STATUS: $CLAUDE_STATUS rc=$rc"

    [ "$rc" -eq 0 ]
    [ "$CLAUDE_STATUS" = "already" ]
}

@test "configure_claude_code: no-python fallback rejects misordered dcg hook" {
    log_test "Testing Claude Code no-python fallback does not accept dcg after another hook..."

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"

    cat > "$CLAUDE_SETTINGS" << EOF
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Monitor",
        "hooks": [
          {"type": "command", "command": "atuin history start"},
          {"type": "command", "command": "$DEST/dcg"}
        ]
      }
    ]
  }
}
EOF

    local no_python_path="$TEST_TMPDIR/no-python-bin"
    mkdir -p "$no_python_path"
    local tool
    for tool in dirname mkdir cp date grep sed tr rm mv cat; do
        ln -s "$(command -v "$tool")" "$no_python_path/$tool"
    done

    local old_path="$PATH"
    PATH="$no_python_path"
    local rc=0
    configure_claude_code "$CLAUDE_SETTINGS" "0" || rc=$?
    PATH="$old_path"

    log_test "CLAUDE_STATUS: $CLAUDE_STATUS rc=$rc"
    log_test "After: $(cat "$CLAUDE_SETTINGS")"

    [ "$rc" -eq 1 ]
    [ "$CLAUDE_STATUS" = "failed" ]
    grep -qF 'atuin history start' "$CLAUDE_SETTINGS"
    grep -qF "$DEST/dcg" "$CLAUDE_SETTINGS"
}

@test "configure_claude_code: no-python fallback requires migration for both legacy matchers (#529)" {
    log_test "Testing Claude Code no-python legacy matcher detection..."

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"
    local no_python_path="$TEST_TMPDIR/no-python-bin"
    mkdir -p "$no_python_path"
    local tool
    for tool in dirname mkdir cp date grep sed tr rm mv cat; do
        ln -s "$(command -v "$tool")" "$no_python_path/$tool"
    done

    local legacy_matcher before rc old_path
    old_path="$PATH"
    for legacy_matcher in 'Bash' 'Bash|PowerShell'; do
        printf '{"hooks":{"PreToolUse":[{"matcher":"%s","hooks":[{"type":"command","command":"%s"}]}]}}\n' \
            "$legacy_matcher" "$DEST/dcg" > "$CLAUDE_SETTINGS"
        before=$(cat "$CLAUDE_SETTINGS")

        PATH="$no_python_path"
        rc=0
        configure_claude_code "$CLAUDE_SETTINGS" "0" || rc=$?
        PATH="$old_path"

        log_test "Matcher: $legacy_matcher CLAUDE_STATUS: $CLAUDE_STATUS rc=$rc"
        [ "$rc" -eq 1 ]
        [ "$CLAUDE_STATUS" = "failed" ]
        [[ "$CLAUDE_FAILURE_REASON" == *"python3"* ]]
        [ "$(cat "$CLAUDE_SETTINGS")" = "$before" ]
    done
}

# ============================================================================
# Shared Gemini, Codex, and Posit Assistant Hook Policy Regressions
# ============================================================================

setup_json_policy_host() {
    JSON_POLICY_HOST="$1"
    case "$JSON_POLICY_HOST" in
        gemini)
            JSON_POLICY_SETTINGS="$HOME/.gemini/settings.json"
            JSON_POLICY_EVENT="BeforeTool"
            JSON_POLICY_MATCHER="run_shell_command"
            ;;
        codex)
            JSON_POLICY_SETTINGS="$HOME/.codex/hooks.json"
            JSON_POLICY_EVENT="PreToolUse"
            JSON_POLICY_MATCHER="Bash"
            ;;
        posit)
            JSON_POLICY_SETTINGS="$HOME/.posit/assistant/settings.json"
            JSON_POLICY_EVENT="PreToolUse"
            JSON_POLICY_MATCHER="bash|powershell"
            ;;
    esac
    if [ -n "${2:-}" ]; then
        JSON_POLICY_SETTINGS="${JSON_POLICY_SETTINGS%.json}-$2.json"
    fi
    mkdir -p "$(dirname "$JSON_POLICY_SETTINGS")"
    case "$JSON_POLICY_HOST" in
        gemini) GEMINI_SETTINGS="$JSON_POLICY_SETTINGS" ;;
        codex) CODEX_SETTINGS="$JSON_POLICY_SETTINGS" ;;
        posit) POSIT_ASSISTANT_SETTINGS="$JSON_POLICY_SETTINGS" ;;
    esac
}

configure_json_policy_host() {
    AUTO_CONFIGURED=0
    JSON_POLICY_RETURN=0
    case "$JSON_POLICY_HOST" in
        gemini)
            configure_gemini "$JSON_POLICY_SETTINGS" || JSON_POLICY_RETURN=$?
            JSON_POLICY_STATUS="$GEMINI_STATUS"
            JSON_POLICY_BACKUP="${GEMINI_BACKUP:-}"
            JSON_POLICY_FAILURE_REASON="${GEMINI_FAILURE_REASON:-}"
            ;;
        codex)
            configure_codex || JSON_POLICY_RETURN=$?
            JSON_POLICY_STATUS="$CODEX_STATUS"
            JSON_POLICY_BACKUP="${CODEX_BACKUP:-}"
            JSON_POLICY_FAILURE_REASON="${CODEX_FAILURE_REASON:-}"
            ;;
        posit)
            configure_posit_assistant || JSON_POLICY_RETURN=$?
            JSON_POLICY_STATUS="$POSIT_ASSISTANT_STATUS"
            JSON_POLICY_BACKUP="${POSIT_ASSISTANT_BACKUP:-}"
            JSON_POLICY_FAILURE_REASON="${POSIT_ASSISTANT_FAILURE_REASON:-}"
            ;;
    esac
    log_test "$JSON_POLICY_HOST: status=$JSON_POLICY_STATUS rc=$JSON_POLICY_RETURN reason=$JSON_POLICY_FAILURE_REASON"
}

write_json_policy_fixture() {
    python3 - "$JSON_POLICY_SETTINGS" "$JSON_POLICY_EVENT" "$JSON_POLICY_MATCHER" "$JSON_POLICY_HOST" <<'PY'
import json
import sys

path, event, matcher, host = sys.argv[1:]
guard = {
    "type": "prompt", "command": "'/retired installation/dcg.exe'", "shell": "powershell",
    "timeout": 15, "onFailure": "block", "statusMessage": "operator guard", "async": False,
    "futureField": {"enabled": False, "count": 0, "optional": None, "labels": ["one", "two"]},
}
if host == "gemini":
    guard["name"] = "operator guard"
canonical = {
    "matcher": matcher, "label": "canonical metadata",
    "hooks": [{"type": "command", "command": "shell-audit", "timeout": 7}, guard],
}
if host == "gemini":
    canonical["sequential"] = True
settings = {
    "theme": "dark",
    "hooks": {
        event: [
            {"matcher": "read", "label": "unrelated scope", "hooks": [
                {"type": "command", "command": "/opt/dcgrep/bin/scan", "timeout": 3}
            ]},
            canonical,
            {"matcher": "never", "hooks": []},
        ],
        "AfterTool" if host == "gemini" else "PostToolUse": [
            {"matcher": matcher, "hooks": [{"type": "command", "command": "/other-event/dcg"}]}
        ],
    },
}
with open(path, "w") as f:
    json.dump(settings, f, indent=2)
    f.write("\n")
PY
    chmod 600 "$JSON_POLICY_SETTINGS"
}

assert_json_policy_fixture() {
    python3 - "$JSON_POLICY_SETTINGS" "$1" "$2" "$JSON_POLICY_EVENT" <<'PY'
import json
import os
import shlex
import stat
import sys

path, original, executable, event = sys.argv[1:]
with open(path) as f:
    actual = json.load(f)
with open(original) as f:
    expected = json.load(f)
canonical = expected["hooks"][event].pop(1)
guard = canonical["hooks"].pop(1)
command = actual["hooks"][event][0]["hooks"][0]["command"]
assert shlex.split(command) == [executable], command
guard.update(type="command", command=command)
guard.pop("shell")
canonical["hooks"].insert(0, guard)
expected["hooks"][event].insert(0, canonical)
assert actual == expected, actual
assert actual["hooks"][event][0]["hooks"][0]["onFailure"] == "block"
assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
PY
}

@test "JSON hook policy: easy-mode repairs all three hosts and retains fail-closed settings across updates" {
    command -v python3 >/dev/null || skip "python3 not available"
    make_claude_installer_artifact
    local host pass
    for host in gemini codex posit; do
        setup_json_policy_host "$host"
        write_json_policy_fixture
        cp "$JSON_POLICY_SETTINGS" "$TEST_TMPDIR/$host-original.json"
    done

    for pass in repair forced installed; do
        case "$pass" in
            repair) run_claude_fixture_installer --easy-mode ;;
            forced) run_claude_fixture_installer --easy-mode --force ;;
            installed) run_claude_fixture_installer --easy-mode --artifact-url "file://$TEST_TMPDIR/not-an-artifact" ;;
        esac
        [ "$status" -eq 0 ]
        for host in gemini codex posit; do
            setup_json_policy_host "$host"
            assert_json_policy_fixture "$TEST_TMPDIR/$host-original.json" "$HOME/.local/bin/dcg"
            if [ "$pass" = repair ]; then
                cp "$JSON_POLICY_SETTINGS" "$TEST_TMPDIR/$host-repaired.json"
            else
                cmp -s "$JSON_POLICY_SETTINGS" "$TEST_TMPDIR/$host-repaired.json"
            fi
        done
    done
}

@test "JSON hook policy: repair preserves operator fields group metadata and unrelated scope" {
    command -v python3 >/dev/null || skip "python3 not available"
    local host
    for host in gemini codex posit; do
        setup_json_policy_host "$host"
        write_json_policy_fixture
        cp "$JSON_POLICY_SETTINGS" "$TEST_TMPDIR/$host-original.json"
        configure_json_policy_host
        [ "$JSON_POLICY_STATUS" = merged ]
        [ "$AUTO_CONFIGURED" -eq 1 ]
        assert_json_policy_fixture "$TEST_TMPDIR/$host-original.json" "$DEST/dcg"
        [ -f "$JSON_POLICY_BACKUP" ]
        cmp -s "$JSON_POLICY_BACKUP" "$TEST_TMPDIR/$host-original.json"
        cp "$JSON_POLICY_SETTINGS" "$TEST_TMPDIR/$host-repaired.json"
        configure_json_policy_host
        [ "$JSON_POLICY_STATUS" = already ]
        [ -z "$JSON_POLICY_BACKUP" ]
        cmp -s "$JSON_POLICY_SETTINGS" "$TEST_TMPDIR/$host-repaired.json"
    done
}

@test "JSON hook policy: compatible global duplicates retain scope and later Gemini sequential ordering" {
    command -v python3 >/dev/null || skip "python3 not available"
    local host order
    for host in gemini codex posit; do
        setup_json_policy_host "$host"
        for order in forward reverse; do
            python3 - "$JSON_POLICY_SETTINGS" "$JSON_POLICY_EVENT" "$JSON_POLICY_MATCHER" "$host" "$DEST/dcg" "$order" <<'PY'
import json
import sys

path, event, matcher, host, executable, order = sys.argv[1:]
command = '"' + executable + '"' if host == "posit" else executable
canonical = {"matcher": matcher, "label": "keep canonical", "hooks": [
    {"type": "command", "command": command, "futureField": {"enabled": False}},
    {"type": "command", "command": "canonical-audit"},
]}
legacy = {"matcher": "legacy", "label": "keep legacy", "hooks": [
    {"type": "command", "command": "/retired/dcg", "timeout": 15, "onFailure": "block"},
    {"type": "command", "command": "legacy-audit"},
]}
duplicate = {"matcher": "old-shell", "hooks": [
    {"type": "command", "command": "'/old installation/dcg.exe'", "statusMessage": "operator guard",
     "futureField": {"enabled": False}},
]}
if host == "gemini":
    canonical["sequential"] = False
    duplicate["sequential"] = True
sources = [legacy, duplicate] if order == "forward" else [duplicate, legacy]
with open(path, "w") as f:
    json.dump({"hooks": {event: [canonical] + sources}}, f)
PY
            configure_json_policy_host
            [ "$JSON_POLICY_STATUS" = merged ]
            python3 - "$JSON_POLICY_SETTINGS" "$JSON_POLICY_EVENT" "$JSON_POLICY_MATCHER" "$host" "$DEST/dcg" <<'PY'
import json
import shlex
import sys

path, event, matcher, host, executable = sys.argv[1:]
with open(path) as f:
    entries = json.load(f)["hooks"][event]
guard = entries[0]["hooks"][0]
assert shlex.split(guard["command"]) == [executable]
expected_guard = {
    "type": "command", "command": guard["command"], "timeout": 15, "onFailure": "block",
    "statusMessage": "operator guard", "futureField": {"enabled": False},
}
if host == "gemini":
    expected_guard["name"] = "dcg"
canonical = {"matcher": matcher, "label": "keep canonical", "hooks": [
    expected_guard, {"type": "command", "command": "canonical-audit"},
]}
if host == "gemini":
    canonical["sequential"] = True
assert entries == [canonical, {"matcher": "legacy", "label": "keep legacy", "hooks": [
    {"type": "command", "command": "legacy-audit"},
]}], entries
PY
            cp "$JSON_POLICY_SETTINGS" "$TEST_TMPDIR/$host-repaired.json"
            configure_json_policy_host
            [ "$JSON_POLICY_STATUS" = already ]
            cmp -s "$JSON_POLICY_SETTINGS" "$TEST_TMPDIR/$host-repaired.json"
        done
    done
}

@test "JSON hook policy: conflicting duplicate policies refuse repair without changing bytes" {
    command -v python3 >/dev/null || skip "python3 not available"
    local host conflict
    for host in gemini codex posit; do
        setup_json_policy_host "$host"
        for conflict in onFailure timeout typed-value; do
            python3 - "$JSON_POLICY_SETTINGS" "$JSON_POLICY_EVENT" "$JSON_POLICY_MATCHER" "$host" "$DEST/dcg" "$conflict" <<'PY'
import json
import sys

path, event, matcher, host, executable, conflict = sys.argv[1:]
first = {"type": "command", "command": '"' + executable + '"' if host == "posit" else executable,
         "timeout": 15, "onFailure": "block", "futureField": {"enabled": False}}
second = dict(first, command="/old/dcg")
if conflict == "onFailure":
    second["onFailure"] = "continue"
elif conflict == "timeout":
    second["timeout"] = 30
else:
    second["futureField"] = {"enabled": 0}
with open(path, "w") as f:
    json.dump({"hooks": {event: [
        {"matcher": matcher, "hooks": [first]},
        {"matcher": "legacy", "hooks": [second]},
    ]}}, f)
    f.write("\n")
PY
            cp "$JSON_POLICY_SETTINGS" "$TEST_TMPDIR/$host-conflict.json"
            configure_json_policy_host
            [ "$JSON_POLICY_STATUS" = failed ]
            [ "$AUTO_CONFIGURED" -eq 0 ]
            [ -n "$JSON_POLICY_FAILURE_REASON" ]
            cmp -s "$JSON_POLICY_SETTINGS" "$TEST_TMPDIR/$host-conflict.json"
        done
    done
}

@test "JSON hook policy: strict parsing rejects ambiguous JSON and malformed groups unchanged" {
    command -v python3 >/dev/null || skip "python3 not available"
    local host malformed
    for host in gemini codex posit; do
        setup_json_policy_host "$host"
        for malformed in duplicate-key nonfinite invalid-utf8 malformed-group; do
            python3 - "$JSON_POLICY_SETTINGS" "$JSON_POLICY_EVENT" "$JSON_POLICY_MATCHER" "$host" "$DEST/dcg" "$malformed" <<'PY'
import json
import sys

path, event, matcher, host, executable, malformed = sys.argv[1:]
guard = {"type": "command", "command": '"' + executable + '"' if host == "posit" else executable,
         "timeout": 15, "onFailure": "block"}
entries = [{"matcher": matcher, "hooks": [guard]}]
if malformed == "malformed-group":
    entries.append({"matcher": "legacy", "hooks": None})
if malformed == "nonfinite":
    guard["futureField"] = float("nan")
raw = json.dumps({"hooks": {event: entries}})
if malformed == "duplicate-key":
    raw = raw.replace('"onFailure": "block"', '"onFailure": "block", "onFailure": "continue"')
with open(path, "wb") as f:
    f.write(raw.encode("utf-8"))
    if malformed == "invalid-utf8":
        f.write(b"\xff")
PY
            cp "$JSON_POLICY_SETTINGS" "$TEST_TMPDIR/$host-malformed.json"
            configure_json_policy_host
            [ "$JSON_POLICY_STATUS" = failed ]
            [ "$AUTO_CONFIGURED" -eq 0 ]
            [ -n "$JSON_POLICY_FAILURE_REASON" ]
            cmp -s "$JSON_POLICY_SETTINGS" "$TEST_TMPDIR/$host-malformed.json"
        done
    done
}

@test "JSON hook policy: atomic repair preserves managed symlinks file permissions and backup bytes" {
    command -v python3 >/dev/null || skip "python3 not available"
    local host target
    for host in gemini codex posit; do
        setup_json_policy_host "$host"
        write_json_policy_fixture
        target="$TEST_TMPDIR/$host-managed.json"
        mv "$JSON_POLICY_SETTINGS" "$target"
        ln -s "$target" "$JSON_POLICY_SETTINGS"
        cp "$target" "$TEST_TMPDIR/$host-original.json"
        configure_json_policy_host
        [ "$JSON_POLICY_STATUS" = merged ]
        [ -L "$JSON_POLICY_SETTINGS" ]
        [ "$(readlink "$JSON_POLICY_SETTINGS")" = "$target" ]
        assert_json_policy_fixture "$TEST_TMPDIR/$host-original.json" "$DEST/dcg"
        [ -f "$JSON_POLICY_BACKUP" ]
        cmp -s "$JSON_POLICY_BACKUP" "$TEST_TMPDIR/$host-original.json"
        cp "$target" "$TEST_TMPDIR/$host-repaired.json"
        configure_json_policy_host
        [ "$JSON_POLICY_STATUS" = already ]
        [ -L "$JSON_POLICY_SETTINGS" ]
        cmp -s "$target" "$TEST_TMPDIR/$host-repaired.json"
    done
}

@test "JSON hook policy: read and publication failures retain the previous valid file" {
    command -v python3 >/dev/null || skip "python3 not available"
    export DCG_TEST_REAL_PYTHON
    DCG_TEST_REAL_PYTHON="$(command -v python3)"
    cat > "$TEST_TMPDIR/bin/python3" <<'EOF'
#!/bin/bash
exec "$DCG_TEST_REAL_PYTHON" -c '
import builtins
import os
import sys
sys.argv = sys.argv[1:]
failure = os.environ.get("DCG_TEST_SETTINGS_FAILURE")
if failure == "read":
    real_open = builtins.open
    def fail_read(path, mode="r", *args, **kwargs):
        if not isinstance(path, int) and os.path.realpath(path) == os.environ["DCG_TEST_SETTINGS_TARGET"] and "r" in mode:
            raise OSError("injected settings read failure")
        return real_open(path, mode, *args, **kwargs)
    builtins.open = fail_read
elif failure == "publication":
    def fail_replace(*args, **kwargs):
        raise OSError("injected settings publication failure")
    os.replace = fail_replace
exec(compile(sys.stdin.read(), "<installer-config>", "exec"))
' "$@"
EOF
    chmod +x "$TEST_TMPDIR/bin/python3"
    hash -r
    export DCG_TEST_SETTINGS_FAILURE DCG_TEST_SETTINGS_TARGET
    local host failure
    for host in gemini codex posit; do
        DCG_TEST_SETTINGS_FAILURE=""
        setup_json_policy_host "$host"
        write_json_policy_fixture
        DCG_TEST_SETTINGS_TARGET="$TEST_TMPDIR/$host-managed.json"
        mv "$JSON_POLICY_SETTINGS" "$DCG_TEST_SETTINGS_TARGET"
        ln -s "$DCG_TEST_SETTINGS_TARGET" "$JSON_POLICY_SETTINGS"
        cp "$JSON_POLICY_SETTINGS" "$TEST_TMPDIR/$host-original.json"
        for failure in read publication; do
            DCG_TEST_SETTINGS_FAILURE="$failure"
            configure_json_policy_host
            [ "$JSON_POLICY_STATUS" = failed ]
            [ "$AUTO_CONFIGURED" -eq 0 ]
            [ -n "$JSON_POLICY_FAILURE_REASON" ]
            [ -L "$JSON_POLICY_SETTINGS" ]
            [ "$(readlink "$JSON_POLICY_SETTINGS")" = "$DCG_TEST_SETTINGS_TARGET" ]
            cmp -s "$JSON_POLICY_SETTINGS" "$TEST_TMPDIR/$host-original.json"
            "$DCG_TEST_REAL_PYTHON" - "$JSON_POLICY_SETTINGS" <<'PY'
import os
import stat
import sys
assert stat.S_IMODE(os.stat(sys.argv[1]).st_mode) == 0o600
PY
        done
    done
}

@test "JSON hook policy: fresh and repaired commands safely quote unusual installation paths" {
    command -v python3 >/dev/null || skip "python3 not available"
    local original_dest="$DEST"
    DEST="$TEST_TMPDIR/install with 'single' \"double\" and \$(touch escaped-command)"
    mkdir -p "$DEST"
    cp "$original_dest/dcg" "$DEST/dcg"
    local host fixture
    for host in gemini codex posit; do
        for fixture in fresh repair; do
            setup_json_policy_host "$host" "$fixture"
            if [ "$fixture" = repair ]; then
                write_json_policy_fixture
            fi
            configure_json_policy_host
            if [ "$fixture" = fresh ]; then
                [ "$JSON_POLICY_STATUS" = created ]
            else
                [ "$JSON_POLICY_STATUS" = merged ]
            fi
            python3 - "$JSON_POLICY_SETTINGS" "$JSON_POLICY_EVENT" "$JSON_POLICY_MATCHER" "$host" "$DEST/dcg" "$fixture" <<'PY'
import json
import subprocess
import sys

path, event, matcher, host, executable, fixture = sys.argv[1:]
with open(path) as f:
    entry = json.load(f)["hooks"][event][0]
assert entry["matcher"] == matcher
guard = entry["hooks"][0]
# Ask the host shell to expand the generated command as arguments. Unlike
# Python's shlex, this correctly interprets Posit's escaped dollar signs.
arguments = subprocess.run(
    ["/bin/sh", "-c", r"printf '%s\0' " + guard["command"]], check=True, capture_output=True
)
assert arguments.stdout == executable.encode() + b"\0", arguments.stdout
result = subprocess.run(["/bin/sh", "-c", guard["command"]], check=True, capture_output=True, text=True)
assert result.stdout == "dcg 1.0.0\n", result
if fixture == "repair":
    assert guard["timeout"] == 15 and guard["onFailure"] == "block", guard
elif host == "gemini":
    assert guard["timeout"] == 5000 and guard["name"] == "dcg", guard
elif host == "posit":
    assert guard["timeout"] == 10, guard
PY
            [ ! -e "$TEST_WORKDIR/escaped-command" ]
            cp "$JSON_POLICY_SETTINGS" "$TEST_TMPDIR/$host-$fixture-repaired.json"
            configure_json_policy_host
            [ "$JSON_POLICY_STATUS" = already ]
            cmp -s "$JSON_POLICY_SETTINGS" "$TEST_TMPDIR/$host-$fixture-repaired.json"
        done
    done
}

# ============================================================================
# Gemini CLI Configuration Tests
# ============================================================================

@test "configure_gemini: skips when not installed" {
    log_test "Testing Gemini CLI skips when not installed..."

    GEMINI_SETTINGS="$HOME/.gemini/settings.json"

    # Gemini not installed (no directory, no command)
    configure_gemini "$GEMINI_SETTINGS"

    log_test "GEMINI_STATUS: $GEMINI_STATUS"

    [ "$GEMINI_STATUS" = "skipped" ]
}

@test "configure_gemini: creates settings.json when directory exists" {
    log_test "Testing Gemini CLI configuration..."

    GEMINI_SETTINGS="$HOME/.gemini/settings.json"
    setup_mock_gemini
    rm -f "$GEMINI_SETTINGS"  # Remove the mock settings

    configure_gemini "$GEMINI_SETTINGS"

    log_test "Settings file exists: $([ -f "$GEMINI_SETTINGS" ] && echo yes || echo no)"
    log_test "Settings content: $(cat "$GEMINI_SETTINGS" 2>/dev/null || echo 'N/A')"

    [ -f "$GEMINI_SETTINGS" ]
    grep -q "dcg" "$GEMINI_SETTINGS"
}

@test "configure_gemini: uses BeforeTool hook type" {
    log_test "Testing Gemini CLI uses BeforeTool..."

    GEMINI_SETTINGS="$HOME/.gemini/settings.json"
    setup_mock_gemini
    rm -f "$GEMINI_SETTINGS"

    configure_gemini "$GEMINI_SETTINGS"

    log_test "Settings content: $(cat "$GEMINI_SETTINGS")"

    # Gemini uses BeforeTool instead of PreToolUse
    grep -q "BeforeTool" "$GEMINI_SETTINGS"
    grep -q "run_shell_command" "$GEMINI_SETTINGS"
}

@test "configure_gemini: is idempotent" {
    log_test "Testing Gemini CLI config idempotency..."

    GEMINI_SETTINGS="$HOME/.gemini/settings.json"
    setup_mock_gemini

    # Create settings with dcg hook already present
    cat > "$GEMINI_SETTINGS" << EOF
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "run_shell_command",
        "hooks": [
          {"name": "dcg", "type": "command", "command": "$DEST/dcg", "timeout": 5000}
        ]
      }
    ]
  }
}
EOF

    configure_gemini "$GEMINI_SETTINGS"

    log_test "GEMINI_STATUS: $GEMINI_STATUS"

    [ "$GEMINI_STATUS" = "already" ]
}

@test "configure_gemini: reorders current dcg hook to first" {
    log_test "Testing Gemini reorders existing dcg hook to first..."
    command -v python3 &>/dev/null || skip "python3 not available"

    GEMINI_SETTINGS="$HOME/.gemini/settings.json"
    setup_mock_gemini

    cat > "$GEMINI_SETTINGS" << EOF
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "run_shell_command",
        "hooks": [
          {"name": "other", "type": "command", "command": "atuin history start", "timeout": 5000},
          {"name": "dcg", "type": "command", "command": "$DEST/dcg", "timeout": 5000}
        ]
      }
    ]
  }
}
EOF

    configure_gemini "$GEMINI_SETTINGS"

    log_test "GEMINI_STATUS: $GEMINI_STATUS"
    log_test "Settings content: $(cat "$GEMINI_SETTINGS")"

    [ "$GEMINI_STATUS" = "merged" ]
    python3 - "$GEMINI_SETTINGS" "$DEST/dcg" <<'PYEOF'
import json
import sys

settings_file, dcg_path = sys.argv[1:3]
with open(settings_file, "r") as f:
    settings = json.load(f)

commands = []
for entry in settings["hooks"]["BeforeTool"]:
    if entry.get("matcher") == "run_shell_command":
        commands.extend(
            hook.get("command")
            for hook in entry.get("hooks", [])
            if isinstance(hook, dict)
        )

assert commands[0] == dcg_path, commands
assert commands.count(dcg_path) == 1, commands
assert "atuin history start" in commands, commands
PYEOF
}

@test "configure_gemini: no-python fallback rejects misordered dcg hook" {
    log_test "Testing Gemini no-python fallback does not accept dcg after another hook..."

    GEMINI_SETTINGS="$HOME/.gemini/settings.json"
    setup_mock_gemini

    cat > "$GEMINI_SETTINGS" << EOF
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "run_shell_command",
        "hooks": [
          {"name": "other", "type": "command", "command": "atuin history start", "timeout": 5000},
          {"name": "dcg", "type": "command", "command": "$DEST/dcg", "timeout": 5000}
        ]
      }
    ]
  }
}
EOF

    local no_python_path="$TEST_TMPDIR/no-python-bin"
    mkdir -p "$no_python_path"
    local tool
    for tool in dirname mkdir cp date grep sed tr rm mv cat; do
        ln -s "$(command -v "$tool")" "$no_python_path/$tool"
    done

    local old_path="$PATH"
    PATH="$no_python_path"
    local rc=0
    configure_gemini "$GEMINI_SETTINGS" || rc=$?
    PATH="$old_path"

    log_test "GEMINI_STATUS: $GEMINI_STATUS rc=$rc"
    log_test "GEMINI_FAILURE_REASON: ${GEMINI_FAILURE_REASON:-}"
    log_test "Settings content: $(cat "$GEMINI_SETTINGS")"

    [ "$rc" -eq 0 ]
    [ "$GEMINI_STATUS" = "failed" ]
    [[ "$GEMINI_FAILURE_REASON" == *"python3"* ]]
    grep -qF 'atuin history start' "$GEMINI_SETTINGS"
    grep -qF "$DEST/dcg" "$GEMINI_SETTINGS"
}

@test "configure_gemini: does not treat dcg substring commands as installed" {
    log_test "Testing Gemini exact dcg command detection..."
    command -v python3 &>/dev/null || skip "python3 not available"

    GEMINI_SETTINGS="$HOME/.gemini/settings.json"
    setup_mock_gemini

    cat > "$GEMINI_SETTINGS" <<'EOF'
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "run_shell_command",
        "hooks": [
          {"name": "not-dcg", "type": "command", "command": "/opt/not-dcg-wrapper/bin/hook", "timeout": 5000}
        ]
      }
    ]
  }
}
EOF

    configure_gemini "$GEMINI_SETTINGS"

    log_test "GEMINI_STATUS: $GEMINI_STATUS"
    log_test "Settings content: $(cat "$GEMINI_SETTINGS")"

    [ "$GEMINI_STATUS" = "merged" ]
    grep -q "\"command\": \"$DEST/dcg\"" "$GEMINI_SETTINGS"
    grep -q "/opt/not-dcg-wrapper/bin/hook" "$GEMINI_SETTINGS"
}

@test "configure_gemini: updates stale dcg hook path and removes duplicates" {
    log_test "Testing Gemini stale dcg hook path update and duplicate cleanup..."
    command -v python3 &>/dev/null || skip "python3 not available"

    GEMINI_SETTINGS="$HOME/.gemini/settings.json"
    setup_mock_gemini

    cat > "$GEMINI_SETTINGS" <<EOF
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "run_shell_command",
        "sequential": true,
        "hooks": [
          {"name": "dcg", "type": "command", "command": "/old/bin/dcg", "timeout": 5000},
          {"name": "other", "type": "command", "command": "atuin history start", "timeout": 5000}
        ]
      },
      {
        "matcher": "run_shell_command",
        "hooks": [
          {"name": "dcg", "type": "command", "command": "$DEST/dcg", "timeout": 5000}
        ]
      }
    ]
  }
}
EOF

    configure_gemini "$GEMINI_SETTINGS"

    log_test "GEMINI_STATUS: $GEMINI_STATUS"
    log_test "Settings content: $(cat "$GEMINI_SETTINGS")"

    [ "$GEMINI_STATUS" = "merged" ]
    grep -q "\"command\": \"$DEST/dcg\"" "$GEMINI_SETTINGS"
    if grep -q "/old/bin/dcg" "$GEMINI_SETTINGS"; then
        return 1
    fi
    grep -q "atuin history start" "$GEMINI_SETTINGS"

    python3 - "$GEMINI_SETTINGS" "$DEST/dcg" <<'PYEOF'
import json
import sys

settings_file, dcg_path = sys.argv[1], sys.argv[2]
with open(settings_file, "r") as f:
    settings = json.load(f)

before_tool = settings["hooks"]["BeforeTool"]
shell_entries = [entry for entry in before_tool if entry.get("matcher") == "run_shell_command"]
assert len(shell_entries) == 1, shell_entries
assert shell_entries[0].get("sequential") is True, shell_entries[0]

commands = [
    hook.get("command")
    for hook in shell_entries[0].get("hooks", [])
    if isinstance(hook, dict)
]
assert commands[0] == dcg_path, commands
assert commands.count(dcg_path) == 1, commands
PYEOF
}

@test "configure_gemini: invalid settings.json is preserved and reports failed" {
    log_test "Testing Gemini invalid settings.json preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    GEMINI_SETTINGS="$HOME/.gemini/settings.json"
    setup_mock_gemini
    printf '%s\n' '{"hooks":{"BeforeTool":[' > "$GEMINI_SETTINGS"
    local before
    before=$(cat "$GEMINI_SETTINGS")

    local rc=0
    configure_gemini "$GEMINI_SETTINGS" || rc=$?

    log_test "GEMINI_STATUS: $GEMINI_STATUS"
    log_test "GEMINI_FAILURE_REASON: ${GEMINI_FAILURE_REASON:-}"
    log_test "Settings content: $(cat "$GEMINI_SETTINGS")"

    [ "$rc" -eq 0 ]
    [ "$GEMINI_STATUS" = "failed" ]
    [[ "$GEMINI_FAILURE_REASON" == *"invalid"* ]]
    [ "$(cat "$GEMINI_SETTINGS")" = "$before" ]
    [ -z "$GEMINI_BACKUP" ]
}

@test "configure_gemini: non-object hooks is preserved and reports failed" {
    log_test "Testing Gemini non-object hooks preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    GEMINI_SETTINGS="$HOME/.gemini/settings.json"
    setup_mock_gemini
    cat > "$GEMINI_SETTINGS" <<'EOF'
{"hooks":["bad-shape"]}
EOF
    local before
    before=$(cat "$GEMINI_SETTINGS")

    local rc=0
    configure_gemini "$GEMINI_SETTINGS" || rc=$?

    log_test "GEMINI_STATUS: $GEMINI_STATUS"
    log_test "GEMINI_FAILURE_REASON: ${GEMINI_FAILURE_REASON:-}"
    log_test "Settings content: $(cat "$GEMINI_SETTINGS")"

    [ "$rc" -eq 0 ]
    [ "$GEMINI_STATUS" = "failed" ]
    [[ "$GEMINI_FAILURE_REASON" == *"invalid"* ]]
    [ "$(cat "$GEMINI_SETTINGS")" = "$before" ]
    [ -z "$GEMINI_BACKUP" ]
}

@test "configure_gemini: non-list BeforeTool is preserved and reports failed" {
    log_test "Testing Gemini non-list BeforeTool preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    GEMINI_SETTINGS="$HOME/.gemini/settings.json"
    setup_mock_gemini
    cat > "$GEMINI_SETTINGS" <<'EOF'
{
  "hooks": {
    "BeforeTool": {
      "matcher": "run_shell_command",
      "hooks": [
        {"name": "dcg", "type": "command", "command": "/old/bin/dcg", "timeout": 5000}
      ]
    },
    "AfterTool": [
      {
        "matcher": "run_shell_command",
        "hooks": [
          {"name": "other", "type": "command", "command": "atuin history end", "timeout": 5000}
        ]
      }
    ]
  }
}
EOF
    local before
    before=$(cat "$GEMINI_SETTINGS")

    local rc=0
    configure_gemini "$GEMINI_SETTINGS" || rc=$?

    log_test "GEMINI_STATUS: $GEMINI_STATUS"
    log_test "GEMINI_FAILURE_REASON: ${GEMINI_FAILURE_REASON:-}"
    log_test "Settings content: $(cat "$GEMINI_SETTINGS")"

    [ "$rc" -eq 0 ]
    [ "$GEMINI_STATUS" = "failed" ]
    [[ "$GEMINI_FAILURE_REASON" == *"invalid"* ]]
    [ "$(cat "$GEMINI_SETTINGS")" = "$before" ]
    [ -z "$GEMINI_BACKUP" ]
}

@test "configure_gemini: run_shell_command with non-list hooks is preserved and reports failed" {
    log_test "Testing Gemini malformed run_shell_command hooks preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    GEMINI_SETTINGS="$HOME/.gemini/settings.json"
    setup_mock_gemini
    cat > "$GEMINI_SETTINGS" <<'EOF'
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "run_shell_command",
        "hooks": {"bad": "shape"}
      },
      {
        "matcher": "read_file",
        "hooks": [
          {"name": "read", "type": "command", "command": "echo read", "timeout": 5000}
        ]
      }
    ]
  }
}
EOF
    local before
    before=$(cat "$GEMINI_SETTINGS")

    local rc=0
    configure_gemini "$GEMINI_SETTINGS" || rc=$?

    log_test "GEMINI_STATUS: $GEMINI_STATUS"
    log_test "GEMINI_FAILURE_REASON: ${GEMINI_FAILURE_REASON:-}"
    log_test "Settings content: $(cat "$GEMINI_SETTINGS")"

    [ "$rc" -eq 0 ]
    [ "$GEMINI_STATUS" = "failed" ]
    [[ "$GEMINI_FAILURE_REASON" == *"invalid"* ]]
    [ "$(cat "$GEMINI_SETTINGS")" = "$before" ]
    [ -z "$GEMINI_BACKUP" ]
}

# ============================================================================
# Predecessor Migration Tests
# ============================================================================

@test "configure_claude_code: removes predecessor hook when requested" {
    log_test "Testing predecessor removal..."

    # Skip if python3 not available (needed for JSON manipulation)
    command -v python3 &>/dev/null || skip "python3 not available"

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"

    # Create settings with predecessor hook
    cat > "$CLAUDE_SETTINGS" << 'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/path/to/git_safety_guard.py"}
        ]
      }
    ]
  }
}
EOF

    log_test "Before: $(cat "$CLAUDE_SETTINGS")"

    # Configure with cleanup_predecessor=1
    configure_claude_code "$CLAUDE_SETTINGS" "1"

    log_test "After: $(cat "$CLAUDE_SETTINGS")"

    # Should have dcg
    grep -q "dcg" "$CLAUDE_SETTINGS"

    # Should NOT have git_safety_guard
    ! grep -q "git_safety_guard" "$CLAUDE_SETTINGS"
}

@test "configure_claude_code: keeps predecessor when not requested" {
    log_test "Testing predecessor preservation..."

    # Skip if python3 not available
    command -v python3 &>/dev/null || skip "python3 not available"

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"

    # Create settings with predecessor hook
    cat > "$CLAUDE_SETTINGS" << 'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/path/to/git_safety_guard.py"}
        ]
      }
    ]
  }
}
EOF

    log_test "Before: $(cat "$CLAUDE_SETTINGS")"

    # Configure with cleanup_predecessor=0
    configure_claude_code "$CLAUDE_SETTINGS" "0"

    log_test "After: $(cat "$CLAUDE_SETTINGS")"

    # Should have dcg
    grep -q "dcg" "$CLAUDE_SETTINGS"

    # Should still have git_safety_guard
    grep -q "git_safety_guard" "$CLAUDE_SETTINGS"
}

# ============================================================================
# Edge Cases
# ============================================================================

@test "configure_claude_code: handles malformed JSON gracefully" {
    log_test "Testing malformed JSON handling..."
    command -v python3 &>/dev/null || skip "python3 not available"

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"

    # Create malformed JSON
    echo "not valid json {{{" > "$CLAUDE_SETTINGS"
    local before
    before=$(cat "$CLAUDE_SETTINGS")

    log_test "Malformed content: $(cat "$CLAUDE_SETTINGS")"

    configure_claude_code "$CLAUDE_SETTINGS" "0"

    log_test "CLAUDE_STATUS: $CLAUDE_STATUS"
    log_test "CLAUDE_FAILURE_REASON: ${CLAUDE_FAILURE_REASON:-}"
    log_test "After: $(cat "$CLAUDE_SETTINGS" 2>/dev/null || echo 'N/A')"

    [ "$CLAUDE_STATUS" = "failed" ]
    [[ "$CLAUDE_FAILURE_REASON" == *"invalid"* ]]
    [ -z "$CLAUDE_BACKUP" ]
    [ "$(cat "$CLAUDE_SETTINGS")" = "$before" ]
}

@test "configure_claude_code: non-object hooks is preserved and reports failed" {
    log_test "Testing Claude Code malformed hooks preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"
    printf '%s\n' '{"hooks":["bad-shape"]}' > "$CLAUDE_SETTINGS"
    local before
    before=$(cat "$CLAUDE_SETTINGS")

    configure_claude_code "$CLAUDE_SETTINGS" "0"

    log_test "CLAUDE_STATUS: $CLAUDE_STATUS"
    log_test "CLAUDE_FAILURE_REASON: ${CLAUDE_FAILURE_REASON:-}"
    log_test "After: $(cat "$CLAUDE_SETTINGS")"

    [ "$CLAUDE_STATUS" = "failed" ]
    [[ "$CLAUDE_FAILURE_REASON" == *"invalid"* ]]
    [ -z "$CLAUDE_BACKUP" ]
    [ "$(cat "$CLAUDE_SETTINGS")" = "$before" ]
}

@test "configure_claude_code: non-list PreToolUse is preserved and reports failed" {
    log_test "Testing Claude Code malformed PreToolUse preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"
    cat > "$CLAUDE_SETTINGS" <<'EOF'
{
  "hooks": {
    "PreToolUse": {"bad": "shape"}
  },
  "theme": "dark"
}
EOF
    local before
    before=$(cat "$CLAUDE_SETTINGS")

    configure_claude_code "$CLAUDE_SETTINGS" "0"

    log_test "CLAUDE_STATUS: $CLAUDE_STATUS"
    log_test "CLAUDE_FAILURE_REASON: ${CLAUDE_FAILURE_REASON:-}"
    log_test "After: $(cat "$CLAUDE_SETTINGS")"

    [ "$CLAUDE_STATUS" = "failed" ]
    [[ "$CLAUDE_FAILURE_REASON" == *"invalid"* ]]
    [ -z "$CLAUDE_BACKUP" ]
    [ "$(cat "$CLAUDE_SETTINGS")" = "$before" ]
}

@test "configure_claude_code: Bash matcher with non-list hooks is preserved and reports failed" {
    log_test "Testing Claude Code malformed Bash matcher hooks preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"
    cat > "$CLAUDE_SETTINGS" <<'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": {"bad": "shape"}
      }
    ]
  },
  "theme": "dark"
}
EOF
    local before
    before=$(cat "$CLAUDE_SETTINGS")

    configure_claude_code "$CLAUDE_SETTINGS" "0"

    log_test "CLAUDE_STATUS: $CLAUDE_STATUS"
    log_test "CLAUDE_FAILURE_REASON: ${CLAUDE_FAILURE_REASON:-}"
    log_test "After: $(cat "$CLAUDE_SETTINGS")"

    [ "$CLAUDE_STATUS" = "failed" ]
    [[ "$CLAUDE_FAILURE_REASON" == *"invalid"* ]]
    [ -z "$CLAUDE_BACKUP" ]
    [ "$(cat "$CLAUDE_SETTINGS")" = "$before" ]
}

@test "configure_claude_code: handles empty settings file" {
    log_test "Testing empty settings file..."

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"

    # Create empty file
    touch "$CLAUDE_SETTINGS"

    configure_claude_code "$CLAUDE_SETTINGS" "0"

    log_test "CLAUDE_STATUS: $CLAUDE_STATUS"
    log_test "After: $(cat "$CLAUDE_SETTINGS")"

    # Should have added dcg hook
    grep -q "dcg" "$CLAUDE_SETTINGS"
}

@test "configure_claude_code: handles settings with empty hooks array" {
    log_test "Testing empty hooks array..."

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude"

    cat > "$CLAUDE_SETTINGS" << 'EOF'
{
  "hooks": {}
}
EOF

    configure_claude_code "$CLAUDE_SETTINGS" "0"

    log_test "CLAUDE_STATUS: $CLAUDE_STATUS"
    log_test "After: $(cat "$CLAUDE_SETTINGS")"

    # Should have added dcg hook
    grep -q "dcg" "$CLAUDE_SETTINGS"
}

# ============================================================================
# Aider Configuration Tests
# ============================================================================

@test "configure_aider: skips when not installed" {
    log_test "Testing Aider skips when not installed..."

    AIDER_SETTINGS="$HOME/.aider.conf.yml"

    # Aider not installed (no command in our isolated PATH)
    configure_aider "$AIDER_SETTINGS"

    log_test "AIDER_STATUS: $AIDER_STATUS"

    [ "$AIDER_STATUS" = "skipped" ]
}

@test "configure_aider: creates config file when installed" {
    log_test "Testing Aider configuration creation..."

    setup_mock_aider
    AIDER_SETTINGS="$HOME/.aider.conf.yml"

    # No existing config
    [ ! -f "$AIDER_SETTINGS" ]

    configure_aider "$AIDER_SETTINGS"

    log_test "AIDER_STATUS: $AIDER_STATUS"
    log_test "Config content: $(cat "$AIDER_SETTINGS" 2>/dev/null || echo 'N/A')"

    [ -f "$AIDER_SETTINGS" ]
    [ "$AIDER_STATUS" = "created" ]
    grep -q "git-commit-verify: true" "$AIDER_SETTINGS"
}

@test "configure_aider: sets git-commit-verify to true" {
    log_test "Testing Aider git-commit-verify setting..."

    setup_mock_aider
    AIDER_SETTINGS="$HOME/.aider.conf.yml"

    configure_aider "$AIDER_SETTINGS"

    log_test "Config content: $(cat "$AIDER_SETTINGS")"

    # Must have git-commit-verify: true
    grep -qE "git-commit-verify:\s*true" "$AIDER_SETTINGS"
}

@test "configure_aider: updates false to true" {
    log_test "Testing Aider updates git-commit-verify from false to true..."

    setup_mock_aider
    AIDER_SETTINGS="$HOME/.aider.conf.yml"

    # Create config with git-commit-verify: false
    cat > "$AIDER_SETTINGS" << 'EOF'
# Aider config
model: gpt-4
git-commit-verify: false
auto-commits: true
EOF

    log_test "Before: $(cat "$AIDER_SETTINGS")"

    configure_aider "$AIDER_SETTINGS"

    log_test "AIDER_STATUS: $AIDER_STATUS"
    log_test "After: $(cat "$AIDER_SETTINGS")"

    # Should now be true
    grep -qE "git-commit-verify:\s*true" "$AIDER_SETTINGS"
    [ "$AIDER_STATUS" = "merged" ]
}

@test "configure_aider: appends setting to existing config" {
    log_test "Testing Aider appends to existing config..."

    setup_mock_aider
    AIDER_SETTINGS="$HOME/.aider.conf.yml"

    # Create config without git-commit-verify
    cat > "$AIDER_SETTINGS" << 'EOF'
# Aider config
model: gpt-4
auto-commits: true
EOF

    log_test "Before: $(cat "$AIDER_SETTINGS")"

    configure_aider "$AIDER_SETTINGS"

    log_test "AIDER_STATUS: $AIDER_STATUS"
    log_test "After: $(cat "$AIDER_SETTINGS")"

    # Should have the setting added
    grep -qE "git-commit-verify:\s*true" "$AIDER_SETTINGS"
    # Should preserve existing settings
    grep -q "model: gpt-4" "$AIDER_SETTINGS"
    [ "$AIDER_STATUS" = "merged" ]
}

@test "configure_aider: is idempotent" {
    log_test "Testing Aider config idempotency..."

    setup_mock_aider
    AIDER_SETTINGS="$HOME/.aider.conf.yml"

    # Create config with git-commit-verify already true
    cat > "$AIDER_SETTINGS" << 'EOF'
# Aider config
git-commit-verify: true
model: gpt-4
EOF

    configure_aider "$AIDER_SETTINGS"

    log_test "AIDER_STATUS: $AIDER_STATUS"

    [ "$AIDER_STATUS" = "already" ]
}

@test "configure_aider: creates backup when modifying" {
    log_test "Testing Aider creates backup..."

    setup_mock_aider
    AIDER_SETTINGS="$HOME/.aider.conf.yml"

    # Create config with git-commit-verify: false
    cat > "$AIDER_SETTINGS" << 'EOF'
model: gpt-4
git-commit-verify: false
EOF

    configure_aider "$AIDER_SETTINGS"

    log_test "AIDER_BACKUP: $AIDER_BACKUP"

    # Should have created backup
    [ -n "$AIDER_BACKUP" ]
    [ -f "$AIDER_BACKUP" ]
}

# ============================================================================
# Continue Configuration Tests
# ============================================================================

@test "configure_continue: skips when not installed" {
    log_test "Testing Continue skips when not installed..."

    # Continue not installed (no directory, no command)
    configure_continue

    log_test "CONTINUE_STATUS: $CONTINUE_STATUS"

    [ "$CONTINUE_STATUS" = "skipped" ]
}

@test "configure_continue: detects via ~/.continue directory" {
    log_test "Testing Continue detection via directory..."

    setup_mock_continue

    configure_continue

    log_test "CONTINUE_STATUS: $CONTINUE_STATUS"

    # Should be unsupported (detected but no hooks available)
    [ "$CONTINUE_STATUS" = "unsupported" ]
}

@test "configure_continue: detects via cn command" {
    log_test "Testing Continue detection via cn command..."

    # Create mock cn binary
    mkdir -p "$TEST_TMPDIR/bin"
    cat > "$TEST_TMPDIR/bin/cn" << 'EOF'
#!/bin/bash
echo "Continue CLI v1.0.0"
EOF
    chmod +x "$TEST_TMPDIR/bin/cn"
    export PATH="$TEST_TMPDIR/bin:$PATH"

    configure_continue

    log_test "CONTINUE_STATUS: $CONTINUE_STATUS"

    # Should be unsupported (detected but no hooks available)
    [ "$CONTINUE_STATUS" = "unsupported" ]
}

@test "configure_continue: reports unsupported (no shell command hooks)" {
    log_test "Testing Continue reports unsupported status..."

    setup_mock_continue

    configure_continue

    log_test "CONTINUE_STATUS: $CONTINUE_STATUS"

    # Continue does not have shell command hooks like Claude Code or Gemini
    # Status should be "unsupported" to indicate detection but no auto-config
    [ "$CONTINUE_STATUS" = "unsupported" ]
}

# ============================================================================
# Cursor IDE Configuration Tests
# ============================================================================

setup_mock_cursor() {
    mkdir -p "$HOME/.cursor"
}

assert_cursor_first_hook_command() {
    command -v python3 &>/dev/null || skip "python3 not available"

    python3 - "$CURSOR_HOOKS_JSON" "$1" <<'PYEOF'
import json
import sys

hooks_file, expected = sys.argv[1:3]
with open(hooks_file, "r") as f:
    config = json.load(f)

actual = config["hooks"]["beforeShellExecution"][0]["command"]
if actual != expected:
    raise SystemExit(f"first Cursor hook was {actual!r}, expected {expected!r}")
PYEOF
}

assert_cursor_hook_count() {
    command -v python3 &>/dev/null || skip "python3 not available"

    python3 - "$CURSOR_HOOKS_JSON" "$CURSOR_HOOK_SCRIPT" "$1" <<'PYEOF'
import json
import sys

hooks_file, hook_cmd, expected_raw = sys.argv[1:4]
expected = int(expected_raw)
with open(hooks_file, "r") as f:
    config = json.load(f)

entries = config["hooks"]["beforeShellExecution"]
count = sum(
    1
    for entry in entries
    if isinstance(entry, dict) and entry.get("command") == hook_cmd
)
if count != expected:
    raise SystemExit(f"Cursor hook count was {count}, expected {expected}")
PYEOF
}

@test "configure_cursor: creates hooks json and generated hook script" {
    log_test "Testing Cursor hook creation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_cursor

    configure_cursor

    log_test "CURSOR_STATUS: $CURSOR_STATUS"
    log_test "hooks.json: $(cat "$CURSOR_HOOKS_JSON" 2>/dev/null || echo 'missing')"

    [ "$CURSOR_STATUS" = "created" ]
    [ -f "$CURSOR_HOOKS_JSON" ]
    [ -f "$CURSOR_HOOK_SCRIPT" ]
    grep -qF "dcg-cursor-hook" "$CURSOR_HOOK_SCRIPT"
    grep -qF "DCG_BIN_FALLBACK" "$CURSOR_HOOK_SCRIPT"
    grep -qF "$DEST/dcg" "$CURSOR_HOOK_SCRIPT"
    assert_cursor_first_hook_command "$CURSOR_HOOK_SCRIPT"
    assert_cursor_hook_count 1
}

@test "configure_cursor: generated hook uses installed dcg path when PATH lacks dcg" {
    log_test "Testing Cursor hook absolute dcg fallback..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_cursor
    cat > "$DEST/dcg" << 'MOCKEOF'
#!/bin/sh
cat >/dev/null
printf '%s\n' '{"hookSpecificOutput":{"permissionDecision":"deny","permissionDecisionReason":"blocked by mock dcg"}}'
MOCKEOF
    chmod +x "$DEST/dcg"

    configure_cursor

    local python_bin
    python_bin="$(command -v python3)"
    local output
    output=$(PATH="/usr/bin:/bin" DCG_BIN= "$python_bin" "$CURSOR_HOOK_SCRIPT" <<'JSON'
{"command":"rm -rf /","cwd":""}
JSON
)

    log_test "Cursor hook output: $output"
    [[ "$output" == *'"permission": "deny"'* ]]
    [[ "$output" == *'blocked by mock dcg'* ]]
}

@test "configure_cursor: generated hook passes dcg's ask through instead of allowing" {
    log_test "Testing Cursor hook ask mapping..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_cursor
    cat > "$DEST/dcg" << 'MOCKEOF'
#!/bin/sh
cat >/dev/null
printf '%s\n' '{"hookSpecificOutput":{"permissionDecision":"ask","permissionDecisionReason":"could not verify"}}'
MOCKEOF
    chmod +x "$DEST/dcg"

    configure_cursor

    local python_bin
    python_bin="$(command -v python3)"
    local output
    output=$(PATH="/usr/bin:/bin" DCG_BIN= "$python_bin" "$CURSOR_HOOK_SCRIPT" <<'JSON'
{"command":"echo long","cwd":""}
JSON
)

    log_test "Cursor hook output: $output"
    # dcg's unverified verdict must reach Cursor as `ask`, never `allow`.
    [[ "$output" == *'"permission": "ask"'* ]]
    [[ "$output" == *'could not verify'* ]]
}

@test "configure_cursor: generated hook fails closed when dcg gives no verdict (#517)" {
    log_test "Testing Cursor hook no-verdict handling..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_cursor
    printf '#!/bin/sh\nexit 0\n' > "$DEST/dcg"
    chmod +x "$DEST/dcg"
    configure_cursor

    local python_bin fakes
    python_bin="$(command -v python3)"
    fakes="$HOME/fakes"
    mkdir -p "$fakes"
    printf '#!/bin/sh\ncat >/dev/null\nexit 3\n' > "$fakes/exit-nonzero"
    printf '#!/bin/sh\ncat >/dev/null\nexit 0\n' > "$fakes/exit-zero-silent"
    printf '#!/bin/sh\ncat >/dev/null\necho not-a-verdict\n' > "$fakes/exit-zero-garbage"
    printf '#!/bin/sh\ncat >/dev/null\nkill -9 $$\n' > "$fakes/killed"
    printf '#!/bin/sh\ncat >/dev/null\nprintf %%s\\\\n %s\n' "'{\"dcg_verdict\":\"allow\"}'" > "$fakes/explicit-allow"
    chmod +x "$fakes"/*

    local fake output
    for fake in exit-nonzero exit-zero-silent exit-zero-garbage killed; do
        output=$(DCG_BIN="$fakes/$fake" "$python_bin" "$CURSOR_HOOK_SCRIPT" <<<'{"command":"git status","cwd":""}')
        log_test "$fake: $output"
        [[ "$output" == *'"permission": "deny"'* ]]
        [[ "$output" == *'could not be verified'* ]]
        output=$(DCG_BRIDGE_CRASH_DECISION=allow DCG_BIN="$fakes/$fake" "$python_bin" "$CURSOR_HOOK_SCRIPT" <<<'{"command":"git status","cwd":""}' 2>/dev/null)
        [[ "$output" == *'"permission": "allow"'* ]]
    done

    output=$(DCG_BIN="$fakes/explicit-allow" "$python_bin" "$CURSOR_HOOK_SCRIPT" <<<'{"command":"git status","cwd":""}')
    log_test "explicit allow: $output"
    [[ "$output" == *'"permission": "allow"'* ]]

    # An unreadable payload is not an allow either.
    output=$(DCG_BIN="$fakes/explicit-allow" "$python_bin" "$CURSOR_HOOK_SCRIPT" <<<'{ not json')
    [[ "$output" == *'"permission": "deny"'* ]]

    # A dcg that cannot be started fails open, and says so.
    output=$(DCG_BIN="$HOME/no-such-dcg" "$python_bin" "$CURSOR_HOOK_SCRIPT" <<<'{"command":"git status","cwd":""}' 2>"$HOME/stderr")
    [[ "$output" == *'"permission": "allow"'* ]]
    grep -q 'could not run dcg' "$HOME/stderr"
}

@test "configure_cursor: generated hook reads a BOM payload and sends dcg UTF-8 (#517)" {
    log_test "Testing Cursor hook BOM handling..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_cursor
    cat > "$DEST/dcg" << 'MOCKEOF'
#!/bin/sh
cat > "$DCG_FAKE_CAPTURE"
printf '%s\n' '{"hookSpecificOutput":{"permissionDecision":"deny","permissionDecisionReason":"blocked by mock dcg"}}'
MOCKEOF
    chmod +x "$DEST/dcg"
    configure_cursor

    local python_bin output
    python_bin="$(command -v python3)"
    output=$(printf '\357\273\277{"command":"echo caf\303\251 && git stash clear","cwd":""}' \
        | DCG_BIN= DCG_FAKE_CAPTURE="$HOME/sent.json" "$python_bin" "$CURSOR_HOOK_SCRIPT")
    log_test "Cursor hook output: $output"
    [[ "$output" == *'"permission": "deny"'* ]]
    [[ "$output" == *'blocked by mock dcg'* ]]
    python3 - "$HOME/sent.json" <<'PYEOF'
import json, sys
sent = json.loads(open(sys.argv[1], "rb").read().decode("utf-8"))
assert sent["tool_input"]["command"] == "echo café && git stash clear", sent
assert sent["dcg_explicit_verdict"] is True, sent
PYEOF
}

@test "configure_cursor: does not treat hook script path outside entries as installed" {
    log_test "Testing Cursor exact hook entry detection..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_cursor
    cat > "$CURSOR_HOOKS_JSON" << EOF
{
  "version": 1,
  "notes": "$CURSOR_HOOK_SCRIPT"
}
EOF

    configure_cursor

    log_test "CURSOR_STATUS: $CURSOR_STATUS"
    log_test "hooks.json: $(cat "$CURSOR_HOOKS_JSON")"

    [ "$CURSOR_STATUS" = "merged" ]
    assert_cursor_first_hook_command "$CURSOR_HOOK_SCRIPT"
    assert_cursor_hook_count 1
    grep -qF '"notes"' "$CURSOR_HOOKS_JSON"
}

@test "configure_cursor: reorders current hook to first and removes duplicates" {
    log_test "Testing Cursor hook reorder and duplicate cleanup..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_cursor
    mkdir -p "$CURSOR_HOOK_DIR"
    cat > "$CURSOR_HOOKS_JSON" << EOF
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      {
        "command": "/opt/other-hook"
      },
      {
        "command": "$CURSOR_HOOK_SCRIPT"
      },
      {
        "command": "$CURSOR_HOOK_SCRIPT"
      }
    ]
  }
}
EOF

    configure_cursor

    log_test "CURSOR_STATUS: $CURSOR_STATUS"
    log_test "hooks.json: $(cat "$CURSOR_HOOKS_JSON")"

    [ "$CURSOR_STATUS" = "merged" ]
    assert_cursor_first_hook_command "$CURSOR_HOOK_SCRIPT"
    assert_cursor_hook_count 1
    grep -qF "/opt/other-hook" "$CURSOR_HOOKS_JSON"
}

@test "configure_cursor: invalid hooks json is preserved and reports failed" {
    log_test "Testing Cursor invalid hooks.json preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_cursor
    mkdir -p "$HOME/.cursor"
    printf '%s\n' '{"hooks":{"beforeShellExecution":[' > "$CURSOR_HOOKS_JSON"
    local before
    before=$(cat "$CURSOR_HOOKS_JSON")

    local rc=0
    configure_cursor || rc=$?

    log_test "configure_cursor rc: $rc"
    log_test "CURSOR_STATUS: $CURSOR_STATUS"
    log_test "CURSOR_FAILURE_REASON: ${CURSOR_FAILURE_REASON:-}"
    log_test "hooks.json: $(cat "$CURSOR_HOOKS_JSON")"

    [ "$rc" -eq 0 ]
    [ "$CURSOR_STATUS" = "failed" ]
    [[ "$CURSOR_FAILURE_REASON" == *"invalid"* ]]
    [ -z "$CURSOR_BACKUP" ]
    [ "$(cat "$CURSOR_HOOKS_JSON")" = "$before" ]
}

@test "configure_cursor: malformed hooks object is preserved and reports failed" {
    log_test "Testing Cursor malformed hooks preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_cursor
    mkdir -p "$HOME/.cursor"
    cat > "$CURSOR_HOOKS_JSON" <<'EOF'
{
  "version": 1,
  "hooks": ["bad-shape"]
}
EOF
    local before
    before=$(cat "$CURSOR_HOOKS_JSON")

    local rc=0
    configure_cursor || rc=$?

    log_test "configure_cursor rc: $rc"
    log_test "CURSOR_STATUS: $CURSOR_STATUS"
    log_test "CURSOR_FAILURE_REASON: ${CURSOR_FAILURE_REASON:-}"
    log_test "hooks.json: $(cat "$CURSOR_HOOKS_JSON")"

    [ "$rc" -eq 0 ]
    [ "$CURSOR_STATUS" = "failed" ]
    [[ "$CURSOR_FAILURE_REASON" == *"malformed"* ]]
    [ -z "$CURSOR_BACKUP" ]
    [ "$(cat "$CURSOR_HOOKS_JSON")" = "$before" ]
}

@test "configure_cursor: non-list beforeShellExecution is preserved and reports failed" {
    log_test "Testing Cursor non-list beforeShellExecution preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_cursor
    mkdir -p "$HOME/.cursor"
    cat > "$CURSOR_HOOKS_JSON" <<'EOF'
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": "bad-shape"
  }
}
EOF
    local before
    before=$(cat "$CURSOR_HOOKS_JSON")

    local rc=0
    configure_cursor || rc=$?

    log_test "configure_cursor rc: $rc"
    log_test "CURSOR_STATUS: $CURSOR_STATUS"
    log_test "CURSOR_FAILURE_REASON: ${CURSOR_FAILURE_REASON:-}"
    log_test "hooks.json: $(cat "$CURSOR_HOOKS_JSON")"

    [ "$rc" -eq 0 ]
    [ "$CURSOR_STATUS" = "failed" ]
    [[ "$CURSOR_FAILURE_REASON" == *"malformed"* ]]
    [ -z "$CURSOR_BACKUP" ]
    [ "$(cat "$CURSOR_HOOKS_JSON")" = "$before" ]
}

# ============================================================================
# GitHub Copilot CLI Configuration Tests
# ============================================================================

setup_mock_copilot_repo() {
    mkdir -p "$HOME/.copilot"
    export COPILOT_HOME="$HOME/.copilot"

    COPILOT_REPO="$TEST_TMPDIR/copilot-repo"
    mkdir -p "$COPILOT_REPO"
    git init -q -b main "$COPILOT_REPO"
    cd "$COPILOT_REPO"
}

assert_copilot_first_hook() {
    command -v python3 &>/dev/null || skip "python3 not available"

    python3 - "$COPILOT_HOOK_FILE" "$1" <<'PYEOF'
import json
import sys

hook_file, expected = sys.argv[1:3]
with open(hook_file, "r") as f:
    config = json.load(f)

actual = config["hooks"]["preToolUse"][0]["bash"]
if actual != expected:
    raise SystemExit(f"first Copilot hook was {actual!r}, expected {expected!r}")
PYEOF
}

assert_copilot_dcg_hook_count() {
    command -v python3 &>/dev/null || skip "python3 not available"

    # The canonical stored form is the double-quoted binary path (survives a
    # DEST containing spaces), matching configure_posit_assistant.
    python3 - "$COPILOT_HOOK_FILE" "\"$DEST/dcg\"" "$1" <<'PYEOF'
import json
import os
import shlex
import sys

hook_file, dcg_path, expected_raw = sys.argv[1:4]
expected = int(expected_raw)

def command_invokes_dcg(cmd):
    if not isinstance(cmd, str) or not cmd:
        return False
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        return False
    if not tokens:
        return False
    name = os.path.basename(tokens[0])
    if name.endswith(".exe"):
        name = name[:-4]
    return name == "dcg"

with open(hook_file, "r") as f:
    config = json.load(f)

count = 0
for entry in config["hooks"]["preToolUse"]:
    if command_invokes_dcg(entry.get("bash")) or command_invokes_dcg(entry.get("powershell")):
        count += 1

if count != expected:
    raise SystemExit(f"Copilot dcg hook count was {count}, expected {expected}")

first = config["hooks"]["preToolUse"][0]
if first.get("bash") != dcg_path or first.get("powershell") != dcg_path:
    raise SystemExit(f"first Copilot hook is not the current dcg hook: {first!r}")
PYEOF
}

@test "configure_copilot: adds user-level hook" {
    log_test "Testing Copilot hook creation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_copilot_repo

    configure_copilot

    log_test "COPILOT_STATUS: $COPILOT_STATUS"
    log_test "Hook file: ${COPILOT_HOOK_FILE:-}"
    log_test "Hook content: $(cat "$COPILOT_HOOK_FILE" 2>/dev/null || echo 'missing')"

    [ "$COPILOT_STATUS" = "created" ]
    [ -f "$COPILOT_HOOK_FILE" ]
    assert_copilot_first_hook "\"$DEST/dcg\""
    assert_copilot_dcg_hook_count 1
}

@test "configure_copilot: does not treat dcg substring commands as installed" {
    log_test "Testing Copilot exact dcg hook detection..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_copilot_repo
    mkdir -p "$COPILOT_HOME/hooks"
    cat > "$COPILOT_HOME/hooks/dcg.json" <<'EOF'
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {
        "type": "command",
        "bash": "/opt/dcgrep/bin/scan",
        "powershell": "pwsh-dcg-helper",
        "cwd": ".",
        "timeoutSec": 30
      }
    ]
  }
}
EOF

    configure_copilot

    log_test "COPILOT_STATUS: $COPILOT_STATUS"
    log_test "Hook content: $(cat "$COPILOT_HOOK_FILE")"

    [ "$COPILOT_STATUS" = "merged" ]
    assert_copilot_first_hook "\"$DEST/dcg\""
    assert_copilot_dcg_hook_count 1
    grep -qF "/opt/dcgrep/bin/scan" "$COPILOT_HOOK_FILE"
    grep -qF "pwsh-dcg-helper" "$COPILOT_HOOK_FILE"
}

@test "configure_copilot: reorders current dcg hook to first and removes duplicates" {
    log_test "Testing Copilot dcg hook reorder and duplicate cleanup..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_copilot_repo
    mkdir -p "$COPILOT_HOME/hooks"
    cat > "$COPILOT_HOME/hooks/dcg.json" << EOF
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {
        "type": "command",
        "bash": "atuin history start",
        "powershell": "atuin history start",
        "cwd": ".",
        "timeoutSec": 30
      },
      {
        "type": "command",
        "bash": "$DEST/dcg",
        "powershell": "$DEST/dcg",
        "cwd": ".",
        "timeoutSec": 30
      },
      {
        "type": "command",
        "bash": "/old/bin/dcg",
        "powershell": "/old/bin/dcg",
        "cwd": ".",
        "timeoutSec": 30
      }
    ]
  }
}
EOF

    configure_copilot

    log_test "COPILOT_STATUS: $COPILOT_STATUS"
    log_test "Hook content: $(cat "$COPILOT_HOOK_FILE")"

    [ "$COPILOT_STATUS" = "merged" ]
    assert_copilot_first_hook "\"$DEST/dcg\""
    assert_copilot_dcg_hook_count 1
    grep -qF "atuin history start" "$COPILOT_HOOK_FILE"
}

@test "configure_copilot: preserves mixed hook entries when refreshing a dcg platform command" {
    log_test "Testing Copilot mixed platform hook preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_copilot_repo
    mkdir -p "$COPILOT_HOME/hooks"
    cat > "$COPILOT_HOME/hooks/dcg.json" << EOF
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {
        "type": "command",
        "bash": "audit-pretool",
        "powershell": "$DEST/dcg",
        "cwd": ".",
        "timeoutSec": 30
      }
    ]
  }
}
EOF

    configure_copilot

    log_test "COPILOT_STATUS: $COPILOT_STATUS"
    log_test "Hook content: $(cat "$COPILOT_HOOK_FILE")"

    [ "$COPILOT_STATUS" = "merged" ]
    assert_copilot_first_hook "\"$DEST/dcg\""
    assert_copilot_dcg_hook_count 1
    python3 - "$COPILOT_HOOK_FILE" <<'PYEOF'
import json
import sys

with open(sys.argv[1], "r") as f:
    config = json.load(f)

pre_tool = config["hooks"]["preToolUse"]
if len(pre_tool) != 2:
    raise SystemExit(f"expected two Copilot hooks after merge, found {len(pre_tool)}")

residual = pre_tool[1]
if residual.get("bash") != "audit-pretool":
    raise SystemExit(f"mixed hook bash command was not preserved: {residual!r}")
if "powershell" in residual:
    raise SystemExit(f"dcg powershell command was not stripped from mixed hook: {residual!r}")
PYEOF
}

@test "configure_copilot: adds preToolUse when hooks object exists without it" {
    log_test "Testing Copilot hook file extension without preToolUse..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_copilot_repo
    mkdir -p "$COPILOT_HOME/hooks"
    cat > "$COPILOT_HOME/hooks/dcg.json" <<'EOF'
{
  "version": 1,
  "hooks": {
    "postToolUse": [
      {
        "type": "command",
        "bash": "atuin history end",
        "powershell": "atuin history end"
      }
    ]
  }
}
EOF

    configure_copilot

    log_test "COPILOT_STATUS: $COPILOT_STATUS"
    log_test "Hook content: $(cat "$COPILOT_HOOK_FILE")"

    [ "$COPILOT_STATUS" = "merged" ]
    assert_copilot_first_hook "\"$DEST/dcg\""
    assert_copilot_dcg_hook_count 1
    grep -qF "postToolUse" "$COPILOT_HOOK_FILE"
    grep -qF "atuin history end" "$COPILOT_HOOK_FILE"
}

@test "configure_copilot: invalid hook file is preserved and reports failed" {
    log_test "Testing Copilot invalid hook file preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_copilot_repo
    mkdir -p "$COPILOT_HOME/hooks"
    printf '%s\n' '{"hooks":{"preToolUse":[' > "$COPILOT_HOME/hooks/dcg.json"
    local before
    before=$(cat "$COPILOT_HOME/hooks/dcg.json")

    local rc=0
    configure_copilot || rc=$?

    log_test "configure_copilot rc: $rc"
    log_test "COPILOT_STATUS: $COPILOT_STATUS"
    log_test "COPILOT_FAILURE_REASON: ${COPILOT_FAILURE_REASON:-}"
    log_test "Hook content: $(cat "$COPILOT_HOME/hooks/dcg.json")"

    [ "$rc" -eq 1 ]
    [ "$COPILOT_STATUS" = "failed" ]
    [[ "$COPILOT_FAILURE_REASON" == *"invalid"* ]]
    [ -z "$COPILOT_BACKUP" ]
    [ "$(cat "$COPILOT_HOME/hooks/dcg.json")" = "$before" ]
}

@test "configure_copilot: malformed hooks object is preserved and reports failed" {
    log_test "Testing Copilot malformed hooks preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_copilot_repo
    mkdir -p "$COPILOT_HOME/hooks"
    cat > "$COPILOT_HOME/hooks/dcg.json" <<'EOF'
{
  "version": 1,
  "hooks": ["bad-shape"]
}
EOF
    local before
    before=$(cat "$COPILOT_HOME/hooks/dcg.json")

    local rc=0
    configure_copilot || rc=$?

    log_test "configure_copilot rc: $rc"
    log_test "COPILOT_STATUS: $COPILOT_STATUS"
    log_test "COPILOT_FAILURE_REASON: ${COPILOT_FAILURE_REASON:-}"
    log_test "Hook content: $(cat "$COPILOT_HOME/hooks/dcg.json")"

    [ "$rc" -eq 1 ]
    [ "$COPILOT_STATUS" = "failed" ]
    [[ "$COPILOT_FAILURE_REASON" == *"invalid"* ]]
    [ -z "$COPILOT_BACKUP" ]
    [ "$(cat "$COPILOT_HOME/hooks/dcg.json")" = "$before" ]
}

@test "configure_copilot: adopts existing PascalCase PreToolUse key without duplicating it" {
    log_test "Testing Copilot PascalCase key adoption (#253)..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_copilot_repo
    mkdir -p "$COPILOT_HOME/hooks"
    cat > "$COPILOT_HOME/hooks/dcg.json" <<'EOF'
{
  "version": 1,
  "hooks": {
    "PreToolUse": [
      {
        "type": "command",
        "bash": "audit-pretool",
        "powershell": "audit-pretool.exe",
        "cwd": ".",
        "timeoutSec": 30
      }
    ]
  }
}
EOF

    configure_copilot

    log_test "COPILOT_STATUS: $COPILOT_STATUS"
    log_test "Hook content: $(cat "$COPILOT_HOOK_FILE")"

    [ "$COPILOT_STATUS" = "merged" ]
    python3 - "$COPILOT_HOOK_FILE" "\"$DEST/dcg\"" <<'PYEOF'
import json
import sys

hook_file, dcg_path = sys.argv[1:3]
with open(hook_file, "r") as f:
    config = json.load(f)

keys = [k for k in config["hooks"] if k.lower() == "pretooluse"]
if keys != ["PreToolUse"]:
    raise SystemExit(
        f"expected exactly one hooks key adopting the file's PascalCase spelling, found {keys!r}"
    )

pre_tool = config["hooks"]["PreToolUse"]
if pre_tool[0].get("bash") != dcg_path or pre_tool[0].get("powershell") != dcg_path:
    raise SystemExit(f"first hook is not the current dcg entry: {pre_tool[0]!r}")
if len(pre_tool) != 2 or pre_tool[1].get("bash") != "audit-pretool":
    raise SystemExit(f"non-dcg entry was not preserved intact: {pre_tool!r}")
PYEOF
}

@test "configure_copilot: repairs duplicated casing keys into one canonical key" {
    log_test "Testing Copilot duplicate-casing repair (#253)..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_copilot_repo
    mkdir -p "$COPILOT_HOME/hooks"
    cat > "$COPILOT_HOME/hooks/dcg.json" <<'EOF'
{
  "version": 1,
  "hooks": {
    "PreToolUse": [
      {
        "type": "command",
        "bash": "/old/bin/dcg",
        "powershell": "/old/bin/dcg",
        "cwd": ".",
        "timeoutSec": 30
      },
      {
        "type": "command",
        "bash": "audit-pretool",
        "powershell": "audit-pretool.exe"
      }
    ],
    "preToolUse": [
      {
        "type": "command",
        "bash": "/stale/bin/dcg",
        "powershell": "/stale/bin/dcg",
        "cwd": ".",
        "timeoutSec": 30
      },
      {
        "type": "command",
        "bash": "atuin history start",
        "powershell": "atuin history start"
      }
    ]
  }
}
EOF

    configure_copilot

    log_test "COPILOT_STATUS: $COPILOT_STATUS"
    log_test "Hook content: $(cat "$COPILOT_HOOK_FILE")"

    [ "$COPILOT_STATUS" = "merged" ]
    assert_copilot_first_hook "\"$DEST/dcg\""
    assert_copilot_dcg_hook_count 1
    python3 - "$COPILOT_HOOK_FILE" <<'PYEOF'
import json
import sys

with open(sys.argv[1], "r") as f:
    config = json.load(f)

keys = [k for k in config["hooks"] if k.lower() == "pretooluse"]
if keys != ["preToolUse"]:
    raise SystemExit(
        f"expected the single canonical camelCase key after repair, found {keys!r}"
    )

bashes = [e.get("bash") for e in config["hooks"]["preToolUse"]]
for expected in ("audit-pretool", "atuin history start"):
    if expected not in bashes:
        raise SystemExit(f"non-dcg entry {expected!r} was dropped: {bashes!r}")
PYEOF
}

@test "configure_copilot: spaced DEST is quoted, idempotent, and uninstallable" {
    log_test "Testing Copilot hook with a DEST containing spaces (#253-adjacent)..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_copilot_repo

    # Reinstall the mock dcg under a destination directory containing a space.
    DEST="$TEST_TMPDIR/spaced bin"
    mkdir -p "$DEST"
    cat > "$DEST/dcg" << 'MOCKEOF'
#!/bin/bash
echo "dcg 1.0.0"
MOCKEOF
    chmod +x "$DEST/dcg"

    configure_copilot
    log_test "First run status: $COPILOT_STATUS"
    log_test "Hook content: $(cat "$COPILOT_HOOK_FILE")"
    [ "$COPILOT_STATUS" = "created" ]
    assert_copilot_first_hook "\"$DEST/dcg\""
    assert_copilot_dcg_hook_count 1

    # Re-run: the quoted command must round-trip through the shlex-based
    # dedupe as the current dcg entry — not get duplicated.
    configure_copilot
    log_test "Second run status: $COPILOT_STATUS"
    log_test "Hook content: $(cat "$COPILOT_HOOK_FILE")"
    [ "$COPILOT_STATUS" = "already" ]
    assert_copilot_dcg_hook_count 1

    # Uninstall must recognize the quoted spaced path too; the dcg-dedicated
    # hook file empties out and is removed entirely.
    run unconfigure_copilot
    log_test "unconfigure_copilot status: $status output: $output"
    [ "$status" -eq 0 ]
    [ ! -e "$COPILOT_HOME/hooks/dcg.json" ]
}

# ============================================================================
# Codex CLI Detection Tests
# ============================================================================

assert_codex_hooks_has_current_dcg() {
    [ -f "$CODEX_SETTINGS" ]
    grep -q '"PreToolUse"' "$CODEX_SETTINGS"
    grep -q '"matcher": "Bash"' "$CODEX_SETTINGS"
    grep -q "\"command\": \"$DEST/dcg\"" "$CODEX_SETTINGS"
}

assert_codex_first_bash_hook_command() {
    command -v python3 &>/dev/null || skip "python3 not available"

    python3 - "$CODEX_SETTINGS" "$1" <<'PYEOF'
import json
import sys

hooks_file = sys.argv[1]
expected = sys.argv[2]

with open(hooks_file, "r") as f:
    config = json.load(f)

for entry in config["hooks"]["PreToolUse"]:
    if entry.get("matcher") == "Bash":
        actual = entry["hooks"][0]["command"]
        if actual != expected:
            raise SystemExit(f"first Bash hook was {actual!r}, expected {expected!r}")
        raise SystemExit(0)

raise SystemExit("no Bash PreToolUse matcher found")
PYEOF
}

assert_codex_dcg_hook_count() {
    command -v python3 &>/dev/null || skip "python3 not available"

    python3 - "$CODEX_SETTINGS" "$1" <<'PYEOF'
import json
import os
import shlex
import sys

hooks_file = sys.argv[1]
expected = int(sys.argv[2])

with open(hooks_file, "r") as f:
    config = json.load(f)

count = 0
for entry in config.get("hooks", {}).get("PreToolUse", []):
    if not isinstance(entry, dict):
        continue
    for hook in entry.get("hooks", []):
        if not isinstance(hook, dict):
            continue
        command = hook.get("command")
        if not isinstance(command, str):
            continue
        try:
            parts = shlex.split(command)
        except ValueError:
            continue
        if parts:
            name = os.path.basename(parts[0])
            if name.endswith(".exe"):
                name = name[:-4]
            if name == "dcg":
                count += 1

if count != expected:
    raise SystemExit(f"dcg hook count was {count}, expected {expected}")
PYEOF
}

create_no_python_path() {
    local no_python_path="$TEST_TMPDIR/no-python-path"
    mkdir -p "$no_python_path"

    local tool
    for tool in dirname cp mv rm mkdir date grep; do
        ln -s "$(command -v "$tool")" "$no_python_path/$tool"
    done

    echo "$no_python_path"
}

log_codex_hooks_transition() {
    log_test "Codex hooks after: $(cat "$CODEX_SETTINGS" 2>/dev/null || echo 'missing')"
}

codex_post_tool_use_json() {
    command -v python3 &>/dev/null || skip "python3 not available"

    python3 - "$CODEX_SETTINGS" <<'PYEOF'
import json
import sys

with open(sys.argv[1], "r") as f:
    config = json.load(f)

post_tool_use = config.get("hooks", {}).get("PostToolUse")
print(json.dumps(post_tool_use, sort_keys=True, separators=(",", ":")))
PYEOF
}

@test "configure_codex: skips when not installed" {
    log_test "Testing Codex detection when not installed..."

    # Make sure .codex doesn't exist
    rm -rf "$HOME/.codex"

    configure_codex

    log_test "CODEX_STATUS: $CODEX_STATUS"

    # Should be skipped when not installed
    [ "$CODEX_STATUS" = "skipped" ]
}

@test "configure_codex: detects via .codex directory" {
    log_test "Testing Codex detection via .codex directory..."

    setup_mock_codex

    configure_codex

    log_test "CODEX_STATUS: $CODEX_STATUS"
    log_test "hooks.json: $(cat "$CODEX_SETTINGS" 2>/dev/null || echo 'missing')"

    [ "$CODEX_STATUS" = "created" ]
    assert_codex_hooks_has_current_dcg
    assert_codex_first_bash_hook_command "$DEST/dcg"
}

@test "configure_codex: detects via codex command" {
    log_test "Testing Codex detection via codex command..."

    # Create mock codex binary
    mkdir -p "$TEST_TMPDIR/bin"
    cat > "$TEST_TMPDIR/bin/codex" << 'EOF'
#!/bin/bash
echo "Codex CLI v1.0.0"
EOF
    chmod +x "$TEST_TMPDIR/bin/codex"
    export PATH="$TEST_TMPDIR/bin:$PATH"

    configure_codex

    log_test "CODEX_STATUS: $CODEX_STATUS"
    log_test "hooks.json: $(cat "$CODEX_SETTINGS" 2>/dev/null || echo 'missing')"

    [ "$CODEX_STATUS" = "created" ]
    assert_codex_hooks_has_current_dcg
    assert_codex_first_bash_hook_command "$DEST/dcg"
}

@test "configure_codex: sets default statusMessage and preserves operator override (#669)" {
    command -v python3 >/dev/null || skip "python3 not available"
    setup_mock_codex

    configure_codex
    [ "$CODEX_STATUS" = "created" ]
    python3 - "$CODEX_SETTINGS" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    data = json.load(f)
hook = data["hooks"]["PreToolUse"][0]["hooks"][0]
assert hook.get("statusMessage") == "dcg (destructive command guard)", hook
PY

    # Operator-customized statusMessage must survive stale-path updates.
    cat > "$CODEX_SETTINGS" <<'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/old/path/dcg", "statusMessage": "custom guard"}
        ]
      }
    ]
  }
}
EOF
    configure_codex
    [ "$CODEX_STATUS" = "merged" ]
    python3 - "$CODEX_SETTINGS" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    data = json.load(f)
hook = data["hooks"]["PreToolUse"][0]["hooks"][0]
assert hook.get("statusMessage") == "custom guard", hook
PY
}

@test "configure_codex: is idempotent when current hook already exists" {
    log_test "Testing Codex idempotent already status..."

    setup_mock_codex

    configure_codex

    log_test "First CODEX_STATUS: $CODEX_STATUS"
    log_test "First hooks.json: $(cat "$CODEX_SETTINGS" 2>/dev/null || echo 'missing')"

    [ "$CODEX_STATUS" = "created" ]

    configure_codex

    log_test "Second CODEX_STATUS: $CODEX_STATUS"
    log_test "Second hooks.json: $(cat "$CODEX_SETTINGS" 2>/dev/null || echo 'missing')"

    [ "$CODEX_STATUS" = "already" ]
    assert_codex_hooks_has_current_dcg
    assert_codex_dcg_hook_count 1
}

@test "configure_codex: reorders current dcg hook to first" {
    log_test "Testing Codex reorders existing dcg hook to first..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_codex
    cat > "$CODEX_SETTINGS" << EOF
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "atuin history start"},
          {"type": "command", "command": "$DEST/dcg"}
        ]
      }
    ]
  }
}
EOF

    configure_codex

    log_test "CODEX_STATUS: $CODEX_STATUS"
    log_test "After hooks.json: $(cat "$CODEX_SETTINGS")"

    [ "$CODEX_STATUS" = "merged" ]
    assert_codex_hooks_has_current_dcg
    assert_codex_first_bash_hook_command "$DEST/dcg"
    assert_codex_dcg_hook_count 1
    grep -q "atuin history start" "$CODEX_SETTINGS"
}

@test "configure_codex: merges existing hooks and keeps dcg first" {
    log_test "Testing Codex merge with existing hooks..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_codex
    cat > "$CODEX_SETTINGS" <<'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "atuin history start"}
        ]
      },
      {
        "matcher": "Read",
        "hooks": [
          {"type": "command", "command": "echo read-hook"}
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "echo post-hook"}
        ]
      }
    ]
  },
  "theme": "dark"
}
EOF

    log_test "Before hooks.json: $(cat "$CODEX_SETTINGS")"

    configure_codex

    log_test "CODEX_STATUS: $CODEX_STATUS"
    log_test "After hooks.json: $(cat "$CODEX_SETTINGS")"

    [ "$CODEX_STATUS" = "merged" ]
    assert_codex_hooks_has_current_dcg
    assert_codex_first_bash_hook_command "$DEST/dcg"
    grep -q "atuin history start" "$CODEX_SETTINGS"
    grep -q "echo read-hook" "$CODEX_SETTINGS"
    grep -q "echo post-hook" "$CODEX_SETTINGS"
    grep -q '"theme": "dark"' "$CODEX_SETTINGS"
}

@test "configure_codex: updates stale dcg hook path" {
    log_test "Testing Codex stale dcg path update..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_codex
    cat > "$CODEX_SETTINGS" <<'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/old/bin/dcg"}
        ]
      }
    ]
  }
}
EOF

    log_test "Before hooks.json: $(cat "$CODEX_SETTINGS")"

    configure_codex

    log_test "CODEX_STATUS: $CODEX_STATUS"
    log_test "After hooks.json: $(cat "$CODEX_SETTINGS")"

    [ "$CODEX_STATUS" = "merged" ]
    assert_codex_hooks_has_current_dcg
    assert_codex_first_bash_hook_command "$DEST/dcg"
    if grep -q "/old/bin/dcg" "$CODEX_SETTINGS"; then
        return 1
    fi
    assert_codex_dcg_hook_count 1
}

@test "configure_codex: collapses duplicate and stale dcg hooks" {
    log_test "Testing Codex duplicate dcg hook cleanup..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_codex
    cat > "$CODEX_SETTINGS" <<EOF
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "$DEST/dcg"},
          {"type": "command", "command": "/old/bin/dcg"},
          {"type": "command", "command": "atuin history start"}
        ]
      }
    ]
  }
}
EOF

    log_test "Before hooks.json: $(cat "$CODEX_SETTINGS")"

    configure_codex

    log_test "CODEX_STATUS: $CODEX_STATUS"
    log_test "After hooks.json: $(cat "$CODEX_SETTINGS")"

    [ "$CODEX_STATUS" = "merged" ]
    assert_codex_hooks_has_current_dcg
    assert_codex_first_bash_hook_command "$DEST/dcg"
    assert_codex_dcg_hook_count 1
    grep -q "atuin history start" "$CODEX_SETTINGS"
    if grep -q "/old/bin/dcg" "$CODEX_SETTINGS"; then
        return 1
    fi
}

@test "configure_codex: Bash matcher with non-list hooks is preserved and reports failed" {
    log_test "Testing Codex malformed Bash hooks preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_codex
    seed_codex_hooks_json '{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": {"bad": "shape"}
      },
      {
        "matcher": "Read",
        "hooks": [
          {"type": "command", "command": "echo read-hook"}
        ]
      }
    ]
  }
}'

    local rc=0
    configure_codex || rc=$?

    log_test "CODEX_STATUS: $CODEX_STATUS"
    log_test "CODEX_FAILURE_REASON: ${CODEX_FAILURE_REASON:-}"
    log_codex_hooks_transition

    [ "$rc" -eq 0 ]
    [ "$CODEX_STATUS" = "failed" ]
    [[ "$CODEX_FAILURE_REASON" == *"invalid"* ]]
    [ -z "$CODEX_BACKUP" ]
    assert_codex_hooks_unchanged
}

@test "install.ps1: malformed Codex Bash hooks is preserved and reports failed" {
    log_test "Testing PowerShell Codex installer malformed Bash hooks preservation..."
    local pwsh_bin
    pwsh_bin="$(PATH="${ORIGINAL_PATH:-$PATH}" command -v pwsh || true)"
    [ -n "$pwsh_bin" ] || skip "pwsh not available"

    setup_mock_codex
    seed_codex_hooks_json '{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": {"bad": "shape"}
      },
      {
        "matcher": "Read",
        "hooks": [
          {"type": "command", "command": "echo read-hook"}
        ]
      }
    ]
  }
}'

    run env DCG_INSTALL_PS1="$PROJECT_ROOT/install.ps1" DCG_DCG_PATH="$DEST/dcg.exe" "$pwsh_bin" -NoProfile -Command '
$ScriptPath = $env:DCG_INSTALL_PS1
$errors = $null
$tokens = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) {
  $errors | ForEach-Object { Write-Error $_ }
  exit 1
}
$ast.EndBlock.Statements |
  Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] } |
  ForEach-Object { . ([scriptblock]::Create($_.Extent.Text)) }

try {
  Configure-CodexHook -DcgPath $env:DCG_DCG_PATH
  Write-Error "expected malformed Bash hooks to be rejected"
  exit 2
} catch {
  if ($_.Exception.Message -notlike "*Bash matcher hooks must contain a list*") {
    Write-Error "unexpected error: $($_.Exception.Message)"
    exit 3
  }
}
exit 0
'

    log_test "pwsh install.ps1 status: $status"
    log_test "pwsh install.ps1 output: $output"

    if [ "$status" -ne 0 ]; then
        printf 'PowerShell probe failed with status %s:\n%s\n' "$status" "$output" >&3
    fi
    [ "$status" -eq 0 ]
    assert_codex_hooks_unchanged
}

@test "configure_codex: invalid hooks.json is preserved and reports failed" {
    log_test "Testing Codex invalid hooks.json preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_codex
    printf '%s\n' '{"hooks":{"PreToolUse":[' > "$CODEX_SETTINGS"
    save_codex_hooks_snapshot

    local rc=0
    configure_codex || rc=$?

    log_test "CODEX_STATUS: $CODEX_STATUS"
    log_test "CODEX_FAILURE_REASON: ${CODEX_FAILURE_REASON:-}"
    log_codex_hooks_transition

    [ "$rc" -eq 0 ]
    [ "$CODEX_STATUS" = "failed" ]
    [[ "$CODEX_FAILURE_REASON" == *"invalid"* ]]
    [ -z "$CODEX_BACKUP" ]
    assert_codex_hooks_unchanged
}

@test "configure_codex: non-object hooks is preserved and reports failed" {
    log_test "Testing Codex non-object hooks preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_codex
    seed_codex_hooks_json '{"hooks":["bad-shape"]}'

    local rc=0
    configure_codex || rc=$?

    log_test "CODEX_STATUS: $CODEX_STATUS"
    log_test "CODEX_FAILURE_REASON: ${CODEX_FAILURE_REASON:-}"
    log_codex_hooks_transition

    [ "$rc" -eq 0 ]
    [ "$CODEX_STATUS" = "failed" ]
    [[ "$CODEX_FAILURE_REASON" == *"invalid"* ]]
    [ -z "$CODEX_BACKUP" ]
    assert_codex_hooks_unchanged
}

@test "configure_codex: non-list PreToolUse is preserved and reports failed" {
    log_test "Testing Codex non-list PreToolUse preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_codex
    seed_codex_hooks_json '{
  "hooks": {
    "PreToolUse": {"bad": "shape"},
    "PostToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "atuin history end"}
        ]
      }
    ]
  }
}'

    local rc=0
    configure_codex || rc=$?

    log_test "CODEX_STATUS: $CODEX_STATUS"
    log_test "CODEX_FAILURE_REASON: ${CODEX_FAILURE_REASON:-}"
    log_codex_hooks_transition

    [ "$rc" -eq 0 ]
    [ "$CODEX_STATUS" = "failed" ]
    [[ "$CODEX_FAILURE_REASON" == *"invalid"* ]]
    [ -z "$CODEX_BACKUP" ]
    assert_codex_hooks_unchanged
}

@test "configure_codex: fails without python3 and preserves existing hooks.json" {
    log_test "Testing Codex merge failure when python3 is unavailable..."

    setup_mock_codex
    cat > "$CODEX_SETTINGS" <<'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "atuin history start"}
        ]
      }
    ]
  }
}
EOF

    local before
    before=$(cat "$CODEX_SETTINGS")
    log_test "Before hooks.json: $before"

    # shellcheck disable=SC2031 # Bats runs each test in an isolated subshell.
    local saved_path="$PATH"
    PATH="$(create_no_python_path)"

    local rc=0
    configure_codex || rc=$?

    PATH="$saved_path"

    local after
    after=$(cat "$CODEX_SETTINGS")
    log_test "CODEX_STATUS: $CODEX_STATUS"
    log_test "Return code: $rc"
    log_test "After hooks.json: $after"

    [ "$rc" -eq 0 ]
    [ "$CODEX_STATUS" = "failed" ]
    [[ "$CODEX_FAILURE_REASON" == *"python3"* ]]
    [ "$after" = "$before" ]
    [ -z "$CODEX_BACKUP" ]
    if grep -q "$DEST/dcg" "$CODEX_SETTINGS"; then
        return 1
    fi
}

@test "configure_codex + unconfigure_codex: clean setup round-trips idempotently" {
    log_test "Testing Codex clean install/uninstall repeated round trip..."

    setup_mock_codex

    configure_codex
    log_test "First CODEX_STATUS: $CODEX_STATUS"
    log_codex_hooks_transition

    [ "$CODEX_STATUS" = "created" ]
    assert_codex_hooks_has_current_dcg
    assert_codex_first_bash_hook_command "$DEST/dcg"

    run unconfigure_codex
    log_test "First unconfigure status: $status"
    log_test "First unconfigure output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 0 ]
    [[ "$output" == *"removed"* ]]
    assert_codex_hooks_deleted

    configure_codex
    log_test "Second CODEX_STATUS: $CODEX_STATUS"
    log_codex_hooks_transition

    [ "$CODEX_STATUS" = "created" ]
    assert_codex_hooks_has_current_dcg
    assert_codex_first_bash_hook_command "$DEST/dcg"

    configure_codex
    log_test "Third CODEX_STATUS: $CODEX_STATUS"
    log_codex_hooks_transition

    [ "$CODEX_STATUS" = "already" ]
    assert_codex_hooks_has_current_dcg

    local dcg_count
    dcg_count=$(grep -oF "$DEST/dcg" "$CODEX_SETTINGS" | wc -l)
    [ "$dcg_count" -eq 1 ]

    run unconfigure_codex
    log_test "Second unconfigure status: $status"
    log_test "Second unconfigure output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 0 ]
    [[ "$output" == *"removed"* ]]
    assert_codex_hooks_deleted

    run unconfigure_codex
    log_test "Extra unconfigure status: $status"
    log_test "Extra unconfigure output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 0 ]
    [ -z "$output" ]
    assert_codex_hooks_deleted
}

@test "configure_codex + unconfigure_codex: preserves atuin PostToolUse" {
    log_test "Testing Codex install/uninstall preserves atuin PostToolUse..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_codex
    cat > "$CODEX_SETTINGS" <<'EOF'
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "atuin history end"}
        ]
      }
    ]
  }
}
EOF

    local before_post
    before_post="$(codex_post_tool_use_json)"
    log_test "Before PostToolUse: $before_post"

    configure_codex
    log_test "CODEX_STATUS: $CODEX_STATUS"
    log_codex_hooks_transition

    [ "$CODEX_STATUS" = "merged" ]
    assert_codex_hooks_has_current_dcg
    assert_codex_first_bash_hook_command "$DEST/dcg"

    local after_install_post
    after_install_post="$(codex_post_tool_use_json)"
    log_test "After install PostToolUse: $after_install_post"
    [ "$after_install_post" = "$before_post" ]

    run unconfigure_codex
    log_test "unconfigure_codex status: $status"
    log_test "unconfigure_codex output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 0 ]
    [[ "$output" == *"removed"* ]]
    assert_codex_hooks_not_contains "$DEST/dcg"
    assert_codex_hooks_contains "PostToolUse"
    assert_codex_hooks_contains "atuin history end"

    local after_uninstall_post
    after_uninstall_post="$(codex_post_tool_use_json)"
    log_test "After uninstall PostToolUse: $after_uninstall_post"
    [ "$after_uninstall_post" = "$before_post" ]
}

@test "configure_codex + unconfigure_codex: replaces stale dcg path then removes it" {
    log_test "Testing Codex stale path update followed by uninstall..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_codex
    cat > "$CODEX_SETTINGS" <<'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/old/bin/dcg"}
        ]
      }
    ]
  }
}
EOF

    configure_codex
    log_test "CODEX_STATUS: $CODEX_STATUS"
    log_codex_hooks_transition

    [ "$CODEX_STATUS" = "merged" ]
    assert_codex_hooks_has_current_dcg
    assert_codex_first_bash_hook_command "$DEST/dcg"
    assert_codex_hooks_not_contains "/old/bin/dcg"

    run unconfigure_codex
    log_test "unconfigure_codex status: $status"
    log_test "unconfigure_codex output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 0 ]
    [[ "$output" == *"removed"* ]]
    assert_codex_hooks_deleted
}

@test "configure_codex + unconfigure_codex: malformed installed hooks do not panic" {
    log_test "Testing Codex uninstall after installed hooks become malformed..."

    setup_mock_codex

    configure_codex
    log_test "CODEX_STATUS: $CODEX_STATUS"
    log_codex_hooks_transition

    [ "$CODEX_STATUS" = "created" ]
    assert_codex_hooks_has_current_dcg

    printf '%s\n' '{"command": "dcg",' > "$CODEX_SETTINGS"
    save_codex_hooks_snapshot

    run unconfigure_codex
    log_test "unconfigure_codex status: $status"
    log_test "unconfigure_codex output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 0 ]
    [ -z "$output" ]
    [[ "$output" != *"Traceback"* ]]
    assert_codex_hooks_unchanged
}

@test "unconfigure_codex: deletes hooks.json when only dcg is present" {
    log_test "Testing Codex uninstall deletes dcg-only hooks.json..."
    command -v python3 &>/dev/null || skip "python3 not available"

    seed_codex_hooks_json '{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/usr/local/bin/dcg"}
        ]
      }
    ]
  }
}'

    run unconfigure_codex
    log_test "unconfigure_codex status: $status"
    log_test "unconfigure_codex output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 0 ]
    [[ "$output" == *"removed"* ]]
    assert_codex_hooks_deleted
}

@test "unconfigure_codex: preserves coexisting atuin hook in same Bash matcher" {
    log_test "Testing Codex uninstall preserves same-matcher non-dcg hook..."
    command -v python3 &>/dev/null || skip "python3 not available"

    seed_codex_hooks_json '{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/usr/local/bin/dcg"},
          {"type": "command", "command": "atuin history start"}
        ]
      }
    ]
  }
}'

    run unconfigure_codex
    log_test "unconfigure_codex status: $status"
    log_test "unconfigure_codex output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 0 ]
    assert_codex_hooks_contains "atuin history start"
    assert_codex_hooks_not_contains "/usr/local/bin/dcg"
}

@test "unconfigure_codex: preserves separate matcher block for atuin" {
    log_test "Testing Codex uninstall preserves separate matcher block..."
    command -v python3 &>/dev/null || skip "python3 not available"

    seed_codex_hooks_json '{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/usr/local/bin/dcg"}
        ]
      },
      {
        "matcher": "^Bash$",
        "hooks": [
          {"type": "command", "command": "atuin history start"}
        ]
      }
    ]
  }
}'

    run unconfigure_codex
    log_test "unconfigure_codex status: $status"
    log_test "unconfigure_codex output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 0 ]
    assert_codex_hooks_contains '"matcher": "^Bash$"'
    assert_codex_hooks_contains "atuin history start"
    assert_codex_hooks_not_contains "/usr/local/bin/dcg"
}

@test "unconfigure_codex: removes wrong-matcher dcg command hook" {
    log_test "Testing Codex uninstall repairs wrong-matcher dcg hooks..."
    command -v python3 &>/dev/null || skip "python3 not available"

    seed_codex_hooks_json '{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Read",
        "hooks": [
          {"type": "command", "command": "/opt/read-hook/dcg"}
        ]
      },
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/usr/local/bin/dcg"},
          {"type": "command", "command": "atuin history start"}
        ]
      }
    ]
  }
}'

    run unconfigure_codex
    log_test "unconfigure_codex status: $status"
    log_test "unconfigure_codex output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 0 ]
    assert_codex_hooks_not_contains '"matcher": "Read"'
    assert_codex_hooks_not_contains "/opt/read-hook/dcg"
    assert_codex_hooks_contains "atuin history start"
    assert_codex_hooks_not_contains "/usr/local/bin/dcg\""
}

@test "unconfigure_codex: preserves PostToolUse when only PreToolUse had dcg" {
    log_test "Testing Codex uninstall preserves PostToolUse hooks..."
    command -v python3 &>/dev/null || skip "python3 not available"

    seed_codex_hooks_json '{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/usr/local/bin/dcg"}
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "atuin history end"}
        ]
      }
    ]
  }
}'

    run unconfigure_codex
    log_test "unconfigure_codex status: $status"
    log_test "unconfigure_codex output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 0 ]
    assert_codex_hooks_contains "PostToolUse"
    assert_codex_hooks_contains "atuin history end"
    assert_codex_hooks_not_contains "/usr/local/bin/dcg"
}

@test "unconfigure_codex: no-op when file has no dcg entries" {
    log_test "Testing Codex uninstall no-op without dcg entries..."
    command -v python3 &>/dev/null || skip "python3 not available"

    seed_codex_hooks_json '{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "atuin history start"}
        ]
      }
    ]
  }
}'

    run unconfigure_codex
    log_test "unconfigure_codex status: $status"
    log_test "unconfigure_codex output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 0 ]
    [ -z "$output" ]
    assert_codex_hooks_unchanged
}

@test "unconfigure_codex: no-op when file does not exist" {
    log_test "Testing Codex uninstall no-op without hooks.json..."

    mkdir -p "$HOME/.codex"
    [ ! -e "$CODEX_SETTINGS" ]

    run unconfigure_codex
    log_test "unconfigure_codex status: $status"
    log_test "unconfigure_codex output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 0 ]
    [ -z "$output" ]
    assert_codex_hooks_unchanged
}

@test "unconfigure_codex: malformed JSON leaves hooks.json unchanged" {
    log_test "Testing Codex uninstall leaves malformed JSON unchanged..."
    command -v python3 &>/dev/null || skip "python3 not available"

    mkdir -p "$HOME/.codex"
    printf '%s\n' '{"command": "dcg",' > "$CODEX_SETTINGS"
    save_codex_hooks_snapshot

    run unconfigure_codex
    log_test "unconfigure_codex status: $status"
    log_test "unconfigure_codex output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 0 ]
    [ -z "$output" ]
    assert_codex_hooks_unchanged
}

@test "unconfigure_codex: PreToolUse is not a list leaves hooks.json unchanged" {
    log_test "Testing Codex uninstall leaves non-list PreToolUse unchanged..."
    command -v python3 &>/dev/null || skip "python3 not available"

    seed_codex_hooks_json '{
  "hooks": {
    "PreToolUse": {
      "matcher": "Bash",
      "hooks": [
        {"type": "command", "command": "/usr/local/bin/dcg"}
      ]
    }
  }
}'

    run unconfigure_codex
    log_test "unconfigure_codex status: $status"
    log_test "unconfigure_codex output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 0 ]
    [ -z "$output" ]
    assert_codex_hooks_unchanged
}

@test "unconfigure_codex: hooks key is not a dict leaves hooks.json unchanged" {
    log_test "Testing Codex uninstall leaves non-dict hooks unchanged..."
    command -v python3 &>/dev/null || skip "python3 not available"

    seed_codex_hooks_json '{
  "hooks": [
    {"type": "command", "command": "/usr/local/bin/dcg"}
  ]
}'

    run unconfigure_codex
    log_test "unconfigure_codex status: $status"
    log_test "unconfigure_codex output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 0 ]
    [ -z "$output" ]
    assert_codex_hooks_unchanged
}

@test "unconfigure_codex: python3 unavailable returns 1 and preserves hooks.json" {
    log_test "Testing Codex uninstall failure without python3..."

    seed_codex_hooks_json '{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/usr/local/bin/dcg"}
        ]
      }
    ]
  }
}'

    local saved_path="$PATH"
    PATH="$(create_no_python_path)"

    run unconfigure_codex

    PATH="$saved_path"

    log_test "unconfigure_codex status: $status"
    log_test "unconfigure_codex output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 1 ]
    [[ "$output" == *"python3 not available"* ]]
    assert_codex_hooks_unchanged
}

@test "unconfigure_codex: read-only directory returns 1 and preserves hooks.json" {
    log_test "Testing Codex uninstall failure with read-only hooks directory..."
    command -v python3 &>/dev/null || skip "python3 not available"

    seed_codex_hooks_json '{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/usr/local/bin/dcg"}
        ]
      }
    ]
  }
}'

    chmod 500 "$HOME/.codex"
    run unconfigure_codex
    chmod 700 "$HOME/.codex"

    log_test "unconfigure_codex status: $status"
    log_test "unconfigure_codex output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 1 ]
    [[ "$output" == *"failed to update"* ]]
    assert_codex_hooks_unchanged
}

@test "unconfigure_codex: preserves dcg-helper while removing dcg" {
    log_test "Testing Codex uninstall preserves commands whose basename is not dcg..."
    command -v python3 &>/dev/null || skip "python3 not available"

    seed_codex_hooks_json '{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/usr/local/bin/dcg"},
          {"type": "command", "command": "/usr/local/bin/dcg-helper"}
        ]
      }
    ]
  }
}'

    run unconfigure_codex
    log_test "unconfigure_codex status: $status"
    log_test "unconfigure_codex output: $output"
    log_codex_hooks_transition

    [ "$status" -eq 0 ]
    assert_codex_hooks_contains "dcg-helper"
    assert_codex_hooks_not_contains "/usr/local/bin/dcg\""
}

# ============================================================================
# Hermes Agent Configuration Tests (issue #110)
# ============================================================================

@test "configure_hermes: skips when not installed" {
    log_test "Testing Hermes skip when not installed..."
    HERMES_CONFIG="$HOME/.hermes/config.yaml"

    [ ! -d "$HOME/.hermes" ]
    ! command -v hermes >/dev/null 2>&1

    configure_hermes

    log_test "HERMES_STATUS: $HERMES_STATUS"
    [ "$HERMES_STATUS" = "skipped" ]
    [ ! -f "$HERMES_CONFIG" ]
}

@test "configure_hermes: creates config.yaml when ~/.hermes exists" {
    log_test "Testing Hermes config creation..."
    command -v python3 &>/dev/null || skip "python3 not available"
    python3 -c 'import yaml' &>/dev/null || skip "PyYAML not available"

    setup_mock_hermes

    configure_hermes

    log_test "HERMES_STATUS: $HERMES_STATUS"
    log_test "config.yaml: $(cat "$HERMES_CONFIG" 2>/dev/null || echo 'missing')"

    [ "$HERMES_STATUS" = "created" ]
    [ -f "$HERMES_CONFIG" ]
    assert_hermes_config_contains "pre_tool_call"
    assert_hermes_config_contains "matcher: \"terminal\""
    assert_hermes_config_contains "$DEST/dcg"
    # Auto-accept must be set so the hook fires in non-TTY runs.
    assert_hermes_config_contains "hooks_auto_accept: true"
}

@test "configure_hermes: is idempotent" {
    log_test "Testing Hermes install idempotency..."
    command -v python3 &>/dev/null || skip "python3 not available"
    python3 -c 'import yaml' &>/dev/null || skip "PyYAML not available"

    setup_mock_hermes

    configure_hermes
    [ "$HERMES_STATUS" = "created" ]

    local first_count
    first_count="$(hermes_dcg_pre_tool_call_count)"
    [ "$first_count" = "1" ]

    # Second run: must not produce any change.
    configure_hermes
    log_test "Second-run HERMES_STATUS: $HERMES_STATUS"
    [ "$HERMES_STATUS" = "already" ]

    local second_count
    second_count="$(hermes_dcg_pre_tool_call_count)"
    [ "$second_count" = "1" ]
}

@test "configure_hermes: merges into existing config without dropping user keys" {
    log_test "Testing Hermes merge preserves coexisting config..."
    command -v python3 &>/dev/null || skip "python3 not available"
    python3 -c 'import yaml' &>/dev/null || skip "PyYAML not available"

    setup_mock_hermes
    seed_hermes_config 'model:
  provider: openrouter
  name: NousResearch/Hermes-3-405B
hooks:
  post_tool_call:
    - matcher: "write_file"
      command: "/usr/local/bin/auto-format.sh"
hooks_auto_accept: false
'

    configure_hermes
    log_test "HERMES_STATUS: $HERMES_STATUS"
    log_test "config.yaml after merge: $(cat "$HERMES_CONFIG")"

    [ "$HERMES_STATUS" = "merged" ]

    # User's pre-existing entries must survive.
    assert_hermes_config_contains "post_tool_call"
    assert_hermes_config_contains "auto-format.sh"
    assert_hermes_config_contains "openrouter"
    assert_hermes_config_contains "Hermes-3-405B"

    # User's explicit hooks_auto_accept: false MUST be preserved (we only
    # set when not already set).
    assert_hermes_config_contains "hooks_auto_accept: false"

    # dcg's hook must be present and unique.
    assert_hermes_config_contains "$DEST/dcg"
    [ "$(hermes_dcg_pre_tool_call_count)" = "1" ]
}

@test "configure_hermes: replaces stale dcg path and dedupes duplicates" {
    log_test "Testing Hermes stale path rewrite..."
    command -v python3 &>/dev/null || skip "python3 not available"
    python3 -c 'import yaml' &>/dev/null || skip "PyYAML not available"

    setup_mock_hermes
    seed_hermes_config "hooks:
  pre_tool_call:
    - matcher: \"terminal\"
      command: \"/old/stale/path/dcg\"
      timeout: 10
    - matcher: \"terminal\"
      command: \"/another/dcg\"
      timeout: 5
    - matcher: \"web_search\"
      command: \"/usr/local/bin/log-search.sh\"
"

    configure_hermes
    log_test "HERMES_STATUS: $HERMES_STATUS"
    log_test "config.yaml after rewrite: $(cat "$HERMES_CONFIG")"

    [ "$HERMES_STATUS" = "merged" ]

    # New dcg path inserted.
    assert_hermes_config_contains "$DEST/dcg"
    # Both stale dcg entries removed.
    assert_hermes_config_not_contains "/old/stale/path/dcg"
    assert_hermes_config_not_contains "/another/dcg"
    # Coexisting non-dcg hook preserved.
    assert_hermes_config_contains "log-search.sh"
    [ "$(hermes_dcg_pre_tool_call_count)" = "1" ]
}

@test "configure_hermes: refuses to clobber malformed YAML" {
    log_test "Testing Hermes invalid YAML preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"
    python3 -c 'import yaml' &>/dev/null || skip "PyYAML not available"

    setup_mock_hermes
    # Deliberately broken YAML (unbalanced quotes / colons).
    seed_hermes_config 'hooks:
  pre_tool_call:
    - matcher: "missing-close
      command: /usr/local/bin/something
'

    configure_hermes

    log_test "HERMES_STATUS: $HERMES_STATUS"
    log_test "HERMES_FAILURE_REASON: $HERMES_FAILURE_REASON"

    [ "$HERMES_STATUS" = "failed" ]
    [[ "$HERMES_FAILURE_REASON" == *"invalid"* ]]
    # File must be unchanged.
    grep -qF "missing-close" "$HERMES_CONFIG"
}

@test "configure_hermes: rejects non-mapping hooks block" {
    log_test "Testing Hermes non-mapping hooks rejection..."
    command -v python3 &>/dev/null || skip "python3 not available"
    python3 -c 'import yaml' &>/dev/null || skip "PyYAML not available"

    setup_mock_hermes
    seed_hermes_config 'hooks:
  - this should be a mapping not a list
'

    configure_hermes

    log_test "HERMES_STATUS: $HERMES_STATUS"
    [ "$HERMES_STATUS" = "failed" ]
    # Original file preserved verbatim.
    grep -qF "this should be a mapping not a list" "$HERMES_CONFIG"
}

@test "configure_hermes: does not treat non-dcg hooks as installed" {
    log_test "Testing Hermes substring rejection..."
    command -v python3 &>/dev/null || skip "python3 not available"
    python3 -c 'import yaml' &>/dev/null || skip "PyYAML not available"

    setup_mock_hermes
    # `dcg-tools` is NOT dcg even though the substring matches.
    seed_hermes_config 'hooks:
  pre_tool_call:
    - matcher: "terminal"
      command: "/usr/local/bin/dcg-tools"
'

    configure_hermes
    log_test "HERMES_STATUS: $HERMES_STATUS"
    log_test "config.yaml: $(cat "$HERMES_CONFIG")"

    [ "$HERMES_STATUS" = "merged" ]
    # The fake `dcg-tools` entry is NOT a dcg command, so it must be preserved.
    assert_hermes_config_contains "dcg-tools"
    # Real dcg added.
    assert_hermes_config_contains "$DEST/dcg"
    # Exactly one real dcg entry (basename match, not substring).
    [ "$(hermes_dcg_pre_tool_call_count)" = "1" ]
}

@test "unconfigure_hermes: removes only dcg entries and leaves siblings intact" {
    log_test "Testing Hermes uninstall..."
    command -v python3 &>/dev/null || skip "python3 not available"
    python3 -c 'import yaml' &>/dev/null || skip "PyYAML not available"

    setup_mock_hermes
    # Seed a config with dcg PLUS a sibling hook the user wants to keep.
    seed_hermes_config "hooks:
  pre_tool_call:
    - matcher: \"terminal\"
      command: \"$DEST/dcg\"
      timeout: 30
    - matcher: \"web_search\"
      command: \"/usr/local/bin/log-search.sh\"
hooks_auto_accept: true
"

    run unconfigure_hermes
    log_test "unconfigure_hermes status: $status"
    log_test "config.yaml after uninstall: $(cat "$HERMES_CONFIG" 2>/dev/null || echo 'missing')"

    [ "$status" -eq 0 ]
    [ -f "$HERMES_CONFIG" ]

    # dcg gone.
    assert_hermes_config_not_contains "$DEST/dcg"
    # Sibling preserved.
    assert_hermes_config_contains "log-search.sh"
    # We deliberately do NOT touch hooks_auto_accept on uninstall.
    assert_hermes_config_contains "hooks_auto_accept: true"
}

@test "unconfigure_hermes: noop on missing config" {
    log_test "Testing Hermes uninstall with no config..."

    HERMES_CONFIG="$HOME/.hermes/config.yaml"
    [ ! -f "$HERMES_CONFIG" ]

    run unconfigure_hermes
    log_test "unconfigure_hermes status: $status"
    [ "$status" -eq 0 ]
}

# ============================================================================
# Posit Assistant Configuration Tests
#
# Posit Assistant reads Claude-Code-compatible PreToolUse hooks from
# ~/.posit/assistant/settings.json. Three wire details are asserted on purpose
# because getting any of them wrong yields a hook that sits in the file but
# never fires (or breaks on a path with spaces):
#   - the matcher is lowercase "bash|powershell" (a simple matcher is an exact
#     match against the tool name; both shell-tool names are covered);
#   - only documented handler fields are emitted (type/command/timeout, no
#     `shell` field) and the command path is quoted for shell-form execution;
#   - `timeout` is in seconds.
# ============================================================================

@test "configure_posit_assistant: skips when not installed" {
    log_test "Testing Posit Assistant skip when not installed..."

    POSIT_ASSISTANT_SETTINGS="$HOME/.posit/assistant/settings.json"
    [ ! -d "$HOME/.posit" ]
    ! command -v pa >/dev/null 2>&1

    configure_posit_assistant

    log_test "POSIT_ASSISTANT_STATUS: $POSIT_ASSISTANT_STATUS"
    [ "$POSIT_ASSISTANT_STATUS" = "skipped" ]
    [ ! -e "$POSIT_ASSISTANT_SETTINGS" ]
    # A skip must not create the config directory either.
    [ ! -d "$HOME/.posit" ]
}

@test "configure_posit_assistant: creates settings.json when ~/.posit/assistant exists" {
    log_test "Testing Posit Assistant settings creation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_posit_assistant

    configure_posit_assistant

    log_test "POSIT_ASSISTANT_STATUS: $POSIT_ASSISTANT_STATUS"
    log_test "settings.json: $(cat "$POSIT_ASSISTANT_SETTINGS" 2>/dev/null || echo 'missing')"

    [ "$POSIT_ASSISTANT_STATUS" = "created" ]
    [ -f "$POSIT_ASSISTANT_SETTINGS" ]
    assert_posit_assistant_settings_valid_json
    assert_posit_assistant_settings_contains '"PreToolUse"'
    # Lowercase matcher covering both shell-tool names.
    assert_posit_assistant_settings_contains '"matcher": "bash|powershell"'
    # The command path is stored quoted so spaces survive shell-form execution.
    assert_posit_assistant_settings_contains "$DEST/dcg"
    [ "$(posit_assistant_first_group_first_command)" = "\"$DEST/dcg\"" ]
    assert_posit_assistant_settings_contains '"timeout": 10'
    # Only documented handler fields; `shell` is not one of them.
    assert_posit_assistant_settings_not_contains '"shell"'
    [ "$AUTO_CONFIGURED" = "1" ]
}

@test "configure_posit_assistant: treats an existing empty settings.json as create-fresh" {
    log_test "Testing Posit Assistant empty settings.json handling..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_posit_assistant
    # An existing 0-byte file (e.g. left behind by a crashed editor or a
    # `touch`) must configure like a fresh install, not fail as invalid.
    : > "$POSIT_ASSISTANT_SETTINGS"

    configure_posit_assistant

    log_test "POSIT_ASSISTANT_STATUS: $POSIT_ASSISTANT_STATUS"
    log_test "settings.json: $(cat "$POSIT_ASSISTANT_SETTINGS" 2>/dev/null || echo 'missing')"

    [ "$POSIT_ASSISTANT_STATUS" = "created" ]
    assert_posit_assistant_settings_valid_json
    [ "$(posit_assistant_first_group_first_command)" = "\"$DEST/dcg\"" ]

    # Whitespace-only content is the same case.
    printf '  \n\t\n' > "$POSIT_ASSISTANT_SETTINGS"
    configure_posit_assistant
    log_test "Whitespace-only rerun status: $POSIT_ASSISTANT_STATUS"
    [ "$POSIT_ASSISTANT_STATUS" = "created" ]
    assert_posit_assistant_settings_valid_json
    [ "$(posit_assistant_first_group_first_command)" = "\"$DEST/dcg\"" ]
}

@test "configure_posit_assistant: detects a bare pa client on PATH" {
    log_test "Testing Posit Assistant detection via the pa client..."
    command -v python3 &>/dev/null || skip "python3 not available"

    POSIT_ASSISTANT_SETTINGS="$HOME/.posit/assistant/settings.json"
    printf '#!/bin/bash\necho "pa 1.2.3"\n' > "$TEST_TMPDIR/bin/pa"
    chmod +x "$TEST_TMPDIR/bin/pa"

    configure_posit_assistant

    log_test "POSIT_ASSISTANT_STATUS: $POSIT_ASSISTANT_STATUS"
    [ "$POSIT_ASSISTANT_STATUS" = "created" ]
    [ -f "$POSIT_ASSISTANT_SETTINGS" ]
}

@test "configure_posit_assistant: detects the legacy ~/.positai config dir" {
    log_test "Testing Posit Assistant detection via the legacy config dir..."
    command -v python3 &>/dev/null || skip "python3 not available"

    POSIT_ASSISTANT_SETTINGS="$HOME/.posit/assistant/settings.json"
    mkdir -p "$HOME/.positai"

    configure_posit_assistant

    log_test "POSIT_ASSISTANT_STATUS: $POSIT_ASSISTANT_STATUS"
    [ "$POSIT_ASSISTANT_STATUS" = "created" ]
    # The hook still lands in the CURRENT location, not the legacy one.
    [ -f "$POSIT_ASSISTANT_SETTINGS" ]
    [ ! -e "$HOME/.positai/settings.json" ]
}

@test "configure_posit_assistant: is idempotent" {
    log_test "Testing Posit Assistant install idempotency..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_posit_assistant

    configure_posit_assistant
    [ "$POSIT_ASSISTANT_STATUS" = "created" ]
    local first
    first="$(cat "$POSIT_ASSISTANT_SETTINGS")"

    POSIT_ASSISTANT_STATUS=""
    POSIT_ASSISTANT_BACKUP=""
    configure_posit_assistant

    log_test "Second-run POSIT_ASSISTANT_STATUS: $POSIT_ASSISTANT_STATUS"
    [ "$POSIT_ASSISTANT_STATUS" = "already" ]
    [ "$first" = "$(cat "$POSIT_ASSISTANT_SETTINGS")" ]
    # An unchanged reinstall must not litter the directory with backups.
    [ -z "$POSIT_ASSISTANT_BACKUP" ]
    [ "$(posit_assistant_dcg_hook_count)" = "1" ]
}

@test "configure_posit_assistant: preserves unrelated settings, groups, and events" {
    log_test "Testing Posit Assistant merge preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_posit_assistant
    seed_posit_assistant_settings '{
  "model": "keep-me",
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "bash,edit",
        "hooks": [
          { "type": "command", "command": "/usr/local/bin/audit-log" }
        ]
      }
    ],
    "SessionStart": [
      { "hooks": [ { "type": "command", "command": "/usr/local/bin/greet" } ] }
    ]
  }
}'

    configure_posit_assistant
    log_test "POSIT_ASSISTANT_STATUS: $POSIT_ASSISTANT_STATUS"
    log_test "settings.json: $(cat "$POSIT_ASSISTANT_SETTINGS")"

    [ "$POSIT_ASSISTANT_STATUS" = "merged" ]
    [ -f "$POSIT_ASSISTANT_BACKUP" ]
    assert_posit_assistant_settings_contains '"model"'
    assert_posit_assistant_settings_contains 'keep-me'
    # The user's comma-separated matcher group is preserved verbatim rather
    # than consolidated into ours (hook config is additive).
    assert_posit_assistant_settings_contains '"bash,edit"'
    assert_posit_assistant_settings_contains 'audit-log'
    assert_posit_assistant_settings_contains 'greet'
    [ "$(posit_assistant_dcg_hook_count)" = "1" ]
    # dcg's group sits first so a denial fires before other hooks.
    [ "$(posit_assistant_first_group_matcher)" = "bash|powershell" ]
    [ "$(posit_assistant_first_group_first_command)" = "\"$DEST/dcg\"" ]
    [ "$(posit_assistant_group_count)" = "2" ]
}

@test "configure_posit_assistant: replaces stale dcg paths without duplicating" {
    log_test "Testing Posit Assistant stale-path repair..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_posit_assistant
    seed_posit_assistant_settings '{
  "hooks": {
    "PreToolUse": [
      { "matcher": "bash", "hooks": [ { "type": "command", "command": "/old/path/dcg" } ] },
      { "matcher": "bash|powershell", "hooks": [ { "type": "command", "command": "\"/another/dcg\"", "timeout": 10 } ] }
    ]
  }
}'

    configure_posit_assistant
    log_test "POSIT_ASSISTANT_STATUS: $POSIT_ASSISTANT_STATUS"
    log_test "settings.json: $(cat "$POSIT_ASSISTANT_SETTINGS")"

    [ "$POSIT_ASSISTANT_STATUS" = "merged" ]
    assert_posit_assistant_settings_not_contains '/old/path/dcg'
    assert_posit_assistant_settings_not_contains '/another/dcg'
    assert_posit_assistant_settings_contains "$DEST/dcg"
    [ "$(posit_assistant_dcg_hook_count)" = "1" ]
    # Groups that existed only to run dcg are pruned, not left empty.
    [ "$(posit_assistant_group_count)" = "1" ]
}

@test "configure_posit_assistant: preserves a lookalike tool whose name contains dcg" {
    log_test "Testing Posit Assistant basename matching..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_posit_assistant
    seed_posit_assistant_settings '{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "bash",
        "hooks": [
          { "type": "command", "command": "/opt/dcgrep/bin/dcgworkflow --scan" }
        ]
      }
    ]
  }
}'

    configure_posit_assistant
    log_test "settings.json: $(cat "$POSIT_ASSISTANT_SETTINGS")"

    [ "$POSIT_ASSISTANT_STATUS" = "merged" ]
    assert_posit_assistant_settings_contains 'dcgworkflow'
    # Only the real dcg counts.
    [ "$(posit_assistant_dcg_hook_count)" = "1" ]
    [ "$(posit_assistant_group_count)" = "2" ]
}

@test "configure_posit_assistant: leaves invalid JSON untouched" {
    log_test "Testing Posit Assistant invalid-JSON refusal..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_posit_assistant
    seed_posit_assistant_settings '{ this is not json'

    configure_posit_assistant
    log_test "POSIT_ASSISTANT_STATUS: $POSIT_ASSISTANT_STATUS"

    [ "$POSIT_ASSISTANT_STATUS" = "failed" ]
    [[ "$POSIT_ASSISTANT_FAILURE_REASON" == *"invalid"* ]]
    assert_posit_assistant_settings_unchanged
    # A refusal must not leave a backup file behind.
    [ -z "$POSIT_ASSISTANT_BACKUP" ]
}

@test "configure_posit_assistant: leaves a malformed PreToolUse shape untouched" {
    log_test "Testing Posit Assistant malformed-shape refusal..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_posit_assistant
    seed_posit_assistant_settings '{"hooks": {"PreToolUse": "not-a-list"}}'

    configure_posit_assistant
    log_test "POSIT_ASSISTANT_STATUS: $POSIT_ASSISTANT_STATUS"

    [ "$POSIT_ASSISTANT_STATUS" = "failed" ]
    assert_posit_assistant_settings_unchanged
}

@test "detect_agents: reports posit-assistant when the config dir exists" {
    log_test "Testing Posit Assistant agent detection..."

    setup_mock_posit_assistant

    detect_agents
    log_test "DETECTED_AGENTS: ${DETECTED_AGENTS[*]}"

    is_agent_detected posit-assistant
}

@test "detect_agents: a bare ~/.posit directory is not enough" {
    log_test "Testing that ~/.posit alone does not count as Posit Assistant..."

    mkdir -p "$HOME/.posit"

    detect_agents
    log_test "DETECTED_AGENTS: ${DETECTED_AGENTS[*]}"

    ! is_agent_detected posit-assistant
}

@test "unconfigure_posit_assistant: removes only dcg and leaves siblings intact" {
    log_test "Testing Posit Assistant uninstall..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_posit_assistant
    # Install through the real code path so the seeded shape cannot drift from
    # what the installer actually writes, then add siblings to preserve.
    configure_posit_assistant
    [ "$POSIT_ASSISTANT_STATUS" = "created" ]
    posit_assistant_add_sibling_hooks

    run unconfigure_posit_assistant
    log_test "unconfigure_posit_assistant status: $status"
    log_test "settings.json after uninstall: $(cat "$POSIT_ASSISTANT_SETTINGS" 2>/dev/null || echo 'missing')"

    [ "$status" -eq 0 ]
    [ -f "$POSIT_ASSISTANT_SETTINGS" ]
    assert_posit_assistant_settings_not_contains "$DEST/dcg"
    assert_posit_assistant_settings_contains 'audit-log'
    assert_posit_assistant_settings_contains 'greet'
    [ "$(posit_assistant_dcg_hook_count)" = "0" ]
}

@test "unconfigure_posit_assistant: keeps the file when dcg was the only hook" {
    log_test "Testing Posit Assistant uninstall of a dcg-only config..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_posit_assistant
    configure_posit_assistant
    [ "$POSIT_ASSISTANT_STATUS" = "created" ]

    run unconfigure_posit_assistant
    log_test "unconfigure_posit_assistant status: $status"

    [ "$status" -eq 0 ]
    # Posit Assistant keeps unrelated settings in this file, so it is never
    # deleted — only the emptied PreToolUse key is dropped.
    [ -f "$POSIT_ASSISTANT_SETTINGS" ]
    assert_posit_assistant_settings_valid_json
    assert_posit_assistant_settings_not_contains '"PreToolUse"'
}

@test "unconfigure_posit_assistant: does not touch a config without dcg" {
    log_test "Testing Posit Assistant uninstall no-op..."
    command -v python3 &>/dev/null || skip "python3 not available"

    setup_mock_posit_assistant
    seed_posit_assistant_settings '{"hooks":{"PreToolUse":[{"matcher":"bash","hooks":[{"type":"command","command":"/opt/dcgrep/bin/dcgworkflow"}]}]}}'

    run unconfigure_posit_assistant
    log_test "unconfigure_posit_assistant status: $status"

    [ "$status" -eq 0 ]
    assert_posit_assistant_settings_unchanged
}

@test "unconfigure_posit_assistant: noop on missing settings" {
    log_test "Testing Posit Assistant uninstall with no settings file..."

    POSIT_ASSISTANT_SETTINGS="$HOME/.posit/assistant/settings.json"
    [ ! -f "$POSIT_ASSISTANT_SETTINGS" ]

    run unconfigure_posit_assistant
    log_test "unconfigure_posit_assistant status: $status"
    [ "$status" -eq 0 ]
}

# ============================================================================
# OpenCode Configuration Tests (#318)
# ============================================================================

# The real plugin-generation behavior (marker, embedded path, refusal to
# overwrite user-owned files) is covered by Rust tests against the real
# binary (tests/cli_e2e.rs). These tests cover configure_opencode's own
# logic: detection gating, delegation to `dcg install --opencode --force`,
# and status mapping of the binary's outcomes.

make_opencode_mock_dcg() {
    # $1 = behavior: "ok" writes the plugin and exits 0; "conflict" emits the
    # ownership-refusal message and exits 1; "fail" exits 1 with a generic
    # error.
    #
    # Pin XDG_CONFIG_HOME inside the isolated HOME so a host value cannot
    # leak into path assertions.
    export XDG_CONFIG_HOME="$HOME/.config"
    local behavior="$1"
    cat > "$DEST/dcg" << MOCKEOF
#!/bin/bash
if [ "\$1" = "install" ] && [ "\$2" = "--opencode" ]; then
    case "$behavior" in
        ok)
            plugin_dir="\${XDG_CONFIG_HOME:-\$HOME/.config}/opencode/plugins"
            mkdir -p "\$plugin_dir"
            printf '// dcg-opencode-plugin: generated by dcg installer (mock)\n' > "\$plugin_dir/dcg-guard.js"
            echo "OpenCode plugin installed successfully!"
            exit 0
            ;;
        conflict)
            echo "dcg-guard.js exists but was not generated by dcg (missing the marker)." >&2
            exit 1
            ;;
        fail)
            echo "some unexpected failure" >&2
            exit 1
            ;;
    esac
fi
echo "dcg 1.0.0"
MOCKEOF
    chmod +x "$DEST/dcg"
}

@test "configure_opencode: skipped when OpenCode not detected" {
    export XDG_CONFIG_HOME="$HOME/.config"
    DETECTED_AGENTS=()
    OPENCODE_STATUS=""

    configure_opencode

    [ "$OPENCODE_STATUS" = "skipped" ]
    [ ! -f "$HOME/.config/opencode/plugins/dcg-guard.js" ]
}

@test "configure_opencode: delegates to dcg install --opencode and reports created" {
    DETECTED_AGENTS=("opencode")
    OPENCODE_STATUS=""
    AUTO_CONFIGURED=0
    make_opencode_mock_dcg ok

    configure_opencode

    log_test "OPENCODE_STATUS=$OPENCODE_STATUS"
    [ "$OPENCODE_STATUS" = "created" ]
    [ "$AUTO_CONFIGURED" -eq 1 ]
    [ -f "$HOME/.config/opencode/plugins/dcg-guard.js" ]
    grep -q 'dcg-opencode-plugin' "$HOME/.config/opencode/plugins/dcg-guard.js"
}

@test "configure_opencode: reports merged when a plugin already existed" {
    DETECTED_AGENTS=("opencode")
    OPENCODE_STATUS=""
    make_opencode_mock_dcg ok
    mkdir -p "$HOME/.config/opencode/plugins"
    printf '// dcg-opencode-plugin: older install\n' > "$HOME/.config/opencode/plugins/dcg-guard.js"

    configure_opencode

    [ "$OPENCODE_STATUS" = "merged" ]
}

@test "configure_opencode: maps ownership refusal to conflict" {
    DETECTED_AGENTS=("opencode")
    OPENCODE_STATUS=""
    make_opencode_mock_dcg conflict
    mkdir -p "$HOME/.config/opencode/plugins"
    printf 'export const Mine = async () => ({});\n' > "$HOME/.config/opencode/plugins/dcg-guard.js"

    run configure_opencode
    # Re-run in the current shell to capture the status variable (bats `run`
    # executes in a subshell).
    configure_opencode || true

    log_test "OPENCODE_STATUS=$OPENCODE_STATUS"
    [ "$OPENCODE_STATUS" = "conflict" ]
    grep -q 'Mine' "$HOME/.config/opencode/plugins/dcg-guard.js"
}

@test "configure_opencode: maps other failures to failed with reason" {
    DETECTED_AGENTS=("opencode")
    OPENCODE_STATUS=""
    make_opencode_mock_dcg fail

    configure_opencode || true

    [ "$OPENCODE_STATUS" = "failed" ]
    [ -n "$OPENCODE_FAILURE_REASON" ]
}

# ============================================================================
# OpenCode Uninstall Tests (#318)
# ============================================================================

@test "unconfigure_opencode: removes dcg-owned plugin only" {
    export XDG_CONFIG_HOME="$HOME/.config"
    mkdir -p "$HOME/.config/opencode/plugins"
    printf '// dcg-opencode-plugin: generated\n' > "$HOME/.config/opencode/plugins/dcg-guard.js"

    run unconfigure_opencode
    [ "$status" -eq 0 ]
    [ ! -f "$HOME/.config/opencode/plugins/dcg-guard.js" ]
}

@test "unconfigure_opencode: preserves user-owned plugin without marker" {
    export XDG_CONFIG_HOME="$HOME/.config"
    mkdir -p "$HOME/.config/opencode/plugins"
    printf 'export const Mine = async () => ({});\n' > "$HOME/.config/opencode/plugins/dcg-guard.js"

    run unconfigure_opencode
    [ "$status" -eq 0 ]
    [ -f "$HOME/.config/opencode/plugins/dcg-guard.js" ]
    grep -q 'Mine' "$HOME/.config/opencode/plugins/dcg-guard.js"
}

@test "unconfigure_opencode: noop when plugin missing" {
    export XDG_CONFIG_HOME="$HOME/.config"
    run unconfigure_opencode
    [ "$status" -eq 0 ]
}

@test "unconfigure_opencode: checks a repo-root project plugin only once" {
    export XDG_CONFIG_HOME="$HOME/.config"
    mkdir -p "$TEST_WORKDIR/.git" "$TEST_WORKDIR/.opencode/plugins"
    printf '// dcg-opencode-plugin: generated\n' > "$TEST_WORKDIR/.opencode/plugins/dcg-guard.js"
    local removal_log="$TEST_TMPDIR/opencode-removals.log"
    rm() {
        printf '%s\n' "$2" >> "$removal_log"
    }

    run unconfigure_opencode
    unset -f rm

    [ "$status" -eq 0 ]
    [ "$(grep -cFx "$TEST_WORKDIR/.opencode/plugins/dcg-guard.js" "$removal_log")" -eq 1 ]
    [ "$(wc -l < "$removal_log")" -eq 1 ]
}

@test "unconfigure_opencode: preserves a user-owned repo-root project plugin" {
    export XDG_CONFIG_HOME="$HOME/.config"
    mkdir -p "$TEST_WORKDIR/.git" "$TEST_WORKDIR/.opencode/plugins"
    local plugin="$TEST_WORKDIR/.opencode/plugins/dcg-guard.js"
    local snapshot="$TEST_TMPDIR/opencode-project.user.js"
    printf 'export const Mine = async () => ({});\n' > "$plugin"
    cp "$plugin" "$snapshot"

    run unconfigure_opencode

    [ "$status" -eq 0 ]
    cmp -s "$snapshot" "$plugin"
}

@test "current_repo_root: retains physical-cwd fallback outside Git" {
    run current_repo_root

    [ "$status" -eq 0 ]
    [ "$output" = "$TEST_WORKDIR" ]
}

@test "current_repo_root: cwd resolution failure is explicit and emits no path" {
    pwd() {
        return 1
    }

    run current_repo_root
    unset -f pwd

    [ "$status" -ne 0 ]
    [ -z "$output" ]
}

# ============================================================================
# Oh My Pi Configuration and Uninstall Tests
# ============================================================================

make_omp_mock_dcg() {
    local behavior="$1"
    cat > "$DEST/dcg" << MOCKEOF
#!/bin/bash
if [ "\$1" = "install" ] && [ "\$2" = "--omp" ]; then
    case "$behavior" in
        ok)
            extension_dir="\${MOCK_OMP_EXTENSION_DIR:-\${PI_CODING_AGENT_DIR:-\$HOME/.omp/agent}/extensions}"
            mkdir -p "\$extension_dir"
            printf '// dcg-omp-extension: generated by dcg installer (mock)\n' > "\$extension_dir/dcg-guard.ts"
            echo "OMP extension installed successfully!"
            exit 0
            ;;
        conflict)
            echo "dcg-guard.ts exists but was not generated by dcg (missing the marker)." >&2
            exit 1
            ;;
        fail)
            echo "some unexpected failure" >&2
            exit 1
            ;;
    esac
fi
echo "dcg 1.0.0"
MOCKEOF
    chmod +x "$DEST/dcg"
}

@test "resolve_omp_config_root: matches Node POSIX path-join classes" {
    unset PI_CONFIG_DIR
    run resolve_omp_config_root
    [ "$status" -eq 0 ]
    [ "$output" = "$HOME/.omp" ]

    export PI_CONFIG_DIR=""
    run resolve_omp_config_root
    [ "$status" -eq 0 ]
    [ "$output" = "$HOME/.omp" ]

    local -a config_names=(
        "default"
        '\.omp'
        "/.omp"
        "//.omp"
        "a//b"
        "a/./b"
        "a/../b"
        "a/../../b"
        "../../../../../../../../../../../../../../../../../../../../x"
        "a/"
        "/"
        "."
        ".."
        'C:\omp'
    )
    local -a expected_roots=(
        "$HOME/default"
        "$HOME/\.omp"
        "$HOME/.omp"
        "$HOME/.omp"
        "$HOME/a/b"
        "$HOME/a/b"
        "$HOME/b"
        "$(dirname "$HOME")/b"
        "/x"
        "$HOME/a"
        "$HOME"
        "$HOME"
        "$(dirname "$HOME")"
        "$HOME/C:\omp"
    )
    local index
    for ((index = 0; index < ${#config_names[@]}; index++)); do
        export PI_CONFIG_DIR="${config_names[$index]}"
        run resolve_omp_config_root
        [ "$status" -eq 0 ]
        [ "$output" = "${expected_roots[$index]}" ]
    done
}

@test "resolve_omp_agent_dir: normalizes config root before stale provenance" {
    export PI_CONFIG_DIR="outer/../normalized-omp"
    export OMP_PROFILE="default"
    export PI_PROFILE="work"
    export PI_CODING_AGENT_DIR="$HOME/normalized-omp/profiles/work/agent"

    run resolve_omp_agent_dir

    [ "$status" -eq 0 ]
    [ "$output" = "$HOME/normalized-omp/agent" ]
}

@test "resolve_omp_agent_dir: suppresses only an exact validated stale profile derivation" {
    export PI_CONFIG_DIR=".custom-omp"
    local config_root="$HOME/.custom-omp"
    local default_agent="$config_root/agent"
    local derived_agent="$config_root/profiles/work/agent"

    export OMP_PROFILE=""
    export PI_PROFILE="work"
    export PI_CODING_AGENT_DIR="$derived_agent"
    run resolve_omp_agent_dir
    [ "$status" -eq 0 ]
    [ "$output" = "$default_agent" ]

    export OMP_PROFILE="default"
    run resolve_omp_agent_dir
    [ "$status" -eq 0 ]
    [ "$output" = "$default_agent" ]

    local override
    for override in \
        "$TEST_TMPDIR/operator-custom-agent" \
        "$config_root/profiles/work/agent-sibling" \
        "$config_root/profiles/Work/agent" \
        "$config_root/profiles/./work/agent" \
        "$config_root/profiles//work/agent" \
        "$derived_agent/"; do
        export PI_CODING_AGENT_DIR="$override"
        run resolve_omp_agent_dir
        [ "$status" -eq 0 ]
        [ "$output" = "$override" ]
    done

    export PI_PROFILE="Upper"
    export PI_CODING_AGENT_DIR="$config_root/profiles/Upper/agent"
    run resolve_omp_agent_dir
    [ "$status" -eq 0 ]
    [ "$output" = "$PI_CODING_AGENT_DIR" ]

    unset PI_PROFILE
    export PI_CODING_AGENT_DIR="$derived_agent"
    run resolve_omp_agent_dir
    [ "$status" -eq 0 ]
    [ "$output" = "$derived_agent" ]

    export OMP_PROFILE="invalid/profile"
    export PI_PROFILE="work"
    export PI_CODING_AGENT_DIR="$derived_agent"
    run resolve_omp_agent_dir
    [ "$status" -eq 0 ]
    [ "$output" = "$derived_agent" ]

    export OMP_PROFILE="work"
    export PI_PROFILE="other"
    export PI_CODING_AGENT_DIR="$TEST_TMPDIR/ignored-custom-agent"
    run resolve_omp_agent_dir
    [ "$status" -eq 0 ]
    [ "$output" = "$derived_agent" ]

    unset OMP_PROFILE
    export PI_PROFILE="work"
    export PI_CODING_AGENT_DIR="$TEST_TMPDIR/ignored-legacy-custom-agent"
    run resolve_omp_agent_dir
    [ "$status" -eq 0 ]
    [ "$output" = "$derived_agent" ]

    export OMP_PROFILE=""
    unset PI_PROFILE PI_CODING_AGENT_DIR
    run resolve_omp_agent_dir
    [ "$status" -eq 0 ]
    [ "$output" = "$default_agent" ]
}

@test "OMP shell resolvers preserve trailing LF bytes through internal captures" {
    command -v python3 >/dev/null 2>&1 || skip "python3 not available"

    export PI_CONFIG_DIR=$'cfg\n'
    unset OMP_PROFILE PI_PROFILE PI_CODING_AGENT_DIR
    local resolved_file="$TEST_TMPDIR/resolved-agent.bin"
    resolve_omp_agent_dir > "$resolved_file"
    python3 - "$resolved_file" "$HOME" <<'PY'
import os
import sys

resolved_file, home = sys.argv[1:]
with open(resolved_file, "rb") as handle:
    actual = handle.read()
expected = os.fsencode(home) + b"/cfg\n/agent\n"
if actual != expected:
    raise SystemExit(f"agent-dir bytes differ: actual={actual!r}, expected={expected!r}")
PY

    collect_omp_uninstall_extensions
    local expected_extension="$HOME/cfg"$'\n'"/agent/extensions/dcg-guard.ts"
    local extension
    local found=0
    for extension in "${OMP_UNINSTALL_EXTENSIONS[@]}"; do
        if [ "$extension" = "$expected_extension" ]; then
            found=1
            break
        fi
    done
    [ "$found" -eq 1 ]

    export PI_CONFIG_DIR=""
    export PI_CODING_AGENT_DIR="$TEST_TMPDIR/custom-agent"$'\n'
    local installed_extension="$PI_CODING_AGENT_DIR/extensions/dcg-guard.ts"
    mkdir -p "$(dirname "$installed_extension")"
    printf '// dcg-omp-extension: generated\n' > "$installed_extension"
    DETECTED_AGENTS=("omp")
    OMP_STATUS=""
    make_omp_mock_dcg ok

    configure_omp

    [ "$OMP_STATUS" = "merged" ]
    [ -f "$installed_extension" ]
}

@test "OMP shell profile validation rejects an embedded newline as one value" {
    export OMP_PROFILE=$'work\n../../../../victim'
    unset PI_PROFILE PI_CONFIG_DIR
    export PI_CODING_AGENT_DIR="$TEST_TMPDIR/operator-agent"

    run resolve_omp_agent_dir

    [ "$status" -eq 0 ]
    [ "$output" = "$PI_CODING_AGENT_DIR" ]

    unset PI_CODING_AGENT_DIR
    local synthetic_component="$HOME/.omp/profiles/work"$'\n'".."
    local outside_extension="$HOME/victim/agent/extensions/dcg-guard.ts"
    mkdir -p "$synthetic_component" "$(dirname "$outside_extension")"
    printf '// dcg-omp-extension: generated\n' > "$outside_extension"

    local inspect_status
    if inspect_omp_uninstall_extensions; then
        inspect_status=0
    else
        inspect_status=$?
    fi

    [ "$inspect_status" -eq 1 ]
    [ "${#OMP_UNINSTALL_OWNED_EXTENSIONS[@]}" -eq 0 ]
    [ -f "$outside_extension" ]
}

@test "unconfigure_omp: active default resolves before the stale cleanup candidate" {
    extract_uninstall_functions
    export PI_CONFIG_DIR=".custom-omp"
    export OMP_PROFILE="default"
    export PI_PROFILE="work"
    export PI_CODING_AGENT_DIR="$HOME/.custom-omp/profiles/work/agent"
    local default_extension="$HOME/.custom-omp/agent/extensions/dcg-guard.ts"
    local stale_extension="$PI_CODING_AGENT_DIR/extensions/dcg-guard.ts"
    local removal_log="$TEST_TMPDIR/omp-removal-order.log"
    mkdir -p "$(dirname "$default_extension")" "$(dirname "$stale_extension")"
    printf '// dcg-omp-extension: generated\n' > "$default_extension"
    printf '// dcg-omp-extension: generated\n' > "$stale_extension"
    rm() {
        local target=""
        local arg
        for arg in "$@"; do target="$arg"; done
        printf '%s\n' "$target" >> "$removal_log"
        return 0
    }

    run unconfigure_omp
    unset -f rm

    [ "$status" -eq 0 ]
    [ "$(sed -n '1p' "$removal_log")" = "$default_extension" ]
    [ "$(sed -n '2p' "$removal_log")" = "$stale_extension" ]
}

@test "unconfigure_omp: config-root resolver matches Node POSIX normalization" {
    extract_uninstall_functions

    export PI_CONFIG_DIR='outer/../normalized-omp'
    run resolve_omp_uninstall_config_root
    [ "$status" -eq 0 ]
    [ "$output" = "$HOME/normalized-omp" ]

    export PI_CONFIG_DIR='\.literal-backslash'
    run resolve_omp_uninstall_config_root
    [ "$status" -eq 0 ]
    [ "$output" = "$HOME/\.literal-backslash" ]

    export PI_CONFIG_DIR='../../../../../../../../../../../../../../../../../../../../x'
    run resolve_omp_uninstall_config_root
    [ "$status" -eq 0 ]
    [ "$output" = "/x" ]
}

@test "configure_omp: skipped when OMP not detected" {
    DETECTED_AGENTS=()
    OMP_STATUS=""

    configure_omp

    [ "$OMP_STATUS" = "skipped" ]
    [ ! -f "$HOME/.omp/agent/extensions/dcg-guard.ts" ]
}

@test "configure_omp: delegates to dcg install --omp and reports created" {
    DETECTED_AGENTS=("omp")
    OMP_STATUS=""
    AUTO_CONFIGURED=0
    make_omp_mock_dcg ok

    configure_omp

    [ "$OMP_STATUS" = "created" ]
    [ "$AUTO_CONFIGURED" -eq 1 ]
    grep -q 'dcg-omp-extension' "$HOME/.omp/agent/extensions/dcg-guard.ts"
}

@test "configure_omp: reports a refresh for an existing named-profile extension" {
    DETECTED_AGENTS=("omp")
    OMP_STATUS=""
    AUTO_CONFIGURED=0
    export OMP_PROFILE="work"
    local extension="$HOME/.omp/profiles/work/agent/extensions/dcg-guard.ts"
    export MOCK_OMP_EXTENSION_DIR="$(dirname "$extension")"
    mkdir -p "$(dirname "$extension")"
    printf '// dcg-omp-extension: stale\n' > "$extension"
    make_omp_mock_dcg ok

    configure_omp

    [ "$OMP_STATUS" = "merged" ]
    [ "$AUTO_CONFIGURED" -eq 1 ]
    grep -q 'generated by dcg installer (mock)' "$extension"
}

@test "configure_omp: maps ownership refusal to conflict" {
    DETECTED_AGENTS=("omp")
    OMP_STATUS=""
    make_omp_mock_dcg conflict
    mkdir -p "$HOME/.omp/agent/extensions"
    printf 'export default function mine() {}\n' > "$HOME/.omp/agent/extensions/dcg-guard.ts"

    configure_omp || true

    [ "$OMP_STATUS" = "conflict" ]
    grep -q 'mine' "$HOME/.omp/agent/extensions/dcg-guard.ts"
}

@test "installer: OMP ownership conflict reaches summary without touching user extension" {
    local payload_dir="$TEST_TMPDIR/omp-conflict-payload"
    local artifact="$TEST_TMPDIR/dcg-omp-conflict.tar"
    local calls="$TEST_TMPDIR/omp-conflict-calls.log"
    local user_extension="$HOME/.omp/agent/extensions/dcg-guard.ts"
    local user_snapshot="$TEST_TMPDIR/dcg-guard.user.ts"
    local install_dest="$TEST_TMPDIR/full-install-bin"
    mkdir -p "$payload_dir" "$(dirname "$user_extension")"
    # Stale .omp files alone deliberately do not detect an installed agent.
    # Supply the external executable so this fixture reaches the conflict path.
    printf '#!/bin/bash\nprintf "omp 1.0.0\\n"\n' > "$TEST_TMPDIR/bin/omp"
    chmod +x "$TEST_TMPDIR/bin/omp"
    cat > "$payload_dir/dcg" <<'MOCKEOF'
#!/bin/bash
printf '%s\n' "$*" >> "$MOCK_DCG_CALLS"
case "${1:-}" in
    --version)
        printf 'dcg 9.9.9\n'
        exit 0
        ;;
    completions)
        exit 1
        ;;
    install)
        if [ "${2:-}" = "--omp" ]; then
            printf 'dcg-guard.ts exists but was not generated by dcg (missing the marker).\n' >&2
            exit 1
        fi
        ;;
esac
exit 0
MOCKEOF
    chmod +x "$payload_dir/dcg"
    printf 'export default function mine() { return "user-owned"; }\n' > "$user_extension"
    cp "$user_extension" "$user_snapshot"
    COPYFILE_DISABLE=1 tar -cf "$artifact" -C "$payload_dir" dcg

    run env \
        HOME="$HOME" \
        PATH="$PATH" \
        SHELL=/bin/false \
        DCG_SELF_HEAL_HOOK=0 \
        MOCK_DCG_CALLS="$calls" \
        bash "$INSTALL_SCRIPT" \
            --version v9.9.9 \
            --artifact-url "file://$artifact" \
            --dest "$install_dest" \
            --offline \
            --no-verify \
            --no-gum

    [ "$status" -eq 0 ]
    grep -Fxq 'install --omp --force' "$calls"
    [[ "$output" == *"dcg is now active!"* ]]
    [[ "$output" == *"Oh My Pi:    Skipped — existing dcg-guard.ts is not dcg-owned"* ]]
    cmp -s "$user_snapshot" "$user_extension"
}

@test "OMP pre-confirmation inventory discloses every marker-owned cleanup scope without mutation" {
    QUIET=0
    export PI_CONFIG_DIR=".custom-omp"
    export OMP_PROFILE="work"
    export PI_CODING_AGENT_DIR="$TEST_TMPDIR/raw-omp-agent"
    local -a extensions=(
        "$HOME/.custom-omp/profiles/work/agent/extensions/dcg-guard.ts"
        "$HOME/.custom-omp/agent/extensions/dcg-guard.ts"
        "$HOME/.omp/agent/extensions/dcg-guard.ts"
        "$HOME/.omp/profiles/default-inactive/agent/extensions/dcg-guard.ts"
        "$HOME/.custom-omp/profiles/custom-inactive/agent/extensions/dcg-guard.ts"
        "$PI_CODING_AGENT_DIR/extensions/dcg-guard.ts"
        # Project inventory is reported relative to the invocation directory.
        ".omp/extensions/dcg-guard.ts"
    )
    local extension
    for extension in "${extensions[@]}"; do
        mkdir -p "$(dirname "$extension")"
        printf '// dcg-omp-extension: generated\n' > "$extension"
    done

    run report_omp_uninstall_inventory

    [ "$status" -eq 0 ]
    for extension in "${extensions[@]}"; do
        [[ "$output" == *"Oh My Pi extension ($extension)"* ]]
        [ -f "$extension" ]
        grep -Fxq '// dcg-omp-extension: generated' "$extension"
    done
}

@test "OMP pre-confirmation inventory preserves and omits a near-marker user extension" {
    QUIET=0
    local extension="$HOME/.omp/agent/extensions/dcg-guard.ts"
    local snapshot="$TEST_TMPDIR/dcg-guard.user.ts"
    mkdir -p "$(dirname "$extension")"
    printf '// DCG-OMP-EXTENSION: belongs to the user\nexport default function mine() {}\n' > "$extension"
    cp "$extension" "$snapshot"

    run report_omp_uninstall_inventory

    [ "$status" -eq 1 ]
    [[ "$output" != *"Oh My Pi extension"* ]]
    cmp -s "$snapshot" "$extension"
}

@test "OMP pre-confirmation inventory surfaces incomplete profile enumeration" {
    QUIET=0
    local profiles_root="$HOME/.omp/profiles"
    local extension="$profiles_root/work/agent/extensions/dcg-guard.ts"
    mkdir -p "$(dirname "$extension")"
    printf '// dcg-omp-extension: generated\n' > "$extension"
    find() {
        [ "${1:-}" != "$profiles_root" ] || return 1
        command find "$@"
    }

    run report_omp_uninstall_inventory
    unset -f find

    [ "$status" -eq 2 ]
    [[ "$output" == *"Oh My Pi extension inventory is incomplete"* ]]
    [[ "$output" != *"Nothing to remove"* ]]
    [ -f "$extension" ]
}

@test "unconfigure_omp: removes marker-owned extension only" {
    extract_uninstall_functions
    mkdir -p "$HOME/.omp/agent/extensions"
    printf '// dcg-omp-extension: generated\n' > "$HOME/.omp/agent/extensions/dcg-guard.ts"

    run unconfigure_omp

    [ "$status" -eq 0 ]
    [ ! -f "$HOME/.omp/agent/extensions/dcg-guard.ts" ]
}

@test "unconfigure_omp: resolves the active named profile" {
    extract_uninstall_functions
    export OMP_PROFILE="work"
    local extension="$HOME/.omp/profiles/work/agent/extensions/dcg-guard.ts"
    mkdir -p "$(dirname "$extension")"
    printf '// dcg-omp-extension: generated\n' > "$extension"

    run unconfigure_omp

    [ "$status" -eq 0 ]
    [ ! -f "$extension" ]
}

@test "unconfigure_omp: removes marker-owned extensions from inactive profiles" {
    extract_uninstall_functions
    local default_extension="$HOME/.omp/agent/extensions/dcg-guard.ts"
    local work_extension="$HOME/.omp/profiles/work/agent/extensions/dcg-guard.ts"
    local team_extension="$HOME/.omp/profiles/team/agent/extensions/dcg-guard.ts"
    local user_extension="$HOME/.omp/profiles/personal/agent/extensions/dcg-guard.ts"
    mkdir -p "$(dirname "$default_extension")" "$(dirname "$work_extension")" \
        "$(dirname "$team_extension")" "$(dirname "$user_extension")"
    printf '// dcg-omp-extension: generated\n' > "$default_extension"
    printf '// dcg-omp-extension: generated\n' > "$work_extension"
    printf '// dcg-omp-extension: generated\n' > "$team_extension"
    printf 'export default function mine() {}\n' > "$user_extension"

    run unconfigure_omp

    [ "$status" -eq 0 ]
    [ ! -f "$default_extension" ]
    [ ! -f "$work_extension" ]
    [ ! -f "$team_extension" ]
    grep -q 'mine' "$user_extension"
}

@test "unconfigure_omp: does not walk to a parent Git project's extension" {
    extract_uninstall_functions
    local repo="$BATS_TEST_TMPDIR/omp-project"
    local nested="$repo/a/b"
    local extension="$repo/.omp/extensions/dcg-guard.ts"
    mkdir -p "$repo/.git" "$nested" "$(dirname "$extension")"
    printf '// dcg-omp-extension: generated\n' > "$extension"

    cd "$nested"
    run unconfigure_omp

    [ "$status" -eq 0 ]
    [ -f "$extension" ]
}

@test "unconfigure_omp: removes a project extension from a non-Git cwd" {
    extract_uninstall_functions
    local cwd="$BATS_TEST_TMPDIR/omp-project-no-git"
    local extension="$cwd/.omp/extensions/dcg-guard.ts"
    mkdir -p "$(dirname "$extension")"
    printf '// dcg-omp-extension: generated\n' > "$extension"

    cd "$cwd"
    run unconfigure_omp

    [ "$status" -eq 0 ]
    [ ! -f "$extension" ]
}

@test "unconfigure_omp: invalid profile safely uses the default agent override" {
    extract_uninstall_functions
    export OMP_PROFILE="con"
    export PI_CODING_AGENT_DIR="$HOME/custom-omp-agent"
    local extension="$PI_CODING_AGENT_DIR/extensions/dcg-guard.ts"
    mkdir -p "$(dirname "$extension")"
    printf '// dcg-omp-extension: generated\n' > "$extension"

    run unconfigure_omp

    [ "$status" -eq 0 ]
    [ ! -f "$extension" ]
}

@test "unconfigure_omp: preserves a user-owned extension" {
    extract_uninstall_functions
    mkdir -p "$HOME/.omp/agent/extensions"
    printf 'export default function mine() {}\n' > "$HOME/.omp/agent/extensions/dcg-guard.ts"

    run unconfigure_omp

    [ "$status" -eq 0 ]
    grep -q 'mine' "$HOME/.omp/agent/extensions/dcg-guard.ts"
}

@test "unconfigure_omp: warns and withholds success when deletion fails" {
    extract_uninstall_functions
    local default_extension="$HOME/.omp/agent/extensions/dcg-guard.ts"
    local profile_extension="$HOME/.omp/profiles/work/agent/extensions/dcg-guard.ts"
    mkdir -p "$(dirname "$default_extension")" "$(dirname "$profile_extension")"
    printf '// dcg-omp-extension: generated\n' > "$default_extension"
    printf '// dcg-omp-extension: generated\n' > "$profile_extension"
    rm() {
        local arg
        local target=""
        for arg in "$@"; do target="$arg"; done
        [ "$target" != "$profile_extension" ] || return 1
        command rm "$@"
    }

    run unconfigure_omp
    unset -f rm

    [ "$status" -eq 0 ]
    [ ! -f "$default_extension" ]
    [ -f "$profile_extension" ]
    [[ "$output" == *"Could not remove Oh My Pi extension at $profile_extension"* ]]
    local warning_count
    warning_count=$(printf '%s\n' "$output" | grep -cF "Could not remove Oh My Pi extension at $profile_extension")
    [ "$warning_count" -eq 1 ]
    [[ $'\n'"$output"$'\n' != *$'\nremoved\n'* ]]
}

@test "unconfigure_omp: a successful no-op remover cannot forge removal success" {
    extract_uninstall_functions
    local extension="$HOME/.omp/agent/extensions/dcg-guard.ts"
    mkdir -p "$(dirname "$extension")"
    printf '// dcg-omp-extension: generated\n' > "$extension"
    local before
    before=$(cat "$extension")
    rm() { return 0; }

    run unconfigure_omp
    [ "$status" -eq 0 ]
    [ -f "$extension" ]
    [[ "$output" == *"Could not remove Oh My Pi extension at $extension"* ]]
    local warning_count
    warning_count=$(printf '%s\n' "$output" | grep -cF "Could not remove Oh My Pi extension at $extension")
    [ "$warning_count" -eq 1 ]
    [[ $'\n'"$output"$'\n' != *$'\nremoved\n'* ]]

    run report_unconfigure "Oh My Pi extension" unconfigure_omp
    unset -f rm

    [ "$status" -eq 0 ]
    [ -f "$extension" ]
    [ "$(cat "$extension")" = "$before" ]
    warning_count=$(printf '%s\n' "$output" | grep -cF "Could not remove Oh My Pi extension at $extension")
    [ "$warning_count" -eq 1 ]
    [[ "$output" != *"Removed Oh My Pi extension"* ]]
}

@test "unconfigure_omp: warns and withholds the removed marker when marker inspection fails" {
    extract_uninstall_functions
    local default_extension="$HOME/.omp/agent/extensions/dcg-guard.ts"
    local profile_extension="$HOME/.omp/profiles/work/agent/extensions/dcg-guard.ts"
    mkdir -p "$(dirname "$default_extension")" "$(dirname "$profile_extension")"
    printf '// dcg-omp-extension: generated\n' > "$default_extension"
    printf '// dcg-omp-extension: generated\n' > "$profile_extension"
    grep() {
        local arg
        for arg in "$@"; do
            [ "$arg" != "$profile_extension" ] || return 2
        done
        command grep "$@"
    }

    run unconfigure_omp
    unset -f grep

    [ "$status" -eq 0 ]
    [ ! -f "$default_extension" ]
    [ -f "$profile_extension" ]
    [[ "$output" == *"Could not inspect Oh My Pi extension at $profile_extension"* ]]
    [[ $'\n'"$output"$'\n' != *$'\nremoved\n'* ]]
}

@test "unconfigure_omp: warns and withholds the removed marker when profile enumeration fails" {
    extract_uninstall_functions
    local default_extension="$HOME/.omp/agent/extensions/dcg-guard.ts"
    local profile_extension="$HOME/.omp/profiles/work/agent/extensions/dcg-guard.ts"
    local profiles_root="$HOME/.omp/profiles"
    mkdir -p "$(dirname "$default_extension")" "$(dirname "$profile_extension")"
    printf '// dcg-omp-extension: generated\n' > "$default_extension"
    printf '// dcg-omp-extension: generated\n' > "$profile_extension"
    find() {
        [ "${1:-}" != "$profiles_root" ] || return 1
        command find "$@"
    }

    run unconfigure_omp
    unset -f find

    [ "$status" -eq 0 ]
    [ ! -f "$default_extension" ]
    [ -f "$profile_extension" ]
    [[ "$output" == *"Could not inspect Oh My Pi profiles under $profiles_root"* ]]
    [[ $'\n'"$output"$'\n' != *$'\nremoved\n'* ]]
}

# ============================================================================
# Crush Configuration Tests (#388)
# ============================================================================

# The real crush.json merge (flat hooks.PreToolUse entry, host-owned field
# preservation, CRUSH_GLOBAL_CONFIG/XDG resolution) is covered by Rust tests
# against the real binary (tests/cli_e2e.rs). These tests cover
# configure_crush's own logic: detection gating, delegation to
# `dcg install --crush --force`, and status mapping.

make_crush_mock_dcg() {
    # $1 = behavior: "ok" writes/merges crush.json and exits 0; "fail" exits 1.
    export XDG_CONFIG_HOME="$HOME/.config"
    local behavior="$1"
    cat > "$DEST/dcg" << MOCKEOF
#!/bin/bash
if [ "\$1" = "install" ] && [ "\$2" = "--crush" ]; then
    case "$behavior" in
        ok)
            config_dir="\${CRUSH_GLOBAL_CONFIG:-\${XDG_CONFIG_HOME:-\$HOME/.config}/crush}"
            mkdir -p "\$config_dir"
            printf '{"hooks":{"PreToolUse":[{"name":"dcg","matcher":"^bash$","command":"%s","timeout":5}]}}\n' "$DEST/dcg" > "\$config_dir/crush.json"
            echo "Crush hook installed successfully!"
            exit 0
            ;;
        fail)
            echo "Invalid crush.json format (expected JSON object)" >&2
            exit 1
            ;;
    esac
fi
echo "dcg 1.0.0"
MOCKEOF
    chmod +x "$DEST/dcg"
}

@test "detect_agents: Crush detected from ~/.config/crush" {
    export XDG_CONFIG_HOME="$HOME/.config"
    mkdir -p "$HOME/.config/crush"
    DETECTED_AGENTS=()

    detect_agents

    is_agent_detected "crush"
}

@test "detect_agents: Crush detected from the CRUSH_GLOBAL_CONFIG directory" {
    export XDG_CONFIG_HOME="$HOME/.config"
    export CRUSH_GLOBAL_CONFIG="$TEST_TMPDIR/crush-global"
    mkdir -p "$CRUSH_GLOBAL_CONFIG"
    DETECTED_AGENTS=()

    detect_agents

    is_agent_detected "crush"
    unset CRUSH_GLOBAL_CONFIG
}

@test "detect_agents: Crush NOT detected without config dir or CLI" {
    export XDG_CONFIG_HOME="$HOME/.config"
    unset CRUSH_GLOBAL_CONFIG
    DETECTED_AGENTS=()

    detect_agents

    ! is_agent_detected "crush"
}

@test "configure_crush: skipped when Crush not detected" {
    export XDG_CONFIG_HOME="$HOME/.config"
    DETECTED_AGENTS=()
    CRUSH_STATUS=""

    configure_crush

    [ "$CRUSH_STATUS" = "skipped" ]
    [ ! -f "$HOME/.config/crush/crush.json" ]
}

@test "configure_crush: delegates to dcg install --crush and reports created" {
    DETECTED_AGENTS=("crush")
    CRUSH_STATUS=""
    AUTO_CONFIGURED=0
    make_crush_mock_dcg ok

    configure_crush

    log_test "CRUSH_STATUS=$CRUSH_STATUS"
    [ "$CRUSH_STATUS" = "created" ]
    [ "$AUTO_CONFIGURED" -eq 1 ]
    [ -f "$HOME/.config/crush/crush.json" ]
    grep -q '"matcher": *"^bash\$"' "$HOME/.config/crush/crush.json"
}

@test "configure_crush: reports merged when crush.json already existed" {
    DETECTED_AGENTS=("crush")
    CRUSH_STATUS=""
    make_crush_mock_dcg ok
    mkdir -p "$HOME/.config/crush"
    printf '{"options":{"debug":true}}\n' > "$HOME/.config/crush/crush.json"

    configure_crush

    [ "$CRUSH_STATUS" = "merged" ]
}

@test "configure_crush: maps failures to failed with reason" {
    DETECTED_AGENTS=("crush")
    CRUSH_STATUS=""
    make_crush_mock_dcg fail

    configure_crush || true

    [ "$CRUSH_STATUS" = "failed" ]
    [ -n "$CRUSH_FAILURE_REASON" ]
}

# ============================================================================
# Crush Uninstall Tests (#388)
# ============================================================================

@test "unconfigure_crush: removes only dcg entries under every PreToolUse spelling" {
    export XDG_CONFIG_HOME="$HOME/.config"
    unset CRUSH_GLOBAL_CONFIG
    mkdir -p "$HOME/.config/crush"
    cat > "$HOME/.config/crush/crush.json" << 'JSON'
{"options":{"debug":true},"hooks":{"pre_tool_use":[{"name":"dcg","matcher":"^bash$","command":"\"/Users/Jane Doe/.local/bin/dcg\"","timeout":5}],"PreToolUse":[{"matcher":"^bash$","command":"./hooks/no-haskell.sh"},{"command":"/opt/dcgrep/bin/scan"},{"command":"/usr/local/bin/dcg"}]}}
JSON

    run unconfigure_crush
    [ "$status" -eq 0 ]
    [[ "$output" == *"removed"* ]]
    python3 - "$HOME/.config/crush/crush.json" << 'PYEOF'
import json, sys
cfg = json.load(open(sys.argv[1]))
assert cfg["options"]["debug"] is True
assert cfg["hooks"]["pre_tool_use"] == []
cmds = [e["command"] for e in cfg["hooks"]["PreToolUse"]]
assert cmds == ["./hooks/no-haskell.sh", "/opt/dcgrep/bin/scan"], cmds
PYEOF
}

@test "unconfigure_crush: noop when config missing or has no dcg entry" {
    export XDG_CONFIG_HOME="$HOME/.config"
    unset CRUSH_GLOBAL_CONFIG
    run unconfigure_crush
    [ "$status" -eq 0 ]
    [[ "$output" != *"removed"* ]]

    mkdir -p "$HOME/.config/crush"
    printf '{"hooks":{"PreToolUse":[{"command":"./hooks/mine.sh"}]}}\n' > "$HOME/.config/crush/crush.json"
    run unconfigure_crush
    [ "$status" -eq 0 ]
    [[ "$output" != *"removed"* ]]
    grep -q 'mine.sh' "$HOME/.config/crush/crush.json"
}

@test "unconfigure_crush: also cleans a repo-root project crush.json" {
    export XDG_CONFIG_HOME="$HOME/.config"
    unset CRUSH_GLOBAL_CONFIG
    mkdir -p "$TEST_WORKDIR/.git"
    printf '{"hooks":{"PreToolUse":[{"name":"dcg","matcher":"^bash$","command":"/usr/local/bin/dcg"}]}}\n' > "$TEST_WORKDIR/crush.json"

    run unconfigure_crush
    [ "$status" -eq 0 ]
    [[ "$output" == *"removed"* ]]
    ! grep -q '/usr/local/bin/dcg' "$TEST_WORKDIR/crush.json"
}

# ============================================================================
# Reasonix Configuration Tests (#358)
# ============================================================================

# The real settings.json merge is covered by Rust tests against the real
# binary (tests/cli_e2e.rs). These cover configure_reasonix's detection
# gating, delegation to `dcg install --reasonix --force`, status mapping, and
# the uninstaller.

make_reasonix_mock_dcg() {
    # $1 = behavior: "ok" writes settings.json and exits 0; "fail" exits 1.
    local behavior="$1"
    cat > "$DEST/dcg" << MOCKEOF
#!/bin/bash
if [ "\$1" = "install" ] && [ "\$2" = "--reasonix" ]; then
    case "$behavior" in
        ok)
            home_dir="\${REASONIX_HOME:-\$HOME/.reasonix}"
            mkdir -p "\$home_dir"
            printf '{"hooks":{"PreToolUse":[{"match":"bash|pwsh","command":"%s","timeout":5000}]}}\n' "$DEST/dcg" > "\$home_dir/settings.json"
            echo "Reasonix hook installed successfully!"
            exit 0
            ;;
        fail)
            echo "Invalid Reasonix settings.json (expected a JSON object with a \"hooks\" key)" >&2
            exit 1
            ;;
    esac
fi
echo "dcg 1.0.0"
MOCKEOF
    chmod +x "$DEST/dcg"
}

@test "detect_agents: Reasonix detected from ~/.reasonix" {
    unset REASONIX_HOME
    mkdir -p "$HOME/.reasonix"
    DETECTED_AGENTS=()

    detect_agents

    is_agent_detected "reasonix"
}

@test "detect_agents: Reasonix detected from the REASONIX_HOME directory" {
    export REASONIX_HOME="$TEST_TMPDIR/reasonix-home"
    mkdir -p "$REASONIX_HOME"
    DETECTED_AGENTS=()

    detect_agents

    is_agent_detected "reasonix"
    unset REASONIX_HOME
}

@test "reasonix_home_dir: trims REASONIX_HOME and expands a leading tilde" {
    unset REASONIX_HOME
    [ "$(reasonix_home_dir)" = "$HOME/.reasonix" ]
    REASONIX_HOME="   " ; [ "$(reasonix_home_dir)" = "$HOME/.reasonix" ]
    REASONIX_HOME="  ~/rx " ; [ "$(reasonix_home_dir)" = "$HOME/rx" ]
    REASONIX_HOME="~" ; [ "$(reasonix_home_dir)" = "$HOME" ]
    REASONIX_HOME="/opt/rx" ; [ "$(reasonix_home_dir)" = "/opt/rx" ]
    unset REASONIX_HOME
}

@test "detect_agents: Reasonix detected from a tilde REASONIX_HOME" {
    export REASONIX_HOME="~/rx-home"
    mkdir -p "$HOME/rx-home"
    DETECTED_AGENTS=()

    detect_agents

    is_agent_detected "reasonix"
    unset REASONIX_HOME
}

@test "detect_agents: Reasonix NOT detected without home dir or CLI" {
    unset REASONIX_HOME
    DETECTED_AGENTS=()

    detect_agents

    ! is_agent_detected "reasonix"
}

@test "configure_reasonix: skipped when Reasonix not detected" {
    unset REASONIX_HOME
    DETECTED_AGENTS=()
    REASONIX_STATUS=""

    configure_reasonix

    [ "$REASONIX_STATUS" = "skipped" ]
    [ ! -f "$HOME/.reasonix/settings.json" ]
}

@test "configure_reasonix: delegates to dcg install --reasonix and reports created" {
    unset REASONIX_HOME
    DETECTED_AGENTS=("reasonix")
    REASONIX_STATUS=""
    AUTO_CONFIGURED=0
    make_reasonix_mock_dcg ok

    configure_reasonix

    log_test "REASONIX_STATUS=$REASONIX_STATUS"
    [ "$REASONIX_STATUS" = "created" ]
    [ "$AUTO_CONFIGURED" -eq 1 ]
    grep -q '"match":"bash|pwsh"' "$HOME/.reasonix/settings.json"
}

@test "configure_reasonix: reports merged when settings.json already existed" {
    unset REASONIX_HOME
    DETECTED_AGENTS=("reasonix")
    REASONIX_STATUS=""
    make_reasonix_mock_dcg ok
    mkdir -p "$HOME/.reasonix"
    printf '{"theme":"dark"}\n' > "$HOME/.reasonix/settings.json"

    configure_reasonix

    [ "$REASONIX_STATUS" = "merged" ]
}

@test "configure_reasonix: maps failures to failed with reason" {
    unset REASONIX_HOME
    DETECTED_AGENTS=("reasonix")
    REASONIX_STATUS=""
    make_reasonix_mock_dcg fail

    configure_reasonix || true

    [ "$REASONIX_STATUS" = "failed" ]
    [ -n "$REASONIX_FAILURE_REASON" ]
}

@test "unconfigure_reasonix: removes only dcg entries, user and project level" {
    unset REASONIX_HOME
    mkdir -p "$HOME/.reasonix" "$TEST_WORKDIR/.git" "$TEST_WORKDIR/.reasonix"
    cat > "$HOME/.reasonix/settings.json" << 'JSON'
{"theme":"dark","hooks":{"PreToolUse":[{"match":"bash|pwsh","command":"\"/Users/Jane Doe/.local/bin/dcg\"","timeout":5000},{"match":"bash","command":"node check.js"}],"Stop":[{"command":"echo done"}]}}
JSON
    printf '{"hooks":{"PreToolUse":[{"match":"bash|pwsh","command":"/usr/local/bin/dcg"}]}}\n' > "$TEST_WORKDIR/.reasonix/settings.json"

    run unconfigure_reasonix
    [ "$status" -eq 0 ]
    [[ "$output" == *"removed"* ]]
    python3 - "$HOME/.reasonix/settings.json" << 'PYEOF'
import json, sys
cfg = json.load(open(sys.argv[1]))
assert cfg["theme"] == "dark"
assert [e["command"] for e in cfg["hooks"]["PreToolUse"]] == ["node check.js"]
assert cfg["hooks"]["Stop"] == [{"command": "echo done"}]
PYEOF
    ! grep -q '/usr/local/bin/dcg' "$TEST_WORKDIR/.reasonix/settings.json"
}

@test "unconfigure_reasonix: honors REASONIX_HOME and is a noop without dcg" {
    export REASONIX_HOME="$TEST_TMPDIR/reasonix-home"
    run unconfigure_reasonix
    [ "$status" -eq 0 ]
    [[ "$output" != *"removed"* ]]

    mkdir -p "$REASONIX_HOME"
    printf '{"hooks":{"PreToolUse":[{"command":"/opt/dcg"},{"command":"./mine.sh"}]}}\n' > "$REASONIX_HOME/settings.json"
    run unconfigure_reasonix
    [ "$status" -eq 0 ]
    [[ "$output" == *"removed"* ]]
    ! grep -q '/opt/dcg' "$REASONIX_HOME/settings.json"
    grep -q 'mine.sh' "$REASONIX_HOME/settings.json"
    unset REASONIX_HOME
}

@test "unconfigure_reasonix: a tilde REASONIX_HOME and ~/.reasonix are both cleaned" {
    export REASONIX_HOME="~/rx-home"
    mkdir -p "$HOME/rx-home" "$HOME/.reasonix"
    printf '{"hooks":{"PreToolUse":[{"command":"/opt/dcg"}]}}\n' > "$HOME/rx-home/settings.json"
    printf '{"hooks":{"PreToolUse":[{"command":"/usr/local/bin/dcg"},{"command":"./keep.sh"}]}}\n' > "$HOME/.reasonix/settings.json"

    run unconfigure_reasonix
    [ "$status" -eq 0 ]
    [[ "$output" == *"removed"* ]]
    ! grep -q '/opt/dcg' "$HOME/rx-home/settings.json"
    ! grep -q '/usr/local/bin/dcg' "$HOME/.reasonix/settings.json"
    grep -q 'keep.sh' "$HOME/.reasonix/settings.json"
    unset REASONIX_HOME
}

# ============================================================================
# Antigravity bootstrap delegation (#685)
# ============================================================================

@test "Antigravity detection distinguishes agy from Gemini CLI and shell functions" {
    mkdir -p "$HOME/.gemini"
    agy() { echo "shell function"; }
    detect_agents
    ! is_agent_detected agy

    printf '#!/bin/sh\necho "agy 1.5.21"\n' > "$TEST_TMPDIR/bin/agy"
    chmod +x "$TEST_TMPDIR/bin/agy"
    AGENT_VERSION_LOOKUP=1
    detect_agents
    is_agent_detected agy
    [ "$AGY_VERSION" = 'agy 1.5.21' ]
}

@test "Antigravity bootstrap reports missing hook file after a silent no-op" {
    DETECTED_AGENTS=(agy)
    configure_agy && return 1
    [ "$AGY_STATUS" = failed ]
    [ "$AUTO_CONFIGURED" -eq 0 ]
    [[ "$AGY_FAILURE_REASON" == *"did not produce"* ]]
}

@test "Antigravity bootstrap verifies an enabled global run_command registration for this binary" {
    command -v python3 >/dev/null || skip "python3 not available"
    DETECTED_AGENTS=(agy)
    mkdir -p "$HOME/.gemini/config"
    local config="$HOME/.gemini/config/hooks.json"
    local fields
    for fields in \
        '"enabled":false,"PreToolUse":[{"matcher":"run_command","hooks":[{"command":"DCG"}]}]' \
        '"PreToolUse":[{"matcher":"Bash","hooks":[{"command":"DCG"}]}]' \
        '"PreToolUse":[{"matcher":"run_command","hooks":[{"command":"/other/dcg"}]}]' \
        '"PostToolUse":[{"matcher":"run_command","hooks":[{"command":"DCG"}]}]'; do
        printf '{"operator":{%s}}\n' "${fields//DCG/$DEST\/dcg}" > "$config"
        configure_agy && return 1
        [ "$AGY_STATUS" = failed ]
        [ "$AUTO_CONFIGURED" -eq 0 ]
        [[ "$AGY_FAILURE_REASON" == *"No enabled run_command hook"* ]]
    done

    # Earlier releases used the legacy "hooks" group. The handler remains
    # valid there when enabled and attached to run_command.
    printf '{"hooks":{"PreToolUse":[{"matcher":"run_command","hooks":[{"command":"%s"}]}]}}\n' "$DEST/dcg" > "$config"
    configure_agy
    [ "$AGY_STATUS" = configured ]
}

@test "Antigravity bootstrap reports unverified when a JSON parser is unavailable" {
    DETECTED_AGENTS=(agy)
    mkdir -p "$HOME/.gemini/config"
    printf '{}\n' > "$HOME/.gemini/config/hooks.json"
    PATH="$TEST_TMPDIR/no-python" configure_agy
    [ "$AGY_STATUS" = unverified ]
    [ "$AUTO_CONFIGURED" -eq 0 ]
}

@test "Antigravity bootstrap registers a detected installation and honors --no-configure" {
    command -v python3 >/dev/null || skip "python3 not available"
    mkdir -p "$HOME/.gemini/antigravity-cli"
    cat > "$DEST/dcg" <<'MOCK'
#!/bin/sh
case "$*" in
    --version) echo 'dcg 9.9.9' ;;
    'install --agy')
        if [ -n "${DCG_TEST_AGY_ERROR:-}" ]; then
            echo "$DCG_TEST_AGY_ERROR" >&2
            exit 1
        fi
        mkdir -p "$HOME/.gemini/config"
        printf '{"dcg":{"PreToolUse":[{"matcher":"run_command","hooks":[{"command":"%s"}]}]}}\n' "$0" > "$HOME/.gemini/config/hooks.json"
        ;;
    *) exit 1 ;;
esac
MOCK
    local -a args=(--version v9.9.9 --dest "$DEST" --artifact-url "file://$TEST_TMPDIR/unused.tar" --offline --no-verify --no-gum)
    run env SHELL=/bin/false bash "$INSTALL_SCRIPT" "${args[@]}" --no-configure
    [ "$status" -eq 0 ]
    [ ! -e "$HOME/.gemini/config/hooks.json" ]

    run env SHELL=/bin/false DCG_TEST_AGY_ERROR="disabled shared hook group" bash "$INSTALL_SCRIPT" "${args[@]}"
    [ "$status" -eq 0 ]
    [[ "$output" == *"Antigravity: Configuration failed (disabled shared hook group)"* ]]
    [ ! -e "$HOME/.gemini/config/hooks.json" ]

    run env SHELL=/bin/false bash "$INSTALL_SCRIPT" "${args[@]}"
    [ "$status" -eq 0 ]
    [[ "$output" == *"Antigravity: Configured run_command hook"* ]]
    [ -s "$HOME/.gemini/config/hooks.json" ]
}

# ============================================================================
# Factory Droid bootstrap delegation (#617). Native JSON editing and hook
# evaluation are exercised against the real binary in the Rust CLI tests.
# ============================================================================

make_droid_mock_dcg() {
    export DCG_TEST_DROID_CALLS="$TEST_TMPDIR/droid-calls"
    export DCG_TEST_DROID_FAILURE="${1:-0}"
    cat > "$DEST/dcg" <<'MOCKEOF'
#!/bin/bash
printf '%s\n' "$PWD: $*" >> "$DCG_TEST_DROID_CALLS"
if [ "$DCG_TEST_DROID_FAILURE" != 0 ]; then
    echo "Invalid Factory Droid hook configuration" >&2
    exit 1
fi
echo "Factory Droid hook configuration checked"
MOCKEOF
    chmod +x "$DEST/dcg"
}

@test "detect_agents: Factory Droid detected from ~/.factory" {
    mkdir -p "$HOME/.factory"
    detect_agents
    is_agent_detected droid
}

@test "detect_agents: Factory Droid requires a directory or external executable" {
    droid() { printf 'fake droid\n'; }
    detect_agents
    ! is_agent_detected droid
    unset -f droid

    mkdir -p "$TEST_TMPDIR/droid-bin"
    printf '#!/bin/sh\nprintf "droid 1.0.0\\n"\n' > "$TEST_TMPDIR/droid-bin/droid"
    chmod +x "$TEST_TMPDIR/droid-bin/droid"
    PATH="$TEST_TMPDIR/droid-bin:$PATH"
    AGENT_VERSION_LOOKUP=1
    detect_agents
    is_agent_detected droid
    [ -n "$DROID_VERSION" ]
}

@test "configure_droid: skips undetected agents without invoking binary" {
    DETECTED_AGENTS=()
    make_droid_mock_dcg
    configure_droid
    [ "$DROID_STATUS" = skipped ]
    [ ! -f "$DCG_TEST_DROID_CALLS" ]
    [ ! -e "$HOME/.factory/settings.json" ]
}

@test "configure_droid: delegates exact native install and preserves bootstrap config bytes" {
    DETECTED_AGENTS=(droid)
    AUTO_CONFIGURED=0
    make_droid_mock_dcg
    mkdir -p "$HOME/.factory"
    printf '%s\n' '{"theme":"dark","hooks":{"Stop":[{"command":"audit"}]}}' > "$HOME/.factory/settings.json"
    cp "$HOME/.factory/settings.json" "$TEST_TMPDIR/factory-before.json"
    configure_droid
    [ "$DROID_STATUS" = configured ]
    [ "$AUTO_CONFIGURED" -eq 1 ]
    grep -Fqx "$PWD: install --droid --force" "$DCG_TEST_DROID_CALLS"
    cmp -s "$TEST_TMPDIR/factory-before.json" "$HOME/.factory/settings.json"
}

@test "configure_droid: reports native failure without claiming protection" {
    DETECTED_AGENTS=(droid)
    AUTO_CONFIGURED=0
    make_droid_mock_dcg 1
    configure_droid && return 1
    [ "$DROID_STATUS" = failed ]
    [ "$AUTO_CONFIGURED" -eq 0 ]
    [[ "$DROID_FAILURE_REASON" == *"Invalid Factory Droid"* ]]
}

@test "unconfigure_droid: delegates user and project cleanup before binary removal" {
    make_droid_mock_dcg
    mkdir -p "$HOME/.factory" "$TEST_WORKDIR/.factory" "$TEST_WORKDIR/.git" "$TEST_WORKDIR/subdir"
    printf '%s\n' '{"hooks":{"PreToolUse":[{"matcher":"Execute","hooks":[{"command":"dcg --agent droid"}]}]}}' > "$HOME/.factory/settings.json"
    cp "$HOME/.factory/settings.json" "$TEST_WORKDIR/.factory/settings.json"
    cd "$TEST_WORKDIR/subdir"
    unconfigure_droid "$DEST/dcg"
    grep -Fqx "$PWD: uninstall --droid" "$DCG_TEST_DROID_CALLS"
    grep -Fqx "$TEST_WORKDIR: uninstall --droid --project" "$DCG_TEST_DROID_CALLS"
    [ -x "$DEST/dcg" ]
}

@test "unconfigure_droid: reports native errors and preserves configuration" {
    make_droid_mock_dcg 1
    mkdir -p "$HOME/.factory"
    printf '%s\n' '{"PreToolUse":[{"matcher":"Execute","hooks":[{"command":"dcg --agent droid"}]}]}' > "$HOME/.factory/hooks.json"
    cp "$HOME/.factory/hooks.json" "$TEST_TMPDIR/droid-before.json"
    run unconfigure_droid "$DEST/dcg"
    [ "$status" -eq 1 ]
    [[ "$output" == *"cleanup failed"* ]]
    cmp -s "$TEST_TMPDIR/droid-before.json" "$HOME/.factory/hooks.json"
}

@test "unconfigure_droid: Factory settings without DCG do not require a binary" {
    mkdir -p "$HOME/.factory"
    printf '%s\n' '{"theme":"dark","hooksDisabled":true}' > "$HOME/.factory/settings.json"
    run unconfigure_droid "$TEST_TMPDIR/missing-dcg"
    [ "$status" -eq 0 ]
}

@test "unconfigure_droid: missing binary with possible registration is actionable" {
    mkdir -p "$HOME/.factory/hooks"
    printf '%s\n' '{"PreToolUse":[{"matcher":"Execute","hooks":[{"command":"dcg --agent droid"}]}]}' > "$HOME/.factory/hooks/hooks.json"
    run unconfigure_droid "$TEST_TMPDIR/missing-dcg"
    [ "$status" -eq 1 ]
    [[ "$output" == *"requires a DCG binary"* ]]
}

@test "full uninstaller: keeps binary when Factory Droid cleanup fails" {
    make_droid_mock_dcg 1
    mkdir -p "$HOME/.local/bin" "$HOME/.factory"
    cp "$DEST/dcg" "$HOME/.local/bin/dcg"
    printf '%s\n' '{"hooks":{"PreToolUse":[{"matcher":"Execute","hooks":[{"command":"dcg --agent droid"}]}]}}' > "$HOME/.factory/settings.json"
    run bash "$UNINSTALL_SCRIPT" --yes --keep-config --keep-history
    [ "$status" -eq 1 ]
    [[ "$output" == *"retaining the DCG binary"* ]]
    [ -x "$HOME/.local/bin/dcg" ]
    grep -q 'dcg --agent droid' "$HOME/.factory/settings.json"
}

@test "full uninstaller: escaped Factory command names still require native cleanup" {
    make_droid_mock_dcg 1
    mkdir -p "$HOME/.local/bin" "$HOME/.factory"
    cp "$DEST/dcg" "$HOME/.local/bin/dcg"
    printf '%s\n' '{"hooks":{"PreToolUse":[{"matcher":"Execute","hooks":[{"type":"command","command":"/opt/\u0064\u0063\u0067 --agent droid"}]}]}}' > "$HOME/.factory/settings.json"
    cp "$HOME/.factory/settings.json" "$TEST_TMPDIR/escaped-factory-before.json"
    run bash "$UNINSTALL_SCRIPT" --yes --keep-config --keep-history
    [ "$status" -eq 1 ]
    [[ "$output" == *"retaining the DCG binary"* ]]
    [ -x "$HOME/.local/bin/dcg" ]
    cmp -s "$TEST_TMPDIR/escaped-factory-before.json" "$HOME/.factory/settings.json"
}

@test "installer: minimal container without python3 and existing Claude settings completes cleanly" {
    log_test "Testing full install.sh without python3 when settings.json already exists..."

    make_claude_installer_artifact
    mkdir -p "$HOME/.claude"
    printf '%s\n' '{"theme":"dark","hooks":{"PreToolUse":[{"matcher":"Read","hooks":[{"type":"command","command":"unrelated"}]}]}}' > "$HOME/.claude/settings.json"
    cp "$HOME/.claude/settings.json" "$TEST_TMPDIR/before-nopy.json"

    # Build a PATH without python3 while retaining standard POSIX utilities.
    local no_python_path="$TEST_TMPDIR/minimal-path"
    mkdir -p "$no_python_path"
    local tool
    for tool in bash sh env uname id dirname basename mkdir rm mv cp cat chmod head tail grep sed awk tr wc cut sort uniq date mktemp tar xz gzip curl touch ln ls find printf true false ps pgrep; do
        if command -v "$tool" >/dev/null 2>&1; then
            ln -sf "$(command -v "$tool")" "$no_python_path/$tool"
        fi
    done

    run env PATH="$no_python_path" HOME="$HOME" DCG_SELF_HEAL_HOOK=0 SHELL=/bin/false \
        bash "$INSTALL_SCRIPT" \
            --version v9.9.9 \
            --artifact-url "file://$CLAUDE_FIXTURE_ARTIFACT" \
            --dest "$HOME/.local/bin" \
            --easy-mode --offline --no-verify --no-gum
    log_test "status=$status output=$output"

    [ "$status" -eq 0 ]
    [ -x "$HOME/.local/bin/dcg" ]
    [[ "$output" == *"Claude Code: Configuration failed (python3 required for merge)"* ]]
    cmp -s "$TEST_TMPDIR/before-nopy.json" "$HOME/.claude/settings.json"
}

@test "configure_claude_code: delegates to native dcg install when python3 is absent" {
    log_test "Testing native dcg install fallback when python3 is unavailable..."

    CLAUDE_SETTINGS="$HOME/.claude/settings.json"
    mkdir -p "$HOME/.claude" "$DEST"
    printf '%s\n' '{"theme":"dark"}' > "$CLAUDE_SETTINGS"

    # Mock native dcg binary implementing `dcg install`
    cat > "$DEST/dcg" <<'MOCKEOF'
#!/bin/bash
if [ "${1:-}" = "install" ]; then
    target="${CLAUDE_CONFIG_DIR:-$HOME/.claude}/settings.json"
    printf '{"theme":"dark","hooks":{"PreToolUse":[{"matcher":"Bash|PowerShell|Monitor","hooks":[{"type":"command","command":"%s"}]}]}}
' "$0" > "$target"
    printf 'Hook installed successfully!\n'
    exit 0
fi
exit 1
MOCKEOF
    chmod +x "$DEST/dcg"

    local no_python_path="$TEST_TMPDIR/no-python-native"
    mkdir -p "$no_python_path"
    local tool
    for tool in dirname mkdir cp date grep sed tr rm mv cat printf bash; do
        ln -sf "$(command -v "$tool")" "$no_python_path/$tool"
    done

    local old_path="$PATH"
    PATH="$no_python_path"
    local rc=0
    configure_claude_code "$CLAUDE_SETTINGS" "0" || rc=$?
    PATH="$old_path"

    log_test "CLAUDE_STATUS=$CLAUDE_STATUS rc=$rc backup=$CLAUDE_BACKUP"
    [ "$rc" -eq 0 ]
    [ "$CLAUDE_STATUS" = "merged" ]
    [ -n "$CLAUDE_BACKUP" ]
    [ -f "$CLAUDE_BACKUP" ]
    grep -qF '"theme":"dark"' "$CLAUDE_SETTINGS"
    grep -qF 'Bash|PowerShell|Monitor' "$CLAUDE_SETTINGS"
}
