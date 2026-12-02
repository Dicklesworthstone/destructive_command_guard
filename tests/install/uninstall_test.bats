#!/usr/bin/env bats
# Unit tests for uninstall.sh
#
# Tests:
# - Agent hook removal (Claude Code, Gemini CLI, Aider)
# - Binary removal
# - Configuration and data removal
# - Confirmation prompt behavior

load test_helper

setup() {
    setup_isolated_home
    setup_test_log "$BATS_TEST_NAME"

    # Source uninstall.sh functions
    UNINSTALL_SCRIPT="$PROJECT_ROOT/uninstall.sh"

    # Create mock dcg binary
    mkdir -p "$HOME/.local/bin"
    cat > "$HOME/.local/bin/dcg" << 'MOCKEOF'
#!/bin/bash
echo "dcg 1.0.0"
MOCKEOF
    chmod +x "$HOME/.local/bin/dcg"
    export PATH="$HOME/.local/bin:$PATH"
}

teardown() {
    log_test "=== Test completed: $BATS_TEST_NAME (status: $status) ==="
    teardown_isolated_home
}

@test "Antigravity uninstall checks user and nested workspace scopes" {
    extract_uninstall_functions
    local binary="$HOME/.local/bin/dcg"
    export AGY_CALLS="$TEST_TMPDIR/agy-uninstall-calls"
    cat > "$binary" <<'MOCK'
#!/bin/bash
printf '%s\n' "$PWD: $*" >> "$AGY_CALLS"
MOCK
    mkdir -p "$TEST_WORKDIR/.git" "$TEST_WORKDIR/child/_agent" "$TEST_WORKDIR/child/sub"
    mkdir -p "$HOME/.gemini/config"
    printf '%s\n' '{"dcg":{"PreToolUse":[{"matcher":"run_command","hooks":[{"command":"dcg"}]}]}}' > "$HOME/.gemini/config/hooks.json"
    cp "$HOME/.gemini/config/hooks.json" "$TEST_WORKDIR/child/_agent/hooks.json"
    cd "$TEST_WORKDIR/child/sub"
    unconfigure_antigravity "$binary"
    grep -Fxq "$PWD: uninstall --agy" "$AGY_CALLS"
    grep -Fxq "$PWD: uninstall --agy --project" "$AGY_CALLS"
    [ "$(wc -l < "$AGY_CALLS")" -eq 2 ]
}

@test "Antigravity uninstall retains the binary when hook cleanup fails" {
    local binary="$HOME/.local/bin/dcg"
    cat > "$binary" <<'MOCK'
#!/bin/bash
if [[ "$*" == "uninstall --agy" ]]; then exit 1; fi
echo "dcg 0.17.2"
MOCK
    mkdir -p "$HOME/.gemini/config"
    printf '%s\n' '{"hooks":{"PreToolUse":[{"matcher":"run_command","hooks":[{"command":"dcg"}]}]}}' > "$HOME/.gemini/config/hooks.json"
    run bash "$UNINSTALL_SCRIPT" --yes
    [ "$status" -ne 0 ]
    [[ "$output" == *"Antigravity hook cleanup is incomplete"* ]]
    [ -x "$binary" ]
}

# ============================================================================
# Harness Capability-Fence Tests
# ============================================================================

@test "isolated setup fences inherited OMP selectors and project cwd" {
    local outside_agent="$BATS_TEST_TMPDIR/ambient-omp-agent"
    local outside_project="$BATS_TEST_TMPDIR/ambient-omp-project"
    local agent_extension="$outside_agent/extensions/dcg-guard.ts"
    local project_extension="$outside_project/.omp/extensions/dcg-guard.ts"
    local agent_snapshot="$BATS_TEST_TMPDIR/ambient-agent.snapshot"
    local project_snapshot="$BATS_TEST_TMPDIR/ambient-project.snapshot"

    mkdir -p "$(dirname "$agent_extension")" "$(dirname "$project_extension")"
    printf '// dcg-omp-extension: ambient agent canary\n' > "$agent_extension"
    printf '// dcg-omp-extension: ambient project canary\n' > "$project_extension"
    cp "$agent_extension" "$agent_snapshot"
    cp "$project_extension" "$project_snapshot"

    # Start outside the nested fixture with every OMP selector inherited. The
    # helper must revoke those capabilities before unconfigure_omp is sourced.
    run env \
        OMP_PROFILE=ambient-profile \
        PI_PROFILE=ambient-legacy-profile \
        PI_CONFIG_DIR=ambient-config \
        PI_CODING_AGENT_DIR="$outside_agent" \
        DCG_TEST_HELPER="$PROJECT_ROOT/tests/install/test_helper.bash" \
        DCG_OUTSIDE_AGENT="$outside_agent" \
        DCG_OUTSIDE_PROJECT="$outside_project" \
        DCG_AGENT_EXTENSION="$agent_extension" \
        DCG_AGENT_SNAPSHOT="$agent_snapshot" \
        DCG_PROJECT_EXTENSION="$project_extension" \
        DCG_PROJECT_SNAPSHOT="$project_snapshot" \
        bash -c '
            set -e
            cd "$DCG_OUTSIDE_PROJECT"
            source "$DCG_TEST_HELPER"
            setup_isolated_home
            cleanup_fixture() {
                local command_status=$?
                trap - EXIT
                if ! teardown_isolated_home && [ "$command_status" -eq 0 ]; then
                    command_status=1
                fi
                exit "$command_status"
            }
            trap cleanup_fixture EXIT

            [ "${OMP_PROFILE+x}" != x ]
            [ "${PI_PROFILE+x}" != x ]
            [ "${PI_CONFIG_DIR+x}" != x ]
            [ "${PI_CODING_AGENT_DIR+x}" != x ]
            [ "$PWD" = "$TEST_WORKDIR" ]

            extract_uninstall_functions
            unconfigure_omp
            cmp -s "$DCG_AGENT_SNAPSHOT" "$DCG_AGENT_EXTENSION"
            cmp -s "$DCG_PROJECT_SNAPSHOT" "$DCG_PROJECT_EXTENSION"

            teardown_isolated_home
            trap - EXIT
            [ "$PWD" = "$DCG_OUTSIDE_PROJECT" ]
            [ "$OMP_PROFILE" = ambient-profile ]
            [ "$PI_PROFILE" = ambient-legacy-profile ]
            [ "$PI_CONFIG_DIR" = ambient-config ]
            [ "$PI_CODING_AGENT_DIR" = "$DCG_OUTSIDE_AGENT" ]
        '

    [ "$status" -eq 0 ]
    cmp -s "$agent_snapshot" "$agent_extension"
    cmp -s "$project_snapshot" "$project_extension"
}

# ============================================================================
# Claude Code Uninstall Tests
# ============================================================================

@test "uninstall: CLAUDE_CONFIG_DIR targets only active settings and reports their path" {
    command -v python3 >/dev/null || skip "python3 not available"
    export CLAUDE_CONFIG_DIR="$TEST_TMPDIR/active Claude"
    mkdir -p "$HOME/.claude" "$CLAUDE_CONFIG_DIR"
    printf '%s\n' '{"sentinel":"default","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/default/dcg"}]}]}}' > "$HOME/.claude/settings.json"
    cp "$HOME/.claude/settings.json" "$TEST_TMPDIR/default.snapshot"
    printf '%s\n' '{"sentinel":"active","hooks":{"PreToolUse":[{"matcher":"Bash|PowerShell|Monitor","hooks":[{"type":"command","command":"/active/dcg"},{"type":"command","command":"/other-hook"}]}]}}' > "$CLAUDE_CONFIG_DIR/settings.json"

    run bash "$UNINSTALL_SCRIPT" --yes
    [ "$status" -eq 0 ]
    [[ "$output" == *"Claude Code hook ($CLAUDE_CONFIG_DIR/settings.json)"* ]]
    [[ "$output" != *"Claude Code hook ($HOME/.claude/settings.json)"* ]]
    cmp -s "$TEST_TMPDIR/default.snapshot" "$HOME/.claude/settings.json"
    python3 - "$CLAUDE_CONFIG_DIR/settings.json" <<'PY'
import json
import sys
with open(sys.argv[1]) as f:
    settings = json.load(f)
assert settings["sentinel"] == "active"
assert settings["hooks"]["PreToolUse"][0]["hooks"] == [{"type": "command", "command": "/other-hook"}]
PY
}

@test "isolated setup fences and restores inherited CLAUDE_CONFIG_DIR" {
    local outside="$BATS_TEST_TMPDIR/ambient-Claude"
    mkdir -p "$outside"
    printf '%s\n' '{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/outside/dcg"}]}]}}' > "$outside/settings.json"
    cp "$outside/settings.json" "$BATS_TEST_TMPDIR/ambient-Claude.snapshot"

    run env CLAUDE_CONFIG_DIR="$outside" \
        DCG_TEST_HELPER="$PROJECT_ROOT/tests/install/test_helper.bash" \
        DCG_OUTSIDE_CLAUDE="$outside" \
        bash -c '
            set -e
            source "$DCG_TEST_HELPER"
            setup_isolated_home
            [ "${CLAUDE_CONFIG_DIR+x}" != x ]
            extract_uninstall_functions
            unconfigure_claude_code
            teardown_isolated_home
            [ "$CLAUDE_CONFIG_DIR" = "$DCG_OUTSIDE_CLAUDE" ]
        '
    [ "$status" -eq 0 ]
    cmp -s "$BATS_TEST_TMPDIR/ambient-Claude.snapshot" "$outside/settings.json"
}

@test "uninstall: removes dcg hook from Claude Code settings" {
    log_test "Testing Claude Code hook removal..."

    # Skip if python3 not available
    command -v python3 &>/dev/null || skip "python3 not available"

    mkdir -p "$HOME/.claude"
    cat > "$HOME/.claude/settings.json" << 'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/path/to/dcg"}
        ]
      }
    ]
  }
}
EOF

    log_test "Before: $(cat "$HOME/.claude/settings.json")"

    # Run uninstall with --yes to skip confirmation
    "$UNINSTALL_SCRIPT" --yes --quiet

    log_test "After: $(cat "$HOME/.claude/settings.json" 2>/dev/null || echo 'N/A')"

    # dcg hook should be removed
    ! grep -q '"command".*dcg' "$HOME/.claude/settings.json"
}

@test "uninstall: preserves other hooks in Claude Code settings" {
    log_test "Testing preservation of other Claude Code hooks..."

    # Skip if python3 not available
    command -v python3 &>/dev/null || skip "python3 not available"

    mkdir -p "$HOME/.claude"
    cat > "$HOME/.claude/settings.json" << 'EOF'
{
  "theme": "dark",
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/path/to/dcg"},
          {"type": "command", "command": "/path/to/other-hook"}
        ]
      },
      {
        "matcher": "Read",
        "hooks": [{"type": "command", "command": "/path/to/read-hook"}]
      }
    ]
  }
}
EOF

    "$UNINSTALL_SCRIPT" --yes --quiet

    log_test "After: $(cat "$HOME/.claude/settings.json")"

    # Other hooks should remain
    grep -q "other-hook" "$HOME/.claude/settings.json"
    grep -q "read-hook" "$HOME/.claude/settings.json"
    grep -q "theme" "$HOME/.claude/settings.json"
}

@test "unconfigure_claude_code: removes wrong-matcher dcg hook" {
    log_test "Testing Claude Code wrong-matcher hook cleanup..."
    command -v python3 &>/dev/null || skip "python3 not available"
    extract_uninstall_functions

    mkdir -p "$HOME/.claude"
    cat > "$HOME/.claude/settings.json" << 'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Write",
        "hooks": [
          {"type": "command", "command": "/path/to/dcg"},
          {"type": "command", "command": "/path/to/keep-write-hook"}
        ]
      }
    ]
  }
}
EOF

    run unconfigure_claude_code

    [ "$status" -eq 0 ]
    [[ "$output" == *"removed"* ]]
    ! grep -q '"/path/to/dcg"' "$HOME/.claude/settings.json"
    grep -q 'keep-write-hook' "$HOME/.claude/settings.json"
}

@test "unconfigure_claude_code: ignores commands that only contain dcg as a substring" {
    log_test "Testing Claude Code substring-only hook preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"
    extract_uninstall_functions

    mkdir -p "$HOME/.claude"
    cat > "$HOME/.claude/settings.json" << 'EOF'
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
    local before
    before=$(cat "$HOME/.claude/settings.json")

    run unconfigure_claude_code

    log_test "unconfigure_claude_code status: $status"
    log_test "unconfigure_claude_code output: $output"
    log_test "After: $(cat "$HOME/.claude/settings.json")"

    [ "$status" -eq 0 ]
    [ -z "$output" ]
    [ "$(cat "$HOME/.claude/settings.json")" = "$before" ]
}

@test "unconfigure_claude_code: preserves malformed Bash hook containers" {
    log_test "Testing Claude Code malformed Bash hook preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"
    extract_uninstall_functions

    mkdir -p "$HOME/.claude"
    cat > "$HOME/.claude/settings.json" << 'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": {
          "command": "/opt/dcgrep/bin/scan"
        }
      }
    ]
  }
}
EOF
    local before
    before=$(cat "$HOME/.claude/settings.json")

    run unconfigure_claude_code

    log_test "unconfigure_claude_code status: $status"
    log_test "unconfigure_claude_code output: $output"
    log_test "After: $(cat "$HOME/.claude/settings.json")"

    [ "$status" -eq 0 ]
    [ -z "$output" ]
    [ "$(cat "$HOME/.claude/settings.json")" = "$before" ]
}

# ============================================================================
# Gemini CLI Uninstall Tests
# ============================================================================

@test "uninstall: removes dcg hook from Gemini CLI settings" {
    log_test "Testing Gemini CLI hook removal..."

    # Skip if python3 not available
    command -v python3 &>/dev/null || skip "python3 not available"

    mkdir -p "$HOME/.gemini"
    cat > "$HOME/.gemini/settings.json" << 'EOF'
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "run_shell_command",
        "hooks": [
          {"name": "dcg", "type": "command", "command": "/path/to/dcg"}
        ]
      }
    ]
  }
}
EOF

    "$UNINSTALL_SCRIPT" --yes --quiet

    log_test "After: $(cat "$HOME/.gemini/settings.json" 2>/dev/null || echo 'N/A')"

    # dcg hook should be removed
    ! grep -q '"command".*dcg' "$HOME/.gemini/settings.json"
}

@test "unconfigure_gemini: ignores commands that only contain dcg as a substring" {
    log_test "Testing Gemini CLI substring-only hook preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"
    extract_uninstall_functions

    mkdir -p "$HOME/.gemini"
    cat > "$HOME/.gemini/settings.json" << 'EOF'
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "run_shell_command",
        "hooks": [
          {"name": "dcgrep", "type": "command", "command": "/opt/dcgrep/bin/scan"}
        ]
      }
    ]
  }
}
EOF
    local before
    before=$(cat "$HOME/.gemini/settings.json")

    run unconfigure_gemini

    log_test "unconfigure_gemini status: $status"
    log_test "unconfigure_gemini output: $output"
    log_test "After: $(cat "$HOME/.gemini/settings.json")"

    [ "$status" -eq 0 ]
    [ -z "$output" ]
    [ "$(cat "$HOME/.gemini/settings.json")" = "$before" ]
}

@test "unconfigure_gemini: preserves malformed hook containers" {
    log_test "Testing Gemini CLI malformed hook preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"
    extract_uninstall_functions

    mkdir -p "$HOME/.gemini"
    cat > "$HOME/.gemini/settings.json" << 'EOF'
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "run_shell_command",
        "hooks": {
          "command": "/opt/dcgrep/bin/scan"
        }
      }
    ]
  }
}
EOF
    local before
    before=$(cat "$HOME/.gemini/settings.json")

    run unconfigure_gemini

    log_test "unconfigure_gemini status: $status"
    log_test "unconfigure_gemini output: $output"
    log_test "After: $(cat "$HOME/.gemini/settings.json")"

    [ "$status" -eq 0 ]
    [ -z "$output" ]
    [ "$(cat "$HOME/.gemini/settings.json")" = "$before" ]
}

# ============================================================================
# GitHub Copilot CLI Uninstall Tests
# ============================================================================

@test "unconfigure_copilot: ignores commands that only contain dcg as a substring" {
    log_test "Testing GitHub Copilot CLI substring-only hook preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"
    command -v git &>/dev/null || skip "git not available"
    extract_uninstall_functions

    mkdir -p "$TEST_TMPDIR/repo"
    cd "$TEST_TMPDIR/repo"
    git init -q
    mkdir -p .github/hooks
    cat > .github/hooks/dcg.json << 'EOF'
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {
        "type": "command",
        "bash": "/opt/dcgrep/bin/scan",
        "powershell": "/opt/dcgrep/bin/scan",
        "cwd": ".",
        "timeoutSec": 30
      }
    ]
  }
}
EOF
    local before
    before=$(cat .github/hooks/dcg.json)

    run unconfigure_copilot

    log_test "unconfigure_copilot status: $status"
    log_test "unconfigure_copilot output: $output"
    log_test "After: $(cat .github/hooks/dcg.json)"

    [ "$status" -eq 0 ]
    [ -z "$output" ]
    [ "$(cat .github/hooks/dcg.json)" = "$before" ]
}

@test "unconfigure_copilot: removes exact dcg command and preserves other entries" {
    log_test "Testing GitHub Copilot CLI exact dcg hook removal..."
    command -v python3 &>/dev/null || skip "python3 not available"
    command -v git &>/dev/null || skip "git not available"
    extract_uninstall_functions

    mkdir -p "$TEST_TMPDIR/repo"
    cd "$TEST_TMPDIR/repo"
    git init -q
    mkdir -p .github/hooks
    cat > .github/hooks/dcg.json << 'EOF'
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {
        "type": "command",
        "bash": "/usr/local/bin/dcg",
        "powershell": "/usr/local/bin/dcg",
        "cwd": ".",
        "timeoutSec": 30
      },
      {
        "type": "command",
        "bash": "/opt/dcgrep/bin/scan",
        "powershell": "/opt/dcgrep/bin/scan",
        "cwd": ".",
        "timeoutSec": 30
      }
    ]
  }
}
EOF

    run unconfigure_copilot

    log_test "unconfigure_copilot status: $status"
    log_test "unconfigure_copilot output: $output"
    log_test "After: $(cat .github/hooks/dcg.json)"

    [ "$status" -eq 0 ]
    [[ "$output" == *"removed"* ]]
    if grep -qF '/usr/local/bin/dcg' .github/hooks/dcg.json; then
        return 1
    fi
    grep -qF '/opt/dcgrep/bin/scan' .github/hooks/dcg.json
}

@test "unconfigure_copilot: preserves mixed hook entries after removing dcg platform command" {
    log_test "Testing GitHub Copilot CLI mixed platform hook preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"
    command -v git &>/dev/null || skip "git not available"
    extract_uninstall_functions

    mkdir -p "$TEST_TMPDIR/repo"
    cd "$TEST_TMPDIR/repo"
    git init -q
    mkdir -p .github/hooks
    cat > .github/hooks/dcg.json << 'EOF'
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {
        "type": "command",
        "bash": "audit-pretool",
        "powershell": "/usr/local/bin/dcg",
        "cwd": ".",
        "timeoutSec": 30
      }
    ]
  }
}
EOF

    run unconfigure_copilot

    log_test "unconfigure_copilot status: $status"
    log_test "unconfigure_copilot output: $output"
    log_test "After: $(cat .github/hooks/dcg.json)"

    [ "$status" -eq 0 ]
    [[ "$output" == *"removed"* ]]
    python3 - .github/hooks/dcg.json <<'PYEOF'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    config = json.load(f)

pre_tool = config["hooks"]["preToolUse"]
if len(pre_tool) != 1:
    raise SystemExit(f"expected one preserved Copilot hook, found {len(pre_tool)}")

residual = pre_tool[0]
if residual.get("bash") != "audit-pretool":
    raise SystemExit(f"mixed hook bash command was not preserved: {residual!r}")
if "powershell" in residual:
    raise SystemExit(f"dcg powershell command was not stripped from mixed hook: {residual!r}")
PYEOF
}

@test "unconfigure_copilot: removes PascalCase dcg entry and preserves coexisting hook" {
    log_test "Testing GitHub Copilot CLI PascalCase key removal (#253)..."
    command -v python3 &>/dev/null || skip "python3 not available"
    extract_uninstall_functions

    export COPILOT_HOME="$HOME/.copilot"
    mkdir -p "$COPILOT_HOME/hooks"
    cd "$TEST_TMPDIR"
    cat > "$COPILOT_HOME/hooks/dcg.json" << 'EOF'
{
  "version": 1,
  "hooks": {
    "PreToolUse": [
      {
        "type": "command",
        "bash": "/usr/local/bin/dcg",
        "powershell": "/usr/local/bin/dcg",
        "cwd": ".",
        "timeoutSec": 30
      },
      {
        "type": "command",
        "bash": "/opt/dcgrep/bin/scan",
        "powershell": "/opt/dcgrep/bin/scan",
        "cwd": ".",
        "timeoutSec": 30
      }
    ]
  }
}
EOF

    run unconfigure_copilot

    log_test "unconfigure_copilot status: $status"
    log_test "unconfigure_copilot output: $output"
    log_test "After: $(cat "$COPILOT_HOME/hooks/dcg.json")"

    [ "$status" -eq 0 ]
    [[ "$output" == *"removed"* ]]
    if grep -qF '/usr/local/bin/dcg' "$COPILOT_HOME/hooks/dcg.json"; then
        return 1
    fi
    grep -qF '/opt/dcgrep/bin/scan' "$COPILOT_HOME/hooks/dcg.json"
    grep -qF '"PreToolUse"' "$COPILOT_HOME/hooks/dcg.json"
}

# ============================================================================
# Cursor IDE Uninstall Tests
# ============================================================================

@test "unconfigure_cursor: ignores commands that only contain dcg as a substring" {
    log_test "Testing Cursor IDE substring-only hook preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"
    extract_uninstall_functions

    mkdir -p "$HOME/.cursor"
    cat > "$HOME/.cursor/hooks.json" << 'EOF'
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      {
        "command": "/opt/dcgrep/bin/scan"
      }
    ]
  }
}
EOF
    local before
    before=$(cat "$HOME/.cursor/hooks.json")

    run unconfigure_cursor

    log_test "unconfigure_cursor status: $status"
    log_test "unconfigure_cursor output: $output"
    log_test "After: $(cat "$HOME/.cursor/hooks.json")"

    [ "$status" -eq 0 ]
    [ -z "$output" ]
    [ "$(cat "$HOME/.cursor/hooks.json")" = "$before" ]
}

@test "unconfigure_cursor: preserves same-basename hook outside generated path" {
    log_test "Testing Cursor IDE same-basename hook preservation..."
    command -v python3 &>/dev/null || skip "python3 not available"
    extract_uninstall_functions

    mkdir -p "$HOME/.cursor" "$TEST_TMPDIR/other-hooks"
    local other_hook="$TEST_TMPDIR/other-hooks/dcg-pre-shell.py"
    cat > "$HOME/.cursor/hooks.json" << EOF
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      {
        "command": "$other_hook"
      }
    ]
  }
}
EOF
    local before
    before=$(cat "$HOME/.cursor/hooks.json")

    run unconfigure_cursor

    log_test "unconfigure_cursor status: $status"
    log_test "unconfigure_cursor output: $output"
    log_test "After: $(cat "$HOME/.cursor/hooks.json")"

    [ "$status" -eq 0 ]
    [ -z "$output" ]
    [ "$(cat "$HOME/.cursor/hooks.json")" = "$before" ]
}

@test "unconfigure_cursor: removes generated hook script entry and preserves other entries" {
    log_test "Testing Cursor IDE generated hook removal..."
    command -v python3 &>/dev/null || skip "python3 not available"
    extract_uninstall_functions

    mkdir -p "$HOME/.cursor/hooks"
    cat > "$HOME/.cursor/hooks/dcg-pre-shell.py" << 'EOF'
#!/usr/bin/env python3
# dcg-cursor-hook: generated by dcg installer
EOF
    chmod +x "$HOME/.cursor/hooks/dcg-pre-shell.py"
    cat > "$HOME/.cursor/hooks.json" << EOF
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      {
        "command": "$HOME/.cursor/hooks/dcg-pre-shell.py"
      },
      {
        "command": "/opt/dcgrep/bin/scan"
      }
    ]
  }
}
EOF

    run unconfigure_cursor

    log_test "unconfigure_cursor status: $status"
    log_test "unconfigure_cursor output: $output"
    log_test "After: $(cat "$HOME/.cursor/hooks.json")"

    [ "$status" -eq 0 ]
    [[ "$output" == *"removed"* ]]
    [ ! -f "$HOME/.cursor/hooks/dcg-pre-shell.py" ]
    if grep -qF 'dcg-pre-shell.py' "$HOME/.cursor/hooks.json"; then
        return 1
    fi
    grep -qF '/opt/dcgrep/bin/scan' "$HOME/.cursor/hooks.json"
}

@test "unconfigure_cursor: removes generated-only hooks json" {
    log_test "Testing Cursor IDE generated-only hook file removal..."
    command -v python3 &>/dev/null || skip "python3 not available"
    extract_uninstall_functions

    mkdir -p "$HOME/.cursor/hooks"
    cat > "$HOME/.cursor/hooks/dcg-pre-shell.py" << 'EOF'
#!/usr/bin/env python3
# dcg-cursor-hook: generated by dcg installer
EOF
    chmod +x "$HOME/.cursor/hooks/dcg-pre-shell.py"
    cat > "$HOME/.cursor/hooks.json" << EOF
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      {
        "command": "$HOME/.cursor/hooks/dcg-pre-shell.py"
      }
    ]
  }
}
EOF

    run unconfigure_cursor

    log_test "unconfigure_cursor status: $status"
    log_test "unconfigure_cursor output: $output"

    [ "$status" -eq 0 ]
    [[ "$output" == *"removed"* ]]
    [ ! -f "$HOME/.cursor/hooks/dcg-pre-shell.py" ]
    [ ! -f "$HOME/.cursor/hooks.json" ]
}

@test "uninstall: preflight ignores substring-only agent hook configs" {
    log_test "Testing uninstall preflight exact hook detection..."
    command -v python3 &>/dev/null || skip "python3 not available"
    command -v git &>/dev/null || skip "git not available"

    mv "$HOME/.local/bin/dcg" "$HOME/.local/bin/dcg.disabled"

    mkdir -p "$HOME/.claude"
    cat > "$HOME/.claude/settings.json" << 'EOF'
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

    mkdir -p "$HOME/.gemini"
    cat > "$HOME/.gemini/settings.json" << 'EOF'
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "run_shell_command",
        "hooks": [
          {"name": "dcgrep", "type": "command", "command": "/opt/dcgrep/bin/scan"}
        ]
      }
    ]
  }
}
EOF

    mkdir -p "$HOME/.codex"
    cat > "$HOME/.codex/hooks.json" << 'EOF'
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

    mkdir -p "$HOME/.cursor"
    cat > "$HOME/.cursor/hooks.json" << 'EOF'
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      {
        "command": "/opt/dcgrep/bin/scan"
      }
    ]
  }
}
EOF

    mkdir -p "$TEST_TMPDIR/repo"
    cd "$TEST_TMPDIR/repo"
    git init -q
    mkdir -p .github/hooks
    cat > .github/hooks/dcg.json << 'EOF'
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {
        "type": "command",
        "bash": "/opt/dcgrep/bin/scan",
        "powershell": "/opt/dcgrep/bin/scan",
        "cwd": ".",
        "timeoutSec": 30
      }
    ]
  }
}
EOF

    run "$UNINSTALL_SCRIPT" --yes

    log_test "uninstall status: $status"
    log_test "uninstall output: $output"

    [ "$status" -eq 0 ]
    [[ "$output" == *"Nothing to remove"* ]]
    [[ "$output" != *"Claude Code hook"* ]]
    [[ "$output" != *"Gemini CLI hook"* ]]
    [[ "$output" != *"Codex CLI hook"* ]]
    [[ "$output" != *"GitHub Copilot CLI hook"* ]]
    [[ "$output" != *"Cursor IDE hook"* ]]
}

@test "uninstall.ps1: removes dcg hooks from every PreToolUse matcher" {
    log_test "Testing PowerShell uninstall repairs wrong-matcher dcg hooks..."
    local pwsh_bin
    pwsh_bin="$(PATH="${ORIGINAL_PATH:-$PATH}" command -v pwsh || true)"
    [ -n "$pwsh_bin" ] || skip "pwsh not available"

    mkdir -p "$HOME/.codex"
    cat > "$HOME/.codex/hooks.json" << 'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Read",
        "hooks": [
          {"type": "command", "command": "C:\\tools\\dcg.exe"}
        ]
      },
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "C:\\tools\\dcg.exe"},
          {"type": "command", "command": "other-tool"}
        ]
      }
    ]
  }
}
EOF

    run env DCG_UNINSTALL_PS1="$PROJECT_ROOT/uninstall.ps1" DCG_HOOKS_JSON="$HOME/.codex/hooks.json" "$pwsh_bin" -NoProfile -Command '
$ScriptPath = $env:DCG_UNINSTALL_PS1
$HooksPath = $env:DCG_HOOKS_JSON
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

$result = Remove-DcgHooksFromJsonFile -Path $HooksPath -DeleteEmptyFile
if (-not $result) {
  Write-Error "expected Bash dcg hook removal"
  exit 2
}

$config = Get-Content -Raw -Path $HooksPath | ConvertFrom-Json
$entries = @($config.hooks.PreToolUse)
$readEntry = @($entries | Where-Object { $_.matcher -eq "Read" })
if ($readEntry.Count -ne 0) {
  Write-Error "wrong-matcher Read dcg hook was not removed"
  exit 3
}

$bashEntry = @($entries | Where-Object { $_.matcher -eq "Bash" })[0]
$bashCommands = @($bashEntry.hooks | ForEach-Object { $_.command })
if ($bashCommands -contains "C:\tools\dcg.exe") {
  Write-Error "Bash dcg hook was not removed"
  exit 4
}
if ($bashCommands -notcontains "other-tool") {
  Write-Error "coexisting Bash hook was not preserved"
  exit 5
}
'

    log_test "pwsh uninstall.ps1 status: $status"
    log_test "pwsh uninstall.ps1 output: $output"

    [ "$status" -eq 0 ]
}

@test "uninstall.ps1: preserves malformed PreToolUse shape" {
    log_test "Testing PowerShell Codex uninstall preserves non-list PreToolUse..."
    local pwsh_bin
    pwsh_bin="$(PATH="${ORIGINAL_PATH:-$PATH}" command -v pwsh || true)"
    [ -n "$pwsh_bin" ] || skip "pwsh not available"

    mkdir -p "$HOME/.codex"
    cat > "$HOME/.codex/hooks.json" << 'EOF'
{
  "hooks": {
    "PreToolUse": {
      "matcher": "Bash",
      "hooks": [
        {"type": "command", "command": "C:\\tools\\dcg.exe"}
      ]
    }
  }
}
EOF
    local before
    before="$(cat "$HOME/.codex/hooks.json")"

    run env DCG_UNINSTALL_PS1="$PROJECT_ROOT/uninstall.ps1" DCG_HOOKS_JSON="$HOME/.codex/hooks.json" "$pwsh_bin" -NoProfile -Command '
$ScriptPath = $env:DCG_UNINSTALL_PS1
$HooksPath = $env:DCG_HOOKS_JSON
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

$result = Remove-DcgHooksFromJsonFile -Path $HooksPath -DeleteEmptyFile
if ($result) {
  Write-Error "malformed PreToolUse should have been left unchanged"
  exit 2
}
'

    log_test "pwsh uninstall.ps1 status: $status"
    log_test "pwsh uninstall.ps1 output: $output"

    [ "$status" -eq 0 ]
    [ "$(cat "$HOME/.codex/hooks.json")" = "$before" ]
}

@test "uninstall.ps1: preserves malformed Bash hooks shape" {
    log_test "Testing PowerShell Codex uninstall preserves non-list Bash hooks..."
    local pwsh_bin
    pwsh_bin="$(PATH="${ORIGINAL_PATH:-$PATH}" command -v pwsh || true)"
    [ -n "$pwsh_bin" ] || skip "pwsh not available"

    mkdir -p "$HOME/.codex"
    cat > "$HOME/.codex/hooks.json" << 'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": {
          "type": "command",
          "command": "C:\\tools\\dcg.exe"
        }
      },
      {
        "matcher": "Read",
        "hooks": [
          {"type": "command", "command": "echo read-hook"}
        ]
      }
    ]
  }
}
EOF
    local before
    before="$(cat "$HOME/.codex/hooks.json")"

    run env DCG_UNINSTALL_PS1="$PROJECT_ROOT/uninstall.ps1" DCG_HOOKS_JSON="$HOME/.codex/hooks.json" "$pwsh_bin" -NoProfile -Command '
$ScriptPath = $env:DCG_UNINSTALL_PS1
$HooksPath = $env:DCG_HOOKS_JSON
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

$result = Remove-DcgHooksFromJsonFile -Path $HooksPath -DeleteEmptyFile
if ($result) {
  Write-Error "malformed Bash hooks should have been left unchanged"
  exit 2
}
'

    log_test "pwsh uninstall.ps1 status: $status"
    log_test "pwsh uninstall.ps1 output: $output"

    [ "$status" -eq 0 ]
    [ "$(cat "$HOME/.codex/hooks.json")" = "$before" ]
}

# ============================================================================
# Aider Uninstall Tests
# ============================================================================

@test "uninstall: removes dcg settings from Aider config" {
    log_test "Testing Aider config removal..."

    cat > "$HOME/.aider.conf.yml" << 'EOF'
# Aider config
model: gpt-4

# Added by dcg installer - enables git hooks so dcg pre-commit can run
git-commit-verify: true
EOF

    "$UNINSTALL_SCRIPT" --yes --quiet

    log_test "After: $(cat "$HOME/.aider.conf.yml" 2>/dev/null || echo 'N/A')"

    # dcg-added lines should be removed
    if grep -q "Added by dcg installer" "$HOME/.aider.conf.yml"; then
        return 1
    fi
    # Other settings should remain
    grep -q "model: gpt-4" "$HOME/.aider.conf.yml"
}

@test "uninstall: removes empty Aider config file" {
    log_test "Testing Aider config removal when file becomes empty..."

    cat > "$HOME/.aider.conf.yml" << 'EOF'
# Added by dcg installer - enables git hooks so dcg pre-commit can run
git-commit-verify: true
EOF

    "$UNINSTALL_SCRIPT" --yes --quiet

    # File should be removed if it's now empty
    [ ! -f "$HOME/.aider.conf.yml" ]
}

@test "uninstall: does not report Aider removal when Aider config is absent" {
    log_test "Testing Aider removal output is not emitted for absent config..."

    run "$UNINSTALL_SCRIPT" --yes

    log_test "uninstall status: $status"
    log_test "uninstall output: $output"

    [ "$status" -eq 0 ]
    [[ "$output" == *"Removed binary"* ]]
    [[ "$output" != *"Removed Aider configuration"* ]]
}

# ============================================================================
# Binary Removal Tests
# ============================================================================

@test "uninstall: removes dcg binary" {
    log_test "Testing binary removal..."

    # Verify binary exists
    [ -f "$HOME/.local/bin/dcg" ]

    "$UNINSTALL_SCRIPT" --yes --quiet

    # Binary should be removed
    [ ! -f "$HOME/.local/bin/dcg" ]
}

# ============================================================================
# Configuration/Data Removal Tests
# ============================================================================

@test "uninstall: removes config directory by default" {
    log_test "Testing config directory removal..."

    mkdir -p "$HOME/.config/dcg"
    echo "test" > "$HOME/.config/dcg/config.toml"

    "$UNINSTALL_SCRIPT" --yes --quiet

    # Config directory should be removed
    [ ! -d "$HOME/.config/dcg" ]
}

@test "uninstall: keeps config directory with --keep-config" {
    log_test "Testing --keep-config flag..."

    mkdir -p "$HOME/.config/dcg"
    echo "test" > "$HOME/.config/dcg/config.toml"

    "$UNINSTALL_SCRIPT" --yes --quiet --keep-config

    # Config directory should still exist
    [ -d "$HOME/.config/dcg" ]
    [ -f "$HOME/.config/dcg/config.toml" ]
}

@test "uninstall: removes data directory by default" {
    log_test "Testing data directory removal..."

    mkdir -p "$HOME/.local/share/dcg"
    echo "test" > "$HOME/.local/share/dcg/history.db"

    "$UNINSTALL_SCRIPT" --yes --quiet

    # Data directory should be removed
    [ ! -d "$HOME/.local/share/dcg" ]
}

@test "uninstall: keeps data directory with --keep-history" {
    log_test "Testing --keep-history flag..."

    mkdir -p "$HOME/.local/share/dcg"
    echo "test" > "$HOME/.local/share/dcg/history.db"

    "$UNINSTALL_SCRIPT" --yes --quiet --keep-history

    # Data directory should still exist
    [ -d "$HOME/.local/share/dcg" ]
}

@test "uninstall: --keep-history preserves colocated database but removes config" {
    log_test "Testing colocated history preservation..."

    mkdir -p "$HOME/.config/dcg/backups" "$HOME/.local/share/dcg"
    echo "config" > "$HOME/.config/dcg/config.toml"
    echo "history" > "$HOME/.config/dcg/history.db"
    echo "wal" > "$HOME/.config/dcg/history.db-wal"
    echo "backup" > "$HOME/.config/dcg/backups/dcg"
    echo "log" > "$HOME/.local/share/dcg/blocked.log"

    "$UNINSTALL_SCRIPT" --yes --quiet --keep-history

    [ ! -f "$HOME/.config/dcg/config.toml" ]
    [ -f "$HOME/.config/dcg/history.db" ]
    [ -f "$HOME/.config/dcg/history.db-wal" ]
    [ -f "$HOME/.config/dcg/backups/dcg" ]
    [ -f "$HOME/.local/share/dcg/blocked.log" ]
}

@test "uninstall: --keep-config removes colocated history but preserves config" {
    log_test "Testing colocated history removal..."

    mkdir -p "$HOME/.config/dcg/backups" "$HOME/.local/share/dcg"
    echo "config" > "$HOME/.config/dcg/config.toml"
    echo "history" > "$HOME/.config/dcg/history.db"
    echo "shm" > "$HOME/.config/dcg/history.db-shm"
    echo "backup" > "$HOME/.config/dcg/backups/dcg"
    echo "log" > "$HOME/.local/share/dcg/blocked.log"

    "$UNINSTALL_SCRIPT" --yes --quiet --keep-config

    [ -f "$HOME/.config/dcg/config.toml" ]
    [ ! -f "$HOME/.config/dcg/history.db" ]
    [ ! -f "$HOME/.config/dcg/history.db-shm" ]
    [ ! -d "$HOME/.config/dcg/backups" ]
    [ ! -d "$HOME/.local/share/dcg" ]
}

# ============================================================================
# Edge Cases
# ============================================================================

@test "uninstall: handles missing installations gracefully" {
    log_test "Testing graceful handling of missing installation..."

    # Remove everything
    rm -rf "$HOME/.claude" "$HOME/.gemini" "$HOME/.config/dcg" "$HOME/.local/share/dcg"
    rm -f "$HOME/.local/bin/dcg" "$HOME/.aider.conf.yml"

    # Should exit cleanly
    "$UNINSTALL_SCRIPT" --yes --quiet
}

@test "uninstall: syntax check passes" {
    log_test "Testing script syntax..."

    bash -n "$UNINSTALL_SCRIPT"
}
