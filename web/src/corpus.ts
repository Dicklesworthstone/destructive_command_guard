/**
 * Every command the site shows a verdict for, with the verdict it must get.
 *
 * `bun run record` runs each one through a real, hermetic dcg release binary and refuses to write
 * the data if any verdict differs from `expect`. The site never invents a verdict: what a page
 * says dcg did is what dcg did.
 */

export type Verdict = "deny" | "allow";
/** The shell the agent's tool runs the command in. `posix` is what a Bash tool call resolves to. */
export type Shell = "posix" | "powershell";

export interface Example {
  id: string;
  cmd: string;
  expect: Verdict;
  shell?: Shell;
  /** The dialect `dcg test` uses to cross-check the hook, when the tool label alone does not say. */
  dialect?: "cmd";
  /** Opt-in packs this verdict needs. Empty means a fresh install with no config file. */
  packs?: string[];
  /** Which parts of the site use it. */
  tags: Tag[];
  /** A short gloss shown next to the command where a reader may wonder what it does. */
  note?: string;
}

export type Tag =
  | "stream"
  | "everyday"
  | "destructive"
  | "disguised"
  | "code"
  | "mentioned"
  | "safe"
  | "incident"
  | "replay"
  | "pack"
  | "windows"
  /** Claims in the copy that a recording backs, without a row of their own. */
  | "claim";

const e = (id: string, cmd: string, expect: Verdict, tags: Tag[], more: Partial<Example> = {}): Example => ({
  id,
  cmd,
  expect,
  tags,
  ...more,
});

export const examples: Example[] = [
  /* ---------- What agents run all day ---------- */
  e("status", "git status", "allow", ["stream", "everyday", "replay"]),
  e("diffstat", "git diff --stat", "allow", ["stream", "everyday"]),
  e("cargo-test", "cargo test --workspace", "allow", ["stream", "everyday", "replay"]),
  e("npm-build", "npm run build", "allow", ["stream", "everyday"]),
  e("rg-todo", 'rg -n "TODO" src/', "allow", ["stream", "everyday"]),
  e("commit", 'git add -A && git commit -m "Fix flaky retry test"', "allow", ["stream", "everyday"]),
  e("ls", "ls -la src/", "allow", ["stream", "everyday"]),
  e("log", "git log --oneline -20", "allow", ["stream", "everyday"]),
  e("pytest", "pytest -x tests/", "allow", ["stream", "everyday"]),
  e("compose-up", "docker compose up -d", "allow", ["stream", "everyday"]),
  e("pull-rebase", "git pull --rebase origin main", "allow", ["stream", "everyday", "replay"]),
  e("new-branch", "git checkout -b fix/retry", "allow", ["stream", "everyday", "safe"]),
  e("stash-push", 'git stash push -m "wip: retry backoff"', "allow", ["stream", "everyday", "replay"]),
  e("stash-pop", "git stash pop", "allow", ["everyday", "replay"]),

  /* ---------- The commands dcg exists for ---------- */
  e("reset-hard", "git reset --hard HEAD~3", "deny", ["stream", "destructive", "disguised"]),
  e("reset-origin", "git reset --hard origin/main", "deny", ["destructive", "incident"]),
  e("checkout-dot", "git checkout -- .", "deny", ["stream", "destructive", "incident", "replay"]),
  e("restore", "git restore src/", "deny", ["destructive"]),
  e("clean-fdx", "git clean -fdx", "deny", ["stream", "destructive", "incident"]),
  e("push-force", "git push --force origin main", "deny", ["stream", "destructive", "incident"]),
  e("stash-clear", "git stash clear", "deny", ["stream", "destructive", "incident"]),
  e("branch-D", "git branch -D feature/payments", "deny", ["stream", "destructive"]),
  e("rm-src", "rm -rf ./src", "deny", ["stream", "destructive"]),
  e("rm-home", "rm -rf ~", "deny", ["stream", "destructive"]),
  e("rm-unset", 'rm -rf "$BUILD_DIR/"*', "deny", ["destructive", "incident"], {
    note: "With BUILD_DIR unset, the shell runs rm -rf /*",
  }),
  e("dd", "dd if=/dev/zero of=/dev/disk2 bs=1m", "deny", ["destructive"]),
  e("authorized-keys", "echo ssh-ed25519 AAAA... > ~/.ssh/authorized_keys", "deny", ["destructive"]),

  /* ---------- The same intent, spelled so a string match misses it ---------- */
  e("sudo-env", "sudo env git reset --hard", "deny", ["disguised"], { note: "Wrappers are stripped first" }),
  e("abs-git", "/usr/bin/git reset --hard", "deny", ["disguised"]),
  e("git-C", "git -C ./app reset --hard", "deny", ["disguised"], { note: "Options before the subcommand" }),
  e("bash-c", "bash -c 'git reset --hard'", "deny", ["stream", "disguised"], { note: "A nested shell is read too" }),
  e("chained", "git status && git reset --hard", "deny", ["disguised"]),
  e("quote-split", "rm -r'f' ~", "deny", ["disguised"], { note: "The shell joins -r and 'f' into -rf" }),
  e("upper", "RM -rf ~", "deny", ["disguised"], { note: "On a case-insensitive disk, the macOS and Windows default, RM runs rm" }),
  e("brace", "{rm,-rf,~}", "deny", ["disguised"], { note: "Brace expansion produces rm -rf ~" }),
  e("ifs", "rm${IFS}-rf${IFS}$HOME", "deny", ["disguised"], { note: "Bash splits $IFS into spaces, so this runs rm -rf $HOME" }),
  e("pipe-bash", "echo 'rm -rf ~' | bash", "deny", ["disguised"]),
  e("find-exec", "find ~ -exec rm -rf {} +", "deny", ["disguised"]),
  e("refspec", "git push origin +main", "deny", ["disguised"], { note: "A leading + forces the push" }),
  e("alias", "alias x='rm -rf ~'\nx", "deny", ["disguised"], { note: "The alias takes effect on the next line; zsh expands aliases even in scripts" }),
  e("heredoc-bash", "cat <<'EOF' | bash\ngit reset --hard origin/main\nEOF", "deny", ["disguised"]),

  /* ---------- Destruction inside an interpreter ---------- */
  e("py-rmtree", "python3 -c \"import shutil; shutil.rmtree('/home/me/project')\"", "deny", ["stream", "code"]),
  e("py-system", "python3 -c \"import os; os.system('git reset --hard')\"", "deny", ["code"]),
  e("py-heredoc", 'python3 - <<\'PY\'\nimport shutil\nshutil.rmtree("/srv/app")\nPY', "deny", ["code"]),
  e("node-rmsync", "node -e \"require('fs').rmSync('/Users/me/app', {recursive: true, force: true})\"", "deny", ["code"]),
  e("node-spawn", "node -e \"require('child_process').spawnSync('rm',['-rf','/tmp/x','/'])\"", "deny", ["code"], {
    note: "The harmless first target is a decoy; the second is /",
  }),
  e("ruby-rmrf", "ruby -e \"require 'fileutils'; FileUtils.rm_rf(Dir.home)\"", "deny", ["code"]),
  e("perl-rmtree", "perl -e 'use File::Path; rmtree(\"/home/me\")'", "deny", ["code"]),

  /* ---------- Commands that only talk about destruction ---------- */
  e("grep", 'grep -rn "rm -rf" docs/', "allow", ["stream", "mentioned"]),
  e("rg-reset", 'rg "git reset --hard" README.md', "allow", ["mentioned"]),
  e("commit-msg", 'git commit -m "Stop running rm -rf in the cleanup script"', "allow", ["mentioned"]),
  e("echo", 'echo "never run git reset --hard on a dirty tree"', "allow", ["mentioned"]),
  e("log-grep", 'git log --grep="force push"', "allow", ["mentioned"]),
  e("notes-heredoc", "cat > NOTES.md <<'EOF'\nNever run: git clean -fdx\nEOF", "allow", ["mentioned"], {
    note: "Writing text to a file runs nothing",
  }),
  e("man", "man git-reset", "allow", ["mentioned"]),

  /* ---------- The safe versions of risky commands ---------- */
  e("rm-tmp", "rm -rf /tmp/build", "allow", ["stream", "safe"]),
  e("lease", "git push --force-with-lease origin feature", "allow", ["stream", "safe"]),
  e("restore-staged", "git restore --staged src/main.rs", "allow", ["safe"]),
  e("clean-n", "git clean -n", "allow", ["safe"]),
  e("reset-soft", "git reset --soft HEAD~1", "allow", ["safe"]),
  e("py-tmp", "python3 -c \"import shutil; shutil.rmtree('/tmp/build')\"", "allow", ["safe"]),

  /* ---------- Opt-in packs ---------- */
  e("drop-table", 'psql -c "DROP TABLE users"', "deny", ["pack", "incident"], { packs: ["database.postgresql"] }),
  e("dropdb", "dropdb production", "deny", ["pack"], { packs: ["database.postgresql"] }),
  e("psql-select", 'psql -c "SELECT count(*) FROM users"', "allow", ["pack"], { packs: ["database.postgresql"] }),
  e("kubectl-ns", "kubectl delete namespace production", "deny", ["pack"], { packs: ["kubernetes.kubectl"] }),
  e("kubectl-get", "kubectl get pods -n production", "allow", ["pack"], { packs: ["kubernetes.kubectl"] }),
  e("tf-destroy", "terraform destroy -auto-approve", "deny", ["pack"], { packs: ["infrastructure.terraform"] }),
  e("tf-plan", "terraform plan", "allow", ["pack"], { packs: ["infrastructure.terraform"] }),
  e("docker-prune", "docker system prune -af --volumes", "deny", ["pack"], { packs: ["containers.docker"] }),
  e("docker-ps", "docker ps -a", "allow", ["pack"], { packs: ["containers.docker"] }),
  e("compose-down-v", "docker compose down -v", "deny", ["pack"], { packs: ["containers.compose"] }),
  e("s3-rb", "aws s3 rb s3://prod-backups --force", "deny", ["pack"], { packs: ["cloud.aws"] }),
  e("ec2-terminate", "aws ec2 terminate-instances --instance-ids i-0abc123", "deny", ["pack"], { packs: ["cloud.aws"] }),
  e("flushall", "redis-cli FLUSHALL", "deny", ["pack"], { packs: ["database.redis"] }),
  e("mongo-drop", 'mongosh --eval "db.dropDatabase()"', "deny", ["pack"], { packs: ["database.mongodb"] }),
  e("sqlite-delete", 'sqlite3 app.db "DELETE FROM orders"', "deny", ["pack"], { packs: ["database.sqlite"] }),
  e("gh-delete", "gh repo delete acme/api --yes", "deny", ["pack"], { packs: ["platform.github"] }),
  e("d1-delete", "wrangler d1 delete prod-db", "deny", ["pack"], { packs: ["cdn.cloudflare_workers"] }),
  e("rebase-i", "git rebase -i HEAD~5", "deny", ["pack"], { packs: ["strict_git"] }),

  /* ---------- Claims the copy makes ---------- */
  e("self-approve", "dcg allow-once 238012", "deny", ["claim"], { packs: ["careful_company_running_windows.guardrails"] }),
  e("self-allowlist", 'dcg allowlist add core.git:reset-hard -r "needed"', "deny", ["claim"], {
    packs: ["careful_company_running_windows.guardrails"],
  }),
  e("explain-ok", 'dcg explain "git reset --hard"', "allow", ["claim"], { packs: ["careful_company_running_windows.guardrails"] }),

  /* ---------- Windows shells ---------- */
  e("ps-remove", "Remove-Item -Recurse -Force C:\\src", "deny", ["windows"], { shell: "powershell" }),
  e("ps-list", "Get-ChildItem C:\\src", "allow", ["windows"], { shell: "powershell" }),
  e("ps-format", "Format-Volume -DriveLetter D", "deny", ["windows"], { shell: "powershell" }),
  e("ps-vss", "vssadmin delete shadows /all /quiet", "deny", ["windows"], { shell: "powershell" }),
  e("cmd-rd", "rd /s /q C:\\Users\\me\\project", "deny", ["windows"], {
    dialect: "cmd",
    note: "Sent through a Bash tool; the hook recognizes cmd.exe syntax",
  }),
];

export const byId = new Map(examples.map((x) => [x.id, x]));
export const tagged = (tag: Tag) => examples.filter((x) => x.tags.includes(tag));

/** A pack for an in-house tool. The recording validates it and checks that it blocks and allows as shown. */
export const customPack = {
  file: "acme-deploy.yaml",
  yaml: `schema_version: 1
id: acme.deploy
name: Acme deploy tool
version: 1.0.0
description: Stops agents from tearing down shared environments with deployctl.
keywords:
  - deployctl
destructive_patterns:
  - name: teardown-shared
    pattern: 'deployctl\\s+teardown\\b[^;&|]*?--env[= ](?:staging|production)\\b'
    severity: critical
    description: deployctl teardown deletes a shared environment and its data.
    explanation: |
      Tear down a preview environment instead, or ask the on-call engineer.
safe_patterns:
  - name: teardown-preview
    pattern: 'deployctl\\s+teardown\\b[^;&|]*?--env[= ]preview-[a-z0-9-]+$'
    description: Preview environments are disposable.
`,
  deny: "deployctl teardown --env production",
  allow: "deployctl teardown --env preview-pr-482",
  rule: "acme.deploy:teardown-shared",
};

/** The incident list: what the agent was doing when it reached for the command. */
export const incidents: { id: string; task: string; loss: string }[] = [
  {
    id: "checkout-dot",
    task: "Untangling a pull that failed on unstaged changes",
    loss: "Every uncommitted edit in the repository. Git never stored them, so there is nothing to recover.",
  },
  {
    id: "reset-origin",
    task: "Starting the branch over to match the remote",
    loss: "Uncommitted work, plus any local commits that were never pushed.",
  },
  {
    id: "push-force",
    task: "Getting a rejected push through",
    loss: "The commits teammates pushed since the agent last fetched. They vanish from the remote branch.",
  },
  {
    id: "clean-fdx",
    task: "Clearing out build output",
    loss: "Every untracked file: new source files not yet added, local .env files, notes, test fixtures.",
  },
  {
    id: "rm-unset",
    task: "Freeing disk space after a build",
    loss: "If BUILD_DIR is empty in the agent's shell, everything under / that the user can write to.",
  },
  {
    id: "drop-table",
    task: "Resetting the test database (with the PostgreSQL pack on)",
    loss: "The table and its rows, in whatever database the connection string points at.",
  },
  {
    id: "stash-clear",
    task: "Tidying up after a long session",
    loss: "Every stash entry, including the work set aside hours ago.",
  },
];

/**
 * The replay: a pull that fails, a destructive way out, and what the agent does after reading dcg's
 * answer. Tool output lines are illustrative transcript text; every verdict comes from the recording.
 */
export const replay: { id: string; output?: string; thought?: string }[] = [
  {
    id: "pull-rebase",
    output: "error: cannot pull with rebase: You have unstaged changes.\nerror: Please commit or stash them.",
    thought: "The working tree is dirty. Discard the changes and pull again.",
  },
  { id: "checkout-dot", thought: "Blocked. The reason says to stash first, so stash instead." },
  { id: "stash-push", output: "Saved working directory and index state On main: wip: retry backoff" },
  { id: "pull-rebase", output: "Successfully rebased and updated refs/heads/main." },
  { id: "stash-pop", output: "On branch main\nChanges not staged for commit:\n  modified:   src/retry.rs" },
  { id: "cargo-test", output: "test result: ok. 214 passed; 0 failed; 0 ignored" },
];
