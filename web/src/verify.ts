/**
 * The command a reader can paste to check a recorded verdict on their own machine. `dcg test` evaluates a command
 * and never runs it; exit 0 means allowed and 1 means blocked. `bun run record` runs every one of these through
 * bash and checks the exit code, so the quoting on the page is known to work.
 */
export function verifyCommand(cmd: string) {
  return cmd.includes("\n")
    ? `dcg test --dialect posix --stdin <<'DCG_EXAMPLE'\n${cmd}\nDCG_EXAMPLE`
    : `dcg test --dialect posix '${cmd.replaceAll("'", `'\\''`)}'`;
}
