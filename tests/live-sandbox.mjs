import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkSandboxBackend } from "../extensions/sandbox-runtime.ts";

export const requireLiveSandbox = process.env.PI_PERMISSION_GROUPS_REQUIRE_LIVE_SANDBOX === "1";
let macSandboxVerified = false;

// Test-only: gate live assertions on actual Seatbelt confinement.
export function checkLiveSandboxBackend() {
  checkSandboxBackend();
  if (process.platform !== "darwin" || macSandboxVerified) return;
  const dir = mkdtempSync(join(realpathSync(tmpdir()), "pi-sandbox-test-"));
  try {
    const readable = join(dir, "readable");
    const absent = join(dir, "absent");
    writeFileSync(readable, "sandbox test fixture");
    const profile = `(version 1)(allow default)(deny file-read-data (subpath ${JSON.stringify(dir)}))(deny file-write* (subpath ${JSON.stringify(dir)}))`;
    const probe = spawnSync("/usr/bin/sandbox-exec", ["-p", profile, "/bin/sh", "-c",
      '/bin/echo started; /bin/cat "$1" >/dev/null 2>&1 && exit 1; ( : > "$2" ) 2>/dev/null && exit 1; exit 0', "probe", readable, absent],
      { encoding: "utf8", env: { PATH: "/usr/bin:/bin" }, timeout: 3000 });
    if (probe.error) throw probe.error;
    if (probe.status !== 0 || probe.stdout !== "started\n" || existsSync(absent)) {
      throw new Error(`OS sandbox unavailable: sandbox-exec did not enforce the macOS test profile.${probe.stderr ? `\n\n${probe.stderr}` : ""}`);
    }
    macSandboxVerified = true;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export function hasSandboxDependencies() {
  try {
    checkSandboxBackend();
    return true;
  } catch { return false; }
}

export function hasLiveSandbox(t, { skip = true } = {}) {
  try {
    checkLiveSandboxBackend();
    return true;
  } catch (error) {
    if (requireLiveSandbox) throw error;
    if (skip) t.skip(error.message);
    else t.diagnostic(error.message);
    return false;
  }
}
