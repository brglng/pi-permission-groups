import { checkSandboxBackend } from "../extensions/sandbox-runtime.ts";

export const requireLiveSandbox = process.env.PI_PERMISSION_GROUPS_REQUIRE_LIVE_SANDBOX === "1";

export function hasLiveSandbox(t, { skip = true } = {}) {
  try {
    checkSandboxBackend();
    return true;
  } catch (error) {
    if (requireLiveSandbox) throw error;
    if (skip) t.skip(error.message);
    else t.diagnostic(error.message);
    return false;
  }
}
