# @brglng/pi-permission-groups

**English** | [简体中文](README.zh-CN.md)

A [Pi](https://pi.dev) extension that gives you fine-grained control over which tool calls run automatically, which require approval, and which are blocked—built around highly flexible, granular group fallback rules and OS-level sandboxing where the model can proactively retry blocked calls.

- **Granular, flexible group fallback rules:** Compose named groups across built-in defaults, global policies, trusted project policies, and temporary session overrides. Delegate and fall back at any level—per tool, per argument pattern, or per sandbox resource—with cross-branch specificity ranking.
- **OS-level sandboxing with proactive model retry:** Confine agent shell and search tools—as well as operator `!`/`!!` shells—using macOS Seatbelt or Linux bubblewrap. When sandbox enforcement blocks an operation or requires a confined alias, the extension returns structured diagnostics without terminating the turn so the model can proactively retry with explicit `filesystemAccess` or the matching `sandbox_*` tool.
- **Interactive approvals and Neovim integration:** Review prompts in Pi's TUI, forward subagent approvals to a parent session, or review file diffs natively in [pi2.nvim](#pi2nvim-integration).

## Table of Contents

- [Install](#install)
- [Configuration](#configuration)
- [Slash Command](#slash-command)
- [Sandbox](#sandbox)
- [Approval](#approval)
- [Subagent Approval](#subagent-approval)
- [pi2.nvim Integration](#pi2nvim-integration)
- [Version History and License](#version-history-and-license)

## Install

**Requirements:** Node.js 22.19 or newer and a compatible Pi installation.

### Quick Start

1. Install one copy using either method:
   - **npm:** `pi install npm:@brglng/pi-permission-groups`
   - **Local checkout:** `pi install /absolute/path/to/pi-permission-groups`, or add that path to `packages` in `~/.pi/agent/settings.json`.
2. Start with the [built-in policy](#built-in-policy), or add a [global or trusted project policy](#configuration) to customize it.
3. Use the [guarded stock tools or sandbox aliases](#sandbox) for confined agent shell and search calls, and [`/permission-groups`](#slash-command) for temporary session changes.

## Configuration

Policy files live in two places:

| Layer | Path | Notes |
| --- | --- | --- |
| Global | `~/.pi/agent/extensions/pi-permission-groups/config.json` | Uses `--agent-dir` or `PI_CODING_AGENT_DIR` instead of `~/.pi/agent` when set. |
| Project | `.pi/extensions/pi-permission-groups/config.json` | Relative to Pi's current working directory; loaded only when Pi trusts the project. |

Both files are read on session start and `/reload`. Missing files are fine, but an invalid or unreadable policy blocks tool calls and reports the configuration error.

**How rules are resolved:**

1. **Session rules come first:** A matching session rule always overrides configured rules.
2. **Entry group selection:** Otherwise, evaluation starts at the trusted project's `defaultGroup`, falls back to the global file's `defaultGroup` if the project sets none, or uses the built-in `default` group if neither sets one.
3. **Specificity across reachable branches:** All terminal rules across matching branches reachable from the entry group are compared. The most specific rule wins, even over a broader `deny`. If no terminal rule matches, the result is `ask`—other entry groups are never tried implicitly.
4. **Tie-breaking at equal specificity:**
   - **Action priority:** `deny` > `ask` > `pass` / `passRead` > `allow` / `allowRead` (for `sandbox.filesystem` reads, `passRead` resolves to `pass` and `allowRead` resolves to `allow`; for writes, both resolve to `deny`)
   - **Layer priority:** project > global > built-in (measured by where the deciding rule is defined, not where its group is referenced)
   - **Traversal order:** Otherwise equal candidates preserve stable traversal order.
5. **Allowing project rules to loosen global ties:** Set `"allowProjectPolicyLooseningGlobal": true` (default `false`) in the **global** file to prefer a project terminal rule over a non-project terminal rule in a tie, even when the project rule is less strict (for example, a tied project `allow` can beat a global `ask` or `deny`). This does not change global vs. built-in ties, and it only affects rule ranking—not independent safety or confinement checks.

Example configuration:

```json
{
  "defaultGroup": "workspace",
  "groups": {
    "workspace": {
      "tools": {
        "read": { "private/**": "deny", "docs/**": "allow" },
        "write": { "generated/**": "allow" },
        "edit": { "vendor/**": "deny" },
        "bash": { "git status": "allow" },
        "powershell": { "Get-Location": "allow" },
        "list-*": "allow"
      },
      "userShell": "pass",
      "sandbox": {
        "network": { "*.example.com": "pass", "private.example.com": "deny" },
        "filesystem": { "/**": "default", "./**": "pass", "./.env": "deny" }
      }
    }
  }
}
```

### Group Selection

- **Default entry:** Omitting `defaultGroup` leaves entry selection to the next layer. An explicit `defaultGroup` can point to `default` or any visible group. Omit `groups` if you only need to select an already-defined group.
- **Cross-layer visibility:** Trusted project files can reference global groups in `defaultGroup` and in rules, but cannot redefine them. Global files cannot reference project groups.
- **Validation:** Duplicate definitions, missing references, and reference cycles are configuration errors.
- **Built-in `default`:** The built-in `default` group cannot be redefined. If you are migrating an external `groups.default`, rename it and point `defaultGroup` to the new name.

### Tool Rule Actions

These actions are terminal decisions and cannot be used as group names under `groups`:

| Action | Meaning |
| --- | --- |
| `allow` | Permit this rule and stop evaluation here—downstream rules are not consulted. |
| `pass` | Permit this rule and continue evaluation—downstream rules still apply. |
| `ask` | Require interactive approval, then continue with any applicable downstream rules. |
| `deny` | Block immediately before execution. |

- **How `allow` and `pass` relate to the sandbox:** `allow` and `pass` do not themselves mean “bypass the sandbox” or “enforce the sandbox”—that is simply a consequence of whether evaluation stops at this rule or continues to subsequent rules. For canonical file, shell, and search tools (`read`, `write`, `edit`, `bash`, `powershell`, `grep`, `find`, `ls`, `fffind`, `ffgrep`, `fff-multi-grep`), `allow` stops evaluation at the tool rule and bypasses the sandbox, whereas `pass` routes the call to the sandbox rules.
- **Confined aliases (`sandbox_*`):** Calling a `sandbox_*` alias explicitly requests confined execution, so `allow` on the original tool skips the alias's tool prompt without bypassing its sandbox checks.
- **Unsupported routes for `pass`:** Configuring `pass` (in policy files or `/permission-groups tool pass`) for a tool selector without a supported downstream sandbox route (including `codemode`, arbitrary extension tools, alias names, or globs such as `*`/`**`) is a configuration error. If a supported tool configured with `pass` is called when no sandbox route is active (for example, after `/permission-groups sandbox filesystem yolo`), the call fails with an error and never runs unconfined.

### Parameter Matching

Always configure confined aliases under their original tool name (for example, `grep`, not `sandbox_grep`). Built-in, global, project, and session tool rules all match the original name—either literally or by glob. A rule keyed to the alias name does not decide calls to that alias.

- A **string-valued rule** matches the whole tool without inspecting arguments.
- An **object-valued rule** matches the parameter shown below.
- **Session grants** always match the original tool name. Depending on the tool, prompts offer an exact parameter grant, directory-scoped path grants (`<dir>/*` and `<dir>/**`), and/or a whole-tool grant (``Allow `<tool>` in this session``, which never bypasses sandbox or `deny` rules)—see [TUI Choices and Previews](#tui-choices-and-previews).

| Tools | Configuration (object-valued rule) | Session grant options |
| --- | --- | --- |
| `read`, `write`, `edit` | `path` matched against path globs | Exact `path`, `<dir>/*`, `<dir>/**`, or whole tool |
| `grep`, `find`, `ffgrep`, `fffind`, `ls` | `path` scope matched against path globs; search patterns are ignored | Exact `path` scope, `<dir>/*`, `<dir>/**`, or whole tool; search patterns are ignored |
| `bash`, `powershell` | Raw `command` matched against globs, without shell parsing | Exact full `command` (including whitespace) or whole tool |
| `codemode` | Exact full `code`, including whitespace and newlines; source keys are literal, not globs | Exact full `code` (including whitespace and newlines) or whole tool |
| `fff-multi-grep` | Current workspace (`.`) matched against path globs | Current workspace (`.`), `<dir>/*`, `<dir>/**`, or whole tool; patterns and constraints are ignored |
| All other tools | Argument maps are not supported; use a string-valued rule | Whole tool only (``Allow `<tool>` in this session``); arguments are ignored |

For search tools and `ls`, an omitted `path` is treated as `.`; an empty `ls` path is also treated as `.`. Policy rules evaluate the search scope, not individual files visited or returned by the tool.

For example, to allow one exact `codemode` snippet in a trusted project and ask for all others:

```json
{
  "defaultGroup": "workspace",
  "groups": {
    "workspace": {
      "tools": { "codemode": { "text(1);\ntext(2);": "allow" } }
    }
  }
}
```

This allows that exact snippet and prompts for other `codemode` calls without matching any other tool.

#### Ordering and Globs

- **`tools` object:** Rules are keyed by tool name or glob; arrays are not supported.
- **Whole-tool rules:** Rules like `"read": "allow"`, `"write": "deny"`, and `"ffgrep": "ask"` apply regardless of path. Use `sandbox.filesystem` for shared sandbox path rules and `tools` for tool-specific globs.
- **Specificity ranking:**
  1. **Tool selector:** Exact tool name beats a tool glob.
  2. **Argument match (within the same selector rank):** Exact argument > argument glob > whole-tool rule.
  3. **Glob specificity:** Fewer `**` segments > fewer other wildcard operators > more literal characters.
- **Glob syntax:** For example, `src/private/*.txt` beats `src/**/secret.txt` for `src/private/secret.txt`. Globs use Node's POSIX matching, even for raw command strings: `*` stays within one slash-delimited segment, and `**` as a full segment spans directories. Use `"**"` as a catch-all tool glob that also covers names containing slashes.

#### Path Expansion

- **Home directory:** A leading `~` or `~/` expands to your home directory.
- **Environment variables:** In configured tool-argument path glob keys, `${NAME}` reads from Pi's process environment only if the declaring group lists `NAME` in `allowedEnvironmentVariables` (for example, `"allowedEnvironmentVariables": ["DOCS_ROOT"]` with `"${DOCS_ROOT}/**"`).
- **Validation:** `allowedEnvironmentVariables` accepts only valid shell variable names and defaults to empty. An unlisted, empty, unset, or unsafe value (such as one containing glob metacharacters) is a configuration error.
- **Scope of expansion:** Expansion runs when policy loads. It does not rewrite tool inputs, tool selectors, command or source keys, or sandbox rules. Session path patterns accept `~` but not `${NAME}`.

#### Path and Symlink Matching

Relative paths (including `read`, `write`, and `edit` inputs) resolve against Pi's working directory (the current project directory). Sandbox filesystem rules use separate matching and enforcement.

- **Symlink resolution:** Path matching inspects original paths, intermediate symlink hops, and final targets on both the rule and input sides, including links inside wildcard branches.
- **Workspace boundaries:** An in-project link can match an in-project target (`*/e` can match `d/e` via `c -> d`). However, a project link that escapes the workspace cannot confer a match even under its original spelling. An explicit path outside the workspace can still match without symlink traversal.
- **Fail-closed protections:** A conflicting `deny` reached through a valid link takes precedence. Invalid traversal fails closed if any path rule for the tool could reach `deny` or `ask`; otherwise, the path rules do not match. Symlink loops in the requested path always fail closed.

### Group Fallback

A matching selector can decide directly or delegate to another group for the same call:

- **Reachability, not rank:** A group reference controls reachability, not specificity rank. A branch with no explicit deciding rule contributes nothing, even if it defines sandbox rules. Only a miss across the entire applicable tree falls back to `ask`. The symlink and invalid-path protections above still apply.
- **Universal fallback key (`""`):** Use the empty string `""` as a fallback to delegate to another group or set a fallback terminal action:

| Scope | `""` behavior |
| --- | --- |
| `groups.<name>.tools` (top-level tool map) | Alias for `"**"` (matches any tool name including names with `/`, same specificity `[1, 1, 0, 0]`, accepts group names, terminal actions, or object argument rules). |
| `tools.<tool>` argument maps (path tools, `bash`/`powershell`, `codemode`) | Universal fallback. Accepts group names or terminal actions (`allow`, `deny`, `ask`, `pass`; fallback specificity `[2]`, tying with string shorthand). |
| `sandbox.network`, `sandbox.filesystem`, `sandbox.unixSockets`, `sandbox.unauthenticatedSocksProxy` | Universal fallback. Accepts group names or terminal actions (`allow`, `deny`, `ask`, `pass`, plus `allowRead` and `passRead` on `sandbox.filesystem`; fallback specificity `[2]`). |

- **Reserved keys and competition:** `""`, `"*"`, and `"**"` are not valid group names, and whitespace-only keys (such as `"   "`) are rejected everywhere. A `""` fallback is always reachable in its scope and its terminal rules compete directly with matching local rules—it is not tried only after a miss. Because `""` is separate from path patterns, you can combine delegation with a root rule in the same map: for example, `"filesystem": { "": "default", "/**": "allowRead" }` keeps the built-in filesystem baseline and credential protections while making otherwise-unmatched paths read-only.
- **Pure pattern syntax for `*` and `**`:** Neither acts as a special named-fallback key:
  - In `tools` and command arguments, `*` does not span `/` (use `""` or `"**"` for names containing `/`).
  - In `sandbox.filesystem`, `"**"` keeps its sandbox-runtime glob meaning (matching files under the current working directory).
  - In `codemode`, source keys other than `""` are always literal (even `"*"`).
- **Reusing a global group directly:** Name the group explicitly. For top-level `userShell`, shorthand `sandbox`, or shorthand `sandbox.<resource>`, write the group name directly—for example `"userShell": "default"`, `"sandbox": "default"` (delegating all four sandbox resources via `""` without affecting `userShell`), or `"network": "default"` inside `sandbox`.

For example, with this global config (assuming no project policy and no symlinks):

```json
{
  "defaultGroup": "workspace",
  "groups": {
    "workspace": {
      "tools": {
        "write": {
          "docs/index.md": "generated",
          "docs/generated/**": "generated",
          "docs/*.md": "ask",
          "docs/**": "deny"
        }
      }
    },
    "generated": {
      "tools": { "write": { "docs/generated/**": "allow" } }
    }
  }
}
```

| `write` path | Decision | Why |
| --- | --- | --- |
| `docs/generated/index.md` | `allow` | The terminal `docs/generated/**` rule is more specific than `docs/**`. |
| `docs/index.md` | `ask` | `generated` has no match, and `docs/*.md` is more specific than `docs/**`. |
| `docs/archive/index.md` | `deny` | Only `docs/**` matches. |
| `notes.txt` | `ask` | No reachable terminal matches. The guarded tool checks filesystem policy before prompting. |

### Built-in Policy

The immutable [built-in configuration](extensions/default-config.json) is selected when neither config file picks an entry group, or when reached via explicit delegation. Its optional verified Unix socket and managed SOCKS listener rules are not implicit grants for other entry groups.

| Tools | Default decision |
| --- | --- |
| `read`, `grep`, `find`, `ls`, `ffgrep`, `fffind` | `pass` for the project root or a descendant; otherwise `ask` where the call passes validation. |
| `codemode` | `allow`; the extension does not sandbox the call itself. |
| `write`, `edit`, `fff-multi-grep`, and other original tools | `ask`. |

Sandbox aliases inherit the corresponding original tool's policy.

- **Path qualification for `pass`:** Searches with no path use the project root. Outside paths (including symlink escapes) and indeterminate scopes do not qualify for `pass`. Configuring `pass` for a tool selector without a supported downstream sandbox route (including `codemode`, arbitrary extension tools, or globs) is a configuration error, and calling a `pass` rule when no confined route is active fails with an error rather than running unconfined.
- **Shipped filesystem baseline:** `pass` skips tool approval, not applicable sandbox checks. When the sandbox applies, the shipped filesystem policy:
  - Passes reads and writes within the project subtree and `/tmp` (`"./**": "pass"`, `"/tmp": "pass"`), and defaults to `ask` outside those paths (except for explicitly denied credential paths such as `./.env`, `./.netrc`, and `~/.ssh`), unless a user or project group opts into `"/**": "allowRead"` / `"/**": "passRead"` or approves a root read grant.
  - Carves out only exact `passRead` exceptions from the home SSH denial, including `authorized_keys`, `known_hosts`, and selected public keys. Each exception requires an existing regular file at the configured path, with no symlinks or hard links. Project `.ssh` stays denied unless it is the actual home `.ssh` directory.
- **Credential denial limits:** This is not a recursive credential-name filter—nested credentials and differently named files (such as `./service/.env` or `./.env.staging`) need explicit rules. A broad custom grant does not replace a more specific shipped credential denial. An equally specific project rule can win only when `allowProjectPolicyLooseningGlobal` is enabled, and independent confinement checks still apply.

## Slash Command

Use `/permission-groups` to temporarily turn enforcement off (`yolo`) or back on (`enforce`) for any scope:

| Command arguments | Effect of `yolo` |
| --- | --- |
| `tool yolo\|enforce` | Skip tool rule decisions, tool approvals, and pi2.nvim diff review. |
| `sandbox filesystem yolo\|enforce` | Skip sandbox path checks and filesystem prompts. |
| `sandbox network yolo\|enforce` | Disable domain checks, Unix socket restrictions, and the built-in proxy for confined shell calls. |
| `userShell yolo\|enforce` | Run operator `!`/`!!` outside the sandbox. |
| `sandbox yolo\|enforce` | Turn off both sandbox resource layers together. |
| `yolo\|enforce` | Turn off all three layers together. |

`enforce` resumes the selected layers while keeping their existing session rules and grants.

- **Tool-only YOLO:** Sandboxed tools still run under the selected sandbox. This is not equivalent to a configured `pass` rule.
- **One resource layer off:** The remaining layer still applies to confined shell calls if enabled and still requires a working OS backend. Shell calls never fall back to unwrapped execution. With filesystem YOLO active, inline filesystem requests cannot grant access.
- **Both resource layers off:** Original shell and search tools follow ordinary tool policy, and confined aliases do not run. Even with all three layers off, Pi's own tool validation and other extensions still apply.
- **Operator shell toggle:** `userShell yolo` skips configured `userShell` rules so operator `!`/`!!` shells run outside the sandbox, and `userShell enforce` restores configured `userShell` enforcement (honoring configured `allow`, `pass`, and `deny`). Neither `userShell` mode affects agent `bash` or `powershell`, and global or `sandbox` aggregate toggles do not reset it. With both sandbox resource layers off, operator shells run unwrapped regardless of `userShell`. Starting or reloading the session restores `userShell` enforcement.

### Session Rules

Add temporary rules for the current session without editing policy files:

```text
/permission-groups tool allow|deny|pass <tool-pattern> [<argument-pattern> ...]
/permission-groups sandbox filesystem allow|allowRead|deny|pass|passRead <path-pattern> ...
/permission-groups sandbox network allow|deny|pass <domain-pattern> ...
/permission-groups sandbox unixSockets allow|deny|pass <path-pattern> ...
/permission-groups sandbox unauthenticatedSocksProxy allow|deny|pass <listener-endpoint-glob> ...
```

Examples:

```text
/permission-groups tool pass read "release notes/**" docs/**
/permission-groups tool deny bash 'git push *'
/permission-groups sandbox filesystem allowRead "release notes/**" docs
/permission-groups sandbox network allow '*.example.com' api.example.net
```

- **Quoting:** Wrap patterns containing whitespace in single or double quotes. Quotes group words and are stripped before matching, leaving any glob characters intact.
- **Tool selectors:** Supply one tool selector per command. Optional argument patterns act as alternatives and follow the same matching and validation rules as configuration argument maps, including exact source strings for `codemode`.
- **Updating rules:** Reuse the same key to update an existing rule in place. For a tool selector, supplying arguments adds or replaces those entries; switching between a whole-tool rule and an argument map replaces the previous form. Identical tool and resource keys update in place; otherwise, configuration specificity and stable tie ordering apply.

Session rules win over configured rules, **including protected global denies**, with these limits:

- Tool `allow` stops evaluation at the tool rule and bypasses the sandbox for canonical tools, while on a `sandbox_*` alias it skips only the tool prompt without disabling sandbox enforcement.
- Sandbox rules affect only their own resource and never skip a tool prompt.
- Relative path rules stay anchored to the working directory of the session that issued them.
- Toggles affect subsequent decisions, not the OS restrictions of already-running processes.
- Session settings are never saved to disk. Starting, resuming, or reloading a session resets all layers to enforcement and clears all session rules and grants.

## Sandbox

### Agent Tool Routes

| Canonical tools | Confined aliases | Layers checked by guarded stock tools |
| --- | --- | --- |
| `bash`, `powershell` | `sandbox_bash`, `sandbox_powershell` | Filesystem and network, independently |
| `grep`, `find`, `ls` | `sandbox_grep`, `sandbox_find`, `sandbox_ls` | Filesystem |
| `read`, `write`, `edit` | `sandbox_read`, `sandbox_write`, `sandbox_edit` | Filesystem (native path checks) |
| `fffind`, `ffgrep`, `fff-multi-grep` | `sandbox_fffind`, `sandbox_ffgrep`, `sandbox_fff-multi-grep` | No guarded canonical route; use an alias with filesystem enforcement active (each FFF tool is supported only when it exists in the tool registry) |

- **Startup binding:** After startup or reload, the extension overrides a canonical tool only when Pi provides it (`builtin`, not overridden by a third-party extension). Binding runs in the first `before_agent_start`, after all `session_start` and `resources_discover` handlers finish and before Pi selects the tool loadout for that request.
- **Owned vs. unowned canonical routes:** When owned, the canonical tool accepts `filesystemAccess` and does not redirect to `sandbox_*`. When not owned, canonical calls whose tool policy resolves to `pass` or `ask` (or with tool enforcement off) under an active sandbox layer are blocked and redirect to the corresponding `sandbox_*` alias with its registered parameter schema, without telling the model to retry the canonical tool. An explicit tool `allow` bypasses the sandbox and lets the canonical tool run unconfined.
- **Always-available aliases:** All 11 supported tools (`bash`, `powershell`, `grep`, `find`, `ls`, `read`, `write`, `edit`, `fffind`, `ffgrep`, `fff-multi-grep`) always expose `sandbox_*` aliases regardless of canonical ownership (each FFF tool is supported only when that tool exists in the tool registry). With the relevant layers off, known owners follow ordinary tool policy. Neither route falls back to unconfined execution when required confinement is unavailable.
- **OS isolation vs. native path checks:** Guarded shell and search tools use the same checks as their stock aliases, and both routes follow the original tool's policy. `ls` and the file tools (`read`, `write`, `edit`) use native path checks rather than OS process isolation; these checks are not atomic protection against concurrent filesystem changes.
- **Pi 1.8.0 ownership limitation:** The SDK can label custom tools supplied through `baseToolsOverride` as `builtin`, so this extension cannot distinguish them from stock tools and may replace them. Registry ownership checks are best-effort because the public API does not attest which implementation Pi retained for dispatch. Model runs must wait for startup binding or reload to finish—starting a run from discovery or before awaiting bind/reload is unsupported. Peers are expected to finish registering guarded canonical and `sandbox_*` names by the end of discovery; peer registrations after discovery (including in a later `before_agent_start` handler) are unsupported.
- **Unsupported routes for `pass`:** Configuring `pass` for tool selectors without a supported downstream sandbox route (such as `codemode`, arbitrary extension tools, alias names, or globs) is a configuration error. For FFF tools (`fffind`, `ffgrep`, `fff-multi-grep`), `pass` is valid in configuration and routes through their `sandbox_*` aliases rather than their original tool names.

### Alias Availability and Options

- **Policy inheritance:** Each alias follows the original tool name's policy and named sandbox. A filesystem approval for an alias does not authorize the canonical route, or vice versa. An `allow` on the original tool skips the alias's tool prompt, not its sandbox.
- **Selection and activation:** All 11 supported tools (`bash`, `powershell`, `grep`, `find`, `ls`, `read`, `write`, `edit`, `fffind`, `ffgrep`, `fff-multi-grep`) always have `sandbox_*` aliases provided regardless of canonical ownership (each FFF tool is supported only when it exists in the tool registry). An alias is offered alongside an eligible selected original, or you can select it on its own (for example, `pi --tools read,sandbox_bash`). Pi's allowlist and exclusions still apply—the extension never activates excluded originals or overrides occupied aliases.
- **Fail-closed behavior:** Aliases fail closed without active enforcement or a working backend; companion aliases additionally require their verified original implementation.

| Alias | Options and behavior |
| --- | --- |
| `sandbox_bash`, `sandbox_powershell` | Stock arguments (plus `filesystemAccess`), timeouts, and results. Execution uses the OS sandbox. |
| `sandbox_grep`, `sandbox_find` | Stock options; the standard implementations use `rg` or `fd` from `PATH` inside the sandbox. |
| `sandbox_ls` | Stock schema and formatting; requires filesystem enforcement. |
| `sandbox_read`, `sandbox_write`, `sandbox_edit` | Stock schema and formatting; uses native path checks with filesystem enforcement. |

- **pi2.nvim note:** When running in `pi2.nvim`, alias redirection and retry guidance for `sandbox_bash` include a reminder that `sandbox_bash` supports only built-in Pi Bash features—not Pi2 Bash features such as background tasks, deadlines, or task controls.
- **Output and error handling:** Confined Bash and PowerShell calls retain stock Pi output and errors, and a failed command can also include [filesystem retry guidance](#shell-access) when a sandbox denial or path hint is reported. Confined native `grep` and `find` retain their usual search results and errors. If sandbox setup, launch, or its private transport fails, the tool reports the executor's full error message separately. Command output or exit status alone is not evidence of an executor failure, and commands are never retried automatically.

#### PowerShell Selection

- On macOS and Linux, `sandbox_powershell` runs `pwsh` from an absolute `PATH` entry and never falls back to unconfined PowerShell if `pwsh` or confinement is unavailable.
- If canonical `powershell` is active, its alias is offered like `sandbox_bash`. Pi normally leaves canonical `powershell` inactive on macOS and Linux; to select the alias by itself, run `pi --tools read,sandbox_powershell` (note that `--tools` replaces the tool list, so include any other tools you need).
- Ordinary `powershell` tool and network approvals and filesystem policy still apply. An inline grant for one shell does not apply to the other.

### Companion Search (Pi2 and FFF)

- **Automatic discovery:** Companion search extensions are discovered lazily from the tool registry (`sourceInfo.path`) when `grep`, `find`, `fffind`, `ffgrep`, or `fff-multi-grep` is encountered. No `config.json` path setting is needed, and extensions loaded after `pi-permission-groups` or registering tools dynamically are discovered automatically.
- **Identity pinning:** For any discovered companion entry, `sourceInfo.path` must be an absolute path to a canonical regular file outside the current workspace. Its file identity (`realpath`, device, inode, size, and ctime) is pinned on first discovery. If the file is modified, replaced, symlinked, or falls inside the workspace, trust is rejected or revoked and the worker refuses to run it.
- **Pi2 search (`sandbox_grep`, `sandbox_find`):** Reuses a foreign search tool's options and implementation (such as Pi2's `extensions/search-tools.ts`) inside the confined worker once verified. With filesystem confinement required, use these aliases for companion search—if a Pi2 search owner cannot be verified, the extension will not substitute stock search. With filesystem confinement off, canonical searches follow ordinary tool policy. Pi2 does not replace the built-in `ls` tool.
- **FFF search (`sandbox_fffind`, `sandbox_ffgrep`, `sandbox_fff-multi-grep`):** Discovers and pins the entry from `sourceInfo.path` (validating `package.json` when loaded from `@ff-labs/pi-fff`, and falling back to Pi's global `@ff-labs/pi-fff` installation outside the workspace when `sourceInfo.path` is omitted), exposes the corresponding aliases for whichever FFF tools exist in the registry, and runs the pinned implementation inside the confined worker. Project-local installations and lookalike files inside the workspace are never loaded.
- **Framed output only:** Companion searches return only their per-call framed result or error. Worker stdout carries the protocol, stderr can contain private or unrelated runtime output, and a retained worker's exit status is not a per-call exit code—none of those process streams or exit statuses are shown.
- **Platform and privacy:** Companion workers (`pi2.nvim` `sandbox_find`/`sandbox_grep` and `sandbox_ff*`) are supported on **both macOS and Linux**. Workers load only the verified extension after OS confinement is active. Denied file contents are protected, though directory enumeration can still expose denied filenames or counts. On macOS, workers use exact-filesystem snapshots and can retain an FFF worker across calls when no temporary filesystem grants are active. On Linux, workers use standard bind-mount confinement and run per call without retaining workers across calls.
- **Policy checks:** Aliases share the same `filesystemAccess` schema on all platforms, reject unsupported confinement before requesting access, and never substitute an unconfined call. Path policy is checked before launch or reuse and before results are returned. On macOS, policy paths that resolve through aliases, as well as filesystem grants or restrictions that require globs, are rejected.
- **Runtime rules:** On macOS, the runtime renders read and write rules from the same validated exact-filesystem path snapshot without re-resolving paths; denies take precedence and protect denied paths and their ancestors from moves, while verified public SSH files remain exact-file read exceptions. On Linux, standard bind-mount confinement applies per call.
- **FFF workspace:** FFF indexes the whole workspace in a private worker rather than an ambient database. Start Pi outside your home directory and the filesystem root; only workspace-relative path constraints are supported.
- **Cursors:** On macOS, you can reuse a cursor with the same tool and arguments while an FFF worker is retained (when no temporary grants are active). Cursors expire on worker exit, a change in owner, workspace, or effective permissions, or idle timeout. On Linux (and whenever temporary grants are active), workers are not retained across calls, so returned cursors are not reusable.

### Operator Shell (`!` and `!!`)

Pi's operator shell runs inside the OS sandbox by default. It applies the active sandbox layers and any group selected by the command, without requesting agent tool approval. `!!` still excludes output from agent context.

| `userShell` value | Effect |
| --- | --- |
| `pass` | Wrap without prompting (also the default when omitted). |
| `deny` | Block. |
| `allow` | Run outside the sandbox. |
| Visible group name | Resolve its `userShell` without importing sandbox resource rules. |

- **Precedence:** Every applicable `userShell` rule is treated as equally specific and resolved with the same action and layer tie-breaks. Omitted `userShell` defaults to `pass`. Resolving `userShell` to `ask` is a configuration error. Session operator-shell toggles keep their priority.
- **Unavailable approval or confinement:** The command never falls back to unwrapped execution. Network access that requires a separate approval is denied unless an existing session host grant covers it—there is no second prompt.
- **Legacy booleans:** Use `pass` for `true` and `allow` for `false`.

### Sandbox Resource Rules

In `groups.<name>`, `sandbox` can be either an object of per-resource entries (`network`, `filesystem`, `unixSockets`, `unauthenticatedSocksProxy`) or a shorthand string. Likewise, each resource key inside an object-valued `sandbox` can be either a pattern-to-target map or a shorthand string:

| Form | Behavior |
| --- | --- |
| `sandbox: "<action>"` (`allow`, `deny`, `ask`, `pass`) | Applies as the broadest catch-all across all four resources (`network: "*"`, `filesystem: "/"`, `unauthenticatedSocksProxy: "127.0.0.1:*"`, and a catch-all `unixSockets` wildcard). Does not affect top-level `userShell`. `allowRead` and `passRead` are rejected here. |
| `sandbox: "<group>"` | Delegates all four sandbox resources to that visible group via `""` without affecting `userShell`. |
| `sandbox.<resource>: "<action>"` | Applies as the broadest catch-all for that resource. `allowRead` and `passRead` are accepted on `sandbox.filesystem` and rejected at parse time on `network`, `unixSockets`, and `unauthenticatedSocksProxy`. |
| `sandbox.<resource>: "<group>"` | Delegates that resource to the named visible group via `""` without affecting `userShell` (for example, `"network": "default"` or `"filesystem": "default"`). |
| `sandbox.<resource>: { ... }` | Pattern-to-target map accepting `pass`, `allow`, `deny`, `ask`, another visible group name (and `allowRead` / `passRead` on `filesystem`). |

- **No implicit fallback for omitted resources:** Any omitted resource key (`network`, `filesystem`, `unixSockets`, `unauthenticatedSocksProxy`) does **not** fall back to `"default"` or the active global group. Unmatched lookups default to `ask`, and Unix sockets or unauthenticated SOCKS are blocked unless explicitly allowed. Delegate explicitly using shorthand or `""` (for example, `"network": "default"`, `"network": { "": "default" }`, `"filesystem": { "": "default", "/**": "allowRead" }`, or `"sandbox": "default"`).
- **Action semantics:** Across all rule kinds, `allow` permits the rule and stops evaluation there (unreached downstream rules are no longer consulted), whereas `pass` permits the rule and lets evaluation continue so other rules still apply (configuring `pass` on a tool selector without a supported downstream sandbox route is a configuration error). Sandbox `pass` and `allow` grant only the matching resource check; for filesystem rules, both permit reads and writes. `allowRead` permits read and stops evaluation (resolves to `allow` for read and `deny` for write without a grant prompt), while `passRead` permits read and continues evaluation (resolves to `pass` for read and `deny` for write without a grant prompt). Both `allowRead` and `passRead` are reserved (not valid group names) and are valid only when finally resolved for `sandbox.filesystem`. Configuring `allowRead` or `passRead` on `tools`, `userShell`, or other sandbox resources is a configuration error only if a decision actually resolves to it, not when shadowed or unreachable; configuring `pass` on an unsupported tool selector is rejected immediately when loading configuration.
- **Group overlays:** All sandbox-bearing groups reached by matching tool branches participate alongside the selected entry, even if a branch did not win the tool decision. Resource references act as gates; the deciding resource pattern determines specificity. Tool and sandbox approvals remain separate.

#### Network (`sandbox.network`)

- **Patterns:** Use an exact hostname/address, `*.example.com` (subdomains at any depth, excluding the apex; requires at least two labels after `*.`), or `""` for fallback (group name or terminal action). In object maps and session rules, bare `"*"` is accepted **only** for `"deny"`—mirroring `@brglng/sandbox-runtime`'s `deniedDomains` vs. `allowedDomains` schema—and is rejected for `allow`, `pass`, `ask`, or group names. Bare `"**"` is always rejected. Use string shorthand (`"network": "pass"`, `"allow"`, `"ask"`, or `"deny"`) or `""` for catch-all actions.
- **Precedence:** Exact matches beat longer suffixes, which beat the catch-all.
- **Syntax:** Use ASCII hostnames (punycode for internationalized names). Ports, URL schemes, paths, and other wildcard syntax are not supported.
- **Built-in:** The shipped `"network": "pass"` rule permits otherwise-unmatched valid destinations through the runtime's proxies, not direct outbound connections.
- **Approval:** Configured `ask` rules still require approval, and an unavailable approval route means denial. A session grant covers only the exact host.

#### Filesystem (`sandbox.filesystem`)

- **Paths:** Use literal paths (a directory covers its subtree), append `/**` to name a subtree explicitly, use glob patterns (`*`, `**`, `?`, `[...]`, including globs with trailing `/**` such as `src/*/**`), or use `""` for fallback (group name or terminal action, including `allowRead` and `passRead`). Paths may be absolute, project-relative, or start with `~/`. Variable substitution and `..` are not supported. These restrictions do not affect `tools` argument globs.
- **Precedence:** For literal rules, the closest matching ancestor wins, and the built-in root catch-all ranks last. Supported rich globs outrank literal ancestors and are ranked by glob specificity. A denial on any resolved path spelling blocks access.
- **Native checks:** Native tools also check filesystem identity for aliases, including existing parents of new paths, and conservatively honor restrictions when an unresolved spelling may be an alias.

See [Platform Support and Requirements](#platform-support-and-requirements) for OS confinement behavior across macOS, Linux, and Windows.

#### Unix Sockets (`sandbox.unixSockets`)

With the network layer active, Unix sockets are blocked unless a rule explicitly permits access.

- **Patterns:** Use a concrete socket path, an explicit subtree ending in `/**` (such as `/path/to/dir/**`), or `""` for fallback (group name or terminal action). Bare `"*"`, `"**"`, `"/**"`, and other glob patterns are rejected in object maps; use string shorthand (`"unixSockets": "allow"|"deny"|"ask"|"pass"`) or `""` for catch-all rules.
- **macOS:** With a capable runtime, a literal allows one socket path, and the pinned runtime also supports explicit `/**` subtrees. Relative paths resolve against the project and `~/` against home. Aliased paths and subtree grants with denied descendants that the backend cannot represent are rejected. Literal sockets outrank subtrees, and narrower matching subtrees outrank broader ones.
- **Linux, Android, and Windows:** Unix sockets cannot be granted by path.
- **Catch-all (`allowAllUnixSockets`):** When a string-valued `sandbox` or `sandbox.unixSockets` resolves Unix sockets to `allow` or `pass`, the runtime enables `allowAllUnixSockets` on both macOS and Linux (on Linux, this also unblocks `AF_VSOCK`). Any overlapping explicit `deny` or `ask` Unix socket rule is rejected because the backend allowlist cannot carve out a denial inside an all-sockets grant.
- **Rules:** `allowRead` and `passRead` are valid only for filesystem rules—resolving a Unix socket rule to `allowRead` or `passRead` is a configuration error (allowing a socket does not make its protocol read-only). User-configured rules do not support environment patterns and are not silently omitted.
- **Shipped SSH agent exception:** The host Pi process's `SSH_AUTH_SOCK` is explicitly listed in the shipped group's `allowedEnvironmentVariables`. It must name an existing socket at an absolute, unaliased path. An unset or unusable value, a policy restriction, or a backend without exact socket support omits only this shipped exception, and the rule never injects the variable into isolated tool environments.
  - **Security note:** Agent socket access lets sandboxed commands request signatures with keys loaded in the agent—use an agent containing only keys you intend to delegate. The default does not grant private-key reads or direct outbound networking. Git over SSH still requires a proxy-capable transport and trusted host keys (for example, in the permitted `known_hosts` file).

#### Unauthenticated SOCKS (`sandbox.unauthenticatedSocksProxy`)

These rules match the runtime-owned host listener `127.0.0.1:<assigned-port>`, not the requested destination.

- **Endpoints:** Use a literal (`127.0.0.1:45678`), a loopback listener glob (`127.0.0.1:*` or `127.0.0.1:45[0-9]??`), or `""` for fallback (group name or terminal action). Supported operators are `*`, `?`, and simple digit classes. `localhost:` normalizes to `127.0.0.1:` without a DNS lookup. Both host and port are required; bare `"*"` and `"**"` are rejected in object maps (use string shorthand or `""` for a catch-all rule).
- **Migration:** Destination-only patterns such as `*.example.com` are rejected. Move them to `sandbox.network` and add a separate listener rule only if you intend to permit no-auth access.
- **Listener by platform:** macOS uses the host listener directly. On Linux, the workload's namespace-local listener (port 1080) forwards through a Unix socket bridge; rules still match the assigned host endpoint, not port 1080 or the bridge socket path.
- **Shipped rule:** On capable macOS and Linux runtimes, `"${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}": "pass"` passes the managed listener. This whole-pattern variable must appear in the declaring group's `allowedEnvironmentVariables`. It resolves only from the runtime's listener, never from or into a process environment. Session rules use literal endpoints or globs, not variables.
- **Precedence and network interaction:** For a verified no-auth CONNECT listener, one ranked endpoint decision is chosen: exact literals outrank the runtime variable, which outranks globs (ranked by more literal characters, then fewer wildcards), with the same session override and tie-breaks.
  - A missing SOCKS decision, SOCKS `deny` or `ask`, or an unknown listener does not permit unauthenticated access.
  - A SOCKS `allow` or `pass` permits the listener unless an equally or more specific configured `sandbox.network` rule for its host applies (an exact network host ties an exact SOCKS endpoint; network `*` is less specific than an endpoint rule).
  - When a `sandbox.network` rule wins, `deny` blocks the no-auth CONNECT, `allow` or `pass` permits the listener, and `ask` prompts for listener approval.
- **Approval scope:** **Allow** applies to one CONNECT. **Allow in this session** applies only to the same SOCKS selector, winning network `ask` rule, and tool policy scope—this can include a new verified managed port if the same selector still matches, but an exact port never authorizes another port. Neither choice approves the requested destination, and a live denial overrides earlier approval.
- **Requiring authentication:** To require authentication on every managed port, allowlist `PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT` in the declaring group and set its whole-pattern selector to `deny`. A configured endpoint glob does not outweigh the shipped runtime selector, though an exact endpoint rule still outranks it.
- **Scope and runtime notes:**
  - No-auth applies to any client that can reach the loopback listener, not just sandboxed commands. It does not grant direct network access—destinations must still be independently authorized by `sandbox.network`.
  - HTTP authentication and external or upstream proxies are unaffected. Authenticated SOCKS connections use ordinary destination authorization, not this listener gate.
  - Running listeners recheck policy after independent destination authorization without opening another listener prompt.
  - Requires sandbox runtime 0.0.86. Linux Git over SSH uses HTTP CONNECT rather than this optional SOCKS authentication path, and Linux cannot use the macOS SSH-agent socket grant.

### Platform Support and Requirements

Sandbox key syntax and platform semantics align with `@brglng/sandbox-runtime`:

| Resource / key pattern | macOS (Seatbelt) | Linux / Android (bubblewrap) | Windows (`srt-win` / `mxc`) |
| --- | --- | --- | --- |
| `sandbox.filesystem` literal path or trailing `/**` | Native Seatbelt `subpath` rules (covers path and subtree) | Native bind mounts (`--bind`/`--ro-bind`) and `tmpfs`/`/dev/null` masks | Concrete normalized paths with ACL / sandbox rules |
| `sandbox.filesystem` `*`, `**`, `?`, `[...]` (including globs with trailing `/**` such as `src/*/**`) | Live Seatbelt `regex` rules (dynamically matches new files); `deny`/`ask` globs also cover their subtrees | Expanded at launch time by walking the static base directory into existing concrete paths (launch-time snapshot) | Only `*` and `?` are glob metacharacters (`[` and `]` are literal filename characters); expanded case-insensitively at launch time |
| `sandbox.network` exact host, `*.example.com`, bare `*` (`deny` only), string shorthand | Proxy-based host filtering (`*` is `deniedDomains`-only; `**` rejected) | Proxy-based host filtering (`*` is `deniedDomains`-only; `**` rejected) | Proxy-based host filtering (`*` is `deniedDomains`-only; `**` rejected) |
| `sandbox.unixSockets` literal path, `/dir/**`, string shorthand | Literal (`allowUnixSocketPaths`), subtree (`allowUnixSockets`), or catch-all (`allowAllUnixSockets`); bare `*`/`**` rejected | Per-path grants rejected (`seccomp` cannot filter by path); string shorthand `allow`/`pass` enables `allowAllUnixSockets` (also unblocks `AF_VSOCK`); bare `*`/`**` rejected | Per-path grants rejected; bare `*`/`**` rejected |
| `sandbox.unauthenticatedSocksProxy` `127.0.0.1:<port>`, `127.0.0.1:*`, string shorthand | Matches host loopback listener (`*`, `?`, digit classes); bare `*`/`**` rejected | Matches assigned host loopback listener behind namespace bridge; bare `*`/`**` rejected | Not used (no scoped unauthenticated SOCKS listener path); bare `*`/`**` rejected |
| `""` in any sandbox resource map | Universal fallback (group names or terminal actions; `allowRead` and `passRead` on `filesystem`) | Universal fallback (group names or terminal actions; `allowRead` and `passRead` on `filesystem`) | Universal fallback (group names or terminal actions; `allowRead` and `passRead` on `filesystem`) |

- **Platform glob semantics:** Sandbox filesystem glob resolution follows the running platform's sandbox backend rules. On POSIX platforms (macOS, Linux, Android), `*` matches within one path segment, `**` spans path segments (`**/` matches zero or more directories), `?` matches one non-separator character, and `[...]` matches a character set (`^`, `!`, `*`, and `?` are literal members inside `[...]`, and invalid or unclosed brackets are treated as literal text). On macOS, `deny`/`ask` globs cover their subtrees without widening `allow`/`pass`/`allowRead`/`passRead` read grants. On Windows, `[` and `]` are literal characters and only `*` and `?` trigger glob expansion.
- **macOS globs:** The runtime rejects conflicting glob overlap, grants that may intersect a deny, and read-only rules that conflict with narrower write grants.
- **Linux / Android mounts:** Because bubblewrap cannot evaluate regexes at runtime, globs are expanded against the filesystem at launch time. New host paths outside a mounted denial are not continuously monitored until a new launch. Verified SSH files and supported read-only snapshots are mounted read-only without exposing the rest of the directory.
- **All backends:** A named filesystem branch combining a rich glob with another path pattern must have a provably representable intersection with its gates—an identical glob or an enclosing literal ancestor gate is supported, whereas a partially overlapping or ambiguous gate that would require a new pattern is rejected at compilation. An `allow` inside a literal denied subtree is rejected where precedence cannot be preserved, except for the verified built-in exact public SSH files and supported Linux/Android snapshots above. Restrictions that conflict with required runtime paths fail closed, and unrepresentable policy never silently falls back to weaker permissions.

#### OS Backend Requirements

OS confinement uses `@brglng/sandbox-runtime`. When the runtime reports that it cannot start a confined call, the extension never retries it unsandboxed.

- **macOS:** Requires a functioning `sandbox-exec` and a runtime with trusted absolute bootstrap executables.
- **Linux:** Requires a runtime that statically verifies the system `bwrap` and uses it at launch, absolute system helpers from `/usr/bin` or `/bin`, and its bundled seccomp helper. `socat` is required even in filesystem-only mode. With network enforcement active, bridges start with a fixed shell and environment; the workload shell and its environment (including `PATH`) are introduced only after the socket filter is installed.
- **Linux filesystem-only mode (`sandbox network yolo`):** The runtime must support turning off Unix socket blocking without dropping filesystem confinement.
- **Android / Termux:** Confined launches require the trusted Linux bootstrap; there is no alternate Termux trust configuration.
- **Repository project policy on Linux:** When using this repository's project policy on Linux, both writable checkout roots must exist: `~/github/brglng/pi-permission-groups` and `~/github/brglng/sandbox-runtime`.

#### Known Limitation: macOS Sandbox Enforcement

When sandboxing is enforced, the extension trusts `/usr/bin/sandbox-exec` only if it is an executable regular file and it and every parent directory are root-owned, are not symlinks, and have no group or other write bits. If any check fails, the tool does not run.

This check inspects POSIX metadata only: it relies on macOS system-volume protections, does not inspect ACLs, and does not probe whether `sandbox-exec` enforces its profile. In some macOS launch contexts (including some Node.js launches), `sandbox-exec` can accept a profile without enforcing it—this also applies to exact regular-file grants. Verify enforcement independently in your launch environment before relying on the macOS sandbox for isolation.

### Shell Access

- **Reads:** Under the shipped default policy, root read resolves to `ask` (see [Backend Limits on Grants](#backend-limits-on-grants)), so a confined shell cannot launch until you either approve `{ "path": "/", "kind": "read", ... }` via `filesystemAccess` or configure an explicit root read rule (such as `"/**": "allowRead"` or `"/**": "passRead"`). Once root read is permitted, the shell can read ordinary paths outside the project; current backends cannot enforce a general `ask` rule for all reads outside the workspace, so configure specific path restrictions instead.
- **Writes:** The shell needs an allowed path, except for runtime scratch space (such as `/tmp/agents`) and required devices. The shipped `default` group passes `/tmp` (including `/private/tmp` on macOS); custom groups that do not delegate to `default` have no implicit write grant for `/tmp`. Explicit restrictions must still be enforced or execution is refused. These exceptions apply only to shell calls, not native path tools.
- **Denials and retry guidance:** OS filesystem denials do **not** synchronously open an approval dialog. On both macOS and Linux, when the sandbox executor fails or denies filesystem access (including non-zero exits with macOS `kernel-denial` or Linux `possible-blocked-write` path hints), the tool surfaces:
  - The failed path or path hint (if any)
  - The executor error code and full message
  - A partial side-effects warning
  - Retry/alias instructions (retry the same owned tool with `filesystemAccess`, or call `sandbox_*` if not owned)
  - The destination tool's full registered parameter schema
  Check for partial side effects and retry only if safe. See [Requesting Filesystem Access](#requesting-filesystem-access) for how `filesystemAccess` requests are evaluated and passed to the executor.
- **Diagnostic limits:** macOS kernel records may be unavailable or incomplete, and Linux write-attempt records are advisory rather than verified denials. When the OS wrapper and command share an exit status and stderr without a separate trusted diagnostic, the extension cannot tell which failed and returns the ordinary tool result. A persistent search companion's stderr and exit status cannot authenticate a filesystem denial for an individual request. Never infer what access to request from stdout or stderr.

### Requesting Filesystem Access

When you independently know the exact path and access type, and the effective policy permits asking, add `filesystemAccess` to the tool call as an array of one or more objects with `path` and `kind` (`read` or `write`):

```json
{
  "command": "cat review.txt",
  "filesystemAccess": [{"path": "review.txt", "kind": "read"}]
}
```

Tool approval and filesystem approval are separate. `filesystemAccess` does not change how tool policy matches commands, search arguments, or operation paths, and is rejected on unconfined routes. When a tool call includes `filesystemAccess`, the extension evaluates policy (`deny` blocks, `ask` prompts in the extension, `allow`/`pass` proceeds) and passes the approved request straight to the sandbox executor without preflighting whether it will compile or succeed; if the executor fails again for any reason, the same retry/alias guidance is returned.

- **Confined shell calls:** Approval happens before launch. Do not use globs in requests. Each distinct `ask` request needs its own approval, while `allow` paths do not prompt. Shell directory grants cover their subtrees—prefer file requests where possible.
- **Confined `grep` and `find` (stock and Pi2 companion):** Accept one or more `filesystemAccess` requests for ask-eligible paths (not limited to matching `input.path`, and allowed even when `path` is omitted).
- **Guarded `ls`, `read`, `write`, `edit` (canonical tools and `sandbox_*` aliases):** Accept `filesystemAccess` requests (including `ls` with omitted `path` and `write` parent directories) using the tool's filesystem approval prompt.
- **Refusals:** Only `ask` access prompts—hard denies and writes to `allowRead` / `passRead` paths cannot be approved. A refused request stops the operation from running. Choosing **Deny with Reason** (in the Pi TUI/picker) or entering a custom answer in `pi2.nvim`'s `ask` float returns your reason to the agent.

#### Confined FFF Requests

- FFF accepts exact `read` declarations within the workspace, independent of query path filters. It still checks access to the whole workspace for indexing—a narrow declaration neither replaces that check nor widens its grant.
- On macOS, a file requiring approval must be an existing canonical regular file with one hard link and an exact literal `ask` rule. Approved requests are passed straight to the sandbox executor without preflighting compilation before prompting or testing whether the profile takes effect, and an explicit failure never triggers a broader fallback.
- Directory requests cover their subtrees, and FFF refuses combined profiles that cannot preserve denied descendants. On macOS, a worker with temporary filesystem grants is discarded after the call, so its cursors cannot be reused; on Linux, companion workers always run per call without retention.

#### Grant Scope and Lifetime

- Single-call choices (**Allow read from `` `<path>` ``** / **Allow read and write in `` `<path>` ``**) cover only the current call. Session choices cover the same tool, sandbox policy, working directory, and access type for either the exact path (`<path>`), direct file children (`<dir>/*`), or the directory and its subtree (`<dir>/**`), without overriding explicit `deny` rules.
- Shell and FFF calls must declare an approved request again to reuse it. For example, an approval for the FFF workspace root cannot satisfy the root check on a later call unless that call declares the root again.
- Filesystem session grants reset whenever session policy rules change and on session start, resume, or reload. Restart existing parent and child sessions together so they use the same approval protocol. Tool approvals never edit policy files.

#### Backend Limits on Grants

On Linux and Android, shell grant targets must already exist, and a configured writable root must also exist unless an existing writable directory already covers it.

Some policy and grant combinations cannot be safely compiled:

- An effective filesystem-root read `deny`, or an unapproved root read `ask` (including the shipped default where `"/**": "allowRead"` / `"/**": "passRead"` is omitted). When root read resolves to `ask`, explicitly requesting `{ "path": "/", "kind": "read" }` via `filesystemAccess` prompts in the extension and, once approved, satisfies the read-only root baseline without widening explicit denials; without an approved grant or an explicit `"/**": "allowRead"` / `"/**": "passRead"` rule, the compiler fails closed with `Failed path: "/"`. A wildcard delegation does not supply exact-file approval provenance for confined FFF.
- Grants below an explicit denied or `ask` root.
- Read-only directory grants containing an explicit restriction or write grant.
- Restrictions covering required runtime write paths.
- Linux/Android restrictions in `/dev` or `/proc`.

When any of these occur, the shell is refused with the conflicting path—narrow or remove the conflicting rules. A `deny` below a writable project root is supported.

### Outstanding Calls and Session Changes

Pi can approve an entire batch of tool calls before any of them start.

- **While a canonical tool authorization is outstanding:** The parent rejects permission changes and session switches or forks. Retry after Pi reports completion or cancellation.
- **Once a switch or fork starts:** Original-tool admission closes. If another extension cancels the transition or it otherwise fails, run `/reload` to reopen admission (Pi does not report failed transitions to this extension). Confined aliases remain available whenever the sandbox can enforce their policy.
- **Reload and crash behavior:** Reloading does not clear outstanding authorizations. A child retries its completion report until the parent acknowledges it. If Pi never confirms completion (for example, after a crash), the parent keeps the authorization unresolved for its process lifetime—a disconnect does not prove the call stopped. Tracking does not survive a full Pi process restart.

## Approval

`allow` runs without prompting, even without a UI. `deny` blocks. Headless `ask` blocks unless a supported parent can approve it.

### TUI Choices and Previews

In Pi's TUI, `ask` prompts offer mnemonic hotkeys (arrow keys, `j`/`k`, and Enter also work; Esc cancels):

| Prompt type | Hotkeys and choices |
| --- | --- |
| **Command/source tool rules** (`bash`, `powershell`, `codemode`) | `[a]` Allow · `[s]` Allow in this session · `[l]` Allow `` `<tool>` `` in this session · `[d]` Deny · `[r]` Deny with Reason |
| **Path-based tool rules** (`read`, `write`, `edit`, `grep`, `find`, `ls`, FFF tools) | `[a]` Allow · `[s]` Allow `` `<tool>` `` in `` `<path>` `` in this session · `[f]` Allow `` `<tool>` `` in `` `<dir>/*` `` in this session (direct children only) · `[t]` Allow `` `<tool>` `` in `` `<dir>/**` `` in this session (directory and subtree) · `[l]` Allow `` `<tool>` `` in this session · `[d]` Deny · `[r]` Deny with Reason |
| **Other tool rules** (MCP tools, custom tools) | `[a]` Allow · `[s]` Allow `` `<tool>` `` in this session · `[d]` Deny · `[r]` Deny with Reason |
| **Overridden tools, missing arguments, and sandbox network** | `[a]` Allow · `[s]` Allow in this session · `[d]` Deny · `[r]` Deny with Reason |
| **Sandbox filesystem read** (`sandbox read`) | `[a]` Allow read from `` `<path>` `` · `[s]` Allow read from `` `<path>` `` in this session · `[f]` Allow read from `` `<dir>/*` `` in this session · `[t]` Allow read from `` `<dir>/**` `` in this session · `[d]` Deny · `[r]` Deny with Reason |
| **Sandbox filesystem write** (`sandbox write`) | `[w]` Allow read and write in `` `<path>` `` · `[e]` Allow read and write in `` `<path>` `` in this session · `[c]` Allow read and write in `` `<dir>/*` `` in this session · `[b]` Allow read and write in `` `<dir>/**` `` in this session · `[d]` Deny · `[r]` Deny with Reason |

- Here `<dir>` is the parent directory for file-like paths or `<path>` itself for directory-like paths.
- Read-only requests never offer read-and-write choices, write requests never offer read-only choices, choices denied by policy (such as policy-denied directories) are omitted, and internal FFF workspace-index prompts omit `<dir>/*` and `<dir>/**`.
- Explicit `deny` rules on individual paths inside a granted `<dir>` always take precedence over `<dir>/*` and `<dir>/**` session grants.
- Every `Allow ...` choice in a permission prompt approves only that single rule (once or for this session) and never bypasses the sandbox.

**Prompt previews:**

| Tool | What the prompt shows |
| --- | --- |
| `bash`, `powershell` | Command in a rounded box, without a caption or indentation on continuation lines. |
| `edit`, `write` | File preview above the question. |
| `read` | Only the path and requested line range. |
| Other tools | Structured arguments in a rounded box with bold keys and literal values. |

- `edit` and `write` use Pi's built-in renderer or an installed renderer such as [pi-tidy](https://github.com/Andy8647/pi-tidy) when available. If the active renderer has not initialized yet, the dialog falls back to Pi's renderer instead of printing the proposed text twice. Pi's tool expansion key (Ctrl+O by default) works while the prompt is open.
- The normal `read` preview appears after approval. For other tools with structured argument prompts, the normal tool-call preview waits until approval.

### Reusing Tool Approval

See [Parameter Matching](#parameter-matching) for what a session grant covers.

- Exact path grants do not extend to aliases, alternate spellings, or other paths matching a glob. Directory grants (`<dir>/*` and `<dir>/**`) match direct children or subtrees of `<dir>`, and whole-tool grants (``Allow `<tool>` in this session``) match any call to that tool without bypassing sandbox or `deny` rules.
- A call cannot create a reusable grant if a required path is invalid or a required `command` or `code` is missing or blank.
- Grants do not override a policy denial and expire at session start or reload.

## Subagent Approval

### Parent and Child Sessions

- **Load in both:** Load the extension in the child session too—loading it only in the parent does not enforce policy inside the child.
- **Parent UI routing:** Local Pi children with a supported parent identity use the parent's UI even when the child has its own UI. If a declared parent is unavailable, the child blocks instead of reusing earlier approvals or falling back to its own UI.
- **Root-session control:** Manage overrides and toggles in the root session. Children (including existing and nested children) use the operator's current enforcement modes, rules, and exact grants on subsequent decisions. This does not remount a filesystem sandbox around an already-running shell command.
- **Shared session grants:** Session-scoped approvals (**Allow ... in this session**, including exact, `<dir>/*`, `<dir>/**`, whole-tool, and sandbox filesystem session choices) share a verified forwarded grant at the root. Other sessions must match the same scope, including the issuing working directory for relative tool-path keys and the selected sandbox and command for shell grants. Single-call approvals (**Allow**, **Allow read from `` `<path>` ``**, **Allow read and write in `` `<path>` ``**) are never shared.

### Host-Specific Behavior

- **pi2.nvim native subagents:** Detached children have a Neovim RPC UI but no chat tab. If an approval queues instead of opening automatically, run `:PiAttention`. This uses the host's UI without requiring the child's model-callable `ask` tool.
- **pi-subagents with pi-intercom:** Local background Pi children forward `ask` requests to the interactive parent over a same-user Unix socket, using the parent session identity supplied by `pi-subagents` 0.90.0. Intercom messages are not approvals. With a pi2.nvim parent, use `:PiAttention` for queued reviews and prompts. The relay does not support foreground headless, remote, or non-Pi runners. Hosts without a declared live parent identity still use their own UI when available.
- **billion-context-pi:** Its built-in `acp_delegate` launches children in print or JSON mode, which cannot use interactive approval. With `"delegate": false`, approval behavior depends on the extension that launches the child.

### Forwarded Reviews and Timeouts

- **Forwarded file reviews:** For forwarded `edit` and `write` reviews, Neovim reviews a disposable copy. You can accept the change as proposed or reject it—editing the diff and accepting it cannot authorize the call. Only the child can apply an approved proposal to the real target, after rechecking the original path and base contents.
- **Timeouts and disconnects:** Set `"approvalTimeoutMs"` in the global permission JSON to cap how long a forwarded request can wait (default `0`, no timeout). A parent disconnect or child cancellation prevents the request from granting permission. The relay is not a sandbox against other processes running as the same OS user.
- **Headless runs:** Use `pass` on supported routes to skip the tool prompt while keeping sandbox checks, use guarded tools or their `sandbox_*` aliases, and scope resource grants narrowly.

## pi2.nvim Integration

This integration requires a pi2.nvim version with the native float, but not its model-callable `ask` tool. No separate policy is needed: `allow` runs without review and `deny` blocks. For detached children, see [Subagent Approval](#subagent-approval).

### File Diff Review

When pi2.nvim launches Pi in interactive RPC mode, `ask` for an eligible stock `write` or `edit` opens a Neovim diff review instead of the standard dialog. With filesystem enforcement active, filesystem policy must permit the path before review.

- Accept the proposal as is, accept it with modifications, or reject it; review notes go back to the agent.
- Neovim reviews a disposable copy. The extension revalidates the actual target and base contents before applying approval, and checks policy again immediately before native file access. These user-space checks are not atomic protection against concurrent filesystem changes.
- Live file previews require a regular UTF-8 source file up to 1 MiB.

### Native Approval Float

For other `ask` calls, pi2.nvim opens its native `ask` float with the same choices as the [TUI](#tui-choices-and-previews) (including path-aware tool choices and sandbox filesystem read/write choices), except **Deny with Reason**.

- `bash` and `powershell` show just the command without a `command:` caption. Other tools show arguments as `{key: value}`. Both previews replace line breaks with spaces.
- To deny with a reason, choose the built-in "Type your own answer…" option. Your text goes back to the agent as the denial reason and never authorizes the call. If free text is disabled, **Deny** still works without a reason. Cancelling also blocks the call.

## Version History and License

See the [version history](https://github.com/brglng/pi-permission-groups/blob/main/HISTORY.md) for release requirements and design. Licensed under MPL-2.0.
