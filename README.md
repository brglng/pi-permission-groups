# @brglng/pi-permission-groups

[![CI](https://github.com/brglng/pi-permission-groups/actions/workflows/release-validation.yml/badge.svg)](https://github.com/brglng/pi-permission-groups/actions/workflows/release-validation.yml)
[![npm](https://img.shields.io/npm/v/%40brglng%2Fpi-permission-groups)](https://www.npmjs.com/package/@brglng/pi-permission-groups)
[![Pi Package](https://img.shields.io/npm/dm/%40brglng%2Fpi-permission-groups?label=Pi&color=blueviolet)](https://pi.dev/packages/@brglng/pi-permission-groups)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

Permission control extension for [Pi](https://pi.dev):

- **Fine-grained tool-call permissions:** Control which tool calls run automatically, enter review, require interactive approval, or are blocked—matched per tool, per argument pattern, or per sandbox resource.
- **[Flexible policy rules and group fallback](#configuration):** Compose named groups across built-in defaults, global policies, trusted project policies, and temporary session overrides, with delegation, fallback, and cross-branch specificity ranking at any level.
- **[Sandboxing](#sandbox):** Confine agent shell and search tools—as well as operator `!`/`!!` commands—using macOS Seatbelt or Linux bubblewrap.
- **Model-requested sandbox permissions:** When sandbox enforcement blocks an operation or requires a confined alias, return structured diagnostics (exact, fuzzy, or capability-aware fallback across filesystem, Unix sockets, and unauthenticated SOCKS proxy) without ending the turn so the model can proactively request `sandboxAccess` permissions or retry with the matching `sandbox_*` tool.
- **[Reviewer chains](#reviewers) and built-in [AI reviewer](#built-in-ai-reviewer):** Declare immutable group-scoped chains (`groups.<groupName>.reviewerChains`) with order-based fallback to `"ask"` and `"^"`/`"$"` composition, including `"default.review"` and fail-closed `ai-reviewer` (chat and Pi decision/classifier models, redacted audit logs, and live status display).
- **[pi2.nvim](#pi2nvim-integration) integration:** Review prompts in Pi's TUI, or review file diffs and approval floats natively in `pi2.nvim`.
- **[Extension API](docs/extension-api.md):** Register custom policy types, immutable groups, custom reviewers, and `/permission-groups` subcommands, and query live policy/enforcement state or subscribe to terminal decision events.

## Table of Contents

- [Install](#install)
- [Configuration](#configuration)
- [Slash Command](#slash-command)
- [Sandbox](#sandbox)
- [Approval](#approval)
- [Subagent Approval](#subagent-approval)
- [Reviewers](#reviewers)
- [pi2.nvim Integration](#pi2nvim-integration)
- [Third-Party Extension API](#third-party-extension-api)
- [Changelog and License](#changelog-and-license)
- [Credits](#credits)

## Install

**Requirements:** Node.js 22.19 or newer and a compatible Pi installation.

### Quick Start

1. Install one copy using either method:
   - **npm:** `pi install npm:@brglng/pi-permission-groups`
   - **Local checkout:** `pi install /absolute/path/to/pi-permission-groups`, or add that path to `packages` in `~/.pi/agent/settings.json`.
2. Start with the [built-in policy](#built-in-policy), or add a [global or trusted project policy](#configuration) to customize it.
3. Use the [guarded stock tools or sandbox aliases](#sandbox) for confined agent shell and search calls, and [`/permission-groups`](#slash-command) for temporary session changes.

## Configuration

For a complete item-by-item reference of every configuration key, type, default value, and validation rule, see [docs/configuration.md](docs/configuration.md).

Policy files live in two places:

| Layer | Path | Notes |
| --- | --- | --- |
| Global | `~/.pi/agent/config/permission-groups.json` | Uses `--agent-dir` or `PI_CODING_AGENT_DIR` instead of `~/.pi/agent` when set. |
| Project | `.pi/config/permission-groups.json` | Relative to Pi's current working directory; loaded only when Pi trusts the project. |

Both files are read on session start and `/reload`. Missing files are fine, but an invalid or unreadable policy blocks tool calls and reports the configuration error.

**How rules are resolved:**

1. **Session rules come first:** A matching session rule always overrides configured rules.
2. **Entry group selection:** `defaultGroup` selects the active entry group (when omitted, the first group declared in `groups` is used): trusted project's entry group overrides global's, which overrides `"default"`. Evaluating a policy type `<type>` starts at `"<defaultGroup>.<type>"` (for example `default.tool`, `default.userShell`, `default.sandbox`). When a project-defined group omits `<type>`, it routes to the global `<type>` (preserving the project group as the referencing group).
3. **Specificity across reachable same-type branches:** Within a type, same-type `<group>.<type>` references are followed and all matching outcomes across reachable branches are compared by specificity. The most specific rule wins, even over a broader `deny`. A cross-type reference (such as a `tool` rule targeting a `<group>.sandbox` policy) is a terminal outcome for the originating type—the first reached cross-type target wins, while a more-specific same-type rule still outranks a less-specific cross-type route. If no rule matches (or a non-project `defaultGroup` omits that policy type), undeclared `tool` and `sandbox` rules default to `review`—while `userShell` defaults to `sandbox` (the active group's `sandbox` policy, or an empty sandbox defaulting to `review`), and omitted custom types without `defaultTarget` default to `ask`. Global groups never implicitly fall back to `default.<type>` unless explicitly referenced.
4. **Tie-breaking at equal specificity:**
   - **Action / route priority:** `deny` > `ask` > `review` > cross-type policy route (e.g. `"default.sandbox"`) > `allow` / `allowRead` (for `sandbox` `filesystem` reads, both `allowRead` and `denyWrite` resolve to `allow`; for writes, `allowRead` defers to the remaining rules and falls back to `review` if no rule matches, while `denyWrite` resolves directly to `deny` without checking other policies)
   - **Layer priority:** project > global > built-in / 3rd-party (measured by where the deciding rule is defined, not where its target is referenced)
   - **Traversal order:** Otherwise equal candidates (and tied cross-type routes) preserve stable traversal order.
5. **Allowing project rules to loosen global policies:** When a trusted Pi project's configuration loosens global policies, Pi prompts on session start (in TUI or via the `pi2.nvim` ask float) and stores the resolved absolute project path along with separate SHA-256 hashes of the global and project configs in `~/.pi/agent/state/permission-groups/trusted-projects.json` (or `<PI_CODING_AGENT_DIR>/state/permission-groups/trusted-projects.json` when `PI_CODING_AGENT_DIR` is set). Once approved for the current hashes, a project terminal rule can beat a tied non-project terminal rule even when less strict (for example, a tied project `allow` can beat a global `ask` or `deny`). If either config changes later, Pi re-checks them—silently updating the stored hashes if they no longer loosen global policies, or prompting again otherwise. This does not change global vs. built-in ties, and it only affects rule ranking—not independent safety or confinement checks.

Example configuration:

```json
{
  "groups": {
    "workspace": {
      "tool": {
        "read": { "private/**": "deny", "docs/**": "sandbox" },
        "write": { "generated/**": "allow" },
        "edit": { "vendor/**": "deny" },
        "bash": { "git status": "allow", "**": "sandbox" },
        "powershell": { "Get-Location": "allow" },
        "list-*": "allow"
      },
      "userShell": "sandbox",
      "sandbox": {
        "network": { "*.example.com": "allow", "private.example.com": "deny" },
        "filesystem": { "": "default.sandbox", "./**": "allow", "./.env": "deny" }
      }
    }
  }
}
```

### Groups, Policy Types, Namespaces, and Immutability

Every entry under `groups` declares a named **group** mapping policy **types** directly to their type-specific schemas, plus an optional `allowedEnvironmentVariables` array:

- **Built-in types:** `tool`, `userShell`, and `sandbox` (distinct across all groups).
- **Policy targets (`<group>.<type>` and `<type>` shorthand):** Reference an exact policy as `"<group>.<type>"` (for example `"default.tool"`, `"default.userShell"`, `"default.sandbox"`). Writing a bare known type name `"<type>"` (such as `"sandbox"` inside `"global.tool"` or `"global.userShell"`) routes dynamically back to the referencing group's `"<type>"` (falling back to the global `"<type>"` if the referencing group is a project group that omits `"<type>"`). Neither group names nor type names may contain `.`.
- **Separate namespaces:** Group names and type names occupy separate namespaces—a group may be named `"tool"` or `"sandbox"` without colliding with the type `"tool"` or `"sandbox"`.
- **Default entry (`defaultGroup`):** When `defaultGroup` is omitted, the first group declared in `groups` becomes that file's default group; if `groups` is omitted or empty, entry selection falls through to the next layer. Omit `groups` if you only need to select an already-defined group.
- **Cross-layer visibility & immutability:** Built-in types (`tool`, `userShell`, `sandbox`), the built-in `"default"` group, 3rd-party registered types and groups, and global groups are all **immutable**—attempting to redefine or add keys to any of them in a later registration or config layer is an error. Trusted project files can reference global, 3rd-party, and built-in `"<group>.<type>"` targets; global files cannot reference project groups.
- **Route restrictions & validation:** Duplicate definitions, missing references, unknown types, and reference cycles are configuration errors. Built-in `sandbox` policies cannot route to `tool` or `userShell` (directly or indirectly), and may route to `sandbox` or custom API-registered types; `userShell` policies cannot route to `tool` (directly or indirectly), and may route to `userShell`, `sandbox`, or custom API-registered types; `tool` policies can only route to `tool` or `sandbox` (with `sandbox` restricted to supported sandbox-capable tools). Custom API-registered types validate their own routes and may reference built-in or custom targets.

### Tool Rule Outcomes

Tool rules resolve to a terminal action (`allow`, `ask`, `deny`), a [reviewer chain](#reviewers) (`<chain>` or `<group>.<chain>`, e.g. `review` / `default.review`), a same-type `tool` group (delegation), or a cross-type `sandbox` group (confined execution). Reserved action names (`allow`, `deny`, `ask`, `allowRead`, `denyWrite`) cannot be used as group names under `groups`:

| Outcome | Meaning |
| --- | --- |
| `allow` | Permit this call and **bypass the sandbox** for canonical tools. |
| `<sandbox-group>` | Permit tool approval and **run confined** under that `sandbox` group (e.g. `"default.sandbox"`). |
| `<chain>` or `<group>.<chain>` (e.g. `review`, `default.review`) | Run the named [reviewer chain](#reviewers) from `groups.<groupName>.reviewerChains`, falling back through its reviewers in declaration order and finally to `ask`. |
| `ask` | Require interactive approval directly without invoking reviewers, then continue with any applicable sandbox enforcement (using the active `defaultGroup`'s `sandbox` policy). |
| `deny` | Block immediately before execution. |

- **Confined aliases (`sandbox_*`):** Calling a `sandbox_*` alias explicitly requests confined execution, so `allow` on the original tool skips the alias's tool prompt without bypassing its sandbox checks.
- **Supported sandbox routes:** Routing a tool selector to a `sandbox` group (in policy files or `/permission-groups set tool <tool-pattern> <sandbox-group>`) is valid only for exact tool names with a supported sandbox route (`read`, `write`, `edit`, `bash`, `powershell`, `grep`, `find`, `ls`, `fffind`, `ffgrep`, `fff-multi-grep`)—targeting a `sandbox` group from `codemode`, arbitrary extension tools, alias names, or globs (`*`/`**`) is a configuration error. If a tool routed to a `sandbox` group is called when no sandbox route is active (for example, after `/permission-groups set sandbox.filesystem yolo`), the call fails with an error and never runs unconfined.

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
  "groups": {
    "workspace": {
      "tool": { "codemode": { "text(1);\ntext(2);": "allow" } }
    }
  }
}
```

This allows that exact snippet and prompts for other `codemode` calls without matching any other tool.

#### Ordering and Globs

- **`tool` object:** Rules are keyed by tool name or glob; arrays are not supported.
- **Whole-tool rules:** Rules like `"read": "allow"`, `"write": "deny"`, `"read": "default.sandbox"`, and `"ffgrep": "ask"` apply regardless of path. Use `sandbox` groups for shared filesystem path rules and `tool` groups for tool-specific globs.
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

### Policy Fallback

A matching selector can decide directly or delegate to another `"<group>.<type>"` target for the same call:

- **Reachability, not rank:** A policy reference controls reachability, not specificity rank. A branch with no explicit deciding rule contributes nothing, even if its group defines sandbox rules. Only a miss across the entire applicable tree falls back to `ask`. The symlink and invalid-path protections above still apply.
- **Universal fallback key (`""`):** Use the empty string `""` as a fallback to delegate to another policy target or set a fallback terminal action:

| Scope | `""` behavior |
| --- | --- |
| `tool` policy (top-level tool map) | Alias for `"**"` (matches any tool name including names with `/`, same specificity `[1, 1, 0, 0]`, accepts same-type `<group>.tool` targets, terminal actions, or object argument rules). |
| `tool` argument maps (path tools, `bash`/`powershell`, `codemode`) | Universal fallback. Accepts policy targets or terminal actions (`allow`, `deny`, `ask`, or a `<group>.sandbox` target on supported tools; fallback specificity `[2]`, tying with string shorthand). |
| `sandbox` resource maps (`network`, `filesystem`, `unixSockets`, `unauthenticatedSocksProxy`) | Universal fallback. Accepts `<group>.sandbox` targets or terminal actions (`allow`, `deny`, `ask`, plus `allowRead` and `denyWrite` on `filesystem`; fallback specificity `[2]`). |

- **Reserved keys and competition:** `""`, `"*"`, and `"**"` are not valid group or type names, and whitespace-only keys (such as `"   "`) are rejected everywhere. A `""` fallback is always reachable in its scope and its terminal rules compete directly with matching local rules—it is not tried only after a miss. Because `""` is separate from path patterns, you can combine delegation with a root rule in the same map: for example, `"filesystem": { "": "default.sandbox", "/**": "allowRead" }` keeps the built-in filesystem baseline and credential protections while making otherwise-unmatched paths read-only.
- **Pure pattern syntax for `*` and `**`:** Neither acts as a special named-fallback key:
  - In `tool` rules and command arguments, `*` does not span `/` (use `""` or `"**"` for names containing `/`).
  - In `sandbox` `filesystem` rules, `"**"` keeps its sandbox-runtime glob meaning (matching files under the current working directory).
  - In `codemode`, source keys other than `""` are always literal (even `"*"`).
- **Reusing a global group directly:** Reference its `"<group>.<type>"` target explicitly. For `userShell`, shorthand `sandbox`, or shorthand `sandbox` resource entries, write the target directly—for example `"userShell": "default.sandbox"`, `"sandbox": "default.sandbox"`, or `"network": "default.sandbox"`.

For example, with this global config (assuming no project policy and no symlinks):

```json
{
  "groups": {
    "workspace": {
      "tool": {
        "write": {
          "docs/index.md": "generated.tool",
          "docs/generated/**": "generated.tool",
          "docs/*.md": "ask",
          "docs/**": "deny"
        }
      }
    },
    "generated": {
      "tool": { "write": { "docs/generated/**": "allow" } }
    }
  }
}
```

| `write` path | Decision | Why |
| --- | --- | --- |
| `docs/generated/index.md` | `allow` | The terminal `docs/generated/**` rule is more specific than `docs/**`. |
| `docs/index.md` | `ask` | `generated` has no match, and `docs/*.md` is more specific than `docs/**`. |
| `docs/archive/index.md` | `deny` | Only `docs/**` matches. |
| `notes.txt` | `review` | No reachable terminal matches. The guarded tool checks filesystem policy before reviewing/prompting. |

### Built-in Policy

The immutable [built-in configuration](extensions/default-config.json) defines `default.tool`, `default.userShell`, and `default.sandbox`, which are selected when neither config file defines a group or overrides `defaultGroup`, or when reached via explicit delegation. Its optional verified Unix socket and managed SOCKS listener rules are not implicit grants for other sandbox groups.

| Tools (`default.tool`) | Default decision |
| --- | --- |
| `read`, `grep`, `find`, `ls`, `ffgrep`, `fffind` | Routed to `default.sandbox` (skips tool approval; runs under `default.sandbox`). |
| `codemode` | `allow`; the extension does not sandbox the call itself. |
| `write`, `edit`, `fff-multi-grep`, and other original tools | `review`. |

`default.userShell` is `"sandbox"` (routing operator `!`/`!!` shells to `default.sandbox`, or back to the referencing group's `sandbox` when delegated). Sandbox aliases inherit the corresponding original tool's policy.

- **Shipped sandbox baseline (`default.sandbox`):** Routing to `default.sandbox` skips tool approval, not applicable sandbox checks. When the sandbox applies, `default.sandbox`:
  - Allows reads and writes within the project subtree (`"./**": "allow"`), and defaults to `review` outside those paths—including `/tmp` (and `/private/tmp` on macOS)—except for explicitly denied credential paths such as `./.env`, `./.netrc`, and `~/.ssh`, unless a user or project group opts into `"/tmp": "allow"`, `"/**": "allowRead"`, or approves a root read grant.
  - Sets `"network": "review"` so unmatched outbound destinations go through the configured `review` chain (falling back to interactive approval) rather than being automatically allowed.
  - Carves out only exact `denyWrite` exceptions from the home `~/.ssh` denial (`config`, `authorized_keys`, `known_hosts`, `allowed_signers`, and standard `.pub` public keys). Each `~/.ssh` exception requires an existing regular file at the configured path, with no symlinks or hard links. Project `.ssh` stays denied unless it is the actual home `.ssh` directory.
  - Allows read-only (`allowRead`) access to non-credential Git and system SSH client configuration files needed by `git commit` and `git push` (`~/.gitconfig`, `~/.config/git/config`, `~/.config/git/ignore`, `~/.config/git/attributes`, `~/.gitignore`, `~/.gitignore_global`, `~/.gitattributes`, `/etc/gitconfig`, `/etc/ssh/ssh_config`, `/etc/ssh/ssh_config.d`, and `/etc/ssh/ssh_known_hosts`) while keeping `~/.git-credentials`, `~/.config/git/credentials`, and SSH keys denied (and generically withholding built-in `allowRead` grants that involve hardlinks, special files, cyclic symlinks, or targets under any non-root restricted path or delegated restriction).
  - Marks this extension's own global and project configuration files (`~/.pi/agent/config/permission-groups.json` and `./.pi/config/permission-groups.json`) and `~/.pi/agent/state/permission-groups/trusted-projects.json` as `denyWrite` so they remain readable while writes are denied.
- **Built-in `review` chain (`default.review`):** `default.review` contains only `{ "pi2.nvim": {} }` and does **not** enable `ai-reviewer`. To use `ai-reviewer`, enable it manually in your own group's `reviewerChains` (see [Built-in `ai-reviewer`](#built-in-ai-reviewer)).
- **Credential denial limits:** This is not a recursive credential-name filter—nested credentials and differently named files (such as `./service/.env` or `./.env.staging`) need explicit rules. A broad custom grant does not replace a more specific shipped credential denial. An equally specific project rule can win only when the project's current config hashes are trusted in `trusted-projects.json`, and independent confinement checks still apply.

## Slash Command

The `/permission-groups` slash command inspects active rules, adds temporary session overrides, toggles enforcement modes, and dispatches registered subcommands:

```text
/permission-groups get [<type>[.<subtype>] [<pattern> [<param-pattern>]]]
/permission-groups set <type>[.<subtype>] [<pattern> [<param-pattern>]] <yolo|enforce|allow|deny|ask|allowRead|denyWrite|<chain>|<group>.<chain>|<type>|<group>.<type>|...>
/permission-groups <yolo|enforce>
/permission-groups ai-reviewer [audit]
```

### Enforcement Toggles

Use `yolo` (enforcement off) or `enforce` (enforcement back on) either globally or on a bare `<type>[.<subtype>]` via `set` (`yolo` and `enforce` are not accepted when a `<pattern>` is supplied):

| Command arguments | Effect of `yolo` |
| --- | --- |
| `set tool yolo\|enforce` | Skip tool rule decisions, tool approvals, and pi2.nvim diff review. |
| `set sandbox.filesystem yolo\|enforce` | Skip sandbox path checks and filesystem prompts. |
| `set sandbox.network yolo\|enforce` | Disable domain checks, Unix socket restrictions, and the built-in proxy for confined shell calls. |
| `set userShell yolo\|enforce` | Run operator `!`/`!!` outside the sandbox. |
| `set sandbox yolo\|enforce` | Turn off both sandbox resource layers together. |
| `set <custom-type> yolo\|enforce` | Turn off enforcement for an extension-registered policy type. |
| `yolo\|enforce` | Turn off all three built-in layers (`tool`, `sandbox.filesystem`, `sandbox.network`) together. |
| `ai-reviewer [audit]` | Open the redacted `ai-reviewer` audit log (scrollable TUI overlay, or opened in Neovim under `pi2.nvim`). |

`enforce` resumes the selected layers while keeping their existing session rules and grants.

- **Tool-only YOLO:** Sandboxed tools still run under the selected sandbox. This is not equivalent to a configured `allow` bypass.
- **One resource layer off:** The remaining layer still applies to confined shell calls if enabled and still requires a working OS backend. Shell calls never fall back to unwrapped execution. With filesystem YOLO active, inline filesystem requests cannot grant access.
- **Both resource layers off:** Original shell and search tools follow ordinary tool policy, and confined aliases do not run. Even with all three layers off, Pi's own tool validation and other extensions still apply.
- **Operator shell toggle:** `set userShell yolo` skips configured `userShell` rules so operator `!`/`!!` shells run outside the sandbox, and `set userShell enforce` restores configured `userShell` enforcement (honoring configured `allow`, `deny`, `ask`, reviewer chains, or a `sandbox` group). Neither `userShell` mode affects agent `bash` or `powershell`, and global or `sandbox` aggregate toggles do not reset it. With both sandbox resource layers off, operator shells run unwrapped regardless of `userShell`. Starting or reloading the session restores `userShell` enforcement.

### Inspecting Rules (`get`)

Query the active policy dynamically (including the current session layer, group delegations, and untrusted project clamping) without changing state:

```text
/permission-groups get
/permission-groups get <type>[.<subtype>]
/permission-groups get tool <tool-pattern> [<param-pattern>]
/permission-groups get sandbox.filesystem <path-pattern>
/permission-groups get sandbox.network <domain-pattern>
/permission-groups get sandbox.unixSockets <path-pattern>
/permission-groups get sandbox.unauthenticatedSocksProxy <listener-endpoint-pattern>
/permission-groups get <custom-type> [<pattern> [<param-pattern>]]
```

- **Bare `get` and `get <type>[.<subtype>]`:** Bare `get` shows the active `defaultGroup` and all enforcement modes; `get tool`, `get sandbox`, `get userShell`, and `get <custom-type>` show that scope's enforcement mode and effective target/definition.
- **Concrete inputs and glob patterns:** `<pattern>` and `<param-pattern>` accept both concrete runtime values (e.g. `get tool bash "git push origin main"`, `get sandbox.filesystem ./.env`, `get sandbox.network api.example.com`) and glob/wildcard patterns (e.g. `get tool bash "git status *"`, `get sandbox.filesystem "./src/*.secret"`, `get sandbox.network "*.sub.example.com"`).
- **Exact provenance:** Output reports the resolved target, the exact matched rule key and raw target, the declaring group, and the source file path with 1-based line number (or `in session` / `extension-registered` / `built-in default`), plus any `via:` delegation hops and `clamped from:` notices when untrusted project loosening was clamped. For `sandbox.filesystem`, both `read` and `write` outcomes are displayed whenever they resolve differently (e.g. `allowRead` or `denyWrite`).

### Session Rules (`set`)

Add temporary rules for the current session without editing policy files. `set` supports every target and routing form accepted in `permission-groups.json` with the exact same semantics:

```text
/permission-groups set tool <tool-pattern> [<param-pattern>] <target>
/permission-groups set userShell <target>
/permission-groups set sandbox <target>
/permission-groups set sandbox.filesystem [<path-pattern>] <target>
/permission-groups set sandbox.network [<domain-pattern>] <target>
/permission-groups set sandbox.unixSockets [<path-pattern>] <target>
/permission-groups set sandbox.unauthenticatedSocksProxy [<listener-endpoint-glob>] <target>
```

Examples:

```text
/permission-groups set tool read "release notes/**" default.sandbox
/permission-groups set tool bash 'git push *' deny
/permission-groups set tool bash review
/permission-groups set tool bash tool
/permission-groups set userShell default.sandbox
/permission-groups set sandbox.filesystem "release notes/**" allowRead
/permission-groups set sandbox.network '*.example.com' allow
/permission-groups set sandbox deny
```

- **Full configuration routing parity:** `<target>` accepts terminal actions (`allow`, `deny`, `ask`, plus `allowRead` and `denyWrite` on `sandbox.filesystem`), bare or group-qualified reviewer chains (`review`, `default.review`, `<group>.<chain>`), cross-type routes (`sandbox` / `<group>.sandbox` on supported tools and `userShell`; valid custom policy types on `userShell`, `sandbox.network`, and `sandbox.unauthenticatedSocksProxy`), and same-type delegations (`<group>.<type>`, as well as bare `<type>` such as `set tool bash tool`, `set userShell userShell`, or `set sandbox sandbox` routing to `<defaultGroup>.<type>`).
- **Quoting and patterns:** Supply one pattern (and optional `<param-pattern>` for `tool`) per command. Wrap patterns containing whitespace in single or double quotes; quotes are stripped before matching while preserving glob characters. Passing `""` targets the universal fallback key; omitting `<pattern>` on `sandbox` or `sandbox.<subtype>` applies the configuration string shorthand (e.g. `set sandbox allow` or `set sandbox.filesystem allowRead`).
- **Updating rules:** Reusing the same key updates that session rule in place. For a tool selector, supplying `<param-pattern>` adds or updates that argument entry; switching between a whole-tool rule and an argument map replaces the previous form. Within the session layer, more specific session patterns win over less specific session patterns (including `""` fallbacks).

Session rules win over configured rules, **including protected global denies and untrusted project clamping**, with these limits:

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
- **Owned vs. unowned canonical routes:** When owned, the canonical tool accepts `sandboxAccess` and does not redirect to `sandbox_*`. When not owned, canonical calls whose tool policy resolves to a `sandbox` group or `ask` (or with tool enforcement off) under an active sandbox layer are blocked and redirect to the corresponding `sandbox_*` alias with its registered parameter schema, without telling the model to retry the canonical tool. An explicit tool `allow` bypasses the sandbox and lets the canonical tool run unconfined.
- **Always-available aliases:** All 11 supported tools (`bash`, `powershell`, `grep`, `find`, `ls`, `read`, `write`, `edit`, `fffind`, `ffgrep`, `fff-multi-grep`) always expose `sandbox_*` aliases regardless of canonical ownership (each FFF tool is supported only when that tool exists in the tool registry). With the relevant layers off, known owners follow ordinary tool policy. Neither route falls back to unconfined execution when required confinement is unavailable.
- **OS isolation vs. native path checks:** Guarded shell and search tools use the same checks as their stock aliases, and both routes follow the original tool's policy. `ls` and the file tools (`read`, `write`, `edit`) use native path checks rather than OS process isolation; these checks are not atomic protection against concurrent filesystem changes.
- **Pi 1.8.0 ownership limitation:** The SDK can label custom tools supplied through `baseToolsOverride` as `builtin`, so this extension cannot distinguish them from stock tools and may replace them. Registry ownership checks are best-effort because the public API does not attest which implementation Pi retained for dispatch. Model runs must wait for startup binding or reload to finish—starting a run from discovery or before awaiting bind/reload is unsupported. Peers are expected to finish registering guarded canonical and `sandbox_*` names by the end of discovery; peer registrations after discovery (including in a later `before_agent_start` handler) are unsupported.
- **Unsupported routes for sandbox group targets:** Configuring a `sandbox` group target for tool selectors without a supported downstream sandbox route (such as `codemode`, arbitrary extension tools, alias names, or globs) is a configuration error. For FFF tools (`fffind`, `ffgrep`, `fff-multi-grep`), routing to a `sandbox` group is valid in configuration and routes through their `sandbox_*` aliases rather than their original tool names.

### Alias Availability and Options

- **Policy inheritance:** Each alias follows the original tool name's policy and named sandbox. A filesystem approval for an alias does not authorize the canonical route, or vice versa. An `allow` on the original tool skips the alias's tool prompt, not its sandbox.
- **Selection and activation:** All 11 supported tools (`bash`, `powershell`, `grep`, `find`, `ls`, `read`, `write`, `edit`, `fffind`, `ffgrep`, `fff-multi-grep`) always have `sandbox_*` aliases provided regardless of canonical ownership (each FFF tool is supported only when it exists in the tool registry). An alias is offered alongside an eligible selected original, or you can select it on its own (for example, `pi --tools read,sandbox_bash`). Pi's allowlist and exclusions still apply—the extension never activates excluded originals or overrides occupied aliases.
- **Fail-closed behavior:** Aliases fail closed without active enforcement or a working backend; companion aliases additionally require their verified original implementation.

| Alias | Options and behavior |
| --- | --- |
| `sandbox_bash`, `sandbox_powershell` | Stock arguments (plus `sandboxAccess`), timeouts, and results. Execution uses the OS sandbox. |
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

- **Automatic discovery:** Companion search extensions are discovered lazily from the tool registry (`sourceInfo.path`) when `grep`, `find`, `fffind`, `ffgrep`, or `fff-multi-grep` is encountered. No `permission-groups.json` path setting is needed, and extensions loaded after `pi-permission-groups` or registering tools dynamically are discovered automatically.
- **Identity pinning:** For any discovered companion entry, `sourceInfo.path` must be an absolute path to a canonical regular file outside the current workspace. Its file identity (`realpath`, device, inode, size, and ctime) is pinned on first discovery. If the file is modified, replaced, symlinked, or falls inside the workspace, trust is rejected or revoked and the worker refuses to run it.
- **Pi2 search (`sandbox_grep`, `sandbox_find`):** Reuses a foreign search tool's options and implementation (such as Pi2's `extensions/search-tools.ts`) inside the confined worker once verified. With filesystem confinement required, use these aliases for companion search—if a Pi2 search owner cannot be verified, the extension will not substitute stock search. With filesystem confinement off, canonical searches follow ordinary tool policy. Pi2 does not replace the built-in `ls` tool.
- **FFF search (`sandbox_fffind`, `sandbox_ffgrep`, `sandbox_fff-multi-grep`):** Discovers and pins the entry from `sourceInfo.path` (validating `package.json` when loaded from `@ff-labs/pi-fff`, and falling back to Pi's global `@ff-labs/pi-fff` installation outside the workspace when `sourceInfo.path` is omitted), exposes the corresponding aliases for whichever FFF tools exist in the registry, and runs the pinned implementation inside the confined worker. Project-local installations and lookalike files inside the workspace are never loaded.
- **Framed output only:** Companion searches return only their per-call framed result or error. Worker stdout carries the protocol, stderr can contain private or unrelated runtime output, and a retained worker's exit status is not a per-call exit code—none of those process streams or exit statuses are shown.
- **Platform and privacy:** Companion workers (`pi2.nvim` `sandbox_find`/`sandbox_grep` and `sandbox_ff*`) are supported on **both macOS and Linux**. Workers load only the verified extension after OS confinement is active. Denied file contents are protected, though directory enumeration can still expose denied filenames or counts. On macOS, workers use exact-filesystem snapshots and can retain an FFF worker across calls when no temporary filesystem grants are active. On Linux, workers use standard bind-mount confinement and run per call without retaining workers across calls.
- **Policy checks:** Aliases share the same `sandboxAccess` schema on all platforms (shell tools accept `filesystem`, `unixSockets`, and `unauthenticatedSocksProxy`; non-shell confined tools accept `filesystem`), reject unsupported confinement before requesting access, and never substitute an unconfined call. Path policy is checked before launch or reuse and before results are returned. On macOS, policy paths that resolve through aliases, as well as filesystem grants or restrictions that require globs, are rejected.
- **Runtime rules:** On macOS, the runtime renders read and write rules from the same validated exact-filesystem path snapshot without re-resolving paths; denies take precedence and protect denied paths and their ancestors from moves, while verified public SSH files remain exact-file read exceptions. On Linux, standard bind-mount confinement applies per call.
- **FFF workspace:** FFF indexes the whole workspace in a private worker rather than an ambient database. Start Pi outside your home directory and the filesystem root; only workspace-relative path constraints are supported.
- **Cursors:** On macOS, you can reuse a cursor with the same tool and arguments while an FFF worker is retained (when no temporary grants are active). Cursors expire on worker exit, a change in owner, workspace, or effective permissions, or idle timeout. On Linux (and whenever temporary grants are active), workers are not retained across calls, so returned cursors are not reusable.

### Operator Shell (`!` and `!!`)

Pi's operator shell is controlled by the `userShell` policy type (default entry `default.userShell`, which routes to `sandbox`). When omitted on a custom `defaultGroup`, it defaults to `sandbox` (that group's `sandbox` policy, or an empty sandbox defaulting to `review`—never implicitly `default.sandbox`). It applies the active sandbox layers without requesting agent tool approval. `!!` still excludes output from agent context.

| `userShell` value | Effect |
| --- | --- |
| `<group>.sandbox` or `sandbox` | Wrap without prompting under that `sandbox` policy (bare `sandbox` routes to the referencing group's `sandbox`; explicit `<group>.sandbox` routes to that exact group). |
| `<chain>` or `<group>.<chain>` (e.g. `review`, `default.review`) | Invoke the named [reviewer chain](#reviewers) from `groups.<groupName>.reviewerChains`, falling back through its reviewers in order to `ask`. |
| `ask` | Prompt for single-command approval (`Allow` / `Deny`); on `Allow`, still run confined inside the sandbox. |
| `deny` | Block. |
| `allow` | Run outside the sandbox. |
| `<group>.userShell` | Delegate to another visible `userShell` policy. |
| `<group>.<customType>` or `<customType>` | Route to a custom API-registered policy type (bare `<customType>` routes to the referencing group's `<customType>`), passing `{ command, cwd }`. |

- **Validation and precedence:** Configuring `userShell` as `allowRead` or `denyWrite`, or routing it (directly or indirectly) to `tool` or `<group>.tool`, is a configuration error. Session operator-shell toggles keep their priority.
- **Unavailable approval or confinement:** The command never falls back to unwrapped execution. Network access that requires a separate approval is denied unless an existing session host grant covers it—there is no second prompt.

### Sandbox Resource Rules

In a group's `sandbox` entry, the value can be either an object of per-resource entries (`network`, `filesystem`, `unixSockets`, `unauthenticatedSocksProxy`) or a shorthand string. Likewise, each resource key inside an object-valued `sandbox` can be either a pattern-to-target map or a shorthand string:

| Form | Behavior |
| --- | --- |
| `sandbox: "<action>"` (`allow`, `deny`, `ask`) | Applies as the broadest catch-all across all four resources (`network: "*"`, `filesystem: "/"`, `unauthenticatedSocksProxy: "127.0.0.1:*"`, and a catch-all `unixSockets` wildcard). `allowRead` and `denyWrite` are rejected here. |
| `sandbox: "<group>.sandbox"` | Delegates all four sandbox resources to that visible `sandbox` policy via `""`. |
| `sandbox.<resource>: "<action>"` | Applies as the broadest catch-all for that resource. `allowRead` and `denyWrite` are accepted on `filesystem` and rejected at parse time on `network`, `unixSockets`, and `unauthenticatedSocksProxy`. |
| `sandbox.<resource>: "<group>.sandbox"` | Delegates that resource to the named visible `sandbox` policy via `""` (for example, `"network": "default.sandbox"` or `"filesystem": "default.sandbox"`). |
| `sandbox.<resource>: { ... }` | Pattern-to-target map accepting `allow`, `deny`, `ask`, another visible `sandbox` policy target (and `allowRead` / `denyWrite` on `filesystem`). |

- **No implicit fallback for omitted resources:** Any omitted resource key (`network`, `filesystem`, `unixSockets`, `unauthenticatedSocksProxy`) does **not** fall back to `"default.sandbox"` or the active global group. Unmatched lookups default to `review` across all four resources (Unix sockets are omitted from OS allowlists unless explicitly allowed; unauthenticated SOCKS requests go through `review` / approval unless explicitly allowed or denied). Delegate explicitly using shorthand or `""` (for example, `"network": "default.sandbox"`, `"network": { "": "default.sandbox" }`, `"filesystem": { "": "default.sandbox", "/**": "allowRead" }`, or `"sandbox": "default.sandbox"`).
- **Action semantics:** Inside `sandbox` policies, `allow` grants the matching resource check (for `filesystem`, both reads and writes), `ask` prompts, and `deny` blocks. `allowRead` and `denyWrite` are reserved `filesystem`-only actions: both permit reads (`allow`), while for writes `allowRead` defers to the remaining rules (the most specific matching remaining rule wins, or `review` if none matches) and `denyWrite` denies write access directly without checking other policies. Using `allowRead` or `denyWrite` on `tool`, `userShell`, or non-`filesystem` sandbox resources is a configuration error.
- **Selected sandbox policy:** When a `tool` rule routes directly to a `sandbox` policy, that sandbox policy is evaluated for the call; otherwise the active `defaultGroup`'s `sandbox` policy is used. Resource references act as gates; the deciding resource pattern determines specificity. Tool and sandbox approvals remain separate.

#### Network (`network`)

- **Patterns:** Use an exact hostname/address, `*.example.com` (subdomains at any depth, excluding the apex; requires at least two labels after `*.`), or `""` for fallback (group name or terminal action). In object maps and session rules, bare `"*"` is accepted **only** for `"deny"`—mirroring `@brglng/sandbox-runtime`'s `deniedDomains` vs. `allowedDomains` schema—and is rejected for `allow`, `ask`, or group names. Bare `"**"` is always rejected. Use string shorthand (`"network": "allow"`, `"ask"`, or `"deny"`) or `""` for catch-all actions.
- **Precedence:** Exact matches beat longer suffixes, which beat the catch-all.
- **Syntax:** Use ASCII hostnames (punycode for internationalized names). Ports, URL schemes, paths, and other wildcard syntax are not supported.
- **Built-in:** The shipped `"network": "review"` rule in `default.sandbox` routes otherwise-unmatched valid destinations through the configured `review` chain (falling back to interactive approval) instead of permitting them automatically.
- **Approval:** Configured `ask` rules still require approval, and an unavailable approval route means denial. A session grant covers only the exact host.

#### Filesystem (`filesystem`)

- **Paths:** Use literal paths (a directory covers its subtree), append `/**` to name a subtree explicitly, use glob patterns (`*`, `**`, `?`, `[...]`, including globs with trailing `/**` such as `src/*/**`), or use `""` for fallback (group name or terminal action, including `allowRead` and `denyWrite`). Paths may be absolute, project-relative, start with `~/`, or start with an allowlisted `${VAR}` / `${VAR}/...` prefix when `VAR` is explicitly listed in the declaring group's `allowedEnvironmentVariables`. Arbitrary unallowlisted or non-prefix variable substitution and `..` are not supported. These restrictions do not affect `tool` argument globs.
- **Precedence:** For literal rules, the closest matching ancestor wins, and the built-in root catch-all ranks last. Supported rich globs outrank literal ancestors and are ranked by glob specificity. A denial on any resolved path spelling blocks access.
- **Native checks:** Native tools also check filesystem identity for aliases, including existing parents of new paths, and conservatively honor restrictions when an unresolved spelling may be an alias.

See [Platform Support and Requirements](#platform-support-and-requirements) for OS confinement behavior across macOS, Linux, and Windows.

#### Unix Sockets (`sandbox.unixSockets`)

With the network layer active, Unix sockets are blocked unless a rule explicitly permits access.

- **Patterns:** Use a concrete socket path, an explicit subtree ending in `/**` (such as `/path/to/dir/**`), or `""` for fallback (group name or terminal action). Bare `"*"`, `"**"`, `"/**"`, and other glob patterns are rejected in object maps; use string shorthand (`"unixSockets": "allow"|"deny"|"ask"`) or `""` for catch-all rules.
- **macOS:** With a capable runtime, a literal allows one socket path, and the pinned runtime also supports explicit `/**` subtrees. Relative paths resolve against the project and `~/` against home. Aliased paths and subtree grants with denied descendants that the backend cannot represent are rejected. Literal sockets outrank subtrees, and narrower matching subtrees outrank broader ones.
- **Linux, Android, and Windows:** Unix sockets cannot be granted by path.
- **Catch-all (`allowAllUnixSockets`):** When a string-valued `sandbox` or `sandbox.unixSockets` resolves Unix sockets to `allow`, the runtime enables `allowAllUnixSockets` on both macOS and Linux (on Linux, this also unblocks `AF_VSOCK`). Any overlapping explicit `deny` or `ask` Unix socket rule is rejected because the backend allowlist cannot carve out a denial inside an all-sockets grant.
- **Rules:** `allowRead` and `denyWrite` are valid only for filesystem rules—resolving a Unix socket rule to `allowRead` or `denyWrite` is a configuration error (allowing a socket does not make its protocol read-only). User-configured rules do not support environment patterns and are not silently omitted.
- **Shipped SSH agent exception:** The host Pi process's `SSH_AUTH_SOCK` is explicitly listed in the shipped group's `allowedEnvironmentVariables`. It must name an existing socket at an absolute, unaliased path and is evaluated independently of `sandbox.filesystem` (only `sandbox.unixSockets` rules and socket verification apply). An unset or unusable value, a `sandbox.unixSockets` restriction, or a backend without exact socket support omits only this shipped exception, and the rule never injects the variable into isolated tool environments.
  - **Security note:** Agent socket access lets sandboxed commands request signatures with keys loaded in the agent—use an agent containing only keys you intend to delegate. The default does not grant private-key reads or direct outbound networking. Git over SSH still requires a proxy-capable transport and trusted host keys (for example, in the permitted `known_hosts` file).

#### Unauthenticated SOCKS (`sandbox.unauthenticatedSocksProxy`)

These rules match the runtime-owned host listener `127.0.0.1:<assigned-port>`, not the requested destination.

- **Endpoints:** Use a literal (`127.0.0.1:45678`), a loopback listener glob (`127.0.0.1:*` or `127.0.0.1:45[0-9]??`), or `""` for fallback (group name or terminal action). Supported operators are `*`, `?`, and simple digit classes. `localhost:` normalizes to `127.0.0.1:` without a DNS lookup. Both host and port are required; bare `"*"` and `"**"` are rejected in object maps (use string shorthand or `""` for a catch-all rule).
- **Migration:** Destination-only patterns such as `*.example.com` are rejected. Move them to `sandbox.network` and add a separate listener rule only if you intend to permit no-auth access.
- **Listener by platform:** macOS uses the host listener directly. On Linux, the workload's namespace-local listener (port 1080) forwards through a Unix socket bridge; rules still match the assigned host endpoint, not port 1080 or the bridge socket path.
- **Shipped rule:** On capable macOS and Linux runtimes, `"${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}": "allow"` permits the managed listener. This whole-pattern variable must appear in the declaring group's `allowedEnvironmentVariables`. It resolves only from the runtime's listener, never from or into a process environment. Session rules use literal endpoints or globs, not variables.
- **Precedence and network interaction:** For a verified no-auth CONNECT listener, one ranked endpoint decision is chosen: exact literals outrank the runtime variable, which outranks globs (ranked by more literal characters, then fewer wildcards), with the same session override and tie-breaks.
  - A missing SOCKS decision defaults to `review`; SOCKS `ask` or `review` invokes the reviewer chain / listener approval prompt (unless an equally or more specific `sandbox.network` rule denies `127.0.0.1`); SOCKS `deny` or an unknown listener blocks unauthenticated access.
  - A SOCKS `allow` permits the listener unless an equally or more specific configured `sandbox.network` rule for its host applies (an exact network host ties an exact SOCKS endpoint; network `*` is less specific than an endpoint rule).
  - When a `sandbox.network` rule wins, `deny` blocks the no-auth CONNECT, `allow` permits the listener, and `ask` prompts for listener approval.
- **Approval scope:** **Allow** applies to one CONNECT. **Allow in this session** applies only to the same SOCKS selector, winning network `ask` rule, and tool policy scope—this can include a new verified managed port if the same selector still matches, but an exact port never authorizes another port. Neither choice approves the requested destination, and a live denial overrides earlier approval.
- **Requiring authentication:** To require authentication on every managed port, allowlist `PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT` in the declaring group and set its whole-pattern selector to `deny`. A configured endpoint glob does not outweigh the shipped runtime selector, though an exact endpoint rule still outranks it.
- **Scope and runtime notes:**
  - No-auth applies to any client that can reach the loopback listener, not just sandboxed commands. It does not grant direct network access—destinations must still be independently authorized by `sandbox.network`.
  - HTTP authentication and external or upstream proxies are unaffected. Authenticated SOCKS connections use ordinary destination authorization, not this listener gate.
  - Running listeners recheck policy after independent destination authorization without opening another listener prompt.
  - Requires sandbox runtime 0.0.86. Linux Git over SSH uses HTTP CONNECT rather than this optional SOCKS authentication path, and Linux cannot use the macOS SSH-agent socket grant.

#### Allowing Git over SSH in Custom Configs

Because omitted `sandbox` resources never implicitly fall back to `default.sandbox`, if you want to allow Git over SSH in your own config group, you must either **explicitly delegate** the corresponding resource kinds (`filesystem`, `unixSockets`, `unauthenticatedSocksProxy`, and optionally `network`) to `default.sandbox` (or another group that delegates to `default.sandbox`), **or** write the explicit rules yourself.

Option 1 — Delegate the required resources to `default.sandbox` (or a base group that delegates to `default.sandbox`) and allow your Git host in `sandbox.network` (because built-in `${SSH_AUTH_SOCK}` is evaluated independently of `sandbox.filesystem`, `"/**": "allowRead"` is not needed):

```json
{
  "defaultGroup": "work",
  "groups": {
    "work": {
      "tool": { "": "default.tool" },
      "sandbox": {
        "network": { "": "default.sandbox", "github.com": "allow" },
        "filesystem": "default.sandbox",
        "unixSockets": "default.sandbox",
        "unauthenticatedSocksProxy": "default.sandbox"
      }
    }
  }
}
```

Option 2 — Write the explicit rules yourself without delegating to `default.sandbox` (note that `${SSH_AUTH_SOCK}` is only supported in the shipped `default.sandbox` group, so self-written `unixSockets` rules on macOS must use a literal unaliased socket path or `<path>/**` subtree, and `${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}` must be listed in `allowedEnvironmentVariables`):

```json
{
  "defaultGroup": "work",
  "groups": {
    "work": {
      "allowedEnvironmentVariables": ["PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT"],
      "tool": { "": "default.tool" },
      "sandbox": {
        "network": { "github.com": "allow" },
        "filesystem": {
          "/**": "allowRead",
          "./**": "allow",
          "~/.ssh": "deny",
          "~/.ssh/known_hosts": "denyWrite"
        },
        "unixSockets": {
          "/private/tmp/ssh-agent/**": "allow"
        },
        "unauthenticatedSocksProxy": {
          "${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}": "allow"
        }
      }
    }
  }
}
```

### Platform Support and Requirements

Sandbox key syntax and platform semantics align with `@brglng/sandbox-runtime`:

| Resource / key pattern | macOS (Seatbelt) | Linux / Android (bubblewrap) | Windows (`srt-win` / `mxc`) |
| --- | --- | --- | --- |
| `sandbox.filesystem` literal path or trailing `/**` | Native Seatbelt `subpath` rules (covers path and subtree) | Native bind mounts (`--bind`/`--ro-bind`) and `tmpfs`/`/dev/null` masks | Concrete normalized paths with ACL / sandbox rules |
| `sandbox.filesystem` `*`, `**`, `?`, `[...]` (including globs with trailing `/**` such as `src/*/**`) | Live Seatbelt `regex` rules (dynamically matches new files); `deny`/`ask` globs also cover their subtrees | Expanded at launch time by walking the static base directory into existing concrete paths (launch-time snapshot) | Only `*` and `?` are glob metacharacters (`[` and `]` are literal filename characters); expanded case-insensitively at launch time |
| `sandbox.network` exact host, `*.example.com`, bare `*` (`deny` only), string shorthand | Proxy-based host filtering (`*` is `deniedDomains`-only; `**` rejected) | Proxy-based host filtering (`*` is `deniedDomains`-only; `**` rejected) | Proxy-based host filtering (`*` is `deniedDomains`-only; `**` rejected) |
| `unixSockets` literal path, `/dir/**`, string shorthand | Literal (`allowUnixSocketPaths`), subtree (`allowUnixSockets`), or catch-all (`allowAllUnixSockets`); bare `*`/`**` rejected | Per-path grants rejected (`seccomp` cannot filter by path); string shorthand `allow` enables `allowAllUnixSockets` (also unblocks `AF_VSOCK`); bare `*`/`**` rejected | Per-path grants rejected; bare `*`/`**` rejected |
| `unauthenticatedSocksProxy` `127.0.0.1:<port>`, `127.0.0.1:*`, string shorthand | Matches host loopback listener (`*`, `?`, digit classes); bare `*`/`**` rejected | Matches assigned host loopback listener behind namespace bridge; bare `*`/`**` rejected | Not used (no scoped unauthenticated SOCKS listener path); bare `*`/`**` rejected |
| `""` in any sandbox resource map | Universal fallback (group names or terminal actions; `allowRead` and `denyWrite` on `filesystem`) | Universal fallback (group names or terminal actions; `allowRead` and `denyWrite` on `filesystem`) | Universal fallback (group names or terminal actions; `allowRead` and `denyWrite` on `filesystem`) |

- **Platform glob semantics:** Sandbox filesystem glob resolution follows the running platform's sandbox backend rules. On POSIX platforms (macOS, Linux, Android), `*` matches within one path segment, `**` spans path segments (`**/` matches zero or more directories), `?` matches one non-separator character, and `[...]` matches a character set (`^`, `!`, `*`, and `?` are literal members inside `[...]`, and invalid or unclosed brackets are treated as literal text). On macOS, `deny`/`ask` globs cover their subtrees without widening `allow`/`allowRead` read grants. On Windows, `[` and `]` are literal characters and only `*` and `?` trigger glob expansion.
- **macOS globs:** The runtime rejects conflicting glob overlap, grants that may intersect a deny, and read-only rules that conflict with narrower write grants.
- **Linux / Android mounts:** Because bubblewrap cannot evaluate regexes at runtime, globs are expanded against the filesystem at launch time. New host paths outside a mounted denial are not continuously monitored until a new launch. Verified SSH files and supported read-only snapshots are mounted read-only without exposing the rest of the directory.
- **All backends:** A named filesystem branch combining a rich glob with another path pattern must have a provably representable intersection with its gates—an identical glob or an enclosing literal ancestor gate is supported, whereas a partially overlapping or ambiguous gate that would require a new pattern is rejected at compilation. An `allow` inside a literal denied subtree is rejected where precedence cannot be preserved, except for the verified built-in exact public SSH files and supported Linux/Android snapshots above. Restrictions that conflict with required runtime paths fail closed, and unrepresentable policy never silently falls back to weaker permissions.

#### OS Backend Requirements

OS confinement uses `@brglng/sandbox-runtime`. When the runtime reports that it cannot start a confined call, the extension never retries it unsandboxed.

- **macOS:** Requires a functioning `sandbox-exec` and a runtime with trusted absolute bootstrap executables.
- **Linux:** Requires a runtime that statically verifies the system `bwrap` and uses it at launch, absolute system helpers from `/usr/bin` or `/bin`, and its bundled seccomp helper. `socat` is required even in filesystem-only mode. With network enforcement active, bridges start with a fixed shell and environment; the workload shell and its environment (including `PATH`) are introduced only after the socket filter is installed.
- **Linux filesystem-only mode (`set sandbox.network yolo`):** The runtime must support turning off Unix socket blocking without dropping filesystem confinement.
- **Android / Termux:** Confined launches require the trusted Linux bootstrap; there is no alternate Termux trust configuration.
- **Repository project policy on Linux:** When using this repository's project policy on Linux, both writable checkout roots must exist: `~/github/brglng/pi-permission-groups` and `~/github/brglng/sandbox-runtime`.

### Shell Access

- **Reads:** Under the shipped default policy, root read resolves to `ask` (see [Backend Limits on Grants](#backend-limits-on-grants)), so a confined shell cannot launch until you either approve `{ "path": "/", "kind": "read" }` via `sandboxAccess.filesystem` or configure an explicit root read rule (such as `"/**": "allowRead"`). Once root read is permitted, the shell can read ordinary paths outside the project; current backends cannot enforce a general `ask` rule for all reads outside the workspace, so configure specific path restrictions instead.
- **Writes:** The shell needs an allowed path, except for runtime scratch space (such as `/tmp/agents`) and required devices. The shipped `default.sandbox` group does not grant writes to `/tmp` (or `/private/tmp` on macOS) beyond runtime scratch paths; add explicit `"/tmp": "allow"` (and `"/private/tmp": "allow"` on macOS) in your own group if you want shells to write freely in `/tmp`. Explicit restrictions must still be enforced or execution is refused. These exceptions apply only to shell calls, not native path tools.
- **Denials and 3-tier retry guidance:** OS filesystem, Unix socket, and unauthenticated SOCKS proxy denials do **not** synchronously open an approval dialog (except live unauthenticated SOCKS `CONNECT` when not pre-declared). On both macOS and Linux, when the sandbox executor fails or denies access, the tool surfaces capability-aware 3-tier diagnostics:
  - **Tier 1 (Exact):** Verified kernel/proxy denials (`kernel-denial` for filesystem or macOS Unix sockets; `proxy-denial` for unauthenticated SOCKS endpoints) with ask/review-eligible `sandboxAccess` suggestions (never suggesting hard `deny` or already-granted resources).
  - **Tier 2 (Fuzzy):** Advisory hints when exact paths/endpoints are unavailable (e.g., Linux `possible-blocked-write` path hints, Linux `possible-blocked-unix-socket`, or `possible-blocked-unauthenticated-socks`) with platform-appropriate `sandboxAccess` retry guidance.
  - **Tier 3 (No diagnostics):** When a command fails and the backend reports `'none'` capability for a resource whose policy does not already unconditionally allow it, the tool informs the model that diagnostics are unavailable and how to retry with `sandboxAccess` and a concrete `reason` so the user/reviewer can judge (omitted when the backend supports exact/fuzzy diagnostics and no denial occurred).
  - Every failure also includes the executor error code/message (if any), a partial side-effects warning, retry/alias instructions (retry the same owned tool with `sandboxAccess`, or call `sandbox_*` if not owned), and the destination tool's full registered parameter schema.
  Check for partial side effects and retry only if safe. See [Requesting Sandbox Access](#requesting-sandbox-access) for how `sandboxAccess` requests are evaluated and passed to the executor.
- **Diagnostic limits:** macOS kernel records may be unavailable or incomplete, and Linux write-attempt / socket records are advisory rather than verified denials. When the OS wrapper and command share an exit status and stderr without a separate trusted diagnostic, the extension cannot tell which failed and returns the ordinary tool result (plus Tier 3 guidance only when the backend reports `'none'` diagnostic capability for a restricted resource). A persistent search companion's stderr and exit status cannot authenticate a filesystem denial for an individual request.

### Requesting Sandbox Access

When you need sandbox permissions beyond what the active policy already allows, and the effective policy permits asking/reviewing, add `sandboxAccess` to the tool call:

```json
{
  "command": "git fetch",
  "sandboxAccess": {
    "filesystem": [{"path": "review.txt", "kind": "read", "reason": "Read local config"}],
    "unixSockets": [{"path": "/tmp/agent.sock", "reason": "Connect to SSH agent"}],
    "unauthenticatedSocksProxy": [{"endpoint": "${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}", "reason": "Use managed sandbox SOCKS proxy"}]
  }
}
```

- **`filesystem`** (all confined tools): array of `{ path, kind: "read" | "write", reason? }` with exact literal paths (no globs).
- **`unixSockets`** (shell tools only, requires active network enforcement): array of `{ path, reason }` with a required non-empty `reason`. On macOS, `path` must be an exact literal socket path below `"/"`. On Linux/Android, `path` must be `"*"` (Linux cannot filter Unix sockets by path; explain the expected socket/IPC in `reason`, and requests fail closed if any narrower `deny` rule exists).
- **`unauthenticatedSocksProxy`** (shell tools only, requires active network enforcement): array of `{ endpoint, reason }` with a required non-empty `reason`. `endpoint` must be `"${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}"`, `"127.0.0.1:*"` (`"localhost:*"`), or `"127.0.0.1:<port>"` (`"localhost:<port>"`). Pre-approved grants layer with live runtime `CONNECT` checks and still fail closed if the actual bound port hits a port-specific `deny` rule.

Tool approval and sandbox resource approvals are separate. `sandboxAccess` does not change how tool policy matches commands, search arguments, or operation paths, and is rejected on unconfined routes. When a tool call includes `sandboxAccess`, the extension evaluates policy (`deny` blocks, `review` runs the reviewer chain with `reason`, `ask` prompts in the extension with `reason`, `allow` proceeds) and passes approved requests straight to the sandbox executor without preflighting whether they will compile or succeed; if the executor fails again for any reason, the same retry/alias guidance is returned.

- **Confined shell calls:** Approval happens before launch for `filesystem`, `unixSockets`, and `unauthenticatedSocksProxy`. Each distinct `ask`/`review` request needs its own approval, while `allow` entries do not prompt. Shell directory grants cover their subtrees—prefer file requests where possible.
- **Confined `grep` and `find` (stock and Pi2 companion):** Accept one or more `sandboxAccess.filesystem` requests for ask-eligible paths (not limited to matching `input.path`, and allowed even when `path` is omitted).
- **Guarded `ls`, `read`, `write`, `edit` (canonical tools and `sandbox_*` aliases):** Accept `sandboxAccess.filesystem` requests (including `ls` with omitted `path` and `write` parent directories) using the tool's filesystem approval prompt.
- **Refusals:** Only `ask` / `review` access prompts—hard denies cannot be approved. A refused request stops the operation from running. Choosing **Deny with Reason** (in the Pi TUI/picker) or entering a custom answer in `pi2.nvim`'s `ask` float returns your reason to the agent.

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

- An effective filesystem-root read `deny`, or an unapproved root read `ask` (including the shipped default where `"/**": "allowRead"` is omitted). When root read resolves to `ask`, explicitly requesting `{ "path": "/", "kind": "read" }` via `sandboxAccess.filesystem` prompts in the extension and, once approved, satisfies the read-only root baseline without widening explicit denials; without an approved grant or an explicit `"/**": "allowRead"` rule, the compiler fails closed with `Failed path: "/"`. A wildcard delegation does not supply exact-file approval provenance for confined FFF.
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
- **Headless runs:** Route supported tools to a `sandbox` group (such as `"default.sandbox"`) to skip the tool prompt while keeping sandbox checks, use guarded tools or their `sandbox_*` aliases, and scope resource grants narrowly.

## Reviewers

Policy rules separate named reviewer chains from `"ask"`:

- `"ask"` opens the interactive permission prompt directly without invoking any reviewer (and is the only path that can grant session approvals).
- Any named reviewer chain declared inside a group's `"reviewerChains"` (`groups.<groupName>.reviewerChains.<chainName>`) can be referenced directly as a policy target (in `tool`, `userShell`, `sandbox`, or custom policy types) using either bare `"<chain>"` or explicit `"<group>.<chain>"`. The built-in `"default"` group provides `"default.review"` (`{ "pi2.nvim": {} }`).

Multiple named reviewer chains are configured under each group's `"reviewerChains"`:

```json
{
  "defaultGroup": "work",
  "groups": {
    "work": {
      "reviewerChains": {
        "aiReview": {
          "ai-reviewer": {
            "model": "openrouter/~typesafe/jev-latest"
          },
          "$": "review"
        }
      },
      "tool": {
        "write": "aiReview",
        "edit": "default.review"
      }
    }
  }
}
```

- **Group-scoped resolution:** Explicit `"<group>.<chain>"` always references that exact group's chain (for example, `"default.review"` or `"work.review"`). Bare `"<chain>"` resolves in the referencing group first (`<referencingGroup>.<chain>`), then falls back to the global default group's chain (`<globalDefaultGroup>.<chain>`), and finally to `"default.<chain>"`. When a referenced group uses bare `"<chain>"`, it resolves against the referencing group's namespace first, falling back to the global chain if the referencing group does not define it.
- **Declaration-order fallback to `"ask"`:** Reviewers inside a chain run in their declaration order. Whenever a reviewer returns `{ decision: "fallback", reason? }`, execution advances to the next reviewer; after the final reviewer (or for an empty chain `{}`), it always falls back to `"ask"`, showing the last fallback reason in the prompt.
- **Chain composition (`"^"` and `"$"`):** Inside any chain, `"^": "<chain>"` prepends another visible chain's reviewers before the current chain's reviewers, and `"$": "<chain>"` appends another visible chain's reviewers after them (both bare `"<chain>"` and explicit `"<group>.<chain>"` are supported; cycles and unknown chain names are rejected).
- **Namespaces & immutability:** Reviewer chain names are scoped under each group (`<group>.<chain>`) and cannot collide with built-in terminal actions (`allow`, `deny`, `ask`, `allowRead`, `denyWrite`), policy types (`<type>`), or `"allowedEnvironmentVariables"` / `"reviewerChains"`, while reviewers remain global in a separate namespace. Groups and their reviewer chains are immutable across layers. Built-in/registered reviewers and global chains are visible to project configs.
- **One-time approval & fail-closed:** A reviewer can only approve once, deny (optionally with a reason), or fall back—never grant a session approval. Unhandled reviewer errors fail closed (`deny`).
- **Project rules & loosening trust:** Trusted project configs can declare new groups with `reviewerChains` and target them from project rules. When the project's current config hashes are not trusted in `trusted-projects.json`, a project rule targeting a reviewer chain wins on an equal-specificity tie only if: (1) it is not looser than the competing global rule (`deny` > `ask` > reviewer chain > route > `allow`), and (2) when the competing global rule also targets a reviewer chain, a chain containing any non-human reviewer is always considered looser than a chain containing only human reviewers; otherwise (when both are human-only or both contain a non-human reviewer), the project chain must have the exact same reviewers in the same order and each reviewer's `compareConfigStrictness` must return `"stricter"` or `"equal"` (reviewers omitting `compareConfigStrictness`, or returning `"looser"` / `"incomparable"`, fail closed as loosening).

### Built-in `ai-reviewer`

`ai-reviewer` is a built-in fail-closed AI reviewer that calls a chat model or Pi decision model (`classifier`) directly without tools, using structured session context placed ahead of the request: the reviewed session's base system prompt (including built-in and extension tool descriptions and usage guidelines—explicitly annotated as tools belonging to the reviewed session context for review reference only, not available to the reviewer—while excluding runtime `before_agent_start` extension injections), `AGENTS.md` and other repository rule files, full active-branch raw user messages and tool calls, and human-only approval history / active session grants (raw `toolResult` output text, agent summaries, and assistant text/thinking output are excluded from authorization).

> **Note:** The built-in `"review"` chain (`default.review`) contains only `{ "pi2.nvim": {} }` and does **not** enable `ai-reviewer`. You must enable `ai-reviewer` manually in your config—for example, by defining a `review` chain in your own group so bare `"review"` (including rules delegated to `default.tool`/`default.sandbox` and undeclared defaults) runs `ai-reviewer` first and falls back to `default.review`:

```json
{
  "defaultGroup": "work",
  "groups": {
    "work": {
      "reviewerChains": {
        "review": {
          "ai-reviewer": {
            "model": "openai/gpt-5-mini",
            "failureMode": "defer"
          },
          "$": "default.review"
        }
      },
      "tool": { "": "default.tool" },
      "sandbox": "default.sandbox"
    }
  }
}
```

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `model` | `string` | `"current"` | `"current"` (active Pi session chat model) or explicit `"<provider>/<modelId>"` / `"<modelId>"`. |
| `modelType` | `"auto" \| "chat" \| "classifier"` | `"auto"` | Model resolution mode. `"auto"` resolves registered chat models first, then Pi decision (`classifier`) models. `"classifier"` forces decision-model resolution (cannot be combined with `model: "current"`). |
| `thinkingLevel` | `"off" \| "minimal" \| "low" \| "medium" \| "high" \| "xhigh" \| "max"` | `"low"` | Thinking / reasoning level for chat models. |
| `timeoutMs` | `number` | `300000` | Overall review deadline in milliseconds (default 5 minutes). |
| `maxTokens` | `number` | `1024` | Max output tokens for chat models. |
| `maxContextTokens` | `number` | `64000` | Token budget for reviewer evidence payload (automatically clamped to the resolved model's `contextWindow`, including prompt-repetition headroom for `llama-cpp-classify`; deterministically prunes earlier `toolCalls` → earlier `userMessages` → `repoRules` (supplemental → global/ancestor → workspace) → `baseSystemPrompt` → current-turn `toolCalls` → `humanApprovals` / `activeSessionGrants` → truncated `userMessages` → oversized `request` fields and records `omissions`). Assistant text/thinking output, agent summaries, and raw `toolResult` output text are always excluded. |
| `maxContextBytes` | `number` | `256000` | UTF-8 byte budget for reviewer evidence payload (automatically clamped to the resolved model's `inputLimits.maxRequestBytes` when available, and pruned using the same deterministic stages as `maxContextTokens`). |
| `retries` | `number` | `10` | Retry count for retryable transient / format errors within `timeoutMs`. |
| `retryDelayMs` | `number` | `1000` | Base delay in milliseconds between retries. |
| `failureMode` | `"deny" \| "defer"` | `"deny"` | Outcome when the reviewer is unavailable or fails after retries. |
| `minConfidence` | `number` (`0`–`1`) | unset | For decision (`classifier`) models, downgrades `allow` to `fallback` when `outcome` confidence is below this threshold. |
| `widgetAutoHide` | `boolean` | `false` | Whether to automatically hide the above-editor widget when idle. When `false` (default), the widget stays visible and shows `idle` when no review is active. |
| `widgetIdleDelayMs` | `number` | `8000` | Delay in milliseconds after a review finishes before returning the widget to `idle` (or hiding it when `widgetAutoHide` is `true`). `0` keeps the last review visible until the next review. |
| `auditEnabled` | `boolean` | `true` | Write redacted JSONL audit entries (`0o600`). |
| `auditFile` | `string` | `~/.pi/agent/extensions/pi-permission-groups/ai-reviewer-audit.jsonl` | Custom audit log path. |

- **Presentation:** In Pi TUI, review status (with target, reason, and color-coded outcome) appears in an above-editor widget, and tool-call review results are attached directly below the tool output via `pi.registerToolRenderer` (so transcript folders such as `pi-tidy` fold them automatically without polluting LLM context). In `pi2.nvim`, completed reviews are shown via standard `ui.notify` notifications.
- **Audit viewer:** Run `/permission-groups ai-reviewer` or `/permission-groups ai-reviewer audit` to inspect recent redacted audit entries.

## pi2.nvim Integration

This integration requires a pi2.nvim version with the native float, but not its model-callable `ask` tool. No separate policy is needed: `allow` runs without review and `deny` blocks. For detached children, see [Subagent Approval](#subagent-approval).

### File Diff Review

`pi2.nvim` is registered as a built-in reviewer (`"pi2.nvim"`) and is the sole reviewer in the built-in `"review"` chain in `extensions/default-config.json`. When pi2.nvim launches Pi in interactive RPC mode, a chain containing `"pi2.nvim"` for an eligible stock `write` or `edit` opens a Neovim diff review; all other tools or non-pi2 sessions fall back to the next reviewer in the chain (or `"ask"`). With filesystem enforcement active, filesystem policy must permit the path before review.

- Accept the proposal as is, accept it with modifications, or reject it; review notes go back to the agent.
- Neovim reviews a disposable copy. The extension revalidates the actual target and base contents before applying approval, and checks policy again immediately before native file access. These user-space checks are not atomic protection against concurrent filesystem changes.
- Live file previews require a regular UTF-8 source file up to 1 MiB.

### Native Approval Float

For other `ask` calls, pi2.nvim opens its native `ask` float with the same choices as the [TUI](#tui-choices-and-previews) (including path-aware tool choices and sandbox filesystem read/write choices), except **Deny with Reason**.

- `bash` and `powershell` show just the command without a `command:` caption. Other tools show arguments as `{key: value}`. Both previews replace line breaks with spaces.
- To deny with a reason, choose the built-in "Type your own answer…" option. Your text goes back to the agent as the denial reason and never authorizes the call. If free text is disabled, **Deny** still works without a reason. Cancelling also blocks the call.

## Third-Party Extension API

Third-party Pi extensions can register custom policy types, immutable groups, custom reviewers, and `/permission-groups` subcommands, as well as evaluate active policies and subscribe to terminal decision events. See [docs/extension-api.md](docs/extension-api.md) for the full API reference and examples.

## Changelog and License

See the [changelog](CHANGELOG.md) for release requirements and design. Licensed under [MITNC-1.0](LICENSE) (MIT + NO CLAUDE License).

## Credits

- Thanks to [`carderne/pi-sandbox`](https://github.com/carderne/pi-sandbox): this extension references its implementation of OS-level sandboxing integration in Pi.
- Thanks to [`carderne/sandbox-runtime`](https://github.com/carderne/sandbox-runtime) as the upstream OS-level sandbox runtime behind `@brglng/sandbox-runtime`.
- Thanks to [`@erichll/pi-auto-review`](https://github.com/erichll/pi-packages/tree/main/packages/pi-auto-review): this extension references its implementation for the built-in `ai-reviewer` (including untrusted evidence construction, strict JSON decision parsing, redacted audit logging, and review status presentation).
