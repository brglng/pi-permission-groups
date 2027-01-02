# Configuration Reference

**English** | [简体中文](configuration.zh-CN.md) · [Back to README](../README.md)

This document describes every configuration item accepted in `permission-groups.json`, including its scope, type, default value, validation rules, and behavior.

## Table of Contents

- [Configuration Files and Layers](#configuration-files-and-layers)
- [Top-Level Keys](#top-level-keys)
- [`defaultGroup`](#defaultgroup)
- [`approvalTimeoutMs`](#approvaltimeoutms)
- [Project Policy Loosening Trust (`trusted-projects.json`)](#project-policy-loosening-trust-trusted-projectsjson)
  - [`groups`](#groups)
- [Group Keys (`groups.<groupName>`)](#group-keys-groupsgroupname)
  - [`allowedEnvironmentVariables`](#allowedenvironmentvariables)
  - [`reviewerChains`](#reviewerchains)
  - [`tool`](#tool)
  - [`userShell`](#usershell)
  - [`sandbox`](#sandbox)
    - [`sandbox.network`](#sandboxnetwork)
    - [`sandbox.filesystem`](#sandboxfilesystem)
    - [`sandbox.unixSockets`](#sandboxunixsockets)
    - [`sandbox.unauthenticatedSocksProxy`](#sandboxunauthenticatedsocksproxy)
    - [Allowing Git over SSH in Custom Configs](#allowing-git-over-ssh-in-custom-configs)
  - [Custom Policy Types (`groups.<groupName>.<customType>`)](#custom-policy-types-groupsgroupnamecustomtype)
- [Reviewer Chain Keys (`groups.<groupName>.reviewerChains.<chainName>`)](#reviewer-chain-keys-groupsgroupnamereviewerchainschainname)
  - [Special Composition Keys (`^` and `$`)](#special-composition-keys--and-)
  - [Built-in `pi2.nvim`](#built-in-pi2nvim)
  - [Built-in `ai-reviewer`](#built-in-ai-reviewer)
  - [Third-Party Reviewers](#third-party-reviewers)
- [Actions, Targets, and Resolution Summary](#actions-targets-and-resolution-summary)

---

## Configuration Files and Layers

Policy files are read on session start and `/reload`. Missing files are allowed; invalid JSON or schema errors fail closed (blocking tool calls and reporting the configuration error).

| Layer | Path | Notes |
| --- | --- | --- |
| Built-in | [`extensions/default-config.json`](../extensions/default-config.json) | Immutable baseline defining the `"default"` group and default `"pi2.nvim"` reviewer. |
| Global | `~/.pi/agent/config/permission-groups.json` | Uses `--agent-dir` or `PI_CODING_AGENT_DIR` instead of `~/.pi/agent` when set. |
| Project | `.pi/config/permission-groups.json` | Relative to Pi's current working directory; loaded only when Pi trusts the project. |

---

## Top-Level Keys

| Key | Scope | Type | Default | Description |
| --- | --- | --- | --- | --- |
| [`defaultGroup`](#defaultgroup) | Global, Project | `string` | First key in `groups` (or inherited layer's default, else `"default"`) | Active entry group for policy evaluation. |
| [`approvalTimeoutMs`](#approvaltimeoutms) | **Global only** | `integer` (`0`–`2147483647`) | `0` | Timeout in milliseconds for approval prompts and forwarded subagent approvals (`0` = no timeout). |
| [`groups`](#groups) | Global, Project | `Record<string, GroupDefinition>` | `{}` | Named permission groups containing typed policies and group-scoped `reviewerChains`. |

Unknown top-level keys are rejected.

### `defaultGroup`

- **Scope:** Global and Project.
- **Type:** Non-empty `string` (cannot contain NUL, cannot be whitespace-only, cannot be `"allowRead"` or `"denyWrite"`).
- **Default:** When omitted, the **first group declared in `groups`** of that file becomes that layer's default group. If `groups` is omitted or empty, entry selection falls through to the next layer (`project` → `global` → `"default"`).
- **Behavior:**
  - Must reference a visible group (built-in `"default"`, a third-party registered group, an inherited global group, or a group declared in the current file's `groups`).
  - Evaluating policy type `<type>` starts at `"<defaultGroup>.<type>"`.
  - When a project-defined group omits `<type>`, evaluation routes to the active global `<type>` while preserving the project group as the referencing group.
  - Omit `groups` if you only want to select an already-defined group via `defaultGroup`.
  - In project config, changing `defaultGroup` cannot drop or loosen an active global custom policy type unless the project's current configuration hashes are trusted in `trusted-projects.json` (and the custom type implements `compareConfigStrictness`).

### Project Policy Loosening Trust (`trusted-projects.json`)

- **State file:** `~/.pi/agent/state/permission-groups/trusted-projects.json` (or `<PI_CODING_AGENT_DIR>/state/permission-groups/trusted-projects.json` when `PI_CODING_AGENT_DIR` is set).
- **Format:** A JSON object mapping resolved absolute project paths (no `~` expansion) to `{ "globalHash": string | null, "projectHash": string }`, storing the SHA-256 digests of the global configuration file (or `null` when none exists) and project configuration file separately.
- **Behavior:**
  - On session start in a trusted Pi project, if a project configuration file exists and loosens global policies, Pi prompts the user (in TUI or via the `pi2.nvim` ask floating window) to allow or deny loosening. Approving records the project's resolved path and current `{ globalHash, projectHash }`; denying enforces global policies without loosening (falling back to global-only if project custom types fail strict checks).
  - On subsequent sessions, if both hashes match, loosening is permitted without re-prompting. If either the global or project configuration changes, the new configurations are re-checked: if they no longer loosen global policies, the stored hashes are updated silently; otherwise, the user is prompted again.
  - When approved for the current hashes, a project terminal rule beats an equally specific non-project terminal rule even when the project rule is less strict (e.g., project `allow` beats a tied global `ask` or `deny`, or a project reviewer chain beats a tied global reviewer chain), and project configs may loosen global rules for third-party policy types that implement `compareConfigStrictness`. Does not affect global vs. built-in ties or independent confinement checks.

### `approvalTimeoutMs`

- **Scope:** **Global only** (rejected if present in project config).
- **Type:** `integer` from `0` to `2147483647`.
- **Default:** `0` (no timeout).
- **Behavior:** Caps how long interactive approval prompts (TUI / `pi2.nvim`) and forwarded subagent approval requests can wait before timing out and failing closed (`deny`).

### `groups`

- **Scope:** Global and Project.
- **Type:** `object` mapping group names to [group definitions](#group-keys-groupsgroupname).
- **Validation:**
  - Group names must be non-empty, trimmed-non-empty, contain no NUL, and must **not** contain `.`.
  - Reserved names cannot be used as group names: `"*"`, `"**"`, `"allow"`, `"deny"`, `"ask"`, `"allowRead"`, `"denyWrite"`.
  - Group names and policy type names occupy separate namespaces (e.g., a group may be named `"tool"` or `"sandbox"`).
  - Groups are immutable across layers: global config cannot redefine `"default"` or any third-party registered group; project config cannot redefine any global, built-in, or third-party group.

---

## Group Keys (`groups.<groupName>`)

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| [`allowedEnvironmentVariables`](#allowedenvironmentvariables) | `string[]` | `[]` | Explicit allowlist of environment variable names usable via `${VAR}` inside this group. |
| [`reviewerChains`](#reviewerchains) | `Record<string, ReviewerChain>` | `{}` (built-in `default` defines `"review": { "pi2.nvim": {} }`) | Group-scoped immutable reviewer chains referenceable as `<chain>` or `<group>.<chain>`. |
| [`tool`](#tool) | `Record<string, string \| Record<string, string>>` | Undeclared → `"review"` | Rules for agent tool calls. |
| [`userShell`](#usershell) | `string` | `"sandbox"` | Policy for operator `!` / `!!` shell commands. |
| [`sandbox`](#sandbox) | `string \| SandboxConfig` | Undeclared → `"review"` | OS-level sandbox rules for network, filesystem, Unix sockets, and unauthenticated SOCKS proxy. |
| [`<customType>`](#custom-policy-types-groupsgroupnamecustomtype) | Type-specific | Type's `defaultTarget` or `"ask"` | Rules for a third-party extension's registered policy type. |

Policy type names cannot contain `.`. Unknown policy types are rejected.

### `allowedEnvironmentVariables`

- **Type:** Array of `string` matching `/^[A-Za-z_][A-Za-z0-9_]*$/`.
- **Default:** `[]` (no environment variables allowed).
- **Behavior:** Environment variables are never implicitly allowed. Any `${VAR}` reference used in this group (such as path globs in `tool` rules, `${VAR}` / `${VAR}/...` prefixes in `sandbox.filesystem`, `${SSH_AUTH_SOCK}` in shipped `default.sandbox.unixSockets`, or `${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}` in `sandbox.unauthenticatedSocksProxy`) must be explicitly listed here.

### `reviewerChains`

- **Type:** `object` mapping chain names to [reviewer chain definitions](#reviewer-chain-keys-groupsgroupnamereviewerchainschainname).
- **Default:** `{}` (the built-in `"default"` group defines `default.review` as `{ "pi2.nvim": {} }`).
- **Immutability & visibility:** Groups and their reviewer chains are immutable across layers. Built-in/registered reviewers (global namespace) and built-in/global chains are visible to project configs.
- **Resolution:**
  - Explicit `"<group>.<chain>"` always references that exact group's chain (e.g., `"default.review"`, `"work.review"`).
  - Bare `"<chain>"` resolves in the referencing group first (`<referencingGroup>.<chain>`), then falls back to `<globalDefaultGroup>.<chain>`, and finally to `"default.<chain>"`. When a referenced group uses bare `"<chain>"`, it resolves against the referencing group first, falling back to the global chain if the referencing group does not define it.
- **Fallback order:** Reviewers inside a chain fall back in declaration order; the final reviewer (or an empty chain `{}`) always falls back to `"ask"`.
- **Project tie-breaking (when project loosening is not trusted):** Project rules can target project-defined chains as long as: (1) the rule is not looser than the competing global rule (`deny` > `ask` > reviewer chain > route > `allow`), and (2) when the competing global rule targets a reviewer chain, a chain containing any non-human reviewer is always considered looser than a chain containing only human reviewers (so a human-only project chain is never considered looser than a global chain containing a non-human reviewer, while a project chain containing a non-human reviewer always loosens a human-only global chain); otherwise (when both chains are human-only or both contain a non-human reviewer), the project chain must contain the exact same reviewers in the exact same order (same count, names, and order) and each reviewer's `compareConfigStrictness` must return `"stricter"` or `"equal"` (reviewers omitting `compareConfigStrictness`, or returning `"looser"` / `"incomparable"`, fail closed as loosening).

### `tool`

- **Type:** `object` mapping tool selectors (exact tool name, tool glob, or `""` as an alias for `"**"`) to a target string or an argument map. Arrays are not supported.
- **Default when unmatched:** `"review"`.
- **String target values:**
  - Terminal actions & reviewer chains:
    - `"allow"` — Permits the call and bypasses the sandbox for canonical tools (does not bypass sandbox checks on `sandbox_*` aliases).
    - `"ask"` — Prompts interactively without invoking reviewers, then applies sandbox enforcement if applicable.
    - `"<chain>"` or `"<group>.<chain>"` (e.g., `"review"`, `"default.review"`) — Invokes the named reviewer chain, falling back in order to `"ask"`.
    - `"deny"` — Blocks immediately before execution.
  - Same-type delegation: `"<group>.tool"` or bare `"tool"`.
  - Cross-type sandbox route: `"<group>.sandbox"` or bare `"sandbox"`. Valid **only** for exact supported sandbox tool names: `read`, `write`, `edit`, `bash`, `powershell`, `grep`, `find`, `ls`, `fffind`, `ffgrep`, `fff-multi-grep`. Targeting a `sandbox` group from globs (`*`/`**`), `codemode`, arbitrary extension tools, or `sandbox_*` alias names is a configuration error.
  - Invalid targets: `"allowRead"`, `"denyWrite"`, bare reviewer names (unless declared as a chain), or `userShell` targets.
- **Object-valued argument maps (`Record<string, string>`):**
  - Always key rules by the **original** tool name (e.g., `grep`, not `sandbox_grep`).
  - `read`, `write`, `edit`: Matches `path` against path globs (supports `${VAR}` if allowlisted) or `""` fallback.
  - `grep`, `find`, `ffgrep`, `fffind`, `ls`: Matches `path` scope (omitted `path` or empty `ls` path is `.`) against path globs or `""` fallback.
  - `fff-multi-grep`: Matches current workspace (`.`) against path globs or `""` fallback.
  - `bash`, `powershell`: Matches raw `command` against globs (without shell parsing) or `""` fallback.
  - `codemode`: Matches exact literal `code` (including whitespace and newlines; `*` is literal) or `""` fallback.
  - All other tools: Argument maps are not supported (use a string value).
- **Specificity ranking:** Exact tool name > tool glob; within the same selector rank: exact argument > argument glob > whole-tool rule / `""` fallback; among globs: fewer `**` segments > fewer other wildcards > more literal characters.

### `userShell`

- **Type:** `string`.
- **Default when omitted:** `"sandbox"` (routes to the active group's `sandbox` policy, or an empty sandbox defaulting to `"review"` — never implicitly `default.sandbox`).
- **Allowed values:**
  - `"sandbox"` or `"<group>.sandbox"` — Run `!`/`!!` confined under that sandbox policy without prompting.
  - `"allow"` — Run outside the sandbox.
  - `"ask"` — Prompt once (`Allow` / `Deny`), then run confined in the sandbox on `Allow`.
  - `"<chain>"` or `"<group>.<chain>"` (e.g., `"review"`, `"default.review"`) — Invoke the named reviewer chain, falling back in order to `"ask"`.
  - `"deny"` — Block execution.
  - `"<group>.userShell"` — Delegate to another `userShell` policy.
  - `"<customType>"` or `"<group>.<customType>"` — Route to a registered custom policy type with `{ command, cwd }`.
- **Disallowed values:** `"allowRead"`, `"denyWrite"`, or routing (directly or indirectly) to `tool` or `<group>.tool`.

### `sandbox`

- **Type:** `string` (shorthand) or `object` with any combination of `network`, `filesystem`, `unixSockets`, and `unauthenticatedSocksProxy`.
- **Default when unmatched:** `"review"` for all four resources (`network`, `filesystem`, `unixSockets`, and `unauthenticatedSocksProxy`).
- **Shorthand string (`sandbox: "<value>"`):**
  - Terminal action (`"allow"`, `"deny"`, `"ask"` — `"allowRead"` and `"denyWrite"` are rejected at the top `sandbox` level) or reviewer chain (`"<chain>"` / `"<group>.<chain>"`, e.g. `"review"`): applies to all four resources (`network: "*"`, `filesystem: "/"`, `unauthenticatedSocksProxy: "127.0.0.1:*"`, `unixSockets` wildcard).
  - Policy target (`"<group>.sandbox"` or `"sandbox"`): delegates all four resources via `""` fallback.
- **Disallowed cross-type targets:** `sandbox` rules cannot route (directly or indirectly) to `tool`, `userShell`, `<group>.tool`, or `<group>.userShell`.

#### `sandbox.network`

- **Type:** `string` shorthand or `Record<string, string>` pattern map.
- **String shorthand:**
  - `"allow"`, `"deny"`, `"ask"`, or reviewer chain (`"<chain>"` / `"<group>.<chain>"`, e.g. `"review"`) — Applies to all hosts (`*`).
  - `"<group>.sandbox"` or `"sandbox"` — Delegates via `""` fallback.
  - `"allowRead"` and `"denyWrite"` are rejected.
- **Pattern keys (object form):**
  - Exact hostname, IPv4, or IPv6 (e.g., `"example.com"`, `"127.0.0.1"`, `"[::1]"`).
  - Wildcard subdomain (`"*.example.com"` — matches subdomains only, not bare `example.com` or IP addresses).
  - `"*"` — Valid **only** with `"deny"` (for a catch-all `allow`/`ask`/`review` or delegation, use string shorthand or `""`).
  - `""` — Universal fallback (accepts `<group>.sandbox` or terminal actions).

#### `sandbox.filesystem`

- **Type:** `string` shorthand or `Record<string, string>` pattern map.
- **String shorthand:**
  - `"allow"`, `"allowRead"`, `"denyWrite"`, `"deny"`, `"ask"`, `"review"` — Applies to `"/"`.
  - `"<group>.sandbox"` or `"sandbox"` — Delegates via `""` fallback.
- **Pattern keys (object form):**
  - Literal paths: project-relative (`"./"`, `"./.env"`), home-relative (`"~/.ssh"`), or absolute (`"/tmp"`, `"/"`).
  - Subtree paths: `<path>/**` (e.g., `"./**"`, `"/**"`).
  - Environment variable prefix: `${VAR}` or `${VAR}/...` (including `${VAR}/**` or glob suffixes) when `VAR` is explicitly listed in the declaring group's `allowedEnvironmentVariables`. Leading `~` / `~/` in the variable value is expanded; control characters, glob metacharacters, `..` segments, and unsupported backslashes in the variable value are rejected. In user and project configs, an unset, empty, or invalid variable is a configuration error; in the shipped `default.sandbox`, unset or empty optional variables are omitted cleanly, while active variables containing invalid values (such as control characters, glob metacharacters, `..` segments, or unsupported backslashes) fail policy loading with a configuration error.
  - Platform globs: on POSIX (macOS, Linux, Android), `*`, `**`, `?`, and `[...]` are supported; on Windows, only `*` and `?` trigger globbing. Paths containing `..`, `\`, `{`, `}`, `(`, `)`, control characters, or non-prefix `${...}` are rejected.
  - `""` — Universal fallback (accepts `<group>.sandbox` or `"allow"`, `"allowRead"`, `"denyWrite"`, `"deny"`, `"ask"`, `"review"`).
- **Actions:** Only `sandbox.filesystem` supports `"allowRead"` (resolves to `"allow"` for reads; for writes, defers to the most specific matching remaining rule and falls back to `"review"` if none matches) and `"denyWrite"` (resolves to `"allow"` for reads; for writes, directly resolves to `"deny"` without checking other policies).

#### `sandbox.unixSockets`

- **Type:** `string` shorthand or `Record<string, string>` pattern map.
- **String shorthand:**
  - `"allow"` — Enables `allowAllUnixSockets` (on macOS and Linux; also lifts `AF_VSOCK` restriction on Linux). Cannot overlap with explicit `deny` or `ask` Unix socket rules.
  - `"deny"`, `"ask"`, `"review"` — Applies as wildcard default.
  - `"<group>.sandbox"` or `"sandbox"` — Delegates via `""` fallback.
  - `"allowRead"` and `"denyWrite"` are rejected.
- **Pattern keys (object form):**
  - Literal absolute/normalized socket path (excluding `"/"`) or `<path>/**` subtree.
  - `""` — Universal fallback.
  - `${SSH_AUTH_SOCK}` (and other env vars) — Supported only as an optional verified socket rule in the shipped `default.sandbox` group when listed in `allowedEnvironmentVariables`. It is evaluated independently of `sandbox.filesystem` (only `sandbox.unixSockets` rules and socket verification apply, so delegating `unixSockets: "default.sandbox"` works even when `sandbox.filesystem` defaults to `"review"` or sets `"/**": "review"`, without needing `"/**": "allowRead"`). User-configured rules do not support environment patterns.
- **Platform constraint:** Path-specific `"allow"` rules are supported only on macOS (`darwin`). Model-requested `sandboxAccess.unixSockets` follows the same rule: exact literal paths below `"/"` on macOS, or `"*"` with a concrete `reason` on Linux/Android (failing closed if any narrower `deny` rule exists).

#### `sandbox.unauthenticatedSocksProxy`

- **Type:** `string` shorthand or `Record<string, string>` pattern map.
- **Default when unmatched:** `"review"`.
- **String shorthand:**
  - `"allow"`, `"deny"`, `"ask"`, `"review"` — Applies to `"127.0.0.1:*"`.
  - `"<group>.sandbox"` or `"sandbox"` — Delegates via `""` fallback.
  - `"allowRead"` and `"denyWrite"` are rejected.
- **Pattern keys (object form):**
  - Exact loopback listener endpoint: `"127.0.0.1:<port>"` (port `1`–`65535`; `"localhost:<port>"` normalizes to `"127.0.0.1:<port>"`).
  - Loopback listener glob: e.g., `"127.0.0.1:*"` or `"127.0.0.1:45[0-9]??"` (supports `*`, `?`, and digit character classes).
  - Runtime listener variable: `"${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}"` (must be listed in the declaring group's `allowedEnvironmentVariables`; resolves only from the runtime-managed listener, never from process env).
  - `""` — Universal fallback.
  - Bare `"*"`, `"**"`, and destination domain patterns (e.g., `"*.example.com"`) are rejected.
- **Model-requested access:** Shell tools can pre-request unauthenticated SOCKS access via `sandboxAccess.unauthenticatedSocksProxy` with `"${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}"`, `"127.0.0.1:*"`, or `"127.0.0.1:<port>"` and a required `reason`. Pre-approved grants layer with live runtime `CONNECT` checks and still fail closed if the bound port matches a port-specific `"deny"` rule.

#### Allowing Git over SSH in Custom Configs

Omitted `sandbox` resources never implicitly inherit from `default.sandbox`. To allow Git over SSH in your own config group, you must either explicitly delegate each required resource kind (`filesystem`, `unixSockets`, `unauthenticatedSocksProxy`, and optionally `network`) to `default.sandbox` (or another group that delegates to `default.sandbox`), or declare the explicit rules yourself.

Because the built-in `${SSH_AUTH_SOCK}` rule is evaluated independently of `sandbox.filesystem` (and `default.sandbox` already provides verified read-only exceptions for `~/.ssh/config`, `~/.ssh/authorized_keys`, `~/.ssh/known_hosts`, `~/.ssh/allowed_signers`, and standard `.pub` keys, plus `allowRead` rules for `~/.gitconfig`, `~/.config/git/{config,ignore,attributes}`, `~/.gitignore`, `~/.gitignore_global`, `~/.gitattributes`, `/etc/gitconfig`, `/etc/ssh/ssh_config`, `/etc/ssh/ssh_config.d`, and `/etc/ssh/ssh_known_hosts`), delegating `unixSockets: "default.sandbox"` and `filesystem: "default.sandbox"` works even when `sandbox.filesystem` defaults to `"review"` or sets `"/**": "review"`—you do **not** need `"/**": "allowRead"`.

Delegating to `default.sandbox`:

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

Writing explicit rules yourself (note that `${SSH_AUTH_SOCK}` is only accepted in shipped `default.sandbox`, so custom `unixSockets` rules on macOS must use a literal unaliased path or `<path>/**` subtree, and `${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}` requires listing `PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT` in `allowedEnvironmentVariables`):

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

### Custom Policy Types (`groups.<groupName>.<customType>`)

- Registered by third-party Pi extensions via `@brglng/pi-permission-groups/api` or `pi.events`.
- Schema and terminal actions are defined by the registering extension's `PolicyTypeDefinition`.
- In project config, configuring a custom type requires the type to implement `compareConfigStrictness`; loosening changes require trusted hashes in `trusted-projects.json`.

---

## Reviewer Chain Keys (`groups.<groupName>.reviewerChains.<chainName>`)

Chain names must be non-empty without leading/trailing whitespace, NUL, or `.`, cannot be reserved names (`allow`, `deny`, `ask`, `allowRead`, `denyWrite`, `allowedEnvironmentVariables`, `reviewerChains`, `__proto__`, `constructor`, `prototype`, `*`, `**`, `^`, `$`), and cannot collide with policy types (`<type>`).

Inside a chain object, each key is either a special composition key (`"^"` / `"$"`) or a global reviewer name (built-in `"pi2.nvim"`, `"ai-reviewer"`, or a third-party registered reviewer) mapped to its configuration object. Reviewers execute in declaration order, and the final reviewer always falls back to `"ask"`.

### Special Composition Keys (`^` and `$`)

- `"^": "<chain>"` or `"^": "<group>.<chain>"` — Prepends all reviewers from the target chain before the current chain's reviewers.
- `"$": "<chain>"` or `"$": "<group>.<chain>"` — Appends all reviewers from the target chain after the current chain's reviewers.
- Bare `"<chain>"` resolves in the declaring group first, then the global default group, then `"default"`. Explicit `"<group>.<chain>"` resolves to that exact group's chain. Unknown chain names and cycles are rejected.

### Built-in `pi2.nvim`

Opens Neovim diff review for eligible stock `write` and `edit` tool calls when running under `pi2.nvim` interactive RPC mode; falls back to the next reviewer in the chain (or `"ask"`) otherwise.

Configure as `{}` — no configuration keys are accepted. `pi2.nvim` is flagged as a human reviewer (`isHuman: true`), and its `compareConfigStrictness` always returns `"equal"`.

### Built-in `ai-reviewer`

Fail-closed AI reviewer (flagged as a non-human reviewer, `isHuman: false`) that evaluates tool/sandbox/shell requests using a chat model or Pi decision (`classifier`) model without tool access.

The built-in `"review"` chain (`default.review`) contains only `{ "pi2.nvim": {} }` and does **not** enable `ai-reviewer`. To enable `ai-reviewer`, configure it manually in a group's `reviewerChains` (for example, overriding bare `"review"` in your entry group and appending `"default.review"` as a fallback):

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

| Key | Type | Default | Validation / Constraints | Description |
| --- | --- | --- | --- | --- |
| `model` | `string` | `"current"` | Non-empty string | `"current"` (active Pi session chat model) or explicit `"<provider>/<modelId>"` / `"<modelId>"`. |
| `modelType` | `"auto" \| "chat" \| "classifier"` | `"auto"` | `"classifier"` cannot be combined with `model: "current"` | `"auto"` resolves chat models first, then Pi `classifier` models; `"chat"` or `"classifier"` forces that mode. |
| `thinkingLevel` | `"off" \| "minimal" \| "low" \| "medium" \| "high" \| "xhigh" \| "max"` | `"low"` | Must be one of the listed values | Reasoning / thinking level for chat models. |
| `timeoutMs` | `integer` | `300000` | `1`–`2147483647` | Overall review deadline in milliseconds (default 5 minutes). |
| `maxTokens` | `integer` | `1024` | `>= 1` | Maximum output tokens for chat models. |
| `maxContextTokens` | `integer` | `16000` | `>= 1` | Token budget for reviewer evidence payload (automatically clamped to the model's `contextWindow`, including prompt-repetition headroom for `llama-cpp-classify`; deterministically prunes earlier `toolCalls` → earlier `userMessages` → `repoRules` (supplemental → global/ancestor → workspace) → `baseSystemPrompt` → current-turn `toolCalls` → `humanApprovals` / `activeSessionGrants` → truncated `userMessages` → oversized `request` fields). Assistant text/thinking output, agent summaries, and raw `toolResult` output text are always excluded. |
| `maxContextBytes` | `integer` | `64000` | `>= 1` | UTF-8 byte budget for the evidence payload (automatically clamped to the model's `inputLimits.maxRequestBytes` when available, and pruned using the same deterministic stages as `maxContextTokens`). |
| `retries` | `integer` | `10` | `>= 0` | Retry count for retryable transient / format errors within `timeoutMs`. |
| `retryDelayMs` | `integer` | `1000` | `0`–`2147483647` | Base delay in milliseconds between retries. |
| `failureMode` | `"deny" \| "defer"` | `"deny"` | Must be `"deny"` or `"defer"` | Outcome when the reviewer is unavailable or fails after retries. |
| `minConfidence` | `number` | unset | Finite number in `[0, 1]` | For `classifier` models, downgrades `allow` to `fallback` when `outcome` confidence is below this threshold. |
| `widgetAutoHide` | `boolean` | `false` | Boolean | Automatically hide the above-editor TUI widget when idle (`false` keeps it visible showing `idle`). |
| `widgetIdleDelayMs` | `integer` | `8000` | `0`–`2147483647` | Delay in ms after a review completes before returning the widget to `idle` (or hiding when `widgetAutoHide` is `true`). `0` keeps the last result visible until the next review. |
| `auditEnabled` | `boolean` | `true` | Boolean | Write redacted JSONL audit entries (`0o600`). |
| `auditFile` | `string` | `~/.pi/agent/extensions/pi-permission-groups/ai-reviewer-audit.jsonl` | Non-empty file path string | Custom audit log path. |

Unknown keys under `ai-reviewer` are rejected.

**Config strictness rules for `ai-reviewer` (`compareConfigStrictness`):** When comparing an `ai-reviewer` config against a baseline `ai-reviewer` config, changing `model`, `modelType`, `thinkingLevel`, or `auditFile` returns `"incomparable"`. Among ordered fields (`failureMode: "deny"` > `"defer"`, higher `minConfidence`, higher `maxContextTokens`/`maxContextBytes`, `auditEnabled: true` > `false`, and when either config uses `failureMode: "defer"`, higher `timeoutMs`/`maxTokens`/`retries` and lower `retryDelayMs`), tightening one field while loosening another returns `"incomparable"`, only loosening returns `"looser"`, only tightening returns `"stricter"`, and otherwise `"equal"`. Both `"looser"` and `"incomparable"` are treated as loosening.

### Third-Party Reviewers

- Registered via `registerReviewer` / `registerReviewers` in `@brglng/pi-permission-groups/api` or `"pi-permission-groups:register"`.
- Accepts any configuration keys validated by the reviewer's `validateConfig`.
- When a project chain competes against a global chain without trusted project loosening, reviewers omitting `compareConfigStrictness` fail closed as loosening (so the global chain wins).

---

## Actions, Targets, and Resolution Summary

- **Target syntax:**
  - `"<group>.<type>"` — Exact policy in a specific group (e.g., `"default.tool"`, `"default.sandbox"`, `"workspace.sandbox"`).
  - Bare `"<type>"` — Dynamic shorthand resolving to the referencing group's `"<type>"` (falling back to the active global `"<type>"` if the referencing group is a project group that omits `"<type>"`).
- **Universal fallback key (`""`):**
  - In `tool` top-level map: alias for `"**"`.
  - In `tool` argument maps and `sandbox` resource maps: always-reachable fallback whose terminal rules compete with local rules by specificity.
- **Resolution order:**
  1. Matching temporary session rules (`/permission-groups` or session grants) always take precedence.
  2. Policy evaluation starts at `"<defaultGroup>.<type>"` and explores all reachable same-type branches; the most specific matching rule wins.
  3. At equal specificity:
     - **Action / route priority:** `deny` > `ask` > reviewer chain (e.g., `"review"`) > cross-type route (e.g., `"default.sandbox"`) > `allow` / `allowRead` (`denyWrite` resolves to `allow` on reads and `deny` on writes).
     - **Layer priority:** project > global > built-in / third-party (when the project's current config hashes are trusted in `trusted-projects.json`, a project terminal rule beats a tied non-project terminal rule regardless of action strictness).
     - **Traversal order:** stable traversal order breaks remaining ties.
