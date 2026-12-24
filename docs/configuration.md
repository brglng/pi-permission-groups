# Configuration Reference

**English** | [简体中文](configuration.zh-CN.md) · [Back to README](../README.md)

This document describes every configuration item accepted in `permission-groups.json`, including its scope, type, default value, validation rules, and behavior.

## Table of Contents

- [Configuration Files and Layers](#configuration-files-and-layers)
- [Top-Level Keys](#top-level-keys)
  - [`defaultGroup`](#defaultgroup)
  - [`allowProjectPolicyLooseningGlobal`](#allowprojectpolicylooseningglobal)
  - [`approvalTimeoutMs`](#approvaltimeoutms)
  - [`groups`](#groups)
  - [`reviewers`](#reviewers)
- [Group Keys (`groups.<groupName>`)](#group-keys-groupsgroupname)
  - [`allowedEnvironmentVariables`](#allowedenvironmentvariables)
  - [`tool`](#tool)
  - [`userShell`](#usershell)
  - [`sandbox`](#sandbox)
    - [`sandbox.network`](#sandboxnetwork)
    - [`sandbox.filesystem`](#sandboxfilesystem)
    - [`sandbox.unixSockets`](#sandboxunixsockets)
    - [`sandbox.unauthenticatedSocksProxy`](#sandboxunauthenticatedsocksproxy)
  - [Custom Policy Types (`groups.<groupName>.<customType>`)](#custom-policy-types-groupsgroupnamecustomtype)
- [Reviewer Keys (`reviewers.<reviewerName>`)](#reviewer-keys-reviewersreviewername)
  - [Common Key: `fallback`](#common-key-fallback)
  - [Built-in `pi2.nvim`](#built-in-pi2nvim)
  - [Built-in `model-reviewer`](#built-in-model-reviewer)
  - [Third-Party Reviewers](#third-party-reviewers)
- [Actions, Targets, and Resolution Summary](#actions-targets-and-resolution-summary)

---

## Configuration Files and Layers

Policy files are read on session start and `/reload`. Missing files are allowed; invalid JSON or schema errors fail closed (blocking tool calls and reporting the configuration error).

| Layer | Primary Path | Legacy Fallback Path | Notes |
| --- | --- | --- | --- |
| Built-in | [`extensions/default-config.json`](../extensions/default-config.json) | — | Immutable baseline defining the `"default"` group and default `"pi2.nvim"` reviewer. |
| Global | `~/.pi/agent/config/permission-groups.json` | `~/.pi/agent/extensions/pi-permission-groups/config.json` | Uses `--agent-dir` or `PI_CODING_AGENT_DIR` instead of `~/.pi/agent` when set. Legacy path is read only if the primary file does not exist. |
| Project | `.pi/config/permission-groups.json` | `.pi/extensions/pi-permission-groups/config.json` | Relative to Pi's current working directory; loaded only when Pi trusts the project. Legacy path is read only if the primary file does not exist. |

---

## Top-Level Keys

| Key | Scope | Type | Default | Description |
| --- | --- | --- | --- | --- |
| [`defaultGroup`](#defaultgroup) | Global, Project | `string` | First key in `groups` (or inherited layer's default, else `"default"`) | Active entry group for policy evaluation. |
| [`allowProjectPolicyLooseningGlobal`](#allowprojectpolicylooseningglobal) | **Global only** | `boolean` | `false` | Allows trusted project policies to loosen global ties, custom types, and reviewers. |
| [`approvalTimeoutMs`](#approvaltimeoutms) | **Global only** | `integer` (`0`–`2147483647`) | `0` | Timeout in milliseconds for approval prompts and forwarded subagent approvals (`0` = no timeout). |
| [`groups`](#groups) | Global, Project | `Record<string, GroupDefinition>` | `{}` | Named permission groups containing typed policies. |
| [`reviewers`](#reviewers) | Global, Project | `Record<string, ReviewerEntry> \| null` | `{ "pi2.nvim": { "fallback": "ask" } }` | Single linked list of reviewers invoked by `"review"`. |

Unknown top-level keys are rejected.

### `defaultGroup`

- **Scope:** Global and Project.
- **Type:** Non-empty `string` (cannot contain NUL, cannot be whitespace-only, cannot be `"allowRead"`).
- **Default:** When omitted, the **first group declared in `groups`** of that file becomes that layer's default group. If `groups` is omitted or empty, entry selection falls through to the next layer (`project` → `global` → `"default"`).
- **Behavior:**
  - Must reference a visible group (built-in `"default"`, a third-party registered group, an inherited global group, or a group declared in the current file's `groups`).
  - Evaluating policy type `<type>` starts at `"<defaultGroup>.<type>"`.
  - When a project-defined group omits `<type>`, evaluation routes to the active global `<type>` while preserving the project group as the referencing group.
  - Omit `groups` if you only want to select an already-defined group via `defaultGroup`.
  - In project config, changing `defaultGroup` cannot drop or loosen an active global custom policy type unless `allowProjectPolicyLooseningGlobal` is `true` (and the custom type implements `isLooseningGlobal`).

### `allowProjectPolicyLooseningGlobal`

- **Scope:** **Global only** (rejected if present in project config).
- **Type:** `boolean`.
- **Default:** `false`.
- **Behavior:**
  - When `true`, a project terminal rule beats an equally specific non-project terminal rule even when the project rule is less strict (e.g., project `allow` beats a tied global `ask` or `deny`). Does not affect global vs. built-in ties or independent confinement checks.
  - Enables project `reviewers` prepend (`"^<name>"`) / append (`"$<name>"`) insertions and loosening overrides of inherited reviewers (provided the reviewer implements `isLooseningGlobal`).
  - Allows project config to loosen global rules for third-party policy types that implement `isLooseningGlobal`.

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
  - Reserved names cannot be used as group names: `"*"`, `"**"`, `"allow"`, `"deny"`, `"ask"`, `"review"`, `"allowRead"`.
  - Group names and policy type names occupy separate namespaces (e.g., a group may be named `"tool"` or `"sandbox"`).
  - Groups are immutable across layers: global config cannot redefine `"default"` or any third-party registered group; project config cannot redefine any global, built-in, or third-party group.

### `reviewers`

- **Scope:** Global and Project.
- **Type:** `object | null`.
- **Default:** Built-in `{ "pi2.nvim": { "fallback": "ask" } }`.
- **Global behavior:** Replaces the built-in `reviewers` map. Setting `null` or `{}` disables all reviewers (causing `"review"` to fall straight through to `"ask"`). `"^<name>"` and `"$<name>"` syntax is rejected in global config.
- **Project overlay behavior:**
  - `null` or `{}`: Clears all reviewers (always allowed, even when `allowProjectPolicyLooseningGlobal` is `false`).
  - `"<reviewer>": null`: Splice-removes that reviewer from the inherited chain (always allowed).
  - `"^<reviewer>": { ... }` / `"$<reviewer>": { ... }`: Prepends or appends a reviewer to the inherited chain, auto-wiring `fallback` (cannot specify `"fallback"` on `^`/`$` entries; can be combined with `null` removals, but cannot be mixed with full reviewer definitions). Requires `allowProjectPolicyLooseningGlobal: true` and `isLooseningGlobal` on the reviewer.
  - Full reviewer object definitions: Replace/override the chain. Every configured reviewer must implement `isLooseningGlobal`; adding a new reviewer, redirecting a reviewer's `fallback`, or making a loosening config change requires `allowProjectPolicyLooseningGlobal: true`.
- **Graph constraints:** The first key is the chain entry. All configured reviewers must form a single linked list reachable from the entry with no cycles or disconnected nodes. Reviewer names share one namespace with `<group>.<type>` targets and cannot conflict.

---

## Group Keys (`groups.<groupName>`)

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| [`allowedEnvironmentVariables`](#allowedenvironmentvariables) | `string[]` | `[]` | Explicit allowlist of environment variable names usable via `${VAR}` inside this group. |
| [`tool`](#tool) | `Record<string, string \| Record<string, string>>` | Undeclared → `"review"` | Rules for agent tool calls. |
| [`userShell`](#usershell) | `string` | `"sandbox"` | Policy for operator `!` / `!!` shell commands. |
| [`sandbox`](#sandbox) | `string \| SandboxConfig` | Undeclared → `"review"` | OS-level sandbox rules for network, filesystem, Unix sockets, and unauthenticated SOCKS proxy. |
| [`<customType>`](#custom-policy-types-groupsgroupnamecustomtype) | Type-specific | Type's `defaultTarget` or `"ask"` | Rules for a third-party extension's registered policy type. |

Policy type names cannot contain `.`. Unknown policy types are rejected.

### `allowedEnvironmentVariables`

- **Type:** Array of `string` matching `/^[A-Za-z_][A-Za-z0-9_]*$/`.
- **Default:** `[]` (no environment variables allowed).
- **Behavior:** Environment variables are never implicitly allowed. Any `${VAR}` reference used in this group (such as path globs in `tool` rules, `${SSH_AUTH_SOCK}` in shipped `default.sandbox.unixSockets`, or `${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}` in `sandbox.unauthenticatedSocksProxy`) must be explicitly listed here.

### `tool`

- **Type:** `object` mapping tool selectors (exact tool name, tool glob, or `""` as an alias for `"**"`) to a target string or an argument map. Arrays are not supported.
- **Default when unmatched:** `"review"`.
- **String target values:**
  - Terminal actions:
    - `"allow"` — Permits the call and bypasses the sandbox for canonical tools (does not bypass sandbox checks on `sandbox_*` aliases).
    - `"ask"` — Prompts interactively without invoking reviewers, then applies sandbox enforcement if applicable.
    - `"review"` — Invokes the configured `reviewers` chain.
    - `"deny"` — Blocks immediately before execution.
  - Same-type delegation: `"<group>.tool"` or bare `"tool"`.
  - Cross-type sandbox route: `"<group>.sandbox"` or bare `"sandbox"`. Valid **only** for exact supported sandbox tool names: `read`, `write`, `edit`, `bash`, `powershell`, `grep`, `find`, `ls`, `fffind`, `ffgrep`, `fff-multi-grep`. Targeting a `sandbox` group from globs (`*`/`**`), `codemode`, arbitrary extension tools, or `sandbox_*` alias names is a configuration error.
  - Invalid targets: `"allowRead"`, named reviewers directly, or `userShell` targets.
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
  - `"review"` — Invoke the configured `reviewers` chain.
  - `"deny"` — Block execution.
  - `"<group>.userShell"` — Delegate to another `userShell` policy.
  - `"<customType>"` or `"<group>.<customType>"` — Route to a registered custom policy type with `{ command, cwd }`.
- **Disallowed values:** `"allowRead"`, or routing (directly or indirectly) to `tool` or `<group>.tool`.

### `sandbox`

- **Type:** `string` (shorthand) or `object` with any combination of `network`, `filesystem`, `unixSockets`, and `unauthenticatedSocksProxy`.
- **Default when unmatched:** `"review"` for `network`, `filesystem`, and `unixSockets`; fail-closed (`"deny"`) for `unauthenticatedSocksProxy`.
- **Shorthand string (`sandbox: "<value>"`):**
  - Terminal action (`"allow"`, `"deny"`, `"ask"`, `"review"` — `"allowRead"` is rejected at the top `sandbox` level): applies to all four resources (`network: "*"`, `filesystem: "/"`, `unauthenticatedSocksProxy: "127.0.0.1:*"`, `unixSockets` wildcard).
  - Policy target (`"<group>.sandbox"` or `"sandbox"`): delegates all four resources via `""` fallback.
- **Disallowed cross-type targets:** `sandbox` rules cannot route (directly or indirectly) to `tool`, `userShell`, `<group>.tool`, or `<group>.userShell`.

#### `sandbox.network`

- **Type:** `string` shorthand or `Record<string, string>` pattern map.
- **String shorthand:**
  - `"allow"`, `"deny"`, `"ask"`, `"review"` — Applies to all hosts (`*`).
  - `"<group>.sandbox"` or `"sandbox"` — Delegates via `""` fallback.
  - `"allowRead"` is rejected.
- **Pattern keys (object form):**
  - Exact hostname, IPv4, or IPv6 (e.g., `"example.com"`, `"127.0.0.1"`, `"[::1]"`).
  - Wildcard subdomain (`"*.example.com"` — matches subdomains only, not bare `example.com` or IP addresses).
  - `"*"` — Valid **only** with `"deny"` (for a catch-all `allow`/`ask`/`review` or delegation, use string shorthand or `""`).
  - `""` — Universal fallback (accepts `<group>.sandbox` or terminal actions).

#### `sandbox.filesystem`

- **Type:** `string` shorthand or `Record<string, string>` pattern map.
- **String shorthand:**
  - `"allow"`, `"allowRead"`, `"deny"`, `"ask"`, `"review"` — Applies to `"/"`.
  - `"<group>.sandbox"` or `"sandbox"` — Delegates via `""` fallback.
- **Pattern keys (object form):**
  - Literal paths: project-relative (`"./"`, `"./.env"`), home-relative (`"~/.ssh"`), or absolute (`"/tmp"`, `"/"`).
  - Subtree paths: `<path>/**` (e.g., `"./**"`, `"/**"`).
  - Platform globs: on POSIX (macOS, Linux, Android), `*`, `**`, `?`, and `[...]` are supported; on Windows, only `*` and `?` trigger globbing. Paths containing `..`, `\`, `{`, `}`, `(`, `)`, control characters, or `${...}` are rejected.
  - `""` — Universal fallback (accepts `<group>.sandbox` or `"allow"`, `"allowRead"`, `"deny"`, `"ask"`, `"review"`).
- **Actions:** Only `sandbox.filesystem` supports `"allowRead"` (resolves to `"allow"` for reads and `"deny"` for writes).

#### `sandbox.unixSockets`

- **Type:** `string` shorthand or `Record<string, string>` pattern map.
- **String shorthand:**
  - `"allow"` — Enables `allowAllUnixSockets` (on macOS and Linux; also lifts `AF_VSOCK` restriction on Linux). Cannot overlap with explicit `deny` or `ask` Unix socket rules.
  - `"deny"`, `"ask"`, `"review"` — Applies as wildcard default.
  - `"<group>.sandbox"` or `"sandbox"` — Delegates via `""` fallback.
  - `"allowRead"` is rejected.
- **Pattern keys (object form):**
  - Literal absolute/normalized socket path (excluding `"/"`) or `<path>/**` subtree.
  - `""` — Universal fallback.
  - `${SSH_AUTH_SOCK}` (and other env vars) — Supported only as an optional verified socket rule in the shipped `default.sandbox` group when listed in `allowedEnvironmentVariables`. User-configured rules do not support environment patterns.
- **Platform constraint:** Path-specific `"allow"` rules are supported only on macOS (`darwin`).

#### `sandbox.unauthenticatedSocksProxy`

- **Type:** `string` shorthand or `Record<string, string>` pattern map.
- **Default when unmatched:** Fail-closed (`"deny"`).
- **String shorthand:**
  - `"allow"`, `"deny"`, `"ask"`, `"review"` — Applies to `"127.0.0.1:*"`.
  - `"<group>.sandbox"` or `"sandbox"` — Delegates via `""` fallback.
  - `"allowRead"` is rejected.
- **Pattern keys (object form):**
  - Exact loopback listener endpoint: `"127.0.0.1:<port>"` (port `1`–`65535`; `"localhost:<port>"` normalizes to `"127.0.0.1:<port>"`).
  - Loopback listener glob: e.g., `"127.0.0.1:*"` or `"127.0.0.1:45[0-9]??"` (supports `*`, `?`, and digit character classes).
  - Runtime listener variable: `"${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}"` (must be listed in the declaring group's `allowedEnvironmentVariables`; resolves only from the runtime-managed listener, never from process env).
  - `""` — Universal fallback.
  - Bare `"*"`, `"**"`, and destination domain patterns (e.g., `"*.example.com"`) are rejected.

### Custom Policy Types (`groups.<groupName>.<customType>`)

- Registered by third-party Pi extensions via `@brglng/pi-permission-groups/api` or `pi.events`.
- Schema and terminal actions are defined by the registering extension's `PolicyTypeDefinition`.
- In project config, configuring a custom type requires the type to implement `isLooseningGlobal`; loosening changes require `allowProjectPolicyLooseningGlobal: true`.

---

## Reviewer Keys (`reviewers.<reviewerName>`)

Reviewer names must be non-empty without leading/trailing whitespace, cannot start with `^` or `$` (reserved for project overlay insertion prefixes), cannot be reserved names (`allow`, `deny`, `ask`, `review`, `allowRead`, `__proto__`, `constructor`, `prototype`, `*`, `**`), and must be either a built-in reviewer (`"pi2.nvim"`, `"model-reviewer"`) or registered by a third-party extension.

### Common Key: `fallback`

- **Type:** `string | null` (optional).
- **Default:** `"ask"` (when omitted or `null`).
- **Allowed values:** Another configured reviewer name, a terminal action (`"allow"`, `"deny"`, `"ask"`), or a `<group>.<type>` policy target (e.g., `"default.sandbox"`). `"allowRead"` is rejected.
- **Restriction:** Disallowed on project `"^<reviewer>"` and `"$<reviewer>"` entries because `fallback` is wired automatically.

### Built-in `pi2.nvim`

Opens Neovim diff review for eligible stock `write` and `edit` tool calls when running under `pi2.nvim` interactive RPC mode; falls back otherwise.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `fallback` | `string \| null` | `"ask"` | Next reviewer, terminal action, or `<group>.<type>` target when diff review does not apply or falls back. |

No other keys are accepted. In project config, `pi2.nvim`'s `isLooseningGlobal` always returns `false`.

### Built-in `model-reviewer`

Fail-closed AI reviewer that evaluates tool/sandbox/shell requests using a chat model or Pi decision (`classifier`) model without tool access.

| Key | Type | Default | Validation / Constraints | Description |
| --- | --- | --- | --- | --- |
| `fallback` | `string \| null` | `"ask"` | Same as [common `fallback`](#common-key-fallback) | Target when the reviewer defers, skips file edits, or fails with `failureMode: "fallback"`. |
| `model` | `string` | `"current"` | Non-empty string | `"current"` (active Pi session chat model) or explicit `"<provider>/<modelId>"` / `"<modelId>"`. |
| `modelType` | `"auto" \| "chat" \| "classifier"` | `"auto"` | `"classifier"` cannot be combined with `model: "current"` | `"auto"` resolves chat models first, then Pi `classifier` models; `"chat"` or `"classifier"` forces that mode. |
| `thinkingLevel` | `"off" \| "minimal" \| "low" \| "medium" \| "high" \| "xhigh" \| "max"` | `"low"` | Must be one of the listed values | Reasoning / thinking level for chat models. |
| `timeoutMs` | `integer` | `300000` | `1`–`2147483647` | Overall review deadline in milliseconds (default 5 minutes). |
| `maxTokens` | `integer` | `1024` | `>= 1` | Maximum output tokens for chat models. |
| `maxContextTokens` | `integer` | `500000` | `>= 1` | Token budget for untrusted evidence payload (clamped to the model's context window; deterministically prunes `relevantResults` → `toolCalls` → `userMessages` → oversized `request` fields). |
| `maxContextBytes` | `integer` | `240000` | `>= 1` | UTF-8 byte budget for the evidence payload (uses the same deterministic pruning stages). |
| `retries` | `integer` | `10` | `>= 0` | Retry count for retryable transient / format errors within `timeoutMs`. |
| `retryDelayMs` | `integer` | `1000` | `0`–`2147483647` | Base delay in milliseconds between retries. |
| `failureMode` | `"deny" \| "fallback"` | `"deny"` | Must be `"deny"` or `"fallback"` | Outcome when the reviewer is unavailable or fails after retries. |
| `reviewFileEdits` | `boolean` | `false` | Boolean | Whether to review `write` and `edit` calls with the model. When `false`, immediately returns `fallback`. |
| `minConfidence` | `number` | unset | Finite number in `[0, 1]` | For `classifier` models, downgrades `allow` to `fallback` when `outcome` confidence is below this threshold. |
| `widgetAutoHide` | `boolean` | `false` | Boolean | Automatically hide the above-editor TUI widget when idle (`false` keeps it visible showing `idle`). |
| `widgetIdleDelayMs` | `integer` | `8000` | `0`–`2147483647` | Delay in ms after a review completes before returning the widget to `idle` (or hiding when `widgetAutoHide` is `true`). `0` keeps the last result visible until the next review. |
| `auditEnabled` | `boolean` | `true` | Boolean | Write redacted JSONL audit entries (`0o600`). |
| `auditFile` | `string` | `~/.pi/agent/extensions/pi-permission-groups/model-reviewer-audit.jsonl` | Non-empty file path string | Custom audit log path. |

Unknown keys under `model-reviewer` are rejected.

**Project loosening rules for `model-reviewer` (`isLooseningGlobal`):** A project override is treated as loosening (requiring `allowProjectPolicyLooseningGlobal: true`) if `model-reviewer` was not in global config, or if it changes `model`, `modelType`, `thinkingLevel`, `reviewFileEdits`, or `auditFile`; changes `failureMode` from `"deny"` to `"fallback"`; lowers `minConfidence`, `maxContextTokens`, or `maxContextBytes`; disables `auditEnabled`; or (when either config uses `failureMode: "fallback"`) lowers `timeoutMs`, `maxTokens`, `retries`, or raises `retryDelayMs`.

### Third-Party Reviewers

- Registered via `registerReviewer` / `registerReviewers` in `@brglng/pi-permission-groups/api` or `"pi-permission-groups:register"`.
- Accepts `fallback` plus any keys validated by the reviewer's `validateConfig`.
- Cannot be configured in project config unless the reviewer implements `isLooseningGlobal`.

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
     - **Action / route priority:** `deny` > `ask` > `review` > cross-type route (e.g., `"default.sandbox"`) > `allow` / `allowRead`.
     - **Layer priority:** project > global > built-in / third-party (with `allowProjectPolicyLooseningGlobal: true`, a project terminal rule beats a tied non-project terminal rule regardless of action strictness).
     - **Traversal order:** stable traversal order breaks remaining ties.
