# @brglng/pi-permission-groups

**English** | [简体中文](README.zh-CN.md)

A [Pi](https://pi.dev) extension that controls which tool calls run, which need
approval, and which are blocked. It provides OS confinement for agent shell
and search tools and operator `!`/`!!`, and integrates with
[pi2.nvim](#pi2nvim-integration) for diff review in Neovim.

## Install

**Requirements:** Node.js 22.19 or newer and a compatible Pi installation.

### Quick Start

1. Install one copy using either method:
   - **npm:** `pi install npm:@brglng/pi-permission-groups`
   - **Local checkout:** `pi install /absolute/path/to/pi-permission-groups`,
     or add that path to `packages` in `~/.pi/agent/settings.json`.
2. Start with the [built-in policy](#built-in-policy). To customize it, add a
   [global or trusted project policy](#configuration).
3. Use the [guarded stock tools or sandbox aliases](#sandbox) for confined
   agent shell and search calls. Use [`/permission-groups`](#slash-command)
   for temporary session changes.

## Slash Command

The operator can temporarily turn enforcement off (`yolo`) or back on
(`enforce`) for any of these scopes:

| Command arguments | Effect of `yolo` |
| --- | --- |
| `tool yolo\|enforce` | Skip tool rule decisions, tool approvals, and pi2.nvim diff review. |
| `sandbox filesystem yolo\|enforce` | Skip sandbox path checks and filesystem prompts. |
| `sandbox network yolo\|enforce` | Disable domain checks, Unix socket restrictions, and the built-in proxy for confined shell calls. |
| `sandbox userShell yolo\|enforce` | Run operator `!`/`!!` outside the sandbox. |
| `sandbox yolo\|enforce` | Turn off both sandbox resource layers together. |
| `yolo\|enforce` | Turn off all three layers together. |

Use these arguments after `/permission-groups`. `enforce` resumes the selected
layers with their existing session rules and grants.

- **Tool-only YOLO:** Sandboxed tools still use the selected sandbox. This is
  not a configured `pass` rule.
- **One resource layer off:** The other layer still applies to confined shell
  calls if enabled, and requires a working OS backend. Shell calls do not fall
  back to unwrapped execution. With filesystem YOLO, inline filesystem requests
  cannot grant access.
- **Both resource layers off:** Original shell and search tools follow
  ordinary tool policy; confined aliases do not run. If all three layers are
  off, Pi's own tool validation and other extensions still apply.
- **Operator shell override:** `sandbox userShell enforce` treats a configured
  `allow` as `pass` without overriding `ask` or `deny`. Neither `userShell`
  mode changes agent `bash` or `powershell`. Global and aggregate modes do not
  reset the override. With both resource layers off, operator shells run
  unwrapped regardless of the override. Starting or reloading the session
  restores configuration-driven `userShell` behavior.

### Session Rules

Add rules without editing either policy file:

```text
/permission-groups tool allow|deny|pass <tool-pattern> [<argument-pattern> ...]
/permission-groups sandbox filesystem allow|allowRead|deny|pass <path-pattern> ...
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

- **Quote patterns with whitespace** using single or double quotes. Quotes
  group words; the matcher receives the pattern, including any glob characters,
  without the enclosing quotes.
- **Use one selector per tool command.** Optional argument patterns are
  alternatives and use the same matching and validation as configuration
  argument maps, including exact source strings for `codemode`.
- **Update a rule** by using the same key. For a tool selector, supplying
  arguments adds or replaces those entries; switching between a whole-tool
  rule and an argument map replaces the previous form. Identical tool and
  resource keys are updated in place. Otherwise, configuration specificity
  and stable tie ordering apply.

Session rules win over configured rules, **including protected global denies**.
They have these limits:

- Tool `allow` skips the tool prompt for an eligible call, but does not open
  a blocked canonical route or disable enforcement on a `sandbox_*` alias.
- Sandbox rules affect only their resource and never skip a tool prompt.
- Relative path rules stay anchored to the session that issued them.
- Toggles affect later decisions, not the OS restrictions of running processes.
- Session settings are not saved. Starting, resuming, or reloading resets all
  layers to enforcement and clears session rules and grants.

## Configuration

- Global: `~/.pi/agent/extensions/pi-permission-groups/config.json`. If Pi is
  started with `--agent-dir` or `PI_CODING_AGENT_DIR`, use that agent directory
  instead of `~/.pi/agent`.
- Project: `.pi/extensions/pi-permission-groups/config.json` under Pi's current
  working directory, loaded only if Pi trusts the project.

Files are read on session start and `/reload`. Missing files are fine. An
invalid or unreadable policy blocks calls and reports the configuration error.

A matching session rule overrides configuration. Otherwise start at the trusted
project's `defaultGroup`, or the global file's `defaultGroup` if the project
selects none, or the built-in `default` if neither selects one. Compare terminal
rules across all matching branches reachable from that entry. The more specific
rule wins, even over a broader `deny`. If no terminal rule decides, the result
is `ask`; other entry groups are not tried implicitly.

At equal specificity, the action order is `deny` > `ask` > `pass` > `allow`,
then project > global > built-in. The **global** file can set
`"allowProjectPolicyLooseningGlobal": true` (default `false`) to prefer a
project terminal rule over a non-project terminal rule in a tie, even when the
project rule is less strict. For example, a tied project `allow` can beat a
global `ask` or `deny`. The option does not change global vs. built-in ties.
A rule's layer is where the deciding rule is defined, not where its group is
referenced. Otherwise equal candidates retain stable traversal order. The
option changes only rule ranking, not independent safety or confinement checks.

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

- Omitting `defaultGroup` leaves entry selection to the next layer. An explicit
  `defaultGroup` may select `default` or another visible group. Omit `groups`
  when you only need to select an already-defined group.
- Trusted project files can reference global groups in `defaultGroup` and in
  rules, but cannot redefine them. Global files cannot reference project groups.
- Duplicate definitions, missing references, and cycles are configuration errors.
- The built-in `default` group cannot be redefined. To migrate an external
  `groups.default`, rename it and set `defaultGroup` to that name.

### Tool Rule Actions

These actions are terminal results, not names you can declare under `groups`.

| Action | Tool decision |
| --- | --- |
| `allow` | Skip the tool prompt for an eligible call. |
| `pass` | Skip the tool prompt and keep the supported sandbox route. |
| `ask` | Require approval and keep applicable path checks. |
| `deny` | Block before execution. |

On guarded `read`, `write`, and `edit`, `allow` also bypasses filesystem policy
for that call. It cannot open a blocked canonical route or bypass checks on an
alias. On guarded shell and search tools, `allow` skips the tool prompt
but keeps active sandbox checks, just as on an alias. `pass` requires a
supported sandbox route under the active layers; without one it rejects the
call with an error, never running it unconfined.

### Parameter Matching

Configure confined aliases by their original tool name: for example, use
`grep`, not `sandbox_grep`. Built-in, global, project, and session tool rules
all match that original name (literally or by glob). A rule keyed to the alias
name does not decide calls to that alias. A string-valued rule matches the
whole tool without checking arguments. An object-valued rule checks the
parameter listed below. Session grants always require the exact same original
tool name, plus any parameter match shown in the table.

| Tools | Configuration (object-valued rule) | Allow in this session |
| --- | --- | --- |
| `read`, `write`, `edit` | `path` matched against path globs | Exact `path` |
| `grep`, `find`, `ffgrep`, `fffind`, `ls` | `path` scope matched against path globs; search patterns are ignored | Exact `path` scope; search patterns are ignored |
| `bash`, `powershell` | Raw `command` matched against globs, without shell parsing | Exact full `command`, including whitespace |
| `codemode` | Exact full `code`, including whitespace and newlines; source keys are literal, not globs | Exact full `code`, including whitespace and newlines |
| `fff-multi-grep` | Current workspace (`.`) matched against path globs | Current workspace; patterns and constraints are ignored |
| All other tools | Argument maps are not supported; use a string-valued rule | Tool name only; arguments are ignored |

For search tools and `ls`, an omitted `path` is treated as `.`; an empty `ls`
path is also treated as `.`. Policy rules check the scope, not individual
files visited or returned by the tool.

For example, to allow one `codemode` snippet in a trusted project and ask for
others, use this project config:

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

This allows the exact snippet and asks for other `codemode` calls without
matching any other tool.

#### Ordering and Globs

- **`tools` object:** Rules are keyed by tool name or glob. Arrays are not supported.
- **Whole-tool examples:** `"read": "allow"`, `"write": "deny"`, and
  `"ffgrep": "ask"` apply regardless of path. Use `sandbox.filesystem` for
  shared sandbox path rules and `tools` for tool-specific globs.

Rank the terminal rule's tool selector first: exact name, then glob. Within
the same selector rank, an exact argument wins over an argument glob, which
wins over a whole-tool rule. Matching globs are ranked by:

1. Fewer `**` segments.
2. Fewer other wildcard operators.
3. More literal characters.

For example, `src/private/*.txt` beats `src/**/secret.txt` for
`src/private/secret.txt`. Globs use Node's POSIX matching, even for raw command
strings: `*` stays within one slash-delimited segment; `**` as a full segment can
span directories. Use `"**"` for a catch-all tool glob that also covers names
containing slashes.

#### Path Expansion

- A leading `~` or `~/` uses the home directory.
- In configured tool-argument path glob keys, `${NAME}` uses Pi's process
  environment only if the group lists `NAME` in `allowedEnvironmentVariables`,
  for example `"allowedEnvironmentVariables": ["DOCS_ROOT"]` with the glob
  `"${DOCS_ROOT}/**"`.
- The list accepts only shell variable names and defaults to none. An unlisted,
  empty, unset, or unsafe value (such as one with glob metacharacters) is a
  configuration error.
- Expansion happens when policy loads. It does not rewrite tool inputs, tool
  selectors, command or source keys, or sandbox rules. Session path patterns
  accept `~` but not `${NAME}`.

#### Path and Symlink Matching

Relative paths, including `read`, `write`, and `edit` inputs, resolve against
Pi's working directory (the current project directory). Sandbox filesystem
rules use separate matching and enforcement.

- Path matching checks original paths, intermediate symlink hops, and final
  targets on both the rule and input sides, including links in wildcard branches.
- An in-project link can match an in-project target: `*/e` can match `d/e` via
  `c -> d`. A project link escaping the workspace cannot confer a match even
  under its original spelling. An explicit path outside the workspace can
  still match without symlink traversal.
- A conflicting `deny` reached through a valid link takes
  precedence. Invalid traversal fails closed if a path rule for the tool could
  reach `deny` or `ask`; otherwise, the path rules do not match. Symlink loops
  in the requested path fail closed.

### Group Fallback

A matching selector can decide directly or lead to another group for the
same call. A reference controls reachability, not rank. A branch with no
explicit deciding rule contributes nothing, even if it has sandbox rules.
Only a miss across the entire applicable tree yields `ask`. The symlink and
invalid-path protections above still apply.

Use the empty string key `""` as the universal group fallback key:

| Scope | `""` behavior |
| --- | --- |
| `groups.<name>.tools` (top-level tool map) | Alias for `"**"` (matches any tool name including names with `/`, same specificity `[1, 1, 0, 0]`, accepts group names, terminal actions, or object argument rules). |
| `tools.<tool>` argument maps (path tools, `bash`/`powershell`, `codemode`) | Universal group fallback. Value **must** be a group name (terminal actions are rejected at parse time). |
| `sandbox.network`, `sandbox.filesystem`, `sandbox.unixSockets`, `sandbox.unauthenticatedSocksProxy` | Universal group fallback. Value **must** be a group name (terminal actions are rejected at parse time). |

`""`, `"*"`, and `"**"` are not valid group names, and whitespace-only keys
(such as `"   "`) remain rejected everywhere. A `""` fallback is always
reachable in its scope and its terminal rules compete with matching local
rules; it is not tried only after a miss. Because `""` is separate from path
patterns, you can combine delegation with a root rule in the same map—for
example, `"filesystem": { "": "default", "/**": "allowRead" }` retains the
built-in filesystem baseline and credential protections while making
otherwise-unmatched paths read-only.

`*` and `**` always follow pure pattern syntax rather than acting as special
named-fallback keys:
- In `tools` and command arguments, `*` does not span `/` (use `""` or `"**"`
  for names containing `/`).
- In `sandbox.filesystem`, `"**"` keeps its sandbox-runtime glob meaning
  (matching files under the current working directory).
- In `codemode`, source keys other than `""` are always literal (even `"*"`).

To reuse a global policy, name its group explicitly. For top-level `userShell`,
shorthand `sandbox`, or shorthand `sandbox.<resource>`, use the group name
directly—for example `"userShell": "default"`, `"sandbox": "default"`
(delegating all four sandbox resources via `""` without affecting `userShell`),
or `"network": "default"` inside `sandbox`.

For example, put this in the global file and assume no project policy and no
symlinks:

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

### Sandbox

#### Agent Tool Routes

| Canonical tools | Confined aliases | Layers checked by guarded stock tools |
| --- | --- | --- |
| `bash`, `powershell` | `sandbox_bash`, `sandbox_powershell` | Filesystem and network, independently |
| `grep`, `find`, `ls` | `sandbox_grep`, `sandbox_find`, `sandbox_ls` | Filesystem |
| `read`, `write`, `edit` | `sandbox_read`, `sandbox_write`, `sandbox_edit` | Filesystem (native path checks; `allow` bypasses those checks) |
| `fffind`, `ffgrep`, `fff-multi-grep` | `sandbox_fffind`, `sandbox_ffgrep`, `sandbox_fff-multi-grep` | No guarded canonical route; use an alias with filesystem enforcement active (each FFF tool is supported only when it exists in the tool registry) |

- After startup or reload, the extension overrides a canonical tool only when
  Pi provides it (`builtin`, not overridden by a third-party extension). This
  binding runs in the first `before_agent_start`, after all `session_start` and
  `resources_discover` handlers have finished and before Pi selects the tool
  loadout for that request. When owned, the canonical tool provides
  `filesystemAccess` and does not redirect to `sandbox_*`. When not owned,
  canonical calls with a relevant sandbox layer active are blocked regardless
  of tool policy (including before wrappers are installed) and redirect to the
  corresponding `sandbox_*` alias with its registered parameter schema, without
  telling the model to retry the canonical tool. All 11 supported tools
  (`bash`, `powershell`, `grep`, `find`, `ls`, `read`, `write`, `edit`,
  `fffind`, `ffgrep`, `fff-multi-grep`) always have `sandbox_*` aliases
  provided regardless of canonical ownership (each FFF tool is supported only
  when that tool exists in the tool registry). With the relevant layers off,
  known owners follow ordinary tool policy. Neither route falls back to
  unconfined execution when required confinement is unavailable.
- Guarded shell and search tools use the same checks as their stock aliases;
  both routes use the original tool's policy. `ls` and the file tools use
  native path checks rather than OS process isolation. These checks are not
  atomic protection against concurrent filesystem changes.
- **Pi 1.8.0 ownership limitation:** The SDK can label custom tools supplied
  through `baseToolsOverride` as `builtin`. This extension cannot distinguish
  them from stock tools and may replace them. Registry ownership checks are
  best-effort: the public API does not attest which implementation Pi retained
  for dispatch. Model runs must wait for startup binding or reload to finish;
  starting a run from discovery or before awaiting bind/reload is unsupported.
  The supported contract assumes peers finish registering guarded canonical and
  `sandbox_*` names by the end of discovery. Peer registrations for these names
  after discovery, including in a later `before_agent_start` handler, are unsupported.
- `pass` does not provide a confined route to FFF's original tool names,
  `codemode`, or arbitrary extension tools.

#### Outstanding Calls and Session Changes

Pi can approve an entire batch before any tools start.

- **While a canonical tool authorization is outstanding**, the parent rejects
  permission changes and session switches or forks. Retry after Pi reports
  completion or cancellation.
- **Once a switch or fork starts**, original-tool admission closes. If another
  extension cancels the transition or it otherwise fails, run `/reload` to
  reopen admission: Pi does not report failed transitions to this extension.
  Confined aliases remain available when the sandbox can enforce their policy.
- **Reload does not clear outstanding authorizations.** A child retries its
  completion report until the parent acknowledges it. If Pi never confirms
  completion (for example, after a crash), the parent keeps the authorization
  unresolved for its process lifetime. A disconnect does not prove the call
  stopped. Tracking does not survive a full Pi process restart.

#### Alias Availability and Options

- An alias follows the original tool name's policy and named sandbox. A
  filesystem approval for an alias does not authorize the canonical route, or
  vice versa. An `allow` on the original skips the alias's tool prompt, not its
  sandbox.
- All 11 supported tools (`bash`, `powershell`, `grep`, `find`, `ls`, `read`,
  `write`, `edit`, `fffind`, `ffgrep`, `fff-multi-grep`) always have `sandbox_*`
  aliases provided regardless of canonical ownership (each FFF tool is supported
  only when that tool exists in the tool registry).
  An alias is offered alongside an eligible selected original, or can be
  selected on its own (for example, `pi --tools read,sandbox_bash`). Pi's
  allowlist and exclusions still apply. The extension does not activate
  excluded originals or override occupied aliases. Aliases fail closed without
  active enforcement or a working backend; companion aliases additionally
  require their verified original implementation.

| Alias | Options and behavior |
| --- | --- |
| `sandbox_bash`, `sandbox_powershell` | Stock arguments (plus `filesystemAccess`), timeouts, and results. Execution uses the OS sandbox. |
| `sandbox_grep`, `sandbox_find` | Stock options; the standard implementations use `rg` or `fd` from `PATH` inside the sandbox. |
| `sandbox_ls` | Stock schema and formatting; requires filesystem enforcement. |
| `sandbox_read`, `sandbox_write`, `sandbox_edit` | Stock schema and formatting; uses native path checks with filesystem enforcement. |

When running in `pi2.nvim`, alias redirection and retry guidance for
`sandbox_bash` include a reminder that `sandbox_bash` supports only built-in Pi
Bash features, not Pi2 Bash features (such as background tasks, deadlines, or
task controls).

Confined Bash and PowerShell calls retain stock Pi output and errors. A failed
command can also include [filesystem retry guidance](#shell-access) when a
sandbox denial or path hint is reported. Confined native `grep` and `find` retain their
usual search results and errors. If sandbox setup, launch, or its private
transport fails, the tool reports the executor's full error message separately.
A command's output or exit status alone is not evidence of an executor failure.
Commands are never retried automatically.

##### PowerShell Selection

- On macOS and Linux, `sandbox_powershell` runs `pwsh` from an absolute `PATH`
  entry. It never falls back to unconfined PowerShell if `pwsh` or confinement
  is unavailable.
- If canonical `powershell` is active, its alias is offered like `sandbox_bash`.
  Pi normally leaves canonical `powershell` inactive on macOS and Linux. To
  select the alias by itself, use `pi --tools read,sandbox_powershell`. This
  replaces the tool list; include any other tools you want.
- Ordinary `powershell` tool and network approvals and filesystem policy
  still apply. An inline grant for one shell does not apply to the other.

#### Pi2 and FFF Companion Search

Companion search extensions are discovered lazily from the tool registry
(`sourceInfo.path`) when `grep`, `find`, `fffind`, `ffgrep`, or `fff-multi-grep`
is encountered—no `config.json` path setting is required, and extensions loaded
after `pi-permission-groups` or registering tools dynamically are discovered
automatically.

For any discovered companion entry, `sourceInfo.path` must be an absolute path
to a canonical regular file outside the current workspace. Its file identity
(`realpath`, device, inode, size, and ctime) is pinned on first discovery; if
the file is modified, replaced, symlinked, or falls inside the workspace, trust
is rejected or revoked and the worker will not run it.

`sandbox_grep` and `sandbox_find` reuse a foreign search tool's options and
implementation (such as Pi2's `extensions/search-tools.ts`) inside the confined
worker when its entry is verified. With filesystem confinement required, use
these aliases for companion search. If a Pi2 search owner cannot be verified,
the extension will not substitute stock search. With filesystem confinement off,
canonical searches follow ordinary tool policy. Pi2 does not replace the
built-in `ls` tool.

For FFF tools (`fffind`, `ffgrep`, `fff-multi-grep`), the extension discovers
and pins the entry from `sourceInfo.path` (validating `package.json` when loaded
from `@ff-labs/pi-fff`, and falling back to Pi's global `@ff-labs/pi-fff`
installation outside the workspace when `sourceInfo.path` is omitted), provides
the corresponding `sandbox_fffind`, `sandbox_ffgrep`, and
`sandbox_fff-multi-grep` aliases for whichever of those tools exist in the tool
registry, and runs the pinned implementation inside the confined worker.
Project-local installations and lookalike files inside the workspace are never
loaded by the worker.
Companion searches return only their per-call framed result or error. Worker
stdout carries the protocol, stderr can contain private or unrelated runtime
output, and a retained worker's exit status is not a per-call exit code. Those
process streams and worker exit statuses are not shown.

- **Platform and privacy:** Companion workers (`pi2.nvim`
  `sandbox_find`/`sandbox_grep` and `sandbox_ff*`) are supported on **both
  macOS and Linux**. Workers load only the verified extension, after OS
  confinement is active. Denied file contents are protected, but enumeration
  can expose denied filenames or counts. On macOS, workers use exact-filesystem
  snapshots and can retain an FFF worker across calls when no temporary
  filesystem grants are active. On Linux, workers use standard bind-mount
  confinement and run per call without retaining workers across calls.
- **Policy checks:** Aliases use the same `filesystemAccess` schema on all
  platforms. They reject unsupported confinement before requesting access and
  never substitute an unconfined call. Path policy is checked before launch or
  reuse and before results are returned. On macOS, policy paths that resolve
  through aliases, and filesystem grants or restrictions that need globs, are
  rejected.
- **Runtime rules:** On macOS, the runtime renders read and write rules from
  the same validated exact-filesystem path snapshot without resolving paths
  again; denies take precedence and protect denied paths and their ancestors
  from moves, while verified public SSH files remain exact-file read
  exceptions. On Linux, standard bind-mount confinement applies per call.
- **FFF workspace:** FFF indexes the whole workspace in a private worker, not an
  ambient database. Start Pi outside your home directory and the filesystem
  root; only workspace-relative path constraints are supported.
- **Cursors:** On macOS, reuse a cursor with the same tool and arguments when
  an FFF worker is retained (no temporary grants); cursors expire on worker
  exit, a change in owner, workspace, or effective permissions, or idle
  timeout. On Linux (and whenever temporary grants are active), workers are not
  retained across calls, so returned cursors are not reusable.

#### Operator Shell (`!` and `!!`)

Pi's operator shell uses the OS sandbox by default. It uses the active sandbox
layers and any group selected by the command, but does not request agent tool
approval. `!!` still excludes output from agent context.

| `userShell` value | Effect |
| --- | --- |
| `pass` | Wrap without prompting. |
| `ask` | Request interactive approval for this command, then wrap. |
| `deny` | Block. |
| `allow` | Run outside the sandbox. |
| Visible group name | Resolve its `userShell` without importing sandbox resource rules. |

- **Precedence:** Treat every applicable `userShell` rule as equally specific
  and use the same action and layer tie-breaks. The shipped `pass` participates
  only when reached. Session operator-shell toggles keep their priority.
- **Unavailable approval or confinement:** The command does not fall back to
  unwrapped execution. Network access requiring a separate approval is denied
  unless an existing session host grant covers it; there is no second prompt.
- **Legacy booleans:** Use `pass` for `true` and `allow` for `false`.

#### Sandbox Resource Rules

In `groups.<name>`, `sandbox` can be either an object of per-resource entries
(`network`, `filesystem`, `unixSockets`, `unauthenticatedSocksProxy`) or a
shorthand string:

- **Terminal action (`allow`, `deny`, `ask`, `pass`):** Applies as the
  broadest catch-all rule across all four sandbox resources (`network: "*"`,
  `filesystem: "/"`, `unauthenticatedSocksProxy: "127.0.0.1:*"`, and a
  catch-all `unixSockets` wildcard). It does not affect top-level `userShell`.
  `allowRead` is rejected on `sandbox`.
- **Visible group name:** Delegates all four sandbox resources to that group
  via `""` without affecting `userShell`.

Inside an object-valued `sandbox`, each resource key (`network`, `filesystem`,
`unixSockets`, `unauthenticatedSocksProxy`) can itself be either a
pattern-to-target map or a shorthand string:

- **Terminal action (`allow`, `deny`, `ask`, `pass`, plus `allowRead` on
  `filesystem`):** Applies as the broadest catch-all rule for that resource
  (`network` catch-all, `filesystem: "/"`, `unauthenticatedSocksProxy: "127.0.0.1:*"`,
  or a catch-all `unixSockets` wildcard). `allowRead` is accepted on
  `sandbox.filesystem` and rejected at parse time on `network`, `unixSockets`,
  and `unauthenticatedSocksProxy`.
- **Visible group name:** Delegates that resource to the named group via `""`
  without affecting `userShell` (for example, `"network": "default"` or
  `"filesystem": "default"`).

Any omitted resource key (`network`,
`filesystem`, `unixSockets`, `unauthenticatedSocksProxy`) does **not** fall
back to `"default"` or the active global group—unmatched lookups fall back to
`ask` (and Unix sockets or unauthenticated SOCKS are not permitted unless
explicitly allowed). To delegate a resource to another group, write a
shorthand group name or `""` explicitly (for example,
`"network": "default"`, `"network": { "": "default" }`,
`"filesystem": { "": "default", "/**": "allowRead" }`, or `"sandbox": "default"`).
The resource maps below accept `pass`, `allow`, `deny`, `ask`, or another group
visible to that file.

- **Scope:** Across all rule kinds, `pass` means passing the current rule and
  continuing to check other rules (except on unsandboxed tools, where finally
  resolving to `pass` is a configuration error). Sandbox `pass` and `allow`
  grant only the matching resource check; for filesystem rules, both permit
  reads and writes. `allowRead` permits reads and denies writes without a grant
  prompt. `allowRead` is reserved (not a valid group name) and is only valid
  when finally resolved for `sandbox.filesystem`; configuring `allowRead` on
  `tools`, `userShell`, or other sandbox resources (`network`, `unixSockets`,
  `unauthenticatedSocksProxy`) or `pass` on an unsandboxed tool is
  a configuration error only if a decision actually resolves to it, not when
  shadowed or unreachable.
- **Group overlays:** All sandbox-bearing groups reached by matching tool
  branches participate alongside the selected entry, even if a branch did not
  win the tool decision. Resource references are gates; the deciding resource
  pattern determines specificity. Tool and sandbox approvals remain separate.

##### Network (`sandbox.network`)

- **Patterns:** Use an exact hostname/address, `*.example.com` (subdomains at
  any depth, not the apex; requires at least two labels after `*.`), or `""`
  for group fallback. In object maps (and session rules), bare `"*"` is
  accepted **only** for `"deny"`—mirroring `@brglng/sandbox-runtime`'s
  `deniedDomains` vs `allowedDomains` schema—and is rejected for `allow`,
  `pass`, `ask`, or group names. Bare `"**"` is always rejected. Use string
  shorthand (`"network": "pass"`, `"allow"`, `"ask"`, or `"deny"`) for
  catch-all actions. Exact matches come first, then longer suffixes, then the
  catch-all.
- **Syntax:** Use ASCII hostnames (punycode for internationalized names).
  Ports, URL schemes and paths, and other wildcard syntax are not supported.
- **Built-in:** The shipped `"network": "pass"` rule allows otherwise-unmatched
  valid destinations through the runtime's proxies, not direct outbound
  connections.
- **Approval:** Configured `ask` rules still require approval. An unavailable
  approval route means denial. A session grant covers only the exact host.

##### Filesystem (`sandbox.filesystem`)

- **Paths:** Use literal paths (a directory covers its subtree), append `/**`
  to name a subtree explicitly, use glob patterns (`*`, `**`, `?`, `[...]`,
  including globs with trailing `/**` such as `src/*/**`), or use `""` for
  group fallback. Paths can be absolute, project-relative, or start with `~/`.
  Variable substitution and `..` are not supported. These restrictions do not
  change `tools` argument globs.
- **Precedence:** For literal rules the closest matching ancestor wins, and the
  built-in root catch-all ranks last. Supported rich globs outrank literal
  ancestors and are ranked by glob specificity. A denial on any resolved
  path spelling blocks access.
- **Native checks:** Native tools also check filesystem identity for aliases,
  including existing parents of new paths, and conservatively honor
  restrictions when an unresolved spelling may be an alias.

See [sandbox key semantics by platform](#filesystem-support-by-platform) for OS
confinement behavior across macOS, Linux, and Windows.

##### Unix Sockets (`sandbox.unixSockets`)

With the network layer active, Unix sockets are blocked unless a rule permits
access.

- **Patterns:** Use a concrete socket path, an explicit subtree ending in `/**`
  (such as `/path/to/dir/**`), or `""` for group fallback. Bare `"*"`, bare
  `"**"`, `"/**"`, and other glob patterns are rejected in object maps; use
  string shorthand (`"unixSockets": "allow"|"deny"|"ask"|"pass"`) for
  catch-all rules.
- **macOS:** With a capable runtime, a literal allows one socket path; the
  pinned runtime also supports explicit `/**` subtrees. Relative paths are
  resolved against the project, `~/` against home. Aliased paths and subtree
  grants with denied descendants that the backend cannot represent are
  rejected. Literal sockets outrank subtrees; narrower matching subtrees
  outrank broader ones.
- **Linux, Android, and Windows:** Unix sockets cannot be granted by path.
- **Catch-all (`allowAllUnixSockets`):** When a string-valued `sandbox` or
  `sandbox.unixSockets` resolves Unix sockets to `allow` or `pass`, the
  runtime enables `allowAllUnixSockets` on both macOS and Linux (on Linux this
  also unblocks `AF_VSOCK`). Any overlapping explicit `deny` or `ask` Unix
  socket rule is rejected because the backend allowlist cannot carve out a
  denial inside an all-sockets grant.
- **Rules:** `allowRead` is only valid for filesystem rules (resolving a Unix
  socket rule to `allowRead` is a configuration error; allowing a socket does
  not make its protocol read-only). User-configured rules do not support
  environment patterns and are not silently omitted.

**Shipped SSH agent exception.** The host Pi process's `SSH_AUTH_SOCK` is
explicitly listed in the shipped group's `allowedEnvironmentVariables`. It
must name an existing socket at an absolute, unaliased path. An unset or
unusable value, a policy restriction, or a backend without exact socket support
omits only this shipped exception. The rule does not inject the variable into
isolated tool environments.

Agent socket access lets sandboxed commands request signatures with keys in the
agent. Use an agent whose keys you intend to delegate to those commands. The
default does not grant private-key reads or direct outbound networking. Git over
SSH still needs a proxy-capable transport and trusted host keys (for example,
in the permitted `known_hosts` file).

##### Unauthenticated SOCKS (`sandbox.unauthenticatedSocksProxy`)

These rules match the runtime-owned host listener `127.0.0.1:<assigned-port>`,
not the requested destination.

- **Endpoints:** Use a literal such as `127.0.0.1:45678`, a loopback listener
  glob such as `127.0.0.1:*` or `127.0.0.1:45[0-9]??`, or `""` for group
  fallback. The supported operators are `*`, `?`, and simple digit classes.
  `localhost:` normalizes to `127.0.0.1:` without a DNS lookup. Both host and
  port are required; bare `"*"` and bare `"**"` are rejected in object maps
  (use string shorthand for a catch-all `127.0.0.1:*` rule).
- **Migration:** Destination-only patterns such as `*.example.com` are
  rejected. Move them to `sandbox.network` and add a separate listener rule
  only if you intend to permit no-auth access.
- **Listener by platform:** macOS uses the host listener directly. On Linux,
  the workload's namespace-local listener (port 1080) forwards via a Unix
  socket bridge. Rules still match the assigned host endpoint, not port 1080
  or the bridge socket path.
- **Shipped rule:** On capable macOS and Linux runtimes,
  `"${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}": "pass"` passes the managed
  listener. This whole-pattern variable must be in the declaring group's
  `allowedEnvironmentVariables`. It resolves only from the runtime's listener,
  never from or into a process environment. Session rules use literal endpoints
  or globs, not variables.

For a verified no-auth CONNECT listener, choose one ranked endpoint decision.
Exact literals outrank the runtime variable, which outranks globs. Among globs,
more literal characters win, then fewer wildcards. The same session override
and tie-breaks apply. A missing SOCKS decision, SOCKS `deny` or `ask`, or an
unknown listener does not permit unauthenticated access. A SOCKS `allow` or
`pass` permits the listener unless an equally or more specific configured
`sandbox.network` rule for its host applies. An exact network host ties an
exact SOCKS endpoint; the network `*` is less specific than an endpoint rule.
The winning network `deny` blocks the no-auth CONNECT, `allow` or `pass`
permits the listener, and `ask` prompts for listener approval.

“Allow” applies to one CONNECT. “Allow in this session” applies only to the
same SOCKS selector, winning network ask rule, and tool policy scope. That
can include a new verified managed port if the same selector still matches;
an exact port never authorizes another port. Neither choice approves the
requested destination. A live denial takes precedence over earlier approval.

To require authentication on every managed port, explicitly allowlist
`PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT` in the declaring group and use
its whole-pattern selector with `deny`. A configured endpoint glob does not
outweigh the shipped runtime selector; an exact endpoint rule still outranks it.
No-auth applies to any client that can reach the loopback listener, not just
sandboxed commands. It does not grant direct network access: destinations must
still be independently authorized by `sandbox.network`. HTTP authentication and
external or upstream proxies are unaffected. Authenticated SOCKS connections
still use ordinary destination authorization, not this listener gate.

Running listeners recheck policy after independent destination authorization,
without opening another listener prompt. This gate requires sandbox runtime
0.0.86. Linux Git over SSH uses HTTP CONNECT, not this optional SOCKS
authentication path. Linux cannot use the macOS SSH-agent socket grant.

#### Filesystem Support by Platform

Sandbox key syntax and platform semantics align with `@brglng/sandbox-runtime`:

| Resource / key pattern | macOS (Seatbelt) | Linux / Android (bubblewrap) | Windows (`srt-win` / `mxc`) |
| --- | --- | --- | --- |
| `sandbox.filesystem` literal path or trailing `/**` | Native Seatbelt `subpath` rules (covers path and subtree) | Native bind mounts (`--bind`/`--ro-bind`) and `tmpfs`/`/dev/null` masks | Concrete normalized paths with ACL / sandbox rules |
| `sandbox.filesystem` `*`, `**`, `?`, `[...]` (including globs with trailing `/**` such as `src/*/**`) | Live Seatbelt `regex` rules (dynamically matches new files); `deny`/`ask` globs also cover their subtrees | Expanded at launch time by walking the static base directory into existing concrete paths (launch-time snapshot) | Only `*` and `?` are glob metacharacters (`[` and `]` are literal filename characters); expanded case-insensitively at launch time |
| `sandbox.network` exact host, `*.example.com`, bare `*` (`deny` only), string shorthand | Proxy-based host filtering (`*` is `deniedDomains`-only; `**` rejected) | Proxy-based host filtering (`*` is `deniedDomains`-only; `**` rejected) | Proxy-based host filtering (`*` is `deniedDomains`-only; `**` rejected) |
| `sandbox.unixSockets` literal path, `/dir/**`, string shorthand | Literal (`allowUnixSocketPaths`), subtree (`allowUnixSockets`), or catch-all (`allowAllUnixSockets`); bare `*`/`**` rejected | Per-path grants rejected (`seccomp` cannot filter by path); string shorthand `allow`/`pass` enables `allowAllUnixSockets` (also unblocks `AF_VSOCK`); bare `*`/`**` rejected | Per-path grants rejected; bare `*`/`**` rejected |
| `sandbox.unauthenticatedSocksProxy` `127.0.0.1:<port>`, `127.0.0.1:*`, string shorthand | Matches host loopback listener (`*`, `?`, digit classes); bare `*`/`**` rejected | Matches assigned host loopback listener behind namespace bridge; bare `*`/`**` rejected | Not used (no scoped unauthenticated SOCKS listener path); bare `*`/`**` rejected |
| `""` in any sandbox resource map | Universal group fallback (group names only) | Universal group fallback (group names only) | Universal group fallback (group names only) |

- **Platform glob semantics:** Sandbox filesystem glob resolution follows the
  running platform’s sandbox backend rules. On POSIX platforms (macOS, Linux,
  Android), `*` matches within one path segment, `**` spans path segments
  (`**/` matches zero or more directories), `?` matches one non-separator
  character, and `[...]` matches a character set (`^`, `!`, `*`, and `?` are
  literal members inside `[...]`, and invalid or unclosed brackets are treated
  as literal text). On macOS, `deny`/`ask` globs cover their subtrees without
  widening `allow`/`pass`/`allowRead` read grants. On Windows, `[` and `]` are
  treated as literal characters and only `*` and `?` trigger glob expansion.
- **macOS globs:** The runtime rejects conflicting glob overlap, grants that
  may intersect a deny, and read-only rules that conflict with narrower write
  grants.
- **Linux / Android mounts:** Because bubblewrap cannot evaluate regexes at
  runtime, globs are expanded against the filesystem at launch time. New host
  paths outside a mounted denial are not continuously monitored until a new
  launch. Verified SSH files and supported read-only snapshots are mounted
  read-only without exposing the rest of the directory.
- **All backends:** A named rule involving a rich glob must have a representable
  intersection with its gates. An identical glob or an enclosing literal gate
  is supported; ambiguous overlaps are rejected at compilation. An allow
  inside a literal denied subtree is rejected where
  precedence cannot be preserved, except for the verified built-in exact public
  SSH files and supported Linux/Android snapshots above. Restrictions that
  conflict with required runtime paths fail closed. Unrepresentable policy does
  not silently fall back to weaker permissions.

#### OS Backend Requirements

OS confinement uses `@brglng/sandbox-runtime`. When the runtime reports that
it cannot start a confined call, the extension does not retry it unsandboxed.
A named filesystem
branch combining a rich glob with another path pattern must have a provably
representable intersection; for example, a literal ancestor can gate a glob,
but a partially overlapping gate that needs a new pattern is rejected.

- **macOS:** Requires a functioning `sandbox-exec` and a runtime with trusted
  absolute bootstrap executables.
- **Linux:** Requires a runtime that statically verifies the system `bwrap`
  and uses it at launch, absolute system helpers from `/usr/bin`
  or `/bin`, and its bundled seccomp helper. The check requires `socat`, even
  in filesystem-only mode. With network enforcement, bridges start with a
  fixed shell and environment. The workload shell and its environment
  (including `PATH`) are introduced only after the socket filter is installed.
- **Linux filesystem-only mode (`sandbox network yolo`):** The runtime must
  support turning off Unix socket blocking without dropping filesystem
  confinement.
- **Android / Termux:** Confined launches require the trusted Linux bootstrap;
  there is no alternate Termux trust configuration.

When using this repository’s project policy on Linux, both writable checkout
roots must exist: `~/github/brglng/pi-permission-groups` and
`~/github/brglng/sandbox-runtime`.

#### Known Limitation: macOS Sandbox Enforcement

When sandboxing is enforced, the extension trusts the fixed path
`/usr/bin/sandbox-exec` only if it is an executable regular file and it and each
of its parent directories are root-owned, are not symlinks, and have no group or
other write bits. If any check fails, the tool does not run.

This check uses POSIX metadata only. It relies on macOS system-volume
protections and does not inspect ACLs. It also does not probe whether
`sandbox-exec` enforces its profile. In some macOS launch contexts, including
some Node.js launches, `sandbox-exec` can accept a profile without enforcing it.
This also applies to exact regular-file grants. Verify enforcement independently in your launch environment before relying on
the macOS sandbox for isolation.

#### Shell Access

- **Reads:** The shell can generally read ordinary paths, including outside
  the project. The current backends cannot enforce a general ask rule for
  all reads outside the workspace; configure specific path restrictions instead.
- **Writes:** The shell needs an allowed path, except for runtime scratch
  space (such as `/tmp/agents`) and required devices. There is no general write
  grant for `/tmp`. Explicit restrictions must still be enforced or execution
  is refused. These exceptions are for shell calls, not native path tools.

OS filesystem denials do **not** synchronously open an approval dialog. On both
macOS and Linux, when the sandbox executor fails or denies filesystem access
(including non-zero exits with macOS `kernel-denial` or Linux
`possible-blocked-write` path hints), the tool surfaces the failed path or path
hint (if any), the executor error code and full message, a partial side-effects
warning, retry/alias instructions (retry the same owned tool with
`filesystemAccess`, or call `sandbox_*` if not owned), and the destination's
full registered parameter schema. Check for partial side effects and retry only
if safe. When a tool call includes `filesystemAccess`, the extension evaluates
policy (`deny` blocks, `ask` prompts in the extension, `allow`/`pass` proceeds)
and passes the approved request straight to the sandbox executor without
preflighting whether it will compile or succeed; if the executor fails again for
any reason, the same guidance is returned.

macOS kernel records may be unavailable or incomplete. Linux write-attempt
records are advisory, not verified denials. When the OS wrapper and command
share an exit status and stderr without a separate trusted diagnostic, the
extension cannot identify which failed and keeps the ordinary tool result.
A persistent search companion's stderr and exit status cannot authenticate a
filesystem denial for an individual request. Never infer what access to request
from stdout or stderr.

#### Requesting Filesystem Access

When you independently know the exact path and access type, and the effective
policy permits asking, add `filesystemAccess` to the tool call. Use one or more
objects with `path`, `kind` (`read` or `write`), and `reason`. For example:

```json
{
  "command": "cat review.txt",
  "filesystemAccess": [{"path": "review.txt", "kind": "read", "reason": "Read the requested review notes"}]
}
```

Tool approval and filesystem approval are separate. `filesystemAccess` does
not change how tool policy matches the command, search arguments, or operation
path, and is not accepted on unconfined routes. When a tool call includes
`filesystemAccess`, the extension evaluates policy (`deny` blocks, `ask`
prompts in the extension, `allow`/`pass` proceeds) and passes the approved
request straight to the sandbox executor without preflighting whether it will
compile or succeed; if the executor fails again for any reason, the same
retry/alias guidance is returned.

- **Confined shell calls:** Approval happens before launch. Do not use globs
  in requests. Each distinct `ask` request needs its own approval; `allow`
  paths do not prompt. Shell directory grants cover their subtrees; prefer
  file requests where possible.
- **Confined `grep` and `find` (stock and Pi2 companion):** Accept one or more
  `filesystemAccess` requests for ask-eligible paths (not limited to matching
  `input.path`, and allowed when `path` is omitted).
- **Guarded `ls`, `read`, `write`, `edit` (canonical tools and `sandbox_*` aliases):**
  Also accept `filesystemAccess` requests (including `ls` with omitted `path`
  and `write` parent directories), using the tool's filesystem approval prompt.
- **Refusals:** Only `ask` access prompts. Hard denies and writes to `allowRead`
  paths cannot be approved. A refused request stops the operation from running;
  choosing **Deny with Reason** (in the Pi TUI/picker) or entering a custom
  answer in `pi2.nvim`’s `ask` float returns your reason to the agent.

##### Confined FFF Requests

- FFF accepts exact `read` declarations within the workspace, independent of
  query path filters. It still checks access to the whole workspace for
  indexing. A narrow declaration does not replace that check or widen its
  grant.
- On macOS, a file that needs approval must be an existing canonical regular
  file with one hard link and an exact literal `ask` rule. Approved requests
  are passed straight to the sandbox executor without preflighting compilation
  before prompting, and without testing whether the profile takes effect. An
  explicit failure does not trigger a broader fallback.
- Directory requests cover their subtrees. FFF refuses combined profiles that
  cannot preserve denied descendants. On macOS, a worker with temporary
  filesystem grants is discarded after the call, so its cursors cannot be
  reused; on Linux, companion workers always run per call without retention.

##### Grant Scope and Lifetime

- **Allow** covers only the current call. **Allow in this session** covers only
  the same tool, sandbox policy, working directory, path, and access type.
- Shell and FFF calls must declare an approved request again to reuse it. An
  approval for the FFF workspace root cannot satisfy the root check on a later
  call unless that call declares the root again.
- Filesystem session grants reset when session policy rules change and on
  session start, resume, or reload. Restart existing parent and child sessions
  together so they use the same approval protocol. Tool approvals do not edit
  policy files.

##### Backend Limits on Grants

On Linux and Android, shell grant targets must exist. A configured writable
root must also exist unless an existing writable directory already covers it.

Some combinations cannot be safely compiled:

- An effective filesystem-root read `deny`, or an unapproved root read `ask`
  (including the shipped default where `"/**": "allowRead"` is omitted). When
  root read resolves to `ask`, explicitly requesting
  `{ "path": "/", "kind": "read", "reason": "..." }` via `filesystemAccess`
  prompts in the extension and, once approved, satisfies the read-only root
  baseline without widening explicit denials; without an approved grant or an
  explicit `"/**": "allowRead"` rule, the compiler fails closed with
  `Failed path: "/"`. A wildcard delegation does not supply exact-file approval
  provenance for confined FFF.
- Grants below an explicit denied or `ask` root.
- Read-only directory grants containing an explicit restriction or write grant.
- Restrictions covering required runtime write paths.
- Linux/Android restrictions in `/dev` or `/proc`.

The shell is refused with the conflicting path. Narrow or remove the
conflicting rules. A deny below a writable project root is supported.

### Built-in Policy

The immutable [built-in configuration](extensions/default-config.json) is
selected when neither configuration selects an entry, or is reached via
explicit delegation. Its optional verified Unix socket and managed SOCKS
listener rules are not implicit grants for other entry groups.

| Tools | Default decision |
| --- | --- |
| `read`, `grep`, `find`, `ls`, `ffgrep`, `fffind` | `pass` for the project root or a descendant; otherwise `ask` where the call passes validation. |
| `codemode` | `allow`; the extension does not sandbox the call itself. |
| `write`, `edit`, `fff-multi-grep`, and other original tools | `ask`. |

Sandbox aliases inherit the corresponding original tool’s policy.

Searches with no path use the project root. Outside paths, including symlink
escapes, and indeterminate scopes do not qualify for `pass`. Configuring
`pass` for an unsupported route (including `codemode` and search tools with
no guarded implementation) produces an error, not native execution.

`pass` skips tool approval, not applicable sandbox checks. When the sandbox
applies, the shipped filesystem policy:

- Allows reads and writes within the project subtree and defaults to `ask`
  outside the project (except for explicitly denied credential paths such as
  `./.env`, `./.netrc`, and `~/.ssh`), unless a user or project group opts into
  `"/**": "allowRead"` or approves a root read grant.
- Excepts only exact `allowRead` files from the home SSH denial, including
  `authorized_keys`, `known_hosts`, and selected public keys. Each exception
  requires an existing regular file at the configured path, without symlinks
  or hard links. Project `.ssh` stays denied unless it is the actual home `.ssh`
  directory.

This is not a recursive credential-name filter. Nested credentials and
otherwise named files (for example, `./service/.env` or `./.env.staging`)
need explicit rules. A broad custom grant does not replace a more specific
shipped credential denial. An equally specific project rule can win only when
`allowProjectPolicyLooseningGlobal` is enabled; independent confinement checks
still apply.

## Approval

`allow` runs without prompting, even without a UI. `deny` blocks. Headless
`ask` blocks unless a supported parent can approve it.

### TUI Choices and Previews

In Pi's TUI, `ask` offers mnemonic hotkeys (arrow keys, `j`/`k`, and Enter also
work; Esc cancels):

- **Generic tool rules** (`bash`, `powershell`, `codemode`, MCP tools,
  overridden tools) and **sandbox network**: **[a] Allow**, **[s] Allow in this
  session**, **[d] Deny**, and **[r] Deny with Reason**.
- **Path-based tool rules** (`read`, `write`, `edit`, `grep`, `find`, `ls`, FFF
  tools): **[a] Allow**, **[s] Allow `<tool>` in `<path>` in this session**,
  **[f] Allow `<tool>` in `<dir>/*` in this session** (direct children only),
  **[t] Allow `<tool>` in `<dir>/**` in this session** (directory and subtree),
  **[d] Deny**, and **[r] Deny with Reason**. Here `<dir>` is the parent
  directory for file-like paths or `<path>` itself for directory-like paths.
- **Sandbox filesystem rules** (`sandbox read` / `sandbox write`):
  **[a] Allow read from `<path>`**, **[w] Allow read and write for `<path>`**,
  **[s] Allow read from `<path>` in this session**, **[e] Allow read and write for
  `<path>` in this session**, **[f] Allow read in `<dir>/*` in this session**,
  **[c] Allow read and write in `<dir>/*` in this session**, **[t] Allow read in
  `<dir>/**` in this session**, **[b] Allow read and write in `<dir>/**` in this
  session**, **[d] Deny**, and **[r] Deny with Reason**. Choices that cannot
  satisfy the request (read-only choices on `write` requests) or are denied by
  policy (such as `read/write` on FFF tools or policy-denied directories) are
  omitted, and internal FFF workspace-index prompts omit `<dir>/*` and
  `<dir>/**`.

Explicit `deny` rules on individual paths inside a granted `<dir>` always take
precedence over `<dir>/*` and `<dir>/**` session grants.

| Tool | What the prompt shows |
| --- | --- |
| `bash`, `powershell` | Command in a rounded box, without a caption or indentation on continuation lines. |
| `edit`, `write` | File preview above the question. |
| `read` | Only the path and requested line range. |
| Other tools | Structured arguments in a rounded box with bold keys and literal values. |

- `edit` and `write` use Pi's built-in renderer or an installed renderer such
  as [pi-tidy](https://github.com/Andy8647/pi-tidy) when available. If the
  active renderer has not initialized, the dialog uses Pi's renderer rather
  than printing the proposed text twice. Pi's tool expansion key (Ctrl+O by
  default) works while the prompt is open.
- The normal `read` preview appears after approval. For other tools with
  structured argument prompts, the normal tool-call preview waits until approval.

### Reusing Tool Approval

See [Parameter Matching](#parameter-matching) for what a session grant covers.

- Path grants do not extend to aliases, alternate spellings, or other paths
  matching a glob.
- A call cannot create a reusable grant if a required path is invalid or a
  required `command` or `code` is missing or blank.
- Grants do not override a policy denial and expire at session start or reload.

## Subagent Approval

### Parent and Child Sessions

- Load the extension in the child. Loading it only in the parent does not
  enforce policy inside the child.
- Local Pi children with a supported parent identity use the parent's UI even
  when the child has a UI. If a declared parent is unavailable, the child
  blocks rather than reusing earlier approvals or falling back to its own UI.
- Manage overrides and toggles in the root session. Children, including
  existing and nested children, use the operator's current enforcement modes,
  rules, and exact grants on subsequent decisions. This does not remount a
  filesystem sandbox around a running shell command.
- **Allow in this session** shares a verified forwarded grant at the root.
  Other sessions must match the same scope, including the issuing working
  directory for relative tool-path keys and the selected sandbox and command
  for shell grants. **Allow** for one call is never shared.

### Host-Specific Behavior

- **pi2.nvim native subagents:** The child has Neovim RPC UI but no chat tab
  when detached. If an approval queues instead of opening automatically, use
  `:PiAttention`. This uses the host's UI without requiring the child's
  model-callable `ask` tool.
- **pi-subagents with pi-intercom:** Local background Pi children forward
  `ask` requests to the interactive parent over a same-user Unix socket, using
  the parent session identity supplied by `pi-subagents` 0.90.0. Intercom
  messages are not approvals. With a pi2.nvim parent, use `:PiAttention` for
  queued reviews and prompts. The relay does not support foreground headless,
  remote, or non-Pi runners. Hosts without a declared live parent identity
  still use their own UI when available.
- **billion-context-pi:** Its built-in `acp_delegate` launches children in
  print or JSON mode, which cannot use interactive approval. With
  `"delegate": false`, approval behavior depends on the extension that launches
  the child.

### Forwarded Reviews and Timeouts

For forwarded `edit` and `write` reviews, Neovim reviews a disposable copy.
Accept the change as proposed or reject it: editing the diff and accepting it
cannot authorize the call. Only the child can apply an approved proposal to the
real target, after rechecking the original path and base contents.

Set `"approvalTimeoutMs"` in the global permission JSON to limit how long a
forwarded request can wait. The default is `0` (no timeout). A parent disconnect
or a child cancellation prevents the request from granting permission. The
relay is not a sandbox against other processes running as the same OS user.

For headless runs, use `pass` on supported routes to skip the tool prompt
while keeping sandbox checks, use guarded tools or their `sandbox_*` aliases,
and scope resource grants narrowly.

## pi2.nvim Integration

This integration requires a pi2.nvim version with the native float, but not
its model-callable `ask` tool. No separate policy is needed: `allow` runs
without review and `deny` blocks. For detached children, see
[Subagent Approval](#subagent-approval).

### File Diff Review

When pi2.nvim launches Pi in interactive RPC mode, `ask` for an eligible stock
`write` or `edit` opens a Neovim diff review instead of the standard dialog.
With filesystem enforcement active, filesystem policy must permit the path
before review.

- Accept the proposal as is, accept it with modifications, or reject it.
  Review notes go back to the agent.
- Neovim reviews a disposable copy. The extension revalidates the actual
  target and base contents before applying approval, and checks policy again
  immediately before native file access. These user-space checks are not atomic
  protection against concurrent filesystem changes.
- Live file previews require a regular UTF-8 source file up to 1 MiB.

### Native Approval Float

For other `ask` calls, pi2.nvim opens its native `ask` float with **Allow**,
**Allow in this session**, and **Deny**.

- `bash` and `powershell` show just the command, without a `command:` caption.
  Other tools show arguments as `{key: value}`. Both previews replace line
  breaks with spaces.
- To deny with a reason, choose the built-in “Type your own answer…” option
  (“自己输入…” in Chinese). The text goes back to the agent as the denial reason
  and never authorizes the call. If free text is disabled, **Deny** still
  works without a reason. Cancelling also blocks the call.

## Version History and License

See the [version history](https://github.com/brglng/pi-permission-groups/blob/main/HISTORY.md)
for release requirements and design. Licensed under MPL-2.0.
