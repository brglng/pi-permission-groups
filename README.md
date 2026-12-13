# @brglng/pi-permission-groups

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
3. Use the [sandbox aliases](#sandbox) for confined agent shell and search
   calls. Use [`/permission-groups`](#slash-command) for temporary session
   changes.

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

Each file can select its entry group with `defaultGroup`. To combine decisions:

1. A global `deny` wins unless the **global** file sets
   `"allowProjectOverrideGlobalDeny": true` at its root and the trusted project
   explicitly decides.
2. Otherwise, prefer an explicit project decision. If there is none, use the
   global decision.
3. If neither scope decides, use the [built-in policy](#built-in-policy).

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
      "sandbox": {
        "network": { "*.example.com": "pass", "private.example.com": "deny" },
        "userShell": "pass",
        "filesystem": { "./**": "pass", "./.env": "deny" }
      }
    }
  }
}
```

### Group Selection

- Omitting `defaultGroup` leaves the built-in group as the fallback, without
  overriding decisions from the other file. An explicit `defaultGroup` may
  select `default` or another visible group. Omit `groups` when you only need
  to select an already-defined group.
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
alias. `pass` requires a supported sandbox route under the active layers;
without one it rejects the call with an error, never running it unconfined.
None of these actions disables enforcement on a `sandbox_*` alias.

### Parameter Matching

Configured rules first match the tool name (literally or by glob). A
string-valued rule matches the whole tool without checking arguments. An
object-valued rule checks the parameter listed below. Session grants always
require the exact same tool name, plus any parameter match shown in the table.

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

For example, to allow one `codemode` snippet and ask for the rest:

```json
{
  "defaultGroup": "workspace",
  "groups": {
    "workspace": {
      "tools": [
        { "codemode": { "text(1);\ntext(2);": "allow" } },
        { "codemode": "ask" }
      ]
    }
  }
}
```

This allows the exact snippet and asks for other `codemode` calls without
matching any other tool.

#### Ordering and Globs

- **`tools` array:** Each entry contains exactly one tool name or glob and its
  rule. A tool may appear more than once. Put exceptions first: entries are
  tried in order.
- **`tools` object:** Tool keys are ranked by specificity.
- **Whole-tool examples:** `"read": "allow"`, `"write": "deny"`, and
  `"ffgrep": "ask"` apply regardless of path. The legacy `filesystem` and
  `fallback` keys are invalid. Use `sandbox.filesystem` for shared sandbox
  path rules and `tools` for tool-specific globs.

Within argument maps and `tools` objects, an exact key wins. Otherwise, rank
matching globs by these criteria, in order:

1. Fewer `**` segments.
2. Fewer other wildcard operators.
3. More literal characters.
4. Earlier declaration in the configuration.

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
- Within a scope, a conflicting `deny` reached through a valid link takes
  precedence. Invalid traversal fails closed if a path rule for the tool could
  reach `deny` or `ask`; otherwise, the path rules do not match. Symlink loops
  in the requested path fail closed.

### Group Fallback

Each policy layer starts at its selected `defaultGroup`:

1. Try tool rules in declaration order for a `tools` array, or specificity
   order for a `tools` object. The first rule that reaches a decision wins,
   subject to the symlink `deny` protection below. In either format, try
   matching argument rules within a map in specificity order before moving to
   the next tool rule. A map with no matching argument is skipped without a
   warning.
2. A candidate can decide directly (`pass`, `allow`, `deny`, or `ask`) or send
   the same call to a named group:
   - A named `tools` object tries only its best matching tool rule; a named
     `tools` array tries entries in order until one decides. Both try only the
     best matching argument rule per map, subject to symlink `deny` protection.
   - The built-in `default` uses its full tool rules, including the wildcard,
     even when referenced as a named group.
   - If the group has sandbox rules but does not decide the tool, enter its
     sandbox with `pass`. Otherwise, if it has no decision, Pi warns in its UI
     (or stderr without a UI) and resumes with the next entry-group candidate.
3. If no candidate decides, that file has no opinion. Global and trusted
   project decisions are combined as described above; the built-in policy
   applies only if neither decides. `ask` is a decision, not a fallback.

This is the ordinary ranking order; the symlink `deny` precedence described
above still applies. Missing group references and cycles fail configuration
validation rather than triggering fallback.

For example, put this in the global file and assume no project policy and no
symlinks:

```json
{
  "defaultGroup": "workspace",
  "groups": {
    "workspace": {
      "tools": [
        { "write": { "docs/index.md": "generated", "docs/generated/**": "generated" } },
        { "write": { "docs/*.md": "ask" } },
        { "write": { "docs/**": "deny" } }
      ]
    },
    "generated": {
      "tools": [
        { "write": { "docs/generated/**": "allow" } }
      ]
    }
  }
}
```

| `write` path | Decision | Why |
| --- | --- | --- |
| `docs/generated/index.md` | `allow` | `generated` decides before the later `docs/**` denial. |
| `docs/index.md` | `ask` | `generated` has no match, so Pi warns and falls through to `docs/*.md` in `workspace`. |
| `docs/archive/index.md` | `deny` | Only `docs/**` matches; no warning. |
| `notes.txt` | Built-in `ask` | No entry matches. The guarded tool checks filesystem policy before prompting. |

### Sandbox

#### Agent Tool Routes

Use the aliases for confined shell and search calls:

| Canonical tools | Confined aliases | When the canonical tools can run |
| --- | --- | --- |
| `bash`, `powershell` | `sandbox_bash`, `sandbox_powershell` | Filesystem and network enforcement both off |
| `grep`, `find`, `ls` | `sandbox_grep`, `sandbox_find`, `sandbox_ls` | Explicit filesystem YOLO |

- While the relevant sandbox layer is active, tool `allow`, `ask`, `pass`,
  and tool-only YOLO do not unblock these canonical routes. When the original
  tools can run, they are not confined and tool policy still applies unless
  disabled. Alias guidance appears on rejection, not in the system prompt.
- With filesystem enforcement active, `read`, `write`, and `edit` are eligible
  only if the live registry identifies this extension's guarded stock
  implementation as the effective owner. Unknown owners and ordinary overrides
  are blocked even with tool `allow`. There are no file-tool aliases.
- Guarded file tools use native path checks, not OS process isolation. `pass`
  retains the checks without a tool prompt; `ask` retains them and requests
  scoped tool approval; `deny` blocks. Ownership checks assume stable tool
  registrations: live metadata does not verify the executable Pi retained for
  dispatch.
- `pass` does not provide a confined route to FFF's original tool names,
  `codemode`, or arbitrary extension tools. Starting-path checks on original
  search tools do not restrict recursive access to denied descendants.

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

- An alias follows the original tool name's policy, named sandbox, and approval
  scope. An `allow` on the original skips the alias's tool prompt, not its
  sandbox.
- Aliases usually follow the availability of the original tools, not mode or
  permission changes. They fail closed without active enforcement or a working
  backend. Except for standalone PowerShell, a Pi tool allowlist must include
  both the original and its alias. The extension does not activate excluded
  originals or override an alias already occupied by another tool.
- Aliases check ownership and permission state, but Pi does not expose dispatch
  identity for alias or canonical names. Do not rely on alias confinement if
  another extension can take over a `sandbox_*` name.

| Alias | Options and behavior |
| --- | --- |
| `sandbox_bash`, `sandbox_powershell` | Stock arguments (plus `filesystemAccess`), timeouts, and results. Execution uses the OS sandbox. |
| `sandbox_grep`, `sandbox_find` | Stock options; the standard implementations use `rg` or `fd` from `PATH` inside the sandbox. |
| `sandbox_ls` | Stock schema and formatting; requires filesystem enforcement. |

`sandbox_ls` hides entries blocked by filesystem policy, including those
awaiting approval, before sorting or applying output limits. In Pi2,
`sandbox_bash` supports built-in Pi Bash features only, not Pi2 background
tasks, deadlines, or task controls.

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

When `PI_PERMISSION_GROUPS_PI2_ROOT` is set to a trusted absolute installation
outside the workspace before launching Pi, `sandbox_grep` and `sandbox_find`
reuse Pi2's options and implementation if the corresponding effective tool
comes from that installation's `extensions/search-tools.ts`. An unrecognized
owner does not contribute code or options to these aliases. If the effective
`fffind`, `ffgrep`, or `fff-multi-grep` comes from `@ff-labs/pi-fff` installed
by Pi in its global npm directory, the corresponding `sandbox_` alias uses
that implementation. Project installations and lookalike files do not qualify.
The installation identities are pinned when the extension first starts in a
Pi process. Restart Pi after moving or updating a trusted installation.

- **Platform and privacy:** Workers load only the verified extension, after
  OS confinement is active. Denied file contents are protected, but enumeration
  can expose denied filenames or counts. A working macOS sandbox backend is
  required; Linux refuses to launch because the pinned backend cannot guarantee
  denials on new paths for the duration of a scan.
- **Policy checks:** Aliases use the same `filesystemAccess` schema on all
  platforms. They reject unsupported confinement before requesting access and
  never substitute an unconfined call. Path policy is checked before launch or
  reuse and before results are returned. Policy paths that resolve through
  aliases, and filesystem grants or restrictions that need globs, are rejected.
- **Runtime rules:** The runtime renders read and write rules from the same
  validated path snapshot without resolving paths again. Denies take precedence
  and protect denied paths and their ancestors from moves. Verified public SSH
  files remain exact-file read exceptions.
- **FFF workspace:** FFF indexes the whole workspace in a private worker, not an
  ambient database. Start Pi outside your home directory and the filesystem
  root; only workspace-relative path constraints are supported.
- **Cursors:** Reuse a cursor with the same tool and arguments. Cursors expire
  on worker exit, a change in owner, workspace, or effective permissions, or
  idle timeout.

#### Operator Shell (`!` and `!!`)

Pi's operator shell uses the OS sandbox by default. It uses the active sandbox
layers and any group selected by the command, but does not request agent tool
approval. `!!` still excludes output from agent context.

| `sandbox.userShell` value | Effect |
| --- | --- |
| `pass` | Wrap without prompting. |
| `ask` | Request interactive approval for this command, then wrap. |
| `deny` | Block. |
| `allow` | Run outside the sandbox. |
| Visible group name | Resolve its `sandbox.userShell` without importing other resource rules. |

- **Precedence:** The global overlay and entry come first, then the trusted
  project overlay and entry, then the shipped default. With
  `allowProjectOverrideGlobalDeny`, only a decision defined by a trusted project
  can override global `deny`; a reference that merely inherits a global or
  built-in decision cannot. A separate global `ask` still requires approval.
- **Unavailable approval or confinement:** The command does not fall back to
  unwrapped execution. Network access requiring a separate approval is denied
  unless an existing session host grant covers it; there is no second prompt.
- **Legacy booleans:** Use `pass` for `true` and `allow` for `false`.

#### Sandbox Resource Rules

In `groups.<name>`, the resource maps below accept `pass`, `allow`, `deny`,
`ask`, or another group visible to that file.

- **Scope:** Sandbox `pass` and `allow` grant only the matching resource check.
  For filesystem rules, both permit reads and writes. `allowRead` permits reads
  and denies writes without a grant prompt. It is not a tool action, network
  action, or valid group name.
- **Group overlays:** A group reached from `tools` overlays the entry group's
  sandbox for that layer. If the named group has no resource decision, that
  layer still uses its entry group's sandbox.
- **Global restrictions:** A global `deny` (including `allowRead` for writes)
  from the selected group or global default stays in force unless the global
  file sets `allowProjectOverrideGlobalDeny` and a trusted project sandbox rule
  explicitly decides.

##### Network (`sandbox.network`)

- **Patterns:** Use an exact hostname/address, `*.example.com` (subdomains at
  any depth, not the apex), or `*` (any valid host or address). Exact matches
  come first, then longer suffixes, then `*`.
- **Syntax:** Use ASCII hostnames (punycode for internationalized names).
  Ports, URL schemes and paths, and other wildcard syntax are not supported.
- **Default:** The shipped `*` rule allows otherwise-unmatched valid
  destinations through the runtime's proxies, not direct outbound connections.
- **Approval:** Configured `ask` rules still require approval. An unavailable
  approval route means denial. A session grant covers only the exact host.

##### Filesystem (`sandbox.filesystem`)

- **Paths:** Use literal paths (a directory covers its subtree) or append `/**`
  to name a subtree explicitly. Paths can be absolute, project-relative, or
  start with `~/`. Variable substitution and `..` are not supported. These
  restrictions do not change `tools` argument globs.
- **Precedence:** The closest matching ancestor wins. Denials break ties
  between equivalent roots in the same group. A denial via any resolved
  symlink path blocks access.
- **Native checks:** Native tools also check filesystem identity for aliases,
  including existing parents of new paths, and conservatively honor
  restrictions when an unresolved spelling may be an alias.

See [filesystem support by platform](#filesystem-support-by-platform) for OS
confinement limits.

##### Unix Sockets (`sandbox.unixSockets`)

With the network layer active, Unix sockets are blocked unless a rule permits
access.

- **macOS:** With a capable runtime, a literal allows one socket path; the
  pinned runtime also supports explicit `/**` subtrees. Relative paths are
  resolved against the project, `~/` against home. Aliased paths, rich socket
  globs, and conflicting overlapping grants and restrictions are rejected.
- **Linux and Android:** Unix sockets cannot be granted by path.
- **Rules:** `allowRead` is not supported; allowing a socket does not make its
  protocol read-only. User-configured rules do not support environment patterns
  and are not silently omitted.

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

- **Endpoints:** Use a literal such as `127.0.0.1:45678` or a glob such as
  `127.0.0.1:*` or `127.0.0.1:45[0-9]??`. The supported operators are `*`, `?`,
  and simple digit classes. `localhost:` normalizes to `127.0.0.1:` without
  a DNS lookup. Both host and port are required.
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

To decide a no-auth CONNECT:

1. Within each group, exact literals outrank the runtime variable, which
   outranks globs. Among globs, more literal characters win.
2. Every deciding layer (global, trusted project, session) must permit the
   endpoint. With `allowProjectOverrideGlobalDeny`, a trusted project group's
   explicit `allow` or `pass` can replace a global `deny` for that endpoint,
   but cannot replace a global `ask` or override other deciding layers.
3. Deny if no rule permits the endpoint, a deciding layer returns `deny` or
   `ask`, or the listener port is unknown.

Use `127.0.0.1:*` with `deny` to require authentication on every assigned port.
No-auth applies to any client that can reach the loopback listener, not just
sandboxed commands. It does not grant direct network access: destinations must
still be independently authorized by `sandbox.network`. HTTP authentication and
external or upstream proxies are unaffected.

Running listeners recheck policy on no-auth CONNECTs. Unsupported runtimes
keep authentication for the shipped exception and reject explicit no-auth rules
they cannot enforce. Linux Git over SSH uses HTTP CONNECT, not this optional
SOCKS authentication path. Linux cannot use the macOS SSH-agent socket grant.

#### Filesystem Support by Platform

| Path pattern | macOS | Linux / Android |
| --- | --- | --- |
| Literal path or trailing `/**` | Native subtree rules | Native mounts for writes and existing denied paths |
| Interior `*`, `**`, `?`, and simple bracket classes (e.g. `[a-z]`) | Live OS patterns when representable | Supported `allowRead` snapshots only |

- **macOS globs:** The runtime rejects conflicting glob overlap, grants that
  may intersect a deny, and read-only rules that conflict with narrower write
  grants.
- **Linux / Android mounts:** New host paths outside a mounted denial are
  not continuously monitored. Snapshots cover existing unaliased regular files
  below an existing literal read-denied directory. Future matches stay hidden
  by that denial until a new launch. The runtime rejects additional nested
  denials that may overlap the glob, rich write rules, and rich read denials.
  Verified SSH files and supported snapshots are mounted read-only without
  exposing the rest of the directory.
- **Both:** An allow inside a literal denied subtree is rejected where
  precedence cannot be preserved, except for the verified built-in exact public
  SSH files and supported Linux/Android snapshots above. Restrictions that
  conflict with required runtime paths fail closed. Unrepresentable policy does
  not silently fall back to weaker permissions.

#### OS Backend Requirements

OS confinement uses `@brglng/sandbox-runtime`. If the backend cannot enforce
policy, confined calls fail rather than running unsandboxed.

- **macOS:** Requires a functioning `sandbox-exec` and a runtime with trusted
  absolute bootstrap executables.
- **Linux:** Requires a runtime that verifies and uses the same system `bwrap`
  for its namespace probe and launch, absolute system helpers from `/usr/bin`
  or `/bin`, and its bundled seccomp helper. The check requires `socat`, even
  in filesystem-only mode. With network enforcement, bridges start with a
  fixed shell and environment. The workload shell and its environment
  (including `PATH`) are introduced only after the socket filter is installed.
- **Linux filesystem-only mode (`sandbox network yolo`):** The runtime must
  support turning off Unix socket blocking without dropping filesystem
  confinement.
- **Android / Termux:** Confined launches require the trusted Linux bootstrap;
  there is no alternate Termux trust configuration.

#### Shell Access and Diagnostics

- **Reads:** The shell can generally read ordinary paths, including outside
  the project.
- **Writes:** The shell needs an allowed path, except for runtime scratch
  space (such as `/tmp/agents`) and required devices. There is no general write
  grant for `/tmp`. Explicit restrictions must still be enforced or execution
  is refused. These exceptions are for shell calls, not native path tools.
- **Diagnostics:** With filesystem enforcement active and host/runtime support,
  shell aliases can report best-effort diagnostics for that invocation. macOS
  reports kernel denials; Linux reports possible blocked writes. A Linux hint
  is not a denial or permission decision: the write may have been allowed.

OS filesystem denials do **not** synchronously open an approval dialog.
Missing diagnostics do not rule out a denial. Neither kind of report establishes
why a command exited or whether access can be approved. Do not infer what access to
request from output or diagnostics alone. Check for partial side effects before
a manual retry, and retry only if safe. Commands are never retried automatically.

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
path, and is not accepted on unconfined routes.

- **Confined shell aliases:** Approval happens before launch. Do not use globs
  in requests. Shell directory grants cover their subtrees; prefer file
  requests where possible.
- **Guarded file tools and path-scoped confined searches:** Supply at most one
  request, for the same explicit operation path and access type. It uses the
  tool's existing filesystem approval prompt.
- **Refusals:** Only `ask` access prompts. Hard denies and writes to `allowRead`
  paths cannot be approved. A refused request stops the operation from running.

##### Confined FFF Requests

- FFF accepts exact `read` declarations within the workspace, independent of
  query path filters. It still checks access to the whole workspace for
  indexing. A narrow declaration does not replace that check or widen its
  grant.
- A file that needs approval must be an existing canonical regular file with
  one hard link and an exact literal `ask` rule. Before prompting, FFF requires
  a macOS runtime that verifies file-only Seatbelt enforcement. If the probe
  is unavailable or fails, FFF refuses before prompting; you can still declare
  an already-allowed file.
- Directory requests cover their subtrees. FFF refuses combined profiles that
  cannot preserve denied descendants. A worker with filesystem grants is
  discarded after the call, so its cursors cannot be reused.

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

- Grants below an explicit denied or `ask` root.
- Read-only directory grants containing an explicit restriction or write grant.
- Restrictions covering required runtime write paths.
- Linux/Android restrictions in `/dev` or `/proc`.

The shell is refused with the conflicting path. Narrow or remove the
conflicting rules. A deny below a writable project root is supported.

### Built-in Policy

The [built-in configuration](extensions/default-config.json) applies when
neither global nor trusted project configuration decides.

| Tools | Default decision |
| --- | --- |
| `read`, `grep`, `find`, `ls`, `ffgrep`, `fffind` | `pass` for the project root or a descendant; otherwise `ask` where the call passes validation. |
| `codemode` | `allow`; the extension does not sandbox the call itself. |
| `write`, `edit`, `fff-multi-grep`, sandbox aliases, and other tools | `ask`. |

Searches with no path use the project root. Outside paths, including symlink
escapes, and indeterminate scopes do not qualify for `pass`. Configuring
`pass` for an unsupported route (including `codemode` and original recursive
search tools) produces an error, not native execution.

`pass` skips tool approval, not applicable sandbox checks. When the sandbox
applies, the shipped filesystem policy:

- Allows reads and writes within the project subtree and reads only elsewhere,
  except for explicitly denied credential paths such as `./.env`, `./.netrc`,
  and `~/.ssh`.
- Excepts only exact `allowRead` files from the home SSH denial, including
  `authorized_keys`, `known_hosts`, and selected public keys. Each exception
  requires an existing regular file at the configured path, without symlinks
  or hard links. Project `.ssh` stays denied unless it is the actual home `.ssh`
  directory.

This is not a recursive credential-name filter. Nested credentials and
otherwise named files (for example, `./service/.env` or `./.env.production`)
need explicit rules. A matching trusted project or global sandbox rule can
replace a built-in decision, so a broad custom grant can shadow credential
protection. Use specific rules and repeat the denials you intend to retain.

## Approval

`allow` runs without prompting, even without a UI. `deny` blocks. Headless
`ask` blocks unless a supported parent can approve it.

### TUI Choices and Previews

In Pi's TUI, `ask` offers these choices in order: **[a] Allow**, **[s] Allow in
this session**, **[d] Deny**, and **[r] Deny with Reason**. Arrow keys and Enter
also work; Esc cancels.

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
while keeping sandbox checks, use `sandbox_*` where OS confinement is required,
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
