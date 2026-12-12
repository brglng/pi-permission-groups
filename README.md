# @brglng/pi-permission-groups

A [Pi](https://pi.dev) extension for tool-call policies, interactive
approval, and OS confinement for agent shell and search tools and operator `!`/`!!`. It integrates with [pi2.nvim](#pi2nvim-integration) to review file
changes as diffs in Neovim. Requires Node.js 22.19 or newer and a compatible Pi
installation.

## Install

From a checkout, run `pi install /absolute/path/to/pi-permission-groups`, or add
that path to `packages` in `~/.pi/agent/settings.json`. From npm, run
`pi install npm:@brglng/pi-permission-groups`. Load only one copy.

## Slash Command

The operator can temporarily turn enforcement off (`yolo`) or back on
(`enforce`) for any of these scopes:

| Command arguments | Effect of `yolo` |
| --- | --- |
| `tool yolo\|enforce` | Skip tool rule decisions, tool approvals and pi2.nvim diff review. Tool calls are treated as `pass`; sandboxed tools still use the selected sandbox. |
| `sandbox filesystem yolo\|enforce` | Skip sandbox path checks and filesystem prompts; `sandbox_request_access` cannot grant access. The Bash wrapper still enforces the network policy if it is active. |
| `sandbox network yolo\|enforce` | Disable domain checks, Unix socket restrictions, and the built-in proxy for Bash. Filesystem enforcement stays active if enabled. |
| `sandbox userShell yolo\|enforce` | Run operator `!`/`!!` outside the sandbox with `yolo`; `enforce` opts back into the active layers even if configuration opts out. Neither changes agent `bash`. |
| `sandbox yolo\|enforce` | Toggle both sandbox resource layers together. With both off, the original `bash`, `grep`, and `find` follow ordinary tool policy; confined aliases do not run. |
| `yolo\|enforce` | Toggle all three layers together. With all off, Pi's own tool validation and other extensions still apply. |

Use these arguments after `/permission-groups`. `enforce` resumes the selected
layers with their existing session rules and grants. A mixed sandbox mode still
requires a working OS backend for the enforced layer; it does not fall back to
an unwrapped Bash. Global and aggregate modes do not reset the separate
operator shell override. If both resource layers are off, operator shells run
unwrapped regardless of that override. Starting or reloading the session restores
configuration-driven `userShell` behavior.

The operator can also add rules without editing either policy file:

```text
/permission-groups tool allow|deny|pass <tool-pattern> [<argument-pattern> ...]
/permission-groups sandbox filesystem allow|allowRead|deny|pass <path-pattern> ...
/permission-groups sandbox network allow|deny|pass <domain-pattern> ...
/permission-groups sandbox unixSockets allow|deny|pass <path-pattern> ...
/permission-groups sandbox unauthenticatedSocksProxy allow|deny|pass <destination-pattern> ...
```

Examples:

```text
/permission-groups tool pass read "release notes/**" docs/**
/permission-groups tool deny bash 'git push *'
/permission-groups sandbox filesystem allowRead "release notes/**" docs
/permission-groups sandbox network allow '*.example.com' api.example.net
```

Quote patterns containing whitespace with single or double quotes. Quotes group
words; the matcher receives the pattern without the enclosing quotes, including
any glob characters. A command has one tool selector. Optional argument patterns
are alternatives using the same matching and validation as a configuration
argument map (including exact source strings for `codemode`). The same selector
can be updated: supplying arguments adds or replaces those argument entries;
switching between a whole-tool rule and an argument map replaces the previous
form. An identical tool or resource key is updated in place; otherwise config
specificity and stable tie ordering apply.

Session rules win over configured rules, **including protected global denies**.
While tool enforcement is active, tool `allow` bypasses native path checks on
original tools, but never the sandbox on a `sandbox_*` alias. Sandbox rules
affect only their resource and never skip a tool prompt. Relative
path rules remain anchored to the session that issued them. Toggles affect
subsequent decisions and do not change the OS restrictions of already-running
processes. Session settings are not saved. Starting, resuming, or reloading
resets all layers to enforcement and clears session rules and grants.

## Configuration

- Global: `~/.pi/agent/extensions/pi-permission-groups/config.json`. If Pi is
  started with `--agent-dir` or `PI_CODING_AGENT_DIR`, use that agent directory
  instead of `~/.pi/agent`.
- Project: `.pi/extensions/pi-permission-groups/config.json` under Pi's current
  working directory, loaded only if Pi trusts the project.

Files are read on session start and `/reload`. Missing files are fine; an
invalid or unreadable policy blocks calls and reports the configuration error.
The two files are evaluated independently. An explicit project decision wins
unless the global decision is `deny`. To allow overriding global `deny`, set
`"allowProjectOverrideGlobalDeny": true` at the root of the **global** file.
Only when neither scope decides does the built-in policy apply.

```json
{
  "groups": {
    "default": {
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
        "userShell": true,
        "filesystem": { "./**": "pass", "./.env": "deny" }
      }
    }
  }
}
```

Each file starts at `groups.default`. A matching rule sends the same call to its
named group in that file. `pass`, `allow`, `deny`, and `ask` are built-in terminal
results. Missing references and cycles are configuration errors. Tool-level
`allow` skips the tool prompt and any native path check on an original tool.
`pass` skips the tool prompt; `ask` requires approval. Both retain applicable
path checks. None of these actions disables enforcement on a `sandbox_*`
alias. `deny` blocks before execution.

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
  "groups": {
    "default": {
      "tools": [
        { "codemode": { "text(1);\ntext(2);": "allow" } },
        { "codemode": "ask" }
      ]
    }
  }
}
```

This allows the exact snippet and asks for other `codemode` calls without
matching any other tool. In a `tools` array, each element contains exactly one
tool name or glob and its rule. A tool may appear more than once. Entries are
tried in order, so put exceptions before broader rules. Existing `tools`
objects remain supported and still rank tool keys by specificity.

A string-valued rule applies to the whole tool. For example,
`"read": "allow"`, `"write": "deny"`, and `"ffgrep": "ask"` apply regardless of
path. The legacy `filesystem` and `fallback` keys are invalid. Use `sandbox.filesystem` for shared sandbox path rules,
or keep tool-specific globs under `tools`.

Within argument maps and `tools` objects, an exact key wins. Otherwise, among
matching globs, prefer fewer `**` segments,
then fewer other wildcard operators, then more literal characters. If all three
counts tie, the first key in the configuration wins. For example,
`src/private/*.txt` beats `src/**/secret.txt` for `src/private/secret.txt`.
Globs use Node's POSIX matching: `*` is limited to one slash-delimited segment;
`**` as a full segment can span directories. This applies to the raw command
string too. In configured path glob keys, `${NAME}` is expanded from Pi's
process environment, and a leading `~` or `~/` uses the home directory. This
happens when the policy loads. Empty or unset variables and substituted values
containing glob metacharacters are configuration errors. Tool inputs, tool-name
globs, and command globs are not rewritten.

Relative paths, including `read`, `write`, and `edit` inputs, are resolved
against the current project directory (Pi's working directory). Path matching
checks original paths, intermediate symbolic link hops, and final targets on
both the rule and input sides, including links in wildcard branches. It does not scan for
unrelated aliases pointing back at a target. Within a scope, a conflicting
`deny` reached through a link takes precedence. Traversal is done at decision
time; errors such as link loops or exceeding the traversal limit block the call.
Use `"**"` for a catch-all tool glob that should also cover names containing
slashes.

### Group Fallback

Fallback happens within each policy file, starting at `groups.default`:

1. Try tool rules in declaration order for a `tools` array, or specificity
   order for a `tools` object. The first rule that reaches a decision wins,
   subject to the symlink `deny` protection below. In either format, try
   matching argument rules within a map in specificity order before moving to
   the next tool rule. A map with no matching argument is skipped without a
   warning.
2. A candidate can decide directly (`pass`, `allow`, `deny`, or `ask`) or send the
   same call to a named group. A named `tools` object follows only its best
   matching tool rule. A named `tools` array tries its entries in order until
   one decides. In either case, a named group tries only the best matching
   argument rule per map, subject to symlink `deny` protection. If the named
   group has sandbox rules but does not decide the tool, enter its sandbox
   with `pass`. Otherwise Pi warns in its UI (or on stderr without a UI) and
   resumes with the next candidate in `groups.default`.
3. If no candidate decides, that file has no opinion. Global and trusted
   project decisions are combined as described above; the built-in policy
   applies only if neither decides. `ask` is a decision, not a fallback.

The built-in tool rules pass only the exact `read` name without a tool prompt.
All other tools ask unless configured otherwise, even when their resource
checks would pass (for example, `fffind` scoped to the project).

This is the ordinary ranking order; the symlink `deny` precedence described
above still applies. Missing group references and cycles fail configuration
validation rather than triggering fallback.

For example, put this in the global file and assume no project policy and no
symlinks:

```json
{
  "groups": {
    "default": {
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

| Call | How it resolves |
| --- | --- |
| `write` to `docs/generated/index.md` | The first entry delegates to `generated`, which decides `allow`. The later `docs/**` denial does not apply. |
| `write` to `docs/index.md` | The first entry delegates to `generated`, but that group has no matching path. The policy warns and resumes at the second entry in `groups.default`, where `docs/*.md` decides `ask`. |
| `write` to `docs/archive/index.md` | The first two entries do not match. The third entry matches `docs/**` and decides `deny` without a warning. |
| `write` to `notes.txt` | No entry has a matching path. The built-in tool `ask` requires approval; the sandbox permits the in-project path. |

### Sandbox

**Use `sandbox_bash`, `sandbox_grep`, `sandbox_find`, and `sandbox_ls` for confined agent calls.**
The extension leaves the canonical `bash`, `grep`, and `find` registrations to
Pi or the extension that owns them. This also applies to stock Pi tools:
registering a canonical wrapper would compete with late-loading extensions.
Original tools follow ordinary tool decisions and applicable path checks.
Permission to call an original `bash`, `grep`, `find`, or FFF tool does not
mean it runs under OS confinement. Use the corresponding `sandbox_*` tool
when OS confinement is required; permission-groups does not inject extra
alias guidance into the system prompt or require choosing an alias.

Pi can approve a batch before starting any of its tools. While any original
`bash`, `grep`, or `find` call is authorized but not confirmed finished, the
parent rejects permission changes and session switches or forks. Retry after Pi
reports completion or cancellation. Once a switch or fork starts, original-tool
admission closes. If another extension cancels the transition or it otherwise
fails, run `/reload` to reopen admission; Pi does not report unsuccessful
transitions to this extension. Confined aliases remain available when the
sandbox can enforce their policy.

Reload does not clear outstanding authorizations. A child retries reporting
completion until the parent acknowledges it. If Pi never confirms completion
(for example, after a crash), the parent keeps the authorization unresolved for
its process lifetime; it does not assume a disconnect stopped the call. This
tracking does not survive a full Pi process restart.

An alias follows the original name's tool policy, named sandbox, and approval
scope. An `allow` on the original name skips the alias's tool approval but never
its sandbox. Aliases follow the availability of the original tools, not mode or
permission changes, and fail closed if called without active enforcement or a
working backend. A Pi tool allowlist must include both the original and its alias;
this extension does not activate excluded originals or override a reserved alias
already occupied by another tool. The standard `sandbox_grep` and `sandbox_find`
use `rg` or `fd` from `PATH` inside the sandbox and accept the stock options.
`sandbox_bash` uses standard Pi command and timeout behavior unless the
same trusted Pi2 installation described below also owns the effective `bash`
through `extensions/bg-tasks.ts`. In that case it supports `run_in_background`
and `deadline_ms` without loading Pi2's background extension. Each command
runs attached to its own sandbox wrapper; the call returns after wrapper
startup for an explicit background run, or detaches after an attached call
exceeds its `timeout` (seconds, default 120, clamped to 1–600). Wrapper startup
is not command readiness. `deadline_ms` is one operator-only check-in for
an explicit background run, not a kill timer. Do not append `&` to detach.

The separate `sbx-…` IDs work only with `sandbox_wait_task`, `sandbox_stop_task`,
`sandbox_task_input`, and `sandbox_list_tasks`. Include these tools in any
explicit allowlist if needed. Each follows its own ordinary tool policy
(including catch-all `ask`); granting input lets text reach a running command
or interactive shell. Only explicit background tasks have an input pipe.
`until` in a wait matches literal text in the retained output tail. Stop is
asynchronous; use wait to check that cleanup finished. The extension retains
up to 8 active/cleaning tasks and 32 finished records with up to 32 KiB of
combined output per task. Notifications contain only an ID and status; no
output log, host task adoption, Pi2 panel integration, or new model turn.

The authorization lease lasts through confirmed sandbox cleanup. Permission
changes and session switches/forks can be blocked until cleanup completes;
there is a budget of 256 managed starts per permission version. Cancelling an
attached call requests cleanup, but cancelling a wait or ending a turn after
detach leaves the task running. Session shutdown/reload requests process-group
cleanup. Child reload retains the cleanup reservation but not task IDs or
output. This uses the existing process-group guarantee: a job that leaves the
group or an abrupt Pi process crash can outlive that cleanup; the task tools
cannot adopt surviving processes. Task IDs and output do not survive session
rebind or permission version changes.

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

The Pi2 and FFF companion workers load only the verified extension after OS
confinement is active. They protect denied file contents, but enumeration can
still expose denied filenames or counts. Companion search currently requires
a working macOS sandbox backend; it refuses to launch on Linux because the
pinned backend cannot guarantee denies on new paths for the duration of a
scan. It never substitutes an unconfined call. Companion search rechecks path
policy before launch or reuse and before returning results. It rejects policy
paths that resolve through aliases and filesystem grants or restrictions that
would require globs. The runtime renders read and write rules from the same
validated path snapshot without resolving them again. Denies take precedence
and protect paths and their ancestors from moves; verified public SSH files
remain exact-file read exceptions. FFF indexes the whole current
workspace with a private worker and does not use ambient databases. Start Pi
in a workspace other than the user's home or the filesystem root; only
workspace-relative path constraints are supported. Reuse a cursor with the
same tool and arguments. Cursors expire on worker exit, owner, workspace, or
effective permission changes, and after idle timeout.
`sandbox_ls` uses Pi's stock directory listing schema and formatting. It hides
entries blocked by filesystem policy, including entries awaiting approval,
before sorting or applying output limits. The canonical `ls` behavior is unchanged.

Pi's operator `!` and `!!` use the OS sandbox by default. Operator commands
use the active sandbox layers and any sandbox group selected
by the command, but do not request agent tool approval. An unmatched network
request from an operator shell is denied unless an existing session host grant
covers it; it does not open a prompt. Set `groups.<group>.sandbox.userShell`
to `false` to opt out, or use the session command above. `!!` still excludes
the output from agent context.

The extension checks the path argument of `read`, `write`, and `edit`, and
only the **starting scope** of `ffgrep`, `fffind`, and `ls`. These checks do
not isolate in-process tools or prevent recursive searches from visiting
protected files. Other tools, including `powershell`, `codemode`, and arbitrary
extension tools, are not OS-confined by this extension.

The `sandbox.network`, `sandbox.filesystem`, `sandbox.unixSockets`, and
`sandbox.unauthenticatedSocksProxy` sections in `groups.<name>`
map patterns to `pass`, `allow`, `deny`, `ask`, or another group in the same
file. Sandbox `pass` and `allow` both grant the matching resource check only;
for filesystem rules, both permit reads and writes. Filesystem rules also accept
`allowRead`, which permits reads and denies writes without a grant prompt.
`allowRead` is not a tool or network action and cannot be used as a group name.
A named group reached from `tools` overlays that file's default sandbox; when
it has no resource decision, the default sandbox still applies. A global sandbox
restriction that decides `deny` (including `allowRead` for writes) from either
the selected group or global default remains in force unless
`allowProjectOverrideGlobalDeny` is set in the global file and a trusted
project sandbox rule explicitly decides. Unmatched resources default to
`ask`, subject to the shell runtime exceptions below.

- **Network:** Use an exact hostname/address or `*.example.com` (subdomains at
  any depth, not the apex). Exact and then longer matching suffixes win. Use
  ASCII hostnames (punycode for internationalized names); ports, URL schemes
  and paths, and other wildcard syntax (including `*` alone) are not supported. The
  runtime confines networking through its proxies. Unmatched or `ask` hosts
  prompt on a proxied connection; an unavailable approval route means denial.
  A session grant applies to the exact host, not all hosts matching a rule.
- **Filesystem:** Use literal paths (a directory covers its subtree), or a
  path ending in `/**` to name a subtree explicitly. Use absolute paths,
  paths relative to the project, or `~/` paths. The closest matching ancestor
  wins, with denials breaking ties between equivalent roots in the same group.
  A denial via any resolved symlink path blocks the requested access. A native
  `write` checks each missing parent before creating any directories; approval
  for the file does not authorize a parent that requires its own approval.
  Native checks also use
  filesystem identity for aliases (including existing parents of new paths)
  and conservatively honor restrictions when an unresolved spelling may be an
  alias. Variable substitution and `..` components are not supported.
  These restrictions do not change `tools` argument globs.
- **Unix sockets:** Blocked by default whenever the network layer is active.
  On macOS, literal paths allow only that endpoint with a capable runtime;
  explicit `/**` subtrees are supported with 0.0.82. Relative paths are
  resolved against the project, `~/` against home. Aliased paths, rich socket
  globs, and conflicting overlapping grants and restrictions are rejected.
  Linux and Android cannot grant Unix sockets by path. `allowRead` is not
  supported on any platform: allowing a Unix socket does not restrict its
  protocol to read-only operations.
- **Unauthenticated SOCKS:** `sandbox.unauthenticatedSocksProxy` maps exact
  destination hostnames or `*.example.com` suffixes to actions or named groups.
  With no matching permission, or with a `deny` or `ask`, the client must
  authenticate; there is no separate unauthenticated approval prompt. When
  global, trusted project and session rules decide, all must permit the
  destination. Ordinary network authorization is still required independently.
  This setting is off by default. It affects only the built-in local SOCKS5
  listener, not HTTP or any upstream proxy. A listener launched without the
  feature keeps requiring authentication; enabling a session rule does not
  rebind an already-running listener. The currently pinned 0.0.82 runtime
  cannot enforce this setting or exact socket grants. If either is needed,
  sandboxed launches fail closed until a capable runtime is installed.

| Filesystem path pattern | macOS | Linux / Android |
| --- | --- | --- |
| Literal path or trailing `/**` | Native subtree rules. | Native mounts for writes and existing denied paths; new host paths outside a mounted denial are not continuously monitored. |
| Interior `*`, `**`, `?`, and simple bracket classes (e.g. `[a-z]`) | Live OS patterns when representable. Conflicting glob overlap, grants that may intersect a deny, and read-only rules that conflict with narrower write grants are rejected. | `allowRead` snapshots only: existing unaliased regular files below an existing literal read-denied directory. Future matches remain hidden by that directory denial until a new launch. Additional nested denials that may overlap the glob, rich write rules, and rich read denials are rejected. |
| Allow inside literal denied subtree | Rejected where precedence is not faithful; verified built-in exact public SSH files are the exception. | Same; verified SSH files and supported read-only snapshots are mounted read-only without exposing the rest of the directory. |

On both platforms, restrictions that conflict with required runtime paths fail
closed. A filesystem policy that cannot be represented does not silently
fall back to weaker permissions.

OS confinement uses `@brglng/sandbox-runtime`: macOS requires a functioning
`sandbox-exec` and a runtime with trusted absolute bootstrap executables;
Linux requires a runtime that verifies and uses the same system `bwrap` for
its namespace probe and launch, absolute system helpers from `/usr/bin` or
`/bin`, and its bundled seccomp helper. With network enforcement, Linux
starts the bridges with a fixed shell and environment. The workload shell
and its environment (including PATH) are introduced only after the socket
filter is installed. Confined launches on Android/Termux
are unavailable without that trusted Linux bootstrap; no alternate Termux
trust configuration is supported. The Linux check requires `socat` even in
filesystem-only mode (`sandbox network yolo`), which also requires runtime
support for turning off Unix socket blocking without dropping filesystem
confinement. If the backend cannot enforce the policy, confined calls fail
rather than running unsandboxed.
The shell can generally read ordinary paths, including outside the project.
Shell writes require an allowed path except for runtime scratch space
(such as `/tmp/agents`) and required devices. There is no general write grant
for `/tmp`. Explicit policy restrictions must still be enforced or execution
is refused. These are shell exceptions, not grants for native path tools.

OS filesystem denials do **not** synchronously open an approval dialog.
For a shell access that needs approval, call `sandbox_request_access` with
`kind` (`read` or `write`), a literal `path`, and a `reason`, then retry the
command if approved. Provide the optional exact `command` to bind approval
to that command and its sandbox selection (required for a named sandbox);
without it, the grant applies only to the default sandbox selection. A
one-time grant is consumed by the next matching sandboxed attempt. Session
grants reset on session start, resume, or reload and never override a deny
or give write access to a path restricted by `allowRead`.
A directory grant covers its subtree; use a file when possible. Linux and
Android require the grant target to exist. A configured writable root on
Linux or Android must also exist, unless an existing writable directory already
covers it. Otherwise the shell and access request report a policy error.
The tool does not edit policy files.

Some combinations cannot be safely compiled by the backend: grants below
an explicit denied or `ask` root, read-only directory grants containing an
explicit restriction or write grant, restrictions covering required runtime
write paths, and Linux/Android restrictions in `/dev` or `/proc`. In these
cases the shell is refused with the conflicting path; narrow or remove the
conflicting rules. A deny below a writable project root is supported.

### Built-in Policy

When neither the global nor trusted project configuration decides, the
[built-in configuration](extensions/default-config.json) sets `"read": "pass"`
and `"**": "ask"`. The sandbox allows reads and writes in the project subtree,
allows only reads elsewhere, and denies explicit credential paths such as
`./.env`, `./.netrc`, and `~/.ssh`. Existing regular files named `authorized_keys`,
`known_hosts`, or `id_{rsa,dsa,ecdsa,ed25519,ecdsa_sk,ed25519_sk}.pub` directly in
`~/.ssh` are read-only exceptions; directories, symlinks, aliases, absent files,
other names, and private keys are not exceptions. Project `.ssh` stays denied
unless it is the actual home `.ssh` directory. This is not a recursive
credential-name filter: nested credentials and differently named files (for
example, `./service/.env` or `./.env.production`) need explicit policy rules.
A matching trusted project or global sandbox rule can replace a built-in
decision; a broad custom grant can therefore shadow built-in credential
protection. Use specific rules and repeat denials you intend to retain.

## Approval

`allow` runs without prompting, even without a UI. `deny` blocks. Headless
`ask` blocks unless a supported parent can approve it. In Pi’s TUI, `ask` offers `[a]` Allow, `[s]` Allow in this session, `[d]` Deny, and `[r]`
Deny with Reason, in that order. Arrow keys and Enter also work; Esc cancels.

The `bash` and `powershell` prompts show the command in a rounded box, without
adding a caption or indenting continuation lines.
For `edit` and `write`, the dialog shows the file preview above the question,
using Pi’s built-in renderer or an installed renderer such as
[pi-tidy](https://github.com/Andy8647/pi-tidy) when available. If the active
renderer has not initialized, the dialog uses Pi’s renderer instead of
printing a second copy of the proposed text. Pi’s tool expansion key (Ctrl+O
by default) works while the prompt is open.

A standard `read` prompt shows only the path and requested line range; its
normal preview appears after approval. For other tools, the prompt shows
structured arguments in a rounded box with bold keys and literal values,
and holds back the normal tool-call preview until approval.

See [Parameter Matching](#parameter-matching) for what a session grant covers.
Path grants do not extend to aliases, alternate spellings, or other paths
matching a glob. A call without a valid path, or with a missing or blank
`command` or `code` where required, cannot create a reusable grant. Grants do
not override a policy denial and expire at session start or reload.

## Subagent Approval

The extension must be loaded in the child session. Local Pi children with a
supported parent identity use the parent’s UI for approvals even if the child
has a UI. They read the operator's current enforcement modes, rules, and exact session
grants on subsequent permission decisions, including in children that are already
running and nested children. Manage overrides and the toggle from the root session.
If a declared parent is unavailable, the child blocks; it does not reuse earlier
approvals or fall back to its own UI.

When the parent approves a forwarded request with **Allow in this session**, the
verified grant is shared at the root. Other sessions can use it only if the same
scope matches, including the issuing working directory for relative tool-path
keys and the selected sandbox and command for shell grants. A once approval is
never shared. Changes do not remount a filesystem sandbox around a shell command
that is already running.

| Subagent host | Where to find approvals |
| --- | --- |
| **pi2.nvim native subagents** | The child has Neovim RPC UI, but a detached child has no chat tab. Its approvals can be queued rather than opening automatically. Run `:PiAttention` to open a queued request. This uses the host's UI and does not require the child to have the model-callable `ask` tool. |
| **pi-subagents with pi-intercom** | Local background Pi children forward `ask` requests to their interactive parent over a same-user Unix socket, using the parent session identity supplied by `pi-subagents` 0.90.0. Intercom messages are not approvals. With a pi2.nvim parent, run `:PiAttention` for queued reviews and prompts. Foreground headless, remote, and non-Pi runners are not supported by this relay. Hosts without a declared live parent identity continue to use their own UI when available. |
| **billion-context-pi** | Its built-in `acp_delegate` launches children in print or JSON mode, so interactive approval is not supported. With `"delegate": false`, this does not apply: approval behavior depends on whichever extension launches the child. |

For forwarded `edit` and `write` reviews, Neovim reviews a disposable copy.
The child rechecks the original path and base contents before applying an
approved change. Accept the proposed change as
is, or reject it. Editing the diff and then accepting it does not authorize
the call. Only the child can apply an approved proposal to its real target.

Set `"approvalTimeoutMs"` in the global permission JSON to limit how long a
forwarded request can wait. The default is `0` (no timeout). If the parent
disconnects or the child cancels, the request cannot grant permission. The
relay is not a sandbox against other processes running as the same OS user.

For headless runs, use tool `pass` to skip the tool prompt while keeping
applicable path checks, use `sandbox_*` when OS confinement is required,
and scope resource grants narrowly. Loading this extension only in the
parent does not enforce policy inside a child.

## pi2.nvim Integration

When pi2.nvim launches Pi in interactive RPC mode, an `ask` decision for
`write` or `edit` opens a diff review in Neovim instead of the standard
approval dialog. You can accept the proposed change, accept it with modifications, or reject it.
The editor reviews only a disposable copy. The extension revalidates the
actual target and base contents before applying the approval, and checks the
policy again immediately before native file access. For a live file preview,
the source must be a regular UTF-8 file up to 1 MiB. Review notes are passed
back to the agent. These are user-space checks, not atomic protection against
concurrent filesystem changes.

For other `ask` calls, pi2.nvim opens its native `ask` float with the tool
arguments and three choices: Allow, Allow in this session, and Deny. The float
shows just the command for `bash` and `powershell`, without a `command:`
caption. For other tools it shows arguments as `{key: value}`. Both previews
replace line breaks with spaces. To deny with a reason, choose the float's
built-in “Type your own answer…” option
(“自己输入…” in Chinese). The text is returned to the agent as the denial
reason and never authorizes the call. If free text is disabled in pi2.nvim,
Deny still works without a reason. Cancelling also blocks the call.

This requires a pi2.nvim version with the native float, but not its
model-callable `ask` tool.

No separate permission policy is needed: `allow` still runs without review
and `deny` still blocks. For detached children, see
[Subagent Approval](#subagent-approval).

## Version History and License

See the [version history](https://github.com/brglng/pi-permission-groups/blob/main/HISTORY.md)
for release requirements and design. Licensed under MPL-2.0.
