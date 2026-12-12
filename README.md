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
| `tool yolo\|enforce` | Skip tool rule decisions, tool approvals and pi2.nvim diff review. Sandboxed tools still use the selected sandbox; this is not a configured `pass` rule. |
| `sandbox filesystem yolo\|enforce` | Skip sandbox path checks and filesystem prompts; inline filesystem requests cannot grant access. Confined shell calls still enforce the network policy if it is active. |
| `sandbox network yolo\|enforce` | Disable domain checks, Unix socket restrictions, and the built-in proxy for confined shell calls. Filesystem enforcement stays active if enabled. |
| `sandbox userShell yolo\|enforce` | Run operator `!`/`!!` outside the sandbox with `yolo`; `enforce` treats a configured `allow` as `pass`, without overriding `ask` or `deny`. Neither changes agent `bash` or `powershell`. |
| `sandbox yolo\|enforce` | Toggle both sandbox resource layers together. With both off, the original shell and search tools follow ordinary tool policy; confined aliases do not run. |
| `yolo\|enforce` | Toggle all three layers together. With all off, Pi's own tool validation and other extensions still apply. |

Use these arguments after `/permission-groups`. `enforce` resumes the selected
layers with their existing session rules and grants. A mixed sandbox mode still
requires a working OS backend for the enforced layer; it does not fall back to
an unwrapped shell. Global and aggregate modes do not reset the separate
operator shell override. If both resource layers are off, operator shells run
unwrapped regardless of that override. Starting or reloading the session restores
configuration-driven `userShell` behavior.

The operator can also add rules without editing either policy file:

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
Tool `allow` skips the tool prompt where the call is otherwise eligible,
but never opens a blocked canonical route or disables enforcement on a
`sandbox_*` alias. Sandbox rules affect only their resource and never skip a
tool prompt. Relative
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
Each file can select its own entry group with `defaultGroup`. An explicit
project decision wins unless the global decision is `deny`. To allow overriding global `deny`, set
`"allowProjectOverrideGlobalDeny": true` at the root of the **global** file.
Only when neither scope decides does the built-in policy apply.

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

The built-in `default` group cannot be redefined. Omitting `defaultGroup`
leaves the built-in group as the fallback, without overriding decisions from
the other file. An explicit `defaultGroup` may select `default` or another
visible group. Trusted project files can reference groups defined globally in
`defaultGroup` and in rules, but cannot redefine them. Global files cannot
reference project groups. `groups` can be omitted when selecting a group
already defined. Duplicate group definitions, missing references, and cycles
are configuration errors. To migrate an external `groups.default`, rename it
and set `defaultGroup` to that name. `pass`, `allow`, `deny`, and `ask` are
built-in terminal results, not names you can declare under `groups`. Tool-level
`allow` skips the tool prompt for an eligible call. On the guarded `read`,
`write`, and `edit` routes it also bypasses filesystem policy for that call.
It cannot open a blocked canonical route or bypass sandbox checks on an alias.
`pass` skips the tool prompt only when the tool has a supported sandbox
route under the active layers. Otherwise it rejects the call with an error;
it never falls back to an unconfined executor. `ask` requires approval and
retains applicable path checks. None of these actions disables enforcement on
a `sandbox_*` alias. `deny` blocks before execution.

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
string too. In configured tool-argument path glob keys, `${NAME}` uses Pi's
process environment only if the group containing that glob lists `NAME` in
`allowedEnvironmentVariables`, for example `"allowedEnvironmentVariables":
["DOCS_ROOT"]` with the glob `"${DOCS_ROOT}/**"`. Each list accepts only shell
variable names and defaults to allowing none. Unlisted, empty, unset, or unsafe
values (such as ones containing glob metacharacters) are configuration errors.
A leading `~` or `~/` still uses the home directory. Expansion happens when the
policy loads and does not rewrite tool inputs, tool selectors, command or
source keys, or sandbox rules. Session path patterns accept `~` but not
`${NAME}`.

Relative paths, including `read`, `write`, and `edit` inputs, are resolved
against the current project directory (Pi's working directory). Path matching
checks original paths, intermediate symbolic link hops, and final targets on
both the rule and input sides, including links in wildcard branches. An
in-project link can match an in-project target: `*/e` can match `d/e` via
`c -> d`. A project link escaping the workspace cannot confer a match, even
under its original spelling. An explicit path outside the workspace can still
match without symlink traversal. Within a scope, a conflicting `deny` reached
through a valid link takes precedence. Invalid traversal fails closed when
a path rule for the tool could reach `deny` or `ask`; otherwise the path
rules do not match. Symlink loops in the requested path fail closed. Sandbox
filesystem rules use separate matching and enforcement.
Use `"**"` for a catch-all tool glob that should also cover names containing
slashes.

### Group Fallback

Each policy layer starts at its selected `defaultGroup`:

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
   argument rule per map, subject to symlink `deny` protection. The built-in
   `default` uses its full tool rules, including the wildcard, even when
   referenced as a named group. If a named group has sandbox rules but does
   not decide the tool, enter its sandbox
   with `pass`. Otherwise Pi warns in its UI (or on stderr without a UI) and
   resumes with the next candidate in the entry group.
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

| Call | How it resolves |
| --- | --- |
| `write` to `docs/generated/index.md` | The first entry delegates to `generated`, which decides `allow`. The later `docs/**` denial does not apply. |
| `write` to `docs/index.md` | The first entry delegates to `generated`, but that group has no matching path. The policy warns and resumes at the second entry in `workspace`, where `docs/*.md` decides `ask`. |
| `write` to `docs/archive/index.md` | The first two entries do not match. The third entry matches `docs/**` and decides `deny` without a warning. |
| `write` to `notes.txt` | No entry has a matching path. The built-in tool policy resolves to `ask`; the guarded tool checks filesystem policy before asking. |

### Sandbox

**Use `sandbox_bash`, `sandbox_powershell`, `sandbox_grep`, `sandbox_find`, and `sandbox_ls` for confined agent calls.**
The extension blocks canonical `bash`, `powershell`, `grep`, `find`, and `ls`
while their sandbox layer is active, even under tool `allow`, `ask`, `pass`, or
tool-only YOLO. Explicit filesystem YOLO lifts the block for `grep`, `find`,
and `ls`; canonical `bash` and `powershell` require both filesystem and network
enforcement off. Tool
policy still applies unless it is also disabled. Canonical shell and search
calls are not confined when they run. Alias guidance is provided on rejection,
not injected into the system prompt.

With filesystem enforcement active, canonical `read`, `write`, and `edit`
are eligible only when the live registry identifies this extension's guarded
stock implementation as the effective owner. Unknown owners and ordinary
overrides are blocked, even with tool `allow`; there are no file-tool aliases.
This assumes stable registrations: live registry metadata does not verify the
executable Pi retained for dispatch. Guarded file tools use native path checks,
not OS process isolation. `pass` keeps those checks without a tool prompt;
`ask` keeps them and requests scoped tool approval, and `deny` blocks.

Pi can approve a batch before starting any of its tools. While any of those canonical
calls is authorized but not confirmed finished, the parent rejects permission
changes and session switches or forks. Retry after Pi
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
its sandbox. Aliases usually follow the availability of the original tools, not
mode or permission changes, and fail closed if called without active enforcement
or a working backend. Except for the standalone PowerShell selection below, a Pi
tool allowlist must include both the original and its alias;
this extension does not activate excluded originals or override a reserved alias
already occupied by another tool. The alias implementations check ownership
and permission state, but Pi does not expose dispatch identity for alias names
or canonical names. Do not rely on alias confinement in a session where
another extension can take over a `sandbox_*` name. The standard `sandbox_grep`
and `sandbox_find` use `rg` or `fd` from `PATH` inside the sandbox and accept the
stock options.
`sandbox_bash` uses Pi's built-in Bash arguments (plus `filesystemAccess`), timeout behavior,
and result format, with the OS sandbox as its execution backend. In Pi2 it
still supports only built-in Pi Bash features, not Pi2 Bash features such as
background tasks, deadlines, or task controls.

`sandbox_powershell` uses Pi's stock PowerShell arguments (plus `filesystemAccess`), timeout behavior,
and result format. On macOS and Linux it runs `pwsh` from an absolute `PATH`
entry inside the OS sandbox. It never falls back to unconfined PowerShell if
`pwsh` or confinement is unavailable. If canonical `powershell` is active, the
extension offers its alias like `sandbox_bash`. Pi normally leaves canonical
`powershell` inactive on macOS and Linux. To select the alias on its own, use
`pi --tools read,sandbox_powershell` (a replacement list; include any other
wanted tools). Ordinary `powershell` tool and network approvals and filesystem
policy still apply to the alias. An inline grant approved for one shell does
not apply to the other.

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
scan. The aliases use the same `filesystemAccess` schema on all platforms and
reject unsupported confinement before requesting access. They never substitute
an unconfined call. Companion search rechecks path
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
before sorting or applying output limits. It requires active filesystem enforcement.

Pi's operator `!` and `!!` use the OS sandbox by default. They use the
active sandbox layers and any group selected by the command, but do not
request agent tool approval. `sandbox.userShell` accepts `pass` (wrap without
prompting), `ask` (request interactive approval for this command, then wrap),
`deny` (block), `allow` (run outside the sandbox), or a visible group name.
A reference resolves that group's `sandbox.userShell` value without importing
its other resource rules. The global overlay and entry take precedence over
the trusted project overlay and entry, then the shipped default. With
`allowProjectOverrideGlobalDeny`, a `userShell` decision defined by a trusted
project can override a global `deny`; a reference that only inherits a global
or built-in decision cannot. A separate global `ask` still requires approval.
To migrate
legacy booleans, use `pass` for `true` and `allow` for `false`.

An operator command that needs approval or confinement does not fall back to
unwrapped execution if either is unavailable. Network access requiring a
separate resource approval is denied unless an existing session host grant
covers it; it does not open a second prompt. `!!` still excludes the output
from agent context.

With the sandbox active, `pass` requires a supported confined alias or a
guarded `read`, `write`, or `edit` route. FFF's own original names, `codemode`,
and arbitrary extension tool names do not acquire a confined route under
`pass`. Starting-path checks on original search tools do not restrict recursive
access to denied descendants.

The `sandbox.network`, `sandbox.filesystem`, `sandbox.unixSockets`, and
`sandbox.unauthenticatedSocksProxy` sections in `groups.<name>`
map patterns to `pass`, `allow`, `deny`, `ask`, or another group visible to
that file. Sandbox `pass` and `allow` both grant the matching resource check only;
for filesystem rules, both permit reads and writes. Filesystem rules also accept
`allowRead`, which permits reads and denies writes without a grant prompt.
`allowRead` is not a tool or network action and cannot be used as a group name.
A named group reached from `tools` overlays the entry group's sandbox for that
layer. When the named group has no resource decision, that layer still uses
its entry group's sandbox. A global sandbox restriction that decides `deny` (including `allowRead` for writes) from either
the selected group or global default remains in force unless
`allowProjectOverrideGlobalDeny` is set in the global file and a trusted
project sandbox rule explicitly decides. Resource defaults vary by layer,
as described below.

- **Network:** Use an exact hostname/address, `*.example.com` (subdomains at
  any depth, not the apex), or `*` (any valid host or address). Exact matches
  come first, then longer suffixes, then `*`. Use ASCII hostnames (punycode for
  internationalized names); ports, URL schemes and paths, and other wildcard
  syntax are not supported. The runtime confines networking through its proxies.
  The shipped `*` rule allows otherwise-unmatched valid destinations through
  those proxies, not direct outbound connections. Configured `ask` rules still
  require approval; an unavailable approval route means denial. A session grant
  applies to the exact host, not all hosts matching a rule.
- **Filesystem:** Use literal paths (a directory covers its subtree), or a
  path ending in `/**` to name a subtree explicitly. Use absolute paths,
  paths relative to the project, or `~/` paths. The closest matching ancestor
  wins, with denials breaking ties between equivalent roots in the same group.
  A denial via any resolved symlink path blocks the requested access. Native
  checks also use
  filesystem identity for aliases (including existing parents of new paths)
  and conservatively honor restrictions when an unresolved spelling may be an
  alias. Variable substitution and `..` components are not supported.
  These restrictions do not change `tools` argument globs.
- **Unix sockets:** Blocked unless a rule permits them while the network layer
  is active. On macOS, literal rules allow one path with a capable runtime;
  explicit `/**` subtrees are supported by the pinned runtime. Relative paths
  are resolved against the project, `~/` against home. Aliased paths, rich
  socket globs, and conflicting overlapping grants and restrictions are
  rejected. Linux and Android cannot grant Unix sockets by path. `allowRead`
  is not supported: allowing a socket does not restrict its protocol to
  read-only operations.

  The shipped default optionally allows the exact socket named by the host
  Pi process's `SSH_AUTH_SOCK`, explicitly listed in the shipped group's
  `allowedEnvironmentVariables`. It must be an existing socket at an absolute,
  unaliased path. An unset or unusable value, a policy restriction, or a
  backend without exact socket support omits only this shipped exception.
  The rule does not inject the variable into isolated tool environments.
  User-configured socket rules are not silently omitted. Environment patterns
  in user-configured socket rules are not supported.

  Agent socket access lets sandboxed commands request signatures with keys in
  the agent. Use an agent whose keys you intend to delegate to those commands.
  The default does not grant private-key reads or direct outbound networking.
  Git over SSH still needs a proxy-capable SSH transport and trusted host keys
  (for example, in the permitted `known_hosts` file).
- **Unauthenticated SOCKS:** `sandbox.unauthenticatedSocksProxy` maps local
  SOCKS listener endpoint globs to actions or named groups. Rules match the
  runtime-owned host listener `127.0.0.1:<assigned-port>`, never the requested
  destination. Use a literal such as `127.0.0.1:45678` or a glob such as
  `127.0.0.1:*` or `127.0.0.1:45[0-9]??` (`*`, `?` and simple digit classes
  are supported). `localhost:` is normalized to `127.0.0.1:` without a DNS
  lookup. The host and port are both required; old destination-only patterns
  such as `*.example.com` are rejected. Move those rules to `sandbox.network`
  and add a separate listener rule only if you intend to permit no-auth access.
  On macOS the sandbox uses the host listener directly. On Linux the workload's
  namespace-local SOCKS listener (port 1080) forwards through a Unix socket
  bridge to the host listener's assigned port. Rules still match the host
  endpoint, not port 1080 inside the namespace or the Unix socket path.

  On capable macOS and Linux runtimes, the shipped policy passes the
  managed listener with `"${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}": "pass"`. This
  whole-pattern variable must be listed in the declaring group's
  `allowedEnvironmentVariables`. It is resolved only from the runtime's own
  listener, never read from or injected into a process environment. Session
  rules use literal endpoints or globs, not variables.

  If no rule permits the endpoint, if a deciding layer returns `deny` or
  `ask`, or if the listener port is unknown, unauthenticated CONNECTs are
  denied. Within a group, exact literals outrank the runtime variable, which
  outranks glob rules. Globs with more literal characters outrank those with
  fewer. Every deciding layer (global, trusted project, session) must permit
  the endpoint. With `allowProjectOverrideGlobalDeny`, an explicit `allow` or
  `pass` from a trusted project group can replace a global `deny` for the
  matched endpoint, but cannot replace a global `ask` or override other
  deciding layers. Use `127.0.0.1:*` with `deny` to require authentication on
  every assigned port. The no-auth rule applies to any client that can reach
  the loopback listener, not just sandboxed commands. It does not grant
  direct network access: no-auth clients can reach only destinations
  independently authorized by `sandbox.network`. HTTP authentication and
  external or upstream proxies are unaffected.

  Running listeners recheck policy on no-auth CONNECTs. Unsupported runtimes
  keep authentication for the shipped exception and reject explicit no-auth
  rules they cannot enforce. On Linux, Git over SSH uses HTTP CONNECT, not
  this optional SOCKS authentication path. Linux does not support the macOS
  SSH-agent socket grant described above.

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

OS filesystem denials do **not** synchronously open an approval dialog. With
filesystem enforcement active, the shell aliases can include best-effort,
invocation-scoped filesystem diagnostics when the installed runtime and host
support collection. macOS reports kernel denials; Linux reports possible blocked
writes. A Linux hint is not a denial or permission decision: the write may have
been allowed. Missing reports do not rule out a sandbox denial, and neither kind
of report establishes why a command exited or whether access is eligible for
approval. Do not use command output or diagnostics alone to infer what to
request. Partial side effects may already have occurred: check
them **before** explicitly retrying, and only retry if safe. Nothing retries a
command automatically.

When you independently know the exact path and access type, and the effective
policy permits asking, add `filesystemAccess` to the tool call. Use one or more
objects with `path`, `kind` (`read` or `write`), and `reason`. For example:

```json
{
  "command": "cat review.txt",
  "filesystemAccess": [{"path": "review.txt", "kind": "read", "reason": "Read the requested review notes"}]
}
```

Tool approval and filesystem approval are separate. `filesystemAccess` never
changes how the tool policy matches the command, search arguments, or operation
path, and it is not accepted on an unconfined route. On a confined shell alias,
approvals happen before launch; do not put globs in requests. On a guarded file
tool or a path-scoped confined search, supply at most one request, for the same
explicit operation path and access type. It uses the tool's existing filesystem
approval prompt. Only `ask` access prompts. Hard denies and writes to `allowRead`
paths cannot be approved. A refused request prevents the operation from running.

Confined FFF accepts exact `read` declarations within the workspace, independent
of query path filters. FFF still checks access to the whole workspace for
indexing. A narrow declaration does not replace that check or widen its grant.
A file that needs approval must be an existing canonical regular file with
one hard link and an exact literal `ask` rule. FFF requires a macOS runtime
that verifies file-only Seatbelt enforcement before prompting. If the probe
is unavailable or fails, FFF refuses before prompting; an already-allowed file
can still be declared. Directory requests cover their subtrees. FFF refuses any
combined profile that cannot preserve denied descendants. A worker with
filesystem grants is discarded after the call; its cursors cannot be reused.

**Allow** applies only to that call. **Allow in this session** applies only to
the same tool, sandbox policy, working directory, path and access type. Shell
and FFF calls must declare an approved request again to reuse it. FFF still
checks access to the workspace root. Approval of an explicitly declared root
cannot satisfy that check on a later call without the root declaration. Filesystem session grants reset when
session policy rules change and on session start, resume, or reload. Restart
existing parent and child sessions together to load
the same approval protocol. Shell directory grants cover their subtrees; prefer
file requests when possible. Linux and Android require shell grant targets to
exist. A configured writable root on those platforms must also exist, unless an
existing writable directory already covers it. Tool approvals do not edit policy
files.

Some combinations cannot be safely compiled by the backend: grants below
an explicit denied or `ask` root, read-only directory grants containing an
explicit restriction or write grant, restrictions covering required runtime
write paths, and Linux/Android restrictions in `/dev` or `/proc`. In these
cases the shell is refused with the conflicting path; narrow or remove the
conflicting rules. A deny below a writable project root is supported.

### Built-in Policy

When neither the global nor trusted project configuration decides, the
[built-in configuration](extensions/default-config.json) uses `pass` for
`read`, `grep`, `find`, `ls`, `ffgrep`, and `fffind` when the requested path
is the project root or a descendant. Searches with no path use the project
root. Outside paths, including escapes through symlinks, and paths whose
scope cannot be determined do not qualify for `pass`; the fallback is `ask`
where the call passes validation. `codemode` defaults to `allow`: the extension
does not sandbox the `codemode` call itself. A configured `pass` for an
unsupported route (including `codemode` and original recursive search tools)
produces an error, not native execution. `write`, `edit`, `fff-multi-grep`,
sandbox aliases, and other tools use `ask` by default.

`pass` skips the tool approval prompt, not applicable sandbox checks. When
the sandbox applies, it allows reads and writes in the project subtree,
allows only reads elsewhere, and denies explicit credential paths such as
`./.env`, `./.netrc`, and `~/.ssh`. The shipped `allowRead` rules list the exact
files excepted from the home SSH denial, including `authorized_keys`,
`known_hosts`, and selected public key files. An exception applies only to an
existing regular file at its configured path, without symlinks or hard links.
Project `.ssh` stays denied unless it is the actual home `.ssh` directory. This is not a recursive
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

For headless runs, use `pass` on supported routes to skip the tool prompt
while keeping sandbox checks, use `sandbox_*` when OS confinement is required,
and scope resource grants narrowly. Loading this extension only in the
parent does not enforce policy inside a child.

## pi2.nvim Integration

When pi2.nvim launches Pi in interactive RPC mode, an `ask` decision for
an eligible stock `write` or `edit` opens a diff review in Neovim instead of
the standard approval dialog. If filesystem enforcement is active, filesystem
policy must permit the path before review. You can accept the proposed change,
accept it with modifications, or reject it.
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
