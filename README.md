# @brglng/pi-permission-groups

A [Pi](https://pi.dev) extension for tool-call policies and interactive
approval. It integrates with [pi2.nvim](#pi2nvim-integration) to review file
changes as diffs in Neovim. Requires Node.js 22.19 or newer and a compatible Pi
installation.

## Install

From a checkout, run `pi install /absolute/path/to/pi-permission-groups`, or add
that path to `packages` in `~/.pi/agent/settings.json`. From npm, run
`pi install npm:@brglng/pi-permission-groups`. Load only one copy.

## Slash Command

- `/permission-groups disable` enters YOLO mode: this extension skips all
  permission checks, including policy denials, approval prompts, and pi2.nvim
  diff review. Pi's own tool validation and other extensions still apply.
- `/permission-groups enable` restores policy enforcement and prompts.

The toggle applies to subsequent permission decisions in the current session.
It is not saved; starting, resuming, or reloading a session enables enforcement.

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
      }
    }
  }
}
```

Each file starts at `groups.default`. A matching rule sends the same call to its
named group in that file; `allow`, `deny`, and `ask` are built-in terminal
results. Missing references and cycles are configuration errors.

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
| All other tools, including `fff-multi-grep` | Argument maps are not supported; use a string-valued rule | Tool name only; arguments are ignored |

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
path. The legacy `filesystem` and `fallback` keys are invalid. Move any shared
path rules into the individual file tools that should enforce them.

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
2. A candidate can decide directly (`allow`, `deny`, or `ask`) or pass the
   same call to a named group. A named `tools` object follows only its best
   matching tool rule. A named `tools` array tries its entries in order until
   one decides. In either case, a named group tries only the best matching
   argument rule per map, subject to symlink `deny` protection. If the named
   group does not decide, Pi warns in its UI (or on stderr without a UI) and
   resumes with the next candidate in `groups.default`.
3. If no candidate decides, that file has no opinion. Global and trusted
   project decisions are combined as described above; the built-in policy
   applies only if neither decides. `ask` is a decision, not a fallback.

Omit a catch-all `"*": "ask"` if you want unmatched tools to use the built-in
policy. That rule also prompts for otherwise allowed calls, such as `fffind`
with no `path` in the current project. Unrecognized tools still default to
`ask` without the catch-all.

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
| `write` to `notes.txt` | No entry has a matching path. The global file has no opinion, so the built-in policy decides `ask`. |

### Built-in Policy

When neither the global nor the trusted project configuration decides, the
extension uses the [built-in configuration](extensions/default-config.json).

Built-in rules are parsed and matched the same way as rules loaded from a
file. Only their precedence differs: the built-in rules are the fallback.
The tool-specific credential denials take precedence over the `./**` fallback.
That fallback matches paths relative to the working directory; it does not
require that a path exist or that a symlink target stay inside the project.
Search rules match the scope, not individual results. The policy is not a
sandbox.

## Approval

`allow` runs without prompting, even without a UI. `deny` blocks. In Pi’s TUI,
`ask` offers `[a]` Allow, `[s]` Allow in this session, `[d]` Deny, and `[r]`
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

This is a tool-call hook, not a sandbox. It doesn't inspect shell effects or
govern arbitrary I/O by other tools, extensions, or child processes.

## Subagent Approval

The extension must be loaded in the child session. An interactive child uses
its own UI. Without one, `ask` needs a supported route to an interactive parent
or it blocks. `allow` still runs, `deny` still blocks, and session grants are
never inherited.

| Subagent host | Where to find approvals |
| --- | --- |
| **pi2.nvim native subagents** | The child has Neovim RPC UI, but a detached child has no chat tab. Its approvals can be queued rather than opening automatically. Run `:PiAttention` to open a queued request. This uses the host's UI and does not require the child to have the model-callable `ask` tool. |
| **pi-subagents with pi-intercom** | Local background Pi children forward `ask` requests to their interactive parent over a same-user Unix socket, using the parent session identity supplied by `pi-subagents` 0.90.0. Intercom messages are not approvals. With a pi2.nvim parent, run `:PiAttention` for queued reviews and prompts. Foreground headless, remote, and non-Pi runners are not supported by this relay. A child with its own terminal UI still uses that UI. |
| **billion-context-pi** | Its built-in `acp_delegate` launches children in print or JSON mode, so interactive approval is not supported. With `"delegate": false`, this does not apply: approval behavior depends on whichever extension launches the child. |

For forwarded `edit` and `write` reviews, Neovim reviews a disposable copy and
shows the original child path in a notification. Accept the proposed change as
is, or reject it. Editing the diff and then accepting it does not authorize
the call. Only the child can apply an approved proposal to its real target.

Set `"approvalTimeoutMs"` in the global permission JSON to limit how long a
forwarded request can wait. The default is `0` (no timeout). If the parent
disconnects or the child cancels, the request cannot grant permission. The
relay is not a sandbox against other processes running as the same OS user.

For headless runs, use narrowly scoped `allow` rules for calls you intend to
run without approval. Loading this extension only in the parent does not
enforce policy inside a child.

## pi2.nvim Integration

When pi2.nvim launches Pi in interactive RPC mode, an `ask` decision for
`write` or `edit` opens a diff review in Neovim instead of the standard
approval dialog. You can accept the proposed change, accept it with
modifications, or reject it. pi2.nvim applies accepted changes itself; the
extension does not run the original tool afterward. Review notes are passed
back to the agent.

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
