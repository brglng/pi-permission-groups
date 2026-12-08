# @brglng/pi-permission-groups

A [Pi](https://pi.dev) extension for tool-call policies and interactive
approval. Requires Node.js 22.19 or newer and a compatible Pi installation.

## Install

From a checkout, run `pi install /absolute/path/to/pi-permission-groups`, or add
that path to `packages` in `~/.pi/agent/settings.json`. From npm, run
`pi install npm:@brglng/pi-permission-groups`. Load only one copy.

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

Within a group, `tools` matches the tool name. Object-valued rules for
`read`, `write`, and `edit` independently match `path` against their own path
globs. `grep`, `find`, `fffind`, `ffgrep`, and `ls` also accept path glob maps:
they match the `path` scope, or `.` when omitted (or empty for `ls`). These
rules do not check individual files visited or returned by the tool.
`fff-multi-grep` only accepts a string-valued policy, not a path map.
Object-valued rules for `bash` and `powershell` match the raw
`command` without shell parsing. A string-valued rule applies to the whole
tool, including every tool that also accepts a path map. For example,
`"read": "allow"`, `"write": "deny"`, and `"ffgrep": "ask"` apply regardless of
path. The legacy `filesystem` and `fallback` keys are invalid. Move any shared
path rules into the individual file tools that should enforce them.

In `groups.default`, a path or command miss lets the next matching tool
pattern run. If a rule leads to a named group whose best tool and argument
match cannot decide, the policy warns and resumes the remaining candidates
in `groups.default`, not in the named group.

An exact key wins. Otherwise, among matching globs, prefer fewer `**` segments,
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

Path matching resolves relative paths from Pi's working directory. It checks
original paths, intermediate symbolic link hops, and final targets on both the
rule and input sides, including links in wildcard branches. It does not scan for
unrelated aliases pointing back at a target. Within a scope, a conflicting
`deny` reached through a link takes precedence. Traversal is done at decision
time; errors such as link loops or exceeding the traversal limit block the call.
Use `"**"` for a catch-all tool glob that should also cover names containing
slashes.

### Built-in policy

When neither scope decides, `read` denies paths containing a `.ssh`, `.gnupg`,
`.aws`, or `.kube` segment, or a basename matching `.env`, `.env.*`, `.netrc`,
`.npmrc`, `*.pem`, `*.key`, `id_rsa`, `id_dsa`, `id_ecdsa`, or `id_ed25519`
(case-insensitive). It checks the normalized path, link hops, and real path.
Otherwise, `read` allows existing regular files whose real paths are inside
Pi's working directory. `grep`, `find`, `fffind`, `ffgrep`, and `ls` apply the
same checks to their scopes, allowing existing project directories (`ls`
only allows directories by default). An omitted scope means the working
directory. FFF glob filters and cursor requests whose scope cannot be verified
require approval. These checks do not filter individual entries.

`codemode` defaults to `allow`. Outside or unresolved paths, `write`, `edit`,
and other tools (including `fff-multi-grep`) default to `ask`. These checks are
not a sandbox and do not inspect commands or prevent links from changing after
approval.

## Approval

`allow` runs without prompting, even without a UI. `deny` blocks. `ask` uses
Pi2.nvim diff review for `edit` and `write` in Pi2 RPC sessions; Pi2 applies
accepted changes itself, so the original tool never runs a second time. Other
interactive calls use Pi's standard selection dialog with Allow, Deny,
Allow in this session, and Deny with Reason, including in Pi2.
Session grants apply only to the exact tool and complete input and expire at
session start or reload.

Subagent tool calls can request approval through the same hook when the host
provides an interactive UI, including a Pi2 child with live RPC routing. A
standalone headless child without UI cannot ask its parent through this
extension: its `ask` calls are blocked, while `allow` calls still run.

This is a tool-call hook, not a sandbox. It doesn't inspect shell effects or
govern arbitrary I/O by other tools, extensions, or child processes.
See the [version history](https://github.com/brglng/pi-permission-groups/blob/main/HISTORY.md)
for release requirements and design. Licensed under MPL-2.0.
