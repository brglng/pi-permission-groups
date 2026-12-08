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
        "read": "reader",
        "write": "ask",
        "edit": "ask",
        "bash": { "git status": "allow" },
        "powershell": { "Get-Location": "allow" },
        "list-*": "allow"
      },
      "filesystem": { "docs/**": "allow" }
    },
    "reader": { "filesystem": { "private/**": "deny" } }
  }
}
```

Each file starts at `groups.default`. A matching rule sends the same call to its
named group in that file; `allow`, `deny`, and `ask` are built-in terminal
results. Missing references and cycles are configuration errors.

Within a group, `tools` matches the tool name. Object-valued rules for
`read`, `write`, and `edit` match the raw `path`; if the selected tool has no
path match or no tool rule, `filesystem` matches that path next. Object-valued
rules for `bash` and `powershell` match the raw `command` without shell parsing.
Other tools only use string-valued tool rules. The legacy `fallback` key is
ignored, including when checking group references and cycles.

If a rule leads to a named group that cannot decide, the policy warns with the
scope and group name, without tool arguments. It resumes in `groups.default`:
remaining matching argument rules for that tool pattern, then subsequent tool
patterns and their matching argument rules, then matching `filesystem` rules.
If the best tool pattern has no matching argument rule to begin with, go
straight to `filesystem`. A named group itself tries only its best tool and
argument match, or its best filesystem match if there is no tool target. If
its chain cannot decide, resume in the entry group, not in the named group.

An exact key wins. Otherwise, among matching globs, prefer fewer `**` segments,
then fewer other wildcard operators, then more literal characters. If all three
counts tie, the first key in the configuration wins. For example,
`src/private/*.txt` beats `src/**/secret.txt` for `src/private/secret.txt`.
Globs use Node's POSIX matching: `*` is limited to one slash-delimited segment;
`**` as a full segment can span directories. This applies to the raw command
string too. Configured rules do not resolve, expand, or canonicalize paths.
Use `"**"` for a catch-all tool glob that should also cover names containing
slashes.

### Built-in policy

When neither scope decides, `read`, `write`, and `edit` deny paths with a
`.ssh`, `.gnupg`, `.aws`, or `.kube` segment, or a basename matching `.env`,
`.env.*` (including `.env.example`), `.netrc`, `.npmrc`, `*.pem`, `*.key`,
`id_rsa`, `id_dsa`, `id_ecdsa`, or `id_ed25519`. Everything else is `ask`.
Only this check normalizes slash and backslash separators and resolves `.` and
`..` lexically relative to Pi's working directory. It does not follow symlinks
or inspect commands and is not a sandbox.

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
