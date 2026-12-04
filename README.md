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
When neither scope decides, the result is `ask`.

```json
{
  "groups": {
    "default": {
      "tools": {
        "read": { "private/**": "deny" },
        "write": "ask",
        "edit": "ask",
        "bash": { "git status": "allow" },
        "powershell": { "Get-Location": "allow" },
        "list-*": "allow"
      },
      "filesystem": { "docs/**": "allow" },
      "fallback": "interactive"
    },
    "interactive": { "fallback": "ask" }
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
Other tools only use string-valued tool rules. If nothing matches, the group's
`fallback` is used if present; otherwise the file returns no decision.

An exact key wins. Otherwise, among matching globs, prefer fewer `**` segments,
then fewer other wildcard operators, then more literal characters. If all three
counts tie, the first key in the configuration wins. For example,
`src/private/*.txt` beats `src/**/secret.txt` for `src/private/secret.txt`.
Globs use Node's POSIX matching: `*` is limited to one slash-delimited segment;
`**` as a full segment can span directories. This applies to the raw command
string too. Paths are not resolved, expanded, or canonicalized. Use `"**"` for a
catch-all tool glob that should also cover names containing slashes.

## Approval

`allow` runs without prompting, even without a UI. `deny` blocks. `ask` uses
Pi2.nvim diff review for `edit` and `write` in Pi2 RPC sessions; Pi2 applies
accepted changes itself, so the original tool never runs a second time. Other
interactive calls offer Allow, Deny, Allow in this session, and Deny with Reason.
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
