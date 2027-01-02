# Third-Party Extension API

**English** | [简体中文](extension-api.zh-CN.md) · [Back to README](../README.md)

Third-party Pi extensions can register custom policy types, immutable groups, custom reviewers, and `/permission-groups` subcommands so users can configure them in global and project `permission-groups.json` files alongside built-in `tool`, `userShell`, and `sandbox` policies.

## Table of Contents

- [Registration via ESM](#registration-via-esm)
- [Registration via `pi.events`](#registration-via-pievents)
- [Registering and Invoking Reviewers](#registering-and-invoking-reviewers)
- [Evaluating Policies and Querying Runtime State](#evaluating-policies-and-querying-runtime-state)

## Registration via ESM

Import from `@brglng/pi-permission-groups/api` and register inside your extension factory (or in a `"pi-permission-groups:ready"` listener)—not at module top-level—so Pi's session teardown/reload lifecycle cleanly re-registers fresh callbacks:

```ts
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import {
  registerType,
  registerTypes,
  registerGroup,
  registerGroups,
} from "@brglng/pi-permission-groups/api";

export default function myExtension(_pi: ExtensionAPI) {
  registerType({
    name: "mcp",
    defaultTarget: "myext.mcp",
    terminalActions: ["allow", "deny", "ask"],
    validateRules(rules, ctx) {
      // Validate rules and route constraints, returning { compiled, references? }
      const entries = Object.entries(rules as Record<string, string>);
      return {
        compiled: entries,
        references: entries.map(([, target]) => target).filter((t) => !ctx.isTerminalAction(t)),
      };
    },
    evaluate(compiled, input) {
      // Return candidate { target, specificity, metadata? } entries
      return compiled
        .filter(([prefix]) => prefix === "" || String(input).startsWith(prefix))
        .map(([prefix, target]) => ({ target, specificity: prefix === "" ? [2] : [1, -prefix.length] }));
    },
    compareConfigStrictness(config, baseline, _ctx) {
      // Compare two compiled configs: return "stricter", "equal", "looser", or "incomparable"
      if (baseline === undefined) return "incomparable";
      if (config.length > baseline.length) return "looser";
      return config.length < baseline.length ? "stricter" : "equal";
    },
  });

  // Register one or more immutable groups for your extension.
  registerGroup("myext", {
    mcp: { "github:": "allow", "": "ask" },
  });
}
```

Use `registerTypes([...])` to register multiple policy types atomically and `registerGroups({ ... })` to register multiple groups atomically. Registered definitions are cloned and frozen on registration; inspect them via `listTypes()` and `listGroups()`, which return frozen snapshots. `terminalActions` may only include built-in terminal actions (`"allow"`, `"deny"`, `"ask"`, `"allowRead"`, `"denyWrite"`; defaults to `["allow", "deny", "ask"]`); custom terminal actions are not supported.

## Registration via `pi.events`

If your extension does not import `@brglng/pi-permission-groups/api` directly, use Pi's event bus:

- **Initial registration:** Listen for `"pi-permission-groups:ready"` (emitted once on the first `session_start` before policy loading), which passes `{ registerType, registerTypes, registerGroup, registerGroups, registerReviewer, registerReviewers, listReviewers, registerSlashCommand, registerSlashCommands, listSlashCommands, review, getActivePolicy, getEnforcement, getLiveEnforcement, isTypeEnforced }`. Using `"pi-permission-groups:ready"` avoids extension load-order dependencies.
- **Post-`ready` / late registration:** Emit `"pi-permission-groups:register"` after `"pi-permission-groups:ready"` has fired with `{ types?: PolicyTypeDefinition[], reviewers?: ReviewerDefinition[], slashCommands?: SlashCommandDefinition[], groups?: Record<string, PolicyGroupInput> }`; the active policy is reloaded automatically (and rolled back if validation fails).
- **Terminal decision observation:** Listen for `"pi-permission-groups:decision"` on `pi.events` to receive frozen `PermissionDecisionEvent` payloads (`{ requestId, kind, cwd, decision: "allow" | "deny", source: "policy" | "session-grant" | "reviewer" | "ask" | "error", tool?, toolCallId?, path?, access?, host?, socketPath?, endpoint?, command?, selection?, reviewer?, approvalScope?, reason?, matchedPolicy?, timestamp }`) for every terminal permission decision.

## Registering and Invoking Reviewers

An extension can register one or more reviewers via `registerReviewer(definition)` / `registerReviewers(definitions)` (also on `"pi-permission-groups:register"`). Reviewer names occupy a separate namespace from policy targets and reviewer chains (only `"^"`, `"$"`, and prototype keys are reserved):

```ts
import { registerReviewer, review } from "@brglng/pi-permission-groups/api";

registerReviewer({
  name: "my-ext.reviewer",
  isHuman: false,
  validateConfig(config, ctx) {
    // Validate reviewer-specific configuration keys
    return config;
  },
  compareConfigStrictness(config, baseline, _ctx) {
    // Compare two compiled reviewer configs: return "stricter", "equal", "looser", or "incomparable"
    return baseline === undefined ? "incomparable" : "equal";
  },
  async review(compiledConfig, request, ctx) {
    // Return { decision: "allow", reason? }, { decision: "deny", reason? }, or { decision: "fallback", reason? }
    return { decision: "fallback" };
  },
});
```

- **`ReviewRequest` & `ReviewContext`:** Requests carry `requestId`, `cwd`, optional `matchedPolicy`, and kind-specific fields (`tool`, `sandbox.filesystem`, `sandbox.network`, `sandbox.unixSockets`, `sandbox.unauthenticatedSocksProxy`, `userShell`, `custom`), including `toolCallId`, `command`, and `toolInput` on sandbox requests when available, plus optional `reason` on `sandbox.filesystem`, `sandbox.unixSockets`, and `sandbox.unauthenticatedSocksProxy` when declared via `sandboxAccess`. `ReviewContext` provides `cwd`, `signal`, `hasUI`, `mode`, `sessionId`, `sessionManager`, `model`, `modelRegistry`, optional `systemPrompt` (the reviewed session's base system prompt—including built-in and extension tool descriptions and usage guidelines, captured from `before_agent_start`'s `event.systemPromptOptions` without `sections`/`forceSystemPrompt` and merged with live `pi.getActiveTools()`/`pi.getAllTools()`, falling back to `ctx.getSystemPromptOptions()` when available or the `session_start` snapshot, while excluding runtime `before_agent_start` extension injections), optional `repoRules` (`readonly RepoRuleFile[]`, covering `AGENTS.md` and other repository rule files), optional `humanApprovals` (`readonly HumanApprovalRecord[]`, human-only approval history from `ask` prompts and `isHuman: true` reviewers), optional `activeSessionGrants` (`readonly string[]`), and `ui` (`select`, `notify`, `setWidget`, `setStatus`).
- **`isHuman` (required boolean):** Declares whether the reviewer is a human reviewer (`true`) or a non-human reviewer (`false`). Built-in `pi2.nvim` is flagged `isHuman: true` and built-in `ai-reviewer` is flagged `isHuman: false`. In project loosening comparisons, a chain containing any non-human reviewer is always considered looser than a chain containing only human reviewers; when both chains are human-only or both contain a non-human reviewer, the exact same reviewers in the exact same order and non-loosening `compareConfigStrictness` checks still apply.
- **Config strictness comparison (`compareConfigStrictness`):**
  - Returns `"stricter" | "equal" | "looser" | "incomparable"` describing the first config relative to the second (`baseline`). `"looser"` and `"incomparable"` fail closed as loosening; `"stricter"` and `"equal"` are non-loosening.
  - On `PolicyTypeDefinition`: `compareConfigStrictness(config, baseline, ctx)` compares two compiled rule configs. Checked during project policy loading; if omitted, project config **cannot** configure or loosen that type even when project loosening is trusted in `trusted-projects.json`.
  - On `ReviewerDefinition`: `compareConfigStrictness(config, baseline, ctx)` compares two compiled reviewer configs. Checked when a project rule targeting a reviewer chain competes at equal specificity with a global rule targeting a reviewer chain while project loosening is not trusted. If omitted, the reviewer fails closed as loosening (so the global chain wins).
- **Invoking reviewer chains:** Third-party policy types can invoke a named reviewer chain via `await review(request, { entry?, signal? })` (`entry` defaults to `"review"`), which returns `{ decision: "allow" | "deny" | "ask", reviewer?, reason?, ... }`.

## Evaluating Policies and Querying Runtime State

Third-party extensions can query the active policy and enforcement state via `@brglng/pi-permission-groups/api` (or the `"pi-permission-groups:ready"` payload):

- `getActivePolicy()` — returns the currently loaded policy (with `defaultGroup`, `evaluate`, and `evaluateTarget`), or `undefined` before load / on load error.
- `getLiveEnforcement(signal?)` — async, fail-closed query that fetches live parent enforcement flags in child sessions (use this for authorization decisions).
- `getEnforcement()` / `isTypeEnforced(typeName)` — synchronous snapshots of the last known enforcement flags (including custom types toggled via `/permission-groups set <type> yolo|enforce`).

- `policy.evaluate(typeName, input, options?)` — evaluates `"<defaultGroup>.<typeName>"` (or the global `<typeName>` when omitted on a project-defined group, or the type's registered `defaultTarget` for custom types) and returns `{ target, isTerminal, targetType?, specificity, policy?, metadata? }`. Unmatched `tool` and `sandbox` rules default to `{ target: "review", isTerminal: true, specificity: [] }`, omitted `userShell` defaults to `{ target: "<defaultGroup>.sandbox" | "sandbox", isTerminal: false, targetType: "sandbox", specificity: [] }`, and omitted custom types without `defaultTarget` default to `{ target: "ask", isTerminal: true, specificity: [] }`. Pass `{ session }` in `options` to include session overrides for built-in types (`tool`, `sandbox`).
- `policy.evaluateTarget(target, input, options?)` — evaluates a specific `"<group>.<type>"` policy target directly.
- For `sandbox` policies, pass `{ resource: "network" | "filesystem" | "unixSockets" | "unauthenticatedSocksProxy", value: string | string[], access?: "read" | "write", native?: boolean }` as `input`.
- **Slash command support for extensions:**
  - Any registered policy type `<type>` automatically appears in `/permission-groups get` and `/permission-groups set` completions, supporting `/permission-groups set <type> yolo|enforce` and `/permission-groups get <type> [<pattern> [<param-pattern>]]`.
  - To provide custom `/permission-groups <name> ...` subcommands, register them via `registerSlashCommand(definition)` / `registerSlashCommands(definitions)` (and inspect them via `listSlashCommands()`), providing `{ name, description?, completions?(prefix), execute(words, ctx) }`. Built-in command names (`get`, `set`, `yolo`, `enforce`, `tool`, `sandbox`, `userShell`, `ai-reviewer`) are reserved.
