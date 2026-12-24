# Third-Party Extension API

**English** | [简体中文](extension-api.zh-CN.md) · [Back to README](../README.md)

Third-party Pi extensions can register custom policy types, one immutable group per extension, custom reviewers, and `/permission-groups` subcommands so users can configure them in global and project `permission-groups.json` files alongside built-in `tool`, `userShell`, and `sandbox` policies.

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
  createRegistrar,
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
    isLooseningGlobal(projectCompiled, globalCompiled, _ctx) {
      // Return true if project rules loosen global rules (required to allow project config for this type)
      return globalCompiled === undefined || projectCompiled.length > globalCompiled.length;
    },
  });

  // An extension may register only one group (enforced via owner / createRegistrar).
  const registrar = createRegistrar("my-extension");
  registrar.registerGroup("myext", {
    mcp: { "github:": "allow", "": "ask" },
  });
}
```

Use `registerTypes([...])` to register multiple policy types atomically. `registerGroup(name, definition, { owner })` requires a non-empty string or symbol `owner` (or use `createRegistrar(owner)`), enforcing at most one group per extension. Registered definitions are cloned and frozen on registration; inspect them via `listTypes()` and `listGroups()`, which return frozen snapshots.

## Registration via `pi.events`

If your extension does not import `@brglng/pi-permission-groups/api` directly, use Pi's event bus:

- **Initial registration:** Listen for `"pi-permission-groups:ready"` (emitted once on the first `session_start` before policy loading), which passes `{ registerType, registerTypes, registerGroup, registerReviewer, registerReviewers, listReviewers, registerSlashCommand, registerSlashCommands, listSlashCommands, review, createRegistrar, getActivePolicy, getEnforcement, getLiveEnforcement, isTypeEnforced }`. Using `"pi-permission-groups:ready"` avoids extension load-order dependencies.
- **Post-`ready` / late registration:** Emit `"pi-permission-groups:register"` after `"pi-permission-groups:ready"` has fired with `{ owner?: string | symbol, types?: PolicyTypeDefinition[], reviewers?: ReviewerDefinition[], slashCommands?: SlashCommandDefinition[], group?: { name: string, definition: PolicyGroupInput } }` (`owner` is required whenever `group` is provided); the active policy is reloaded automatically (and rolled back if validation fails).
- **Terminal decision observation:** Listen for `"pi-permission-groups:decision"` on `pi.events` to receive frozen `PermissionDecisionEvent` payloads (`{ requestId, kind, cwd, decision: "allow" | "deny", source: "policy" | "session-grant" | "reviewer" | "ask" | "error", tool?, toolCallId?, path?, access?, host?, socketPath?, endpoint?, command?, selection?, reviewer?, reason?, matchedPolicy?, timestamp }`) for every terminal permission decision.

## Registering and Invoking Reviewers

An extension can register one or more reviewers via `registerReviewer(definition)` / `registerReviewers(definitions)` (also on `createRegistrar(owner)` and `"pi-permission-groups:register"`). Reviewer names occupy a separate namespace from policy targets and reviewer chains (only `"^"`, `"$"`, and prototype keys are reserved):

```ts
import { registerReviewer, review } from "@brglng/pi-permission-groups/api";

registerReviewer({
  name: "my-ext.reviewer",
  validateConfig(config, ctx) {
    // Validate reviewer-specific configuration keys
    return config;
  },
  isLooseningGlobal(projectConfig, globalConfig, _ctx) {
    // Used when a project rule targeting a reviewer chain ties with a global chain under allowProjectPolicyLooseningGlobal: false
    return globalConfig === undefined;
  },
  async review(compiledConfig, request, ctx) {
    // Return { decision: "allow", reason? }, { decision: "deny", reason? }, or { decision: "fallback", reason? }
    return { decision: "fallback" };
  },
});
```

- **`ReviewRequest` & `ReviewContext`:** Requests carry `requestId`, `cwd`, optional `matchedPolicy`, and kind-specific fields (`tool`, `sandbox.filesystem`, `sandbox.network`, `sandbox.unixSockets`, `sandbox.unauthenticatedSocksProxy`, `userShell`, `custom`), including `toolCallId`, `command`, and `toolInput` on sandbox requests when available. `ReviewContext` provides `cwd`, `signal`, `hasUI`, `mode`, `sessionId`, `sessionManager`, `model`, `modelRegistry`, and `ui` (`select`, `notify`, `setWidget`, `setStatus`).
- **Project loosening checks (`isLooseningGlobal`):**
  - On `PolicyTypeDefinition`: checked during project policy loading; if omitted, project config **cannot** configure or loosen that type even when `"allowProjectPolicyLooseningGlobal"` is `true`.
  - On `ReviewerDefinition`: checked when a project rule targeting a reviewer chain competes at equal specificity with a global rule targeting a reviewer chain while `"allowProjectPolicyLooseningGlobal"` is `false`. If omitted, the reviewer fails closed as loosening (so the global chain wins).
- **Invoking reviewer chains:** Third-party policy types can invoke a named reviewer chain via `await review(request, { entry?, signal? })` (`entry` defaults to `"review"`), which returns `{ decision: "allow" | "deny" | "ask", reviewer?, reason?, ... }`.

## Evaluating Policies and Querying Runtime State

Third-party extensions can query the active policy and enforcement state via `@brglng/pi-permission-groups/api` (or the `"pi-permission-groups:ready"` payload):

- `getActivePolicy()` — returns the currently loaded policy (with `defaultGroup`, `evaluate`, and `evaluateTarget`), or `undefined` before load / on load error.
- `getLiveEnforcement(signal?)` — async, fail-closed query that fetches live parent enforcement flags in child sessions (use this for authorization decisions).
- `getEnforcement()` / `isTypeEnforced(typeName)` — synchronous snapshots of the last known enforcement flags (including custom types toggled via `/permission-groups <type> yolo|enforce`).

- `policy.evaluate(typeName, input, options?)` — evaluates `"<defaultGroup>.<typeName>"` (or the global `<typeName>` when omitted on a project-defined group, or the type's registered `defaultTarget` for custom types) and returns `{ target, isTerminal, targetType?, specificity, policy?, metadata? }`. Unmatched `tool` and `sandbox` rules default to `{ target: "review", isTerminal: true, specificity: [] }`, omitted `userShell` defaults to `{ target: "<defaultGroup>.sandbox" | "sandbox", isTerminal: false, targetType: "sandbox", specificity: [] }`, and omitted custom types without `defaultTarget` default to `{ target: "ask", isTerminal: true, specificity: [] }`. Pass `{ session }` in `options` to include session overrides for built-in types (`tool`, `sandbox`).
- `policy.evaluateTarget(target, input, options?)` — evaluates a specific `"<group>.<type>"` policy target directly.
- For `sandbox` policies, pass `{ resource: "network" | "filesystem" | "unixSockets" | "unauthenticatedSocksProxy", value: string | string[], access?: "read" | "write", native?: boolean }` as `input`.
- **Slash command support for extensions:**
  - Any registered policy type `<type>` automatically appears in `/permission-groups` completions and supports `/permission-groups <type> yolo|enforce`. Optionally provide `slashCommand: { completions?(prefix), execute(words, ctx) }` on `PolicyTypeDefinition` to handle custom subcommands for your type.
  - Extensions can also register standalone `/permission-groups <name> ...` subcommands via `registerSlashCommand(definition)` / `registerSlashCommands(definitions)` (and inspect them via `listSlashCommands()`), providing `{ name, description?, completions?(prefix), execute(words, ctx) }`.
