# 第三方扩展 API

[English](extension-api.md) | **简体中文** · [返回 README](../README.zh-CN.md)

第三方 Pi 扩展可以注册自定义的策略类型（type）、多个不可变的组（group）、自定义审查器以及 `/permission-groups` 子命令，使用户可以在全局和项目 `permission-groups.json` 中与内置的 `tool`、`userShell`、`sandbox` 策略统一配置。

## 目录

- [通过 ESM 注册](#通过-esm-注册)
- [通过 `pi.events` 注册](#通过-pievents-注册)
- [注册与调用审查器](#注册与调用审查器)
- [评估策略与查询运行时状态](#评估策略与查询运行时状态)

## 通过 ESM 注册

从 `@brglng/pi-permission-groups/api` 导入，并在扩展工厂函数内（或 `"pi-permission-groups:ready"` 监听器内）注册——不要在模块顶层注册——以确保 Pi 会话重建或重载时能干净地重新注册最新回调：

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
      // 校验规则与路由约束，返回 { compiled, references? }
      const entries = Object.entries(rules as Record<string, string>);
      return {
        compiled: entries,
        references: entries.map(([, target]) => target).filter((t) => !ctx.isTerminalAction(t)),
      };
    },
    evaluate(compiled, input) {
      // 返回候选 { target, specificity, metadata? } 列表
      return compiled
        .filter(([prefix]) => prefix === "" || String(input).startsWith(prefix))
        .map(([prefix, target]) => ({ target, specificity: prefix === "" ? [2] : [1, -prefix.length] }));
    },
    compareConfigStrictness(config, baseline, _ctx) {
      // 比较两份编译后的配置：返回 "stricter"、"equal"、"looser" 或 "incomparable"
      if (baseline === undefined) return "incomparable";
      if (config.length > baseline.length) return "looser";
      return config.length < baseline.length ? "stricter" : "equal";
    },
  });

  // 可为扩展注册一个或多个不可变组。
  registerGroup("myext", {
    mcp: { "github:": "allow", "": "ask" },
  });
}
```

使用 `registerTypes([...])` 可原子化地批量注册多个策略类型，使用 `registerGroups({ ... })` 可原子化地批量注册多个组。已注册的定义会在注册时被深拷贝并冻结；可通过 `listTypes()` 和 `listGroups()` 读取只读快照。`terminalActions` 仅允许包含内置终结动作（`"allow"`、`"deny"`、`"ask"`、`"allowRead"`、`"denyWrite"`；默认为 `["allow", "deny", "ask"]`），不支持自定义终结动作。

## 通过 `pi.events` 注册

如果不直接导入 `@brglng/pi-permission-groups/api`，也可以通过 Pi 的事件总线注册：

- **初始注册：** 监听 `"pi-permission-groups:ready"`（会在首次 `session_start` 加载策略前触发一次），回调参数提供 `{ registerType, registerTypes, registerGroup, registerGroups, registerReviewer, registerReviewers, listReviewers, registerSlashCommand, registerSlashCommands, listSlashCommands, review, getActivePolicy, getEnforcement, getLiveEnforcement, isTypeEnforced }`。使用 `"pi-permission-groups:ready"` 可避免扩展加载顺序依赖。
- **就绪后 / 延迟注册：** 在 `"pi-permission-groups:ready"` 触发后发射 `"pi-permission-groups:register"`，传入 `{ types?: PolicyTypeDefinition[], reviewers?: ReviewerDefinition[], slashCommands?: SlashCommandDefinition[], groups?: Record<string, PolicyGroupInput> }`；生效中的策略会自动重新加载（校验失败时自动回滚）。
- **终结裁决事件广播：** 监听 `pi.events` 上的 `"pi-permission-groups:decision"`，可接收每次终结权限裁决的只读 `PermissionDecisionEvent` 载荷（`{ requestId, kind, cwd, decision: "allow" | "deny", source: "policy" | "session-grant" | "reviewer" | "ask" | "error", tool?, toolCallId?, path?, access?, host?, socketPath?, endpoint?, command?, selection?, reviewer?, approvalScope?, reason?, matchedPolicy?, timestamp }`）。

## 注册与调用审查器

扩展可通过 `registerReviewer(definition)` / `registerReviewers(definitions)` 注册一个或多个审查器（`"pi-permission-groups:register"` 同样支持）。审查器名称与策略目标、审查器链分属不同命名空间（仅 `"^"`、`"$"` 与原型键为保留名）：

```ts
import { registerReviewer, review } from "@brglng/pi-permission-groups/api";

registerReviewer({
  name: "my-ext.reviewer",
  isHuman: false,
  validateConfig(config, ctx) {
    // 校验审查器专属配置项
    return config;
  },
  compareConfigStrictness(config, baseline, _ctx) {
    // 比较两份审查器配置：返回 "stricter"、"equal"、"looser" 或 "incomparable"
    return baseline === undefined ? "incomparable" : "equal";
  },
  async review(compiledConfig, request, ctx) {
    // 返回 { decision: "allow", reason? }、{ decision: "deny", reason? } 或 { decision: "fallback", reason? }
    return { decision: "fallback" };
  },
});
```

- **`ReviewRequest` 与 `ReviewContext`：** 请求对象包含 `requestId`、`cwd`、可选 `matchedPolicy` 以及各类型字段（`tool`、`sandbox.filesystem`、`sandbox.network`、`sandbox.unixSockets`、`sandbox.unauthenticatedSocksProxy`、`userShell`、`custom`），其中沙箱请求在可用时附带 `toolCallId`、`command` 与 `toolInput`，且通过 `sandboxAccess` 发起的 `sandbox.filesystem`、`sandbox.unixSockets` 与 `sandbox.unauthenticatedSocksProxy` 请求会附带可选 `reason`。`ReviewContext` 提供 `cwd`、`signal`、`hasUI`、`mode`、`sessionId`、`sessionManager`、`model`、`modelRegistry`、可选 `systemPrompt`（被审查会话的基础 system prompt，保留内置与扩展工具描述及使用规范——优先从 `before_agent_start` 的 `event.systemPromptOptions` 捕获并去除 `sections`/`forceSystemPrompt`，再结合实时的 `pi.getActiveTools()`/`pi.getAllTools()` 合并，不可用时回退至 `ctx.getSystemPromptOptions()` 或 `session_start` 快照——同时排除运行时 `before_agent_start` 扩展注入内容）、可选 `repoRules`（`readonly RepoRuleFile[]`，包含 `AGENTS.md` 及其他仓库规则文件）、可选 `humanApprovals`（`readonly HumanApprovalRecord[]`，仅包含来自 `ask` 弹窗和 `isHuman: true` 人工审查器的审批历史）、可选 `activeSessionGrants`（`readonly string[]`）以及 `ui`（`select`、`notify`、`setWidget`、`setStatus`）。
- **`isHuman`（必填布尔值）：** 声明该审查器是否为人工审查器（`true`）或非人工审查器（`false`）。内置 `pi2.nvim` 标记为 `isHuman: true`，内置 `ai-reviewer` 标记为 `isHuman: false`。在项目放宽比较中，包含任意非人工审查器的链始终视为比仅包含人工审查器的链更宽松；当两条链都仅包含人工审查器或都包含非人工审查器时，仍按原有规则要求审查器完全相同且顺序一致，并通过 `compareConfigStrictness` 校验。
- **配置严格度比较（`compareConfigStrictness`）：**
  - 返回 `"stricter" | "equal" | "looser" | "incomparable"`，描述第一份配置相对于第二份基线配置（`baseline`）的严格度。`"looser"` 与 `"incomparable"` 按故障关闭视为放宽，`"stricter"` 与 `"equal"` 视为未放宽。
  - `PolicyTypeDefinition`：`compareConfigStrictness(config, baseline, ctx)` 比较两份编译后的规则配置。在加载项目配置时调用；如果未实现，项目配置**一律不能**配置或放松该策略类型——即使项目放宽已在 `trusted-projects.json` 中获得信任。
  - `ReviewerDefinition`：`compareConfigStrictness(config, baseline, ctx)` 比较两份编译后的审查器配置。当未信任项目放宽且指向审查器链的项目规则与指向审查器链的全局规则在同等具体程度打平时调用；如果未实现，按故障关闭视为放宽（全局链胜出）。
- **主动调用审查器链：** 第三方策略类型可通过 `await review(request, { entry?, signal? })` 调用具名审查器链（`entry` 默认为 `"review"`），返回 `{ decision: "allow" | "deny" | "ask", reviewer?, reason?, ... }`。

## 评估策略与查询运行时状态

第三方扩展可通过 `@brglng/pi-permission-groups/api`（或 `"pi-permission-groups:ready"` 回调参数）查询当前生效的策略和强制执行状态：

- `getActivePolicy()` — 返回当前已加载的策略对象（含 `defaultGroup`、`evaluate` 和 `evaluateTarget`）；加载前或配置错误时返回 `undefined`。
- `getLiveEnforcement(signal?)` — 异步、故障关闭（fail-closed）查询，在子会话中会向父会话拉取实时强制执行状态（用于实际权限裁决）。
- `getEnforcement()` / `isTypeEnforced(typeName)` — 返回最近一次已知强制执行状态的同步快照（含通过 `/permission-groups set <type> yolo|enforce` 切换的自定义策略类型）。

- `policy.evaluate(typeName, input, options?)` — 评估 `"<defaultGroup>.<typeName>"`（若项目定义的组省略了 `<typeName>` 则路由至全局 `<typeName>`，自定义类型则可回退到注册的 `defaultTarget`），返回 `{ target, isTerminal, targetType?, specificity, policy?, metadata? }`。未命中的 `tool` 与 `sandbox` 规则默认返回 `{ target: "review", isTerminal: true, specificity: [] }`，省略的 `userShell` 默认返回 `{ target: "<defaultGroup>.sandbox" | "sandbox", isTerminal: false, targetType: "sandbox", specificity: [] }`，未配置 `defaultTarget` 的自定义类型默认返回 `{ target: "ask", isTerminal: true, specificity: [] }`。可在 `options` 中传入 `{ session }`，为内置策略类型（`tool`、`sandbox`）叠加会话覆盖规则。
- `policy.evaluateTarget(target, input, options?)` — 直接评估指定的 `"<group>.<type>"` 策略目标。
- 评估 `sandbox` 策略时，`input` 格式为 `{ resource: "network" | "filesystem" | "unixSockets" | "unauthenticatedSocksProxy", value: string | string[], access?: "read" | "write", native?: boolean }`。
- **斜杠命令对扩展的支持：**
  - 任何已注册的策略类型 `<type>` 都会自动出现在 `/permission-groups get` 与 `/permission-groups set` 补全中，并支持 `/permission-groups set <type> yolo|enforce` 以及 `/permission-groups get <type> [<pattern> [<param-pattern>]]`。
  - 如需提供自定义的 `/permission-groups <name> ...` 子命令，请通过 `registerSlashCommand(definition)` / `registerSlashCommands(definitions)` 注册（可通过 `listSlashCommands()` 查询），传入 `{ name, description?, completions?(prefix), execute(words, ctx) }`。内置命令名（`get`、`set`、`yolo`、`enforce`、`tool`、`sandbox`、`userShell`、`ai-reviewer`）为保留字。
