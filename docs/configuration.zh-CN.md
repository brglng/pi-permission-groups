# 配置参考

[English](configuration.md) | **简体中文** · [返回 README](../README.zh-CN.md)

本文档逐项说明 `permission-groups.json` 中支持的所有配置项，包括作用域、类型、默认值、校验规则与运行时行为。

## 目录

- [配置文件与层级](#配置文件与层级)
- [顶层配置项](#顶层配置项)
  - [`defaultGroup`](#defaultgroup)
  - [`allowProjectPolicyLooseningGlobal`](#allowprojectpolicylooseningglobal)
  - [`approvalTimeoutMs`](#approvaltimeoutms)
  - [`groups`](#groups)
  - [`reviewers`](#reviewers)
- [组内配置项（`groups.<groupName>`）](#组内配置项groupsgroupname)
  - [`allowedEnvironmentVariables`](#allowedenvironmentvariables)
  - [`tool`](#tool)
  - [`userShell`](#usershell)
  - [`sandbox`](#sandbox)
    - [`sandbox.network`](#sandboxnetwork)
    - [`sandbox.filesystem`](#sandboxfilesystem)
    - [`sandbox.unixSockets`](#sandboxunixsockets)
    - [`sandbox.unauthenticatedSocksProxy`](#sandboxunauthenticatedsocksproxy)
  - [自定义策略类型（`groups.<groupName>.<customType>`）](#自定义策略类型groupsgroupnamecustomtype)
- [审查器配置项（`reviewers.<reviewerName>`）](#审查器配置项reviewersreviewername)
  - [通用键：`fallback`](#通用键fallback)
  - [内置 `pi2.nvim`](#内置-pi2nvim)
  - [内置 `model-reviewer`](#内置-model-reviewer)
  - [第三方审查器](#第三方审查器)
- [动作、目标与判定顺序速查](#动作目标与判定顺序速查)

---

## 配置文件与层级

策略文件在会话启动和 `/reload` 时读取。文件不存在不会报错；JSON 语法错误或 Schema 校验失败会故障关闭（拦截工具调用并报告配置错误）。

| 层级 | 主路径 | 旧路径回退 | 说明 |
| --- | --- | --- | --- |
| 内置 | [`extensions/default-config.json`](../extensions/default-config.json) | — | 不可修改的基线配置，定义了 `"default"` 组与默认的 `"pi2.nvim"` 审查器。 |
| 全局 | `~/.pi/agent/config/permission-groups.json` | `~/.pi/agent/extensions/pi-permission-groups/config.json` | 若设置了 `--agent-dir` 或 `PI_CODING_AGENT_DIR`，以其代替 `~/.pi/agent`。仅当主路径文件不存在时才回退读取旧路径。 |
| 项目 | `.pi/config/permission-groups.json` | `.pi/extensions/pi-permission-groups/config.json` | 相对于 Pi 当前工作目录；仅在 Pi 信任该项目时加载。仅当主路径文件不存在时才回退读取旧路径。 |

---

## 顶层配置项

| 配置项 | 作用域 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| [`defaultGroup`](#defaultgroup) | 全局、项目 | `string` | 当前文件 `groups` 中声明的第一个组（或交由下层决定，最终为 `"default"`） | 策略评估的入口组。 |
| [`allowProjectPolicyLooseningGlobal`](#allowprojectpolicylooseningglobal) | **仅全局** | `boolean` | `false` | 是否允许受信任的项目配置放宽全局平局规则、自定义策略类型和审查器。 |
| [`approvalTimeoutMs`](#approvaltimeoutms) | **仅全局** | `integer`（`0`–`2147483647`） | `0` | 交互审批弹窗与子 Agent 转发审批的超时时间（毫秒，`0` 表示不超时）。 |
| [`groups`](#groups) | 全局、项目 | `Record<string, GroupDefinition>` | `{}` | 具名权限组映射，每个组包含各类策略规则。 |
| [`reviewers`](#reviewers) | 全局、项目 | `Record<string, ReviewerEntry> \| null` | `{ "pi2.nvim": { "fallback": "ask" } }` | 由 `"review"` 动作触发的审查器单链表。 |

任何未知顶层键都会报错。

### `defaultGroup`

- **作用域：** 全局、项目。
- **类型：** 非空 `string`（不能为纯空白、不能包含 NUL，不能为 `"allowRead"`）。
- **默认值：** 省略时，默认使用该文件 `groups` 中**声明的第一个组**；若 `groups` 省略或为空，则将入口组选择权交给下一层（`项目` → `全局` → `"default"`）。
- **行为：**
  - 必须指向可见组（内置 `"default"`、第三方注册组、继承的全局组或当前文件 `groups` 中声明的组）。
  - 评估任意策略类型 `<type>` 时，从 `"<defaultGroup>.<type>"` 开始。
  - 若项目定义的组省略了某个 `<type>`，评估会自动路由至全局的 `<type>`，同时保留该项目组作为引用方组。
  - 如果只想切换到已定义好的组，可以省略 `groups` 并仅设置 `defaultGroup`。
  - 在项目配置中，切换 `defaultGroup` 不能丢弃或放宽全局已生效的自定义策略类型，除非 `allowProjectPolicyLooseningGlobal` 为 `true`（且该自定义类型实现了 `isLooseningGlobal`）。

### `allowProjectPolicyLooseningGlobal`

- **作用域：** **仅全局**（写在项目配置中会报错）。
- **类型：** `boolean`。
- **默认值：** `false`。
- **行为：**
  - 设为 `true` 时，具体程度相同的规则打平时，项目级的终结规则优先于非项目级终结规则，即使项目规则更宽松（例如项目的 `allow` 可盖过同等具体程度的全局 `ask` 或 `deny`）。不会影响全局与内置之间的平局，也不影响独立的安全与沙箱校验。
  - 允许项目配置在 `reviewers` 中使用 `"^<name>"`（头插）/ `"$<name>"`（尾追）以及对继承审查器进行放宽覆盖（前提是该审查器实现了 `isLooseningGlobal`）。
  - 允许项目配置放宽实现了 `isLooseningGlobal` 的第三方自定义策略类型。

### `approvalTimeoutMs`

- **作用域：** **仅全局**（写在项目配置中会报错）。
- **类型：** `0` 到 `2147483647` 之间的整数。
- **默认值：** `0`（不超时）。
- **行为：** 限制交互式审批弹窗（TUI / `pi2.nvim`）及转发给父会话的子 Agent 审批请求的最长等待时间（毫秒）；超时后故障关闭（`deny`）。

### `groups`

- **作用域：** 全局、项目。
- **类型：** `object`，键为组名，值为[组内配置对象](#组内配置项groupsgroupname)。
- **校验规则：**
  - 组名不能为空、不能为纯空白、不能包含 NUL，且**不能包含 `.`**。
  - 保留名不能作为组名：`"*"`、`"**"`、`"allow"`、`"deny"`、`"ask"`、`"review"`、`"allowRead"`。
  - 组名与策略类型名分属不同命名空间（例如可以把组命名为 `"tool"` 或 `"sandbox"`）。
  - 组在各层之间不可变：全局配置不能重定义 `"default"` 或第三方注册组；项目配置不能重定义全局组、内置组或第三方注册组。

### `reviewers`

- **作用域：** 全局、项目。
- **类型：** `object | null`。
- **默认值：** 内置 `{ "pi2.nvim": { "fallback": "ask" } }`。
- **全局行为：** 替换内置的 `reviewers` 映射。设为 `null` 或 `{}` 可禁用全部审查器（`"review"` 会直接落到 `"ask"`）。全局配置中禁止使用 `"^<name>"` 与 `"$<name>"` 语法。
- **项目叠加行为：**
  - `null` 或 `{}`：清空所有审查器（始终允许，即使 `allowProjectPolicyLooseningGlobal` 为 `false`）。
  - `"<reviewer>": null`：从继承链表中摘除指定审查器（始终允许）。
  - `"^<reviewer>": { ... }` / `"$<reviewer>": { ... }`：向继承链表头部插入或尾部追加审查器并自动重连 `fallback`（`^`/`$` 条目中禁止显式写 `"fallback"`；可与 `null` 删除混用，但不可与完整审查器定义混用）。要求 `allowProjectPolicyLooseningGlobal: true` 且该审查器实现了 `isLooseningGlobal`。
  - 完整审查器对象定义：替换或覆盖审查器链。每个被配置的审查器都必须实现 `isLooseningGlobal`；新增审查器、改写已有审查器的 `fallback` 或放宽审查器配置均要求 `allowProjectPolicyLooseningGlobal: true`。
- **链表约束：** 第一个键为链入口。所有配置的审查器必须从入口沿单一链表可达，禁止环与孤立节点。审查器名与 `<group>.<type>` 目标共享命名空间且不可冲突。

---

## 组内配置项（`groups.<groupName>`）

| 配置项 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| [`allowedEnvironmentVariables`](#allowedenvironmentvariables) | `string[]` | `[]` | 本组策略允许通过 `${VAR}` 引用的环境变量白名单。 |
| [`tool`](#tool) | `Record<string, string \| Record<string, string>>` | 未命中时默认 `"review"` | Agent 工具调用的权限规则。 |
| [`userShell`](#usershell) | `string` | `"sandbox"` | 用户手动执行 `!` / `!!` 命令的策略。 |
| [`sandbox`](#sandbox) | `string \| SandboxConfig` | 未命中时默认 `"review"` | 操作系统级沙箱的网络、文件系统、Unix 套接字与无认证 SOCKS 代理规则。 |
| [`<customType>`](#自定义策略类型groupsgroupnamecustomtype) | 由扩展定义 | 类型的 `defaultTarget` 或 `"ask"` | 第三方扩展注册的自定义策略类型规则。 |

策略类型名不能包含 `.`；未知策略类型会报错。

### `allowedEnvironmentVariables`

- **类型：** 符合 `/^[A-Za-z_][A-Za-z0-9_]*$/` 的字符串数组。
- **默认值：** `[]`（默认不允许任何环境变量）。
- **行为：** 扩展绝不会隐式放行任何环境变量。组内规则使用的每一个 `${VAR}`（如 `tool` 路径 glob、内置 `default.sandbox.unixSockets` 的 `${SSH_AUTH_SOCK}`，或 `sandbox.unauthenticatedSocksProxy` 的 `${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}`）都必须在此显式列出。

### `tool`

- **类型：** `object`，键为工具选择器（精确工具名、工具名 glob，或等同于 `"**"` 的 `""`），值为目标字符串或参数映射对象。不支持数组。
- **未命中时的默认行为：** `"review"`。
- **字符串值（整工具规则）：**
  - 终结动作：
    - `"allow"` — 放行本次调用，并对原名工具绕过沙箱（不绕过 `sandbox_*` 别名的沙箱检查）。
    - `"ask"` — 跳过审查器直接要求人工审批，通过后继续执行适用的沙箱限制。
    - `"review"` — 调用已配置的 `reviewers` 链。
    - `"deny"` — 执行前立即拦截。
  - 同类型委托：`"<group>.tool"` 或裸 `"tool"`。
  - 跨类型沙箱路由：`"<group>.sandbox"` 或裸 `"sandbox"`。**仅对支持沙箱路由的精确工具名有效**：`read`、`write`、`edit`、`bash`、`powershell`、`grep`、`find`、`ls`、`fffind`、`ffgrep`、`fff-multi-grep`。对 glob（`*`/`**`）、`codemode`、任意扩展工具或 `sandbox_*` 别名配置沙箱路由属于配置错误。
  - 禁止的值：`"allowRead"`、直接指向具名审查器，或指向 `userShell`。
- **对象值（参数映射 `Record<string, string>`）：**
  - 一律使用**原始工具名**配置（例如写 `grep`，不要写 `sandbox_grep`）。
  - `read`、`write`、`edit`：用路径 glob 匹配 `path`（支持白名单 `${VAR}`），或使用 `""` 回退。
  - `grep`、`find`、`ffgrep`、`fffind`、`ls`：用路径 glob 匹配 `path` 范围（省略 `path` 或空 `ls` 路径视为 `.`），或使用 `""` 回退。
  - `fff-multi-grep`：用路径 glob 匹配当前工作区（`.`），或使用 `""` 回退。
  - `bash`、`powershell`：用 glob 匹配原始 `command` 字符串（不做 Shell 语法解析），或使用 `""` 回退。
  - `codemode`：按字面量精确匹配完整 `code`（含空白与换行，`*` 为字面字符），或使用 `""` 回退。
  - 其他工具：不支持参数映射，请使用字符串规则。
- **具体程度排序：** 精确工具名 > 工具名 glob；同级选择器内：精确参数 > 参数 glob > 整工具规则 / `""` 回退；glob 之间：`**` 段越少越具体 > 其他通配符越少越具体 > 字面字符越多越具体。

### `userShell`

- **类型：** `string`。
- **省略时的默认行为：** `"sandbox"`（路由至当前组的 `sandbox` 策略；若未定义则为空沙箱且未声明资源默认 `"review"`——绝不隐式回退到 `default.sandbox`）。
- **允许的值：**
  - `"sandbox"` 或 `"<group>.sandbox"` — 不弹窗，直接在对应沙箱策略下运行 `!`/`!!`。
  - `"allow"` — 在沙箱外运行。
  - `"ask"` — 单次弹窗审批（`Allow` / `Deny`），批准后仍在沙箱内运行。
  - `"review"` — 调用已配置的 `reviewers` 链。
  - `"deny"` — 拦截。
  - `"<group>.userShell"` — 委托给另一个 `userShell` 策略。
  - `"<customType>"` 或 `"<group>.<customType>"` — 路由至第三方注册的自定义策略类型（传入 `{ command, cwd }`）。
- **禁止的值：** `"allowRead"`，以及直接或间接路由至 `tool` 或 `<group>.tool`。

### `sandbox`

- **类型：** `string`（简写）或包含 `network`、`filesystem`、`unixSockets`、`unauthenticatedSocksProxy` 任意子集的对象。
- **未命中时的默认行为：** `network`、`filesystem`、`unixSockets` 默认 `"review"`；`unauthenticatedSocksProxy` 默认故障关闭（`"deny"`）。
- **字符串简写（`sandbox: "<value>"`）：**
  - 终结动作（`"allow"`、`"deny"`、`"ask"`、`"review"`；顶层 `sandbox` 不允许 `"allowRead"`）：同时作用于全部四类资源（`network: "*"`、`filesystem: "/"`、`unauthenticatedSocksProxy: "127.0.0.1:*"`、`unixSockets` 通配符）。
  - 策略目标（`"<group>.sandbox"` 或 `"sandbox"`）：四类资源统一通过 `""` 回退委托给该目标。
- **禁止的跨类型目标：** `sandbox` 规则不能直接或间接路由至 `tool`、`userShell`、`<group>.tool` 或 `<group>.userShell`。

#### `sandbox.network`

- **类型：** `string` 简写或 `Record<string, string>` 模式映射。
- **字符串简写：**
  - `"allow"`、`"deny"`、`"ask"`、`"review"` — 作用于所有主机（`*`）。
  - `"<group>.sandbox"` 或 `"sandbox"` — 通过 `""` 回退委托。
  - 禁止 `"allowRead"`。
- **模式键（对象形式）：**
  - 精确域名、IPv4 或 IPv6（如 `"example.com"`、`"127.0.0.1"`、`"[::1]"`）。
  - 通配子域名（`"*.example.com"` — 仅匹配子域，不匹配根域 `example.com` 或 IP）。
  - `"*"` — **仅允许**与 `"deny"` 搭配（若要兜底 `allow`/`ask`/`review` 或委托，请使用字符串简写或 `""`）。
  - `""` — 通用回退（支持 `<group>.sandbox` 或终结动作）。

#### `sandbox.filesystem`

- **类型：** `string` 简写或 `Record<string, string>` 模式映射。
- **字符串简写：**
  - `"allow"`、`"allowRead"`、`"deny"`、`"ask"`、`"review"` — 作用于根目录 `"/"`。
  - `"<group>.sandbox"` 或 `"sandbox"` — 通过 `""` 回退委托。
- **模式键（对象形式）：**
  - 字面路径：项目相对路径（`"./"`、`"./.env"`）、主目录相对路径（`"~/.ssh"`）或绝对路径（`"/tmp"`、`"/"`）。
  - 子树路径：`<path>/**`（如 `"./**"`、`"/**"`）。
  - 平台 glob：POSIX 平台（macOS、Linux、Android）支持 `*`、`**`、`?`、`[...]`；Windows 仅 `*` 和 `?` 触发 glob。禁止包含 `..`、`\`、`{`、`}`、`(`、`)`、控制字符或 `${...}`。
  - `""` — 通用回退（支持 `<group>.sandbox` 或 `"allow"`、`"allowRead"`、`"deny"`、`"ask"`、`"review"`）。
- **动作：** 只有 `sandbox.filesystem` 支持 `"allowRead"`（读取解析为 `"allow"`，写入解析为 `"deny"`）。

#### `sandbox.unixSockets`

- **类型：** `string` 简写或 `Record<string, string>` 模式映射。
- **字符串简写：**
  - `"allow"` — 在 macOS 和 Linux 上启用 `allowAllUnixSockets`（Linux 下同时解除 `AF_VSOCK` 限制）。不能与显式 `deny` 或 `ask` Unix 套接字规则重叠。
  - `"deny"`、`"ask"`、`"review"` — 作为通配默认动作。
  - `"<group>.sandbox"` 或 `"sandbox"` — 通过 `""` 回退委托。
  - 禁止 `"allowRead"`。
- **模式键（对象形式）：**
  - 字面绝对/规范化套接字路径（不能为 `"/"`）或 `<path>/**` 子树。
  - `""` — 通用回退。
  - `${SSH_AUTH_SOCK}`（及其他环境变量）— 仅在内置 `default.sandbox` 且已列入 `allowedEnvironmentVariables` 时作为可选已验证套接字规则支持；用户自定义规则不支持环境变量模式。
- **平台限制：** 按路径精确放行（`"allow"`）仅支持 macOS（`darwin`）。

#### `sandbox.unauthenticatedSocksProxy`

- **类型：** `string` 简写或 `Record<string, string>` 模式映射。
- **未命中时的默认行为：** 故障关闭（`"deny"`）。
- **字符串简写：**
  - `"allow"`、`"deny"`、`"ask"`、`"review"` — 作用于 `"127.0.0.1:*"`。
  - `"<group>.sandbox"` 或 `"sandbox"` — 通过 `""` 回退委托。
  - 禁止 `"allowRead"`。
- **模式键（对象形式）：**
  - 精确回环监听端点：`"127.0.0.1:<port>"`（端口 `1`–`65535`；`"localhost:<port>"` 会规范化为 `"127.0.0.1:<port>"`）。
  - 回环监听 glob：如 `"127.0.0.1:*"` 或 `"127.0.0.1:45[0-9]??"`（支持 `*`、`?` 和数字字符集）。
  - 运行时监听变量：`"${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}"`（必须列入声明组的 `allowedEnvironmentVariables`；仅从运行时托管监听器解析，不读写进程环境）。
  - `""` — 通用回退。
  - 拒绝裸 `"*"`、`"**"` 以及目标域名模式（如 `"*.example.com"`）。

### 自定义策略类型（`groups.<groupName>.<customType>`）

- 由第三方 Pi 扩展通过 `@brglng/pi-permission-groups/api` 或 `pi.events` 注册。
- 规则 Schema 与终结动作集合由注册方的 `PolicyTypeDefinition` 决定。
- 项目配置中使用自定义策略类型时，要求该类型实现了 `isLooseningGlobal`；放宽全局规则需设置 `allowProjectPolicyLooseningGlobal: true`。

---

## 审查器配置项（`reviewers.<reviewerName>`）

审查器名不能为空、不能有首尾空白、不能以 `^` 或 `$` 开头（保留给项目叠加插入前缀）、不能使用保留名（`allow`、`deny`、`ask`、`review`、`allowRead`、`__proto__`、`constructor`、`prototype`、`*`、`**`），且必须是内置审查器（`"pi2.nvim"`、`"model-reviewer"`）或第三方扩展已注册的审查器。

### 通用键：`fallback`

- **类型：** `string | null`（可选）。
- **默认值：** `"ask"`（省略或为 `null` 时）。
- **允许的值：** 另一个已配置的审查器名、终结动作（`"allow"`、`"deny"`、`"ask"`）或 `<group>.<type>` 策略目标（如 `"default.sandbox"`）。禁止 `"allowRead"`。
- **限制：** 在项目的 `"^<reviewer>"` 和 `"$<reviewer>"` 条目中禁止显式填写 `fallback`（由加载器自动重连）。

### 内置 `pi2.nvim`

在 `pi2.nvim` 交互式 RPC 模式下，为符合条件的原生 `write` 与 `edit` 调用打开 Neovim 差异审查；其余情况走 `fallback`。

| 配置项 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `fallback` | `string \| null` | `"ask"` | 不适用差异审查或回退时的下一个审查器、终结动作或 `<group>.<type>` 目标。 |

不接受任何其他键。在项目配置中，`pi2.nvim` 的 `isLooseningGlobal` 始终返回 `false`。

### 内置 `model-reviewer`

故障关闭（fail-closed）的 AI 审查器，直接调用对话模型（chat）或 Pi 决策模型（`classifier`）评估工具、沙箱或 Shell 请求，不暴露任何工具调用。

| 配置项 | 类型 | 默认值 | 校验与约束 | 说明 |
| --- | --- | --- | --- | --- |
| `fallback` | `string \| null` | `"ask"` | 同[通用 `fallback`](#通用键fallback) | 审查器返回 `defer`、跳过文件编辑或在 `failureMode: "fallback"` 下失败时的目标。 |
| `model` | `string` | `"current"` | 非空字符串 | `"current"`（当前会话 chat 模型）或显式 `"<provider>/<modelId>"` / `"<modelId>"`。 |
| `modelType` | `"auto" \| "chat" \| "classifier"` | `"auto"` | `"classifier"` 不能与 `model: "current"` 同时使用 | `"auto"` 优先解析 chat 模型，其次解析 Pi `classifier` 模型；`"chat"` 或 `"classifier"` 强制对应模式。 |
| `thinkingLevel` | `"off" \| "minimal" \| "low" \| "medium" \| "high" \| "xhigh" \| "max"` | `"low"` | 须为所列枚举值之一 | chat 模型的思考 / 推理强度。 |
| `timeoutMs` | `integer` | `300000` | `1`–`2147483647` | 单次审批总超时时间（毫秒，默认 5 分钟）。 |
| `maxTokens` | `integer` | `1024` | `>= 1` | chat 模型的最大输出 token 数。 |
| `maxContextTokens` | `integer` | `500000` | `>= 1` | 不可信审查证据上下文的 token 上限（自动按模型上下文窗口钳制；按 `relevantResults` → `toolCalls` → `userMessages` → 超大 `request` 字段顺序确定性裁剪）。 |
| `maxContextBytes` | `integer` | `240000` | `>= 1` | 审查证据上下文的 UTF-8 字节上限（沿同一优先级确定性裁剪）。 |
| `retries` | `integer` | `10` | `>= 0` | 在 `timeoutMs` 内对可重试瞬时错误 / 格式错误的重试次数。 |
| `retryDelayMs` | `integer` | `1000` | `0`–`2147483647` | 重试基础间隔（毫秒）。 |
| `failureMode` | `"deny" \| "fallback"` | `"deny"` | 须为 `"deny"` 或 `"fallback"` | 模型不可用或重试耗尽时的处理方式。 |
| `reviewFileEdits` | `boolean` | `false` | 布尔值 | 是否将 `write` 和 `edit` 交由模型审查；为 `false` 时直接返回 `fallback`。 |
| `minConfidence` | `number` | 未设置 | `[0, 1]` 内的有限数字 | 仅对 `classifier` 模型生效：当 `allow` 裁决的 `outcome` 置信度低于该阈值时降级为 `fallback`。 |
| `widgetAutoHide` | `boolean` | `false` | 布尔值 | 空闲时是否自动隐藏编辑器上方 TUI Widget（`false` 保持显示 `idle`）。 |
| `widgetIdleDelayMs` | `integer` | `8000` | `0`–`2147483647` | 审批完成后延迟多少毫秒回到 `idle`（`widgetAutoHide` 为 `true` 时改为隐藏）；`0` 表示保持显示上次审批结果。 |
| `auditEnabled` | `boolean` | `true` | 布尔值 | 是否写入脱敏 JSONL 审计日志（权限 `0o600`）。 |
| `auditFile` | `string` | `~/.pi/agent/extensions/pi-permission-groups/model-reviewer-audit.jsonl` | 非空文件路径字符串 | 自定义审计日志路径。 |

`model-reviewer` 下任何未知键都会报错。

**`model-reviewer` 的项目放宽判定（`isLooseningGlobal`）：** 若全局配置中原本没有 `model-reviewer`，或项目配置修改了 `model`、`modelType`、`thinkingLevel`、`reviewFileEdits`、`auditFile`；将 `failureMode` 从 `"deny"` 改为 `"fallback"`；降低了 `minConfidence`、`maxContextTokens` 或 `maxContextBytes`；关闭了 `auditEnabled`；或在任一方使用 `failureMode: "fallback"` 时降低了 `timeoutMs`、`maxTokens`、`retries` 或增大了 `retryDelayMs`，均视为放宽全局配置（需要 `allowProjectPolicyLooseningGlobal: true`）。

### 第三方审查器

- 通过 `@brglng/pi-permission-groups/api` 的 `registerReviewer` / `registerReviewers` 或 `"pi-permission-groups:register"` 注册。
- 接受 `fallback` 以及由审查器的 `validateConfig` 校验的自定义配置键。
- 未实现 `isLooseningGlobal` 时，禁止在项目配置中配置。

---

## 动作、目标与判定顺序速查

- **目标写法：**
  - `"<group>.<type>"` — 精确指向指定组的策略（例如 `"default.tool"`、`"default.sandbox"`、`"workspace.sandbox"`）。
  - 裸 `"<type>"` — 动态简写，解析为引用方组的 `"<type>"`（若引用方为项目组且省略了该 `"<type>"`，则回退至当前活跃全局组的 `"<type>"`）。
- **通用回退键（`""`）：**
  - 在 `tool` 顶层映射中：等同于 `"**"`。
  - 在 `tool` 参数映射和 `sandbox` 资源映射中：始终可达的回退入口，其带入的终结规则与本地规则按具体程度直接竞争。
- **判定顺序：**
  1. 命中临时会话规则（`/permission-groups` 或会话授权）时始终优先。
  2. 从 `"<defaultGroup>.<type>"` 开始沿同类型可达分支评估，最具体的匹配规则胜出。
  3. 具体程度相同时：
     - **动作 / 路由优先级：** `deny` > `ask` > `review` > 跨类型路由（如 `"default.sandbox"`）> `allow` / `allowRead`。
     - **层级优先级：** 项目 > 全局 > 内置 / 第三方（开启 `allowProjectPolicyLooseningGlobal: true` 时，项目级终结规则在平局时优先于非项目级终结规则，不受动作严格程度限制）。
     - **遍历顺序：** 以上仍相同时按稳定遍历顺序决出。
