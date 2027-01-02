# 配置参考

[English](configuration.md) | **简体中文** · [返回 README](../README.zh-CN.md)

本文档逐项说明 `permission-groups.json` 中支持的所有配置项，包括作用域、类型、默认值、校验规则与运行时行为。

## 目录

- [配置文件与层级](#配置文件与层级)
- [顶层配置项](#顶层配置项)
- [`defaultGroup`](#defaultgroup)
- [`approvalTimeoutMs`](#approvaltimeoutms)
- [项目策略放宽信任（`trusted-projects.json`）](#项目策略放宽信任trusted-projectsjson)
  - [`groups`](#groups)
- [组内配置项（`groups.<groupName>`）](#组内配置项groupsgroupname)
  - [`allowedEnvironmentVariables`](#allowedenvironmentvariables)
  - [`reviewerChains`](#reviewerchains)
  - [`tool`](#tool)
  - [`userShell`](#usershell)
  - [`sandbox`](#sandbox)
    - [`sandbox.network`](#sandboxnetwork)
    - [`sandbox.filesystem`](#sandboxfilesystem)
    - [`sandbox.unixSockets`](#sandboxunixsockets)
    - [`sandbox.unauthenticatedSocksProxy`](#sandboxunauthenticatedsocksproxy)
    - [在自定义配置中允许通过 SSH 使用 Git](#在自定义配置中允许通过-ssh-使用-git)
  - [自定义策略类型（`groups.<groupName>.<customType>`）](#自定义策略类型groupsgroupnamecustomtype)
- [审查器链配置项（`groups.<groupName>.reviewerChains.<chainName>`）](#审查器链配置项groupsgroupnamereviewerchainschainname)
  - [特殊组合键（`^` 与 `$`）](#特殊组合键-与-)
  - [内置 `pi2.nvim`](#内置-pi2nvim)
  - [内置 `ai-reviewer`](#内置-ai-reviewer)
  - [第三方审查器](#第三方审查器)
- [动作、目标与判定顺序速查](#动作目标与判定顺序速查)

---

## 配置文件与层级

策略文件在会话启动和 `/reload` 时读取。文件不存在不会报错；JSON 语法错误或 Schema 校验失败会故障关闭（拦截工具调用并报告配置错误）。

| 层级 | 路径 | 说明 |
| --- | --- | --- |
| 内置 | [`extensions/default-config.json`](../extensions/default-config.json) | 不可修改的基线配置，定义了 `"default"` 组与默认的 `"pi2.nvim"` 审查器。 |
| 全局 | `~/.pi/agent/config/permission-groups.json` | 若设置了 `--agent-dir` 或 `PI_CODING_AGENT_DIR`，以其代替 `~/.pi/agent`。 |
| 项目 | `.pi/config/permission-groups.json` | 相对于 Pi 当前工作目录；仅在 Pi 信任该项目时加载。 |

---

## 顶层配置项

| 配置项 | 作用域 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| [`defaultGroup`](#defaultgroup) | 全局、项目 | `string` | 当前文件 `groups` 中声明的第一个组（或交由下层决定，最终为 `"default"`） | 策略评估的入口组。 |
| [`approvalTimeoutMs`](#approvaltimeoutms) | **仅全局** | `integer`（`0`–`2147483647`） | `0` | 交互审批弹窗与子 Agent 转发审批的超时时间（毫秒，`0` 表示不超时）。 |
| [`groups`](#groups) | 全局、项目 | `Record<string, GroupDefinition>` | `{}` | 具名权限组映射，每个组包含各类策略规则与组内 `reviewerChains`。 |

任何未知顶层键都会报错。

### `defaultGroup`

- **作用域：** 全局、项目。
- **类型：** 非空 `string`（不能为纯空白、不能包含 NUL，不能为 `"allowRead"` 或 `"denyWrite"`）。
- **默认值：** 省略时，默认使用该文件 `groups` 中**声明的第一个组**；若 `groups` 省略或为空，则将入口组选择权交给下一层（`项目` → `全局` → `"default"`）。
- **行为：**
  - 必须指向可见组（内置 `"default"`、第三方注册组、继承的全局组或当前文件 `groups` 中声明的组）。
  - 评估任意策略类型 `<type>` 时，从 `"<defaultGroup>.<type>"` 开始。
  - 若项目定义的组省略了某个 `<type>`，评估会自动路由至全局的 `<type>`，同时保留该项目组作为引用方组。
  - 如果只想切换到已定义好的组，可以省略 `groups` 并仅设置 `defaultGroup`。
  - 在项目配置中，切换 `defaultGroup` 不能丢弃或放宽全局已生效的自定义策略类型，除非当前项目配置哈希已在 `trusted-projects.json` 中获得信任（且该自定义类型实现了 `compareConfigStrictness`）。

### 项目策略放宽信任（`trusted-projects.json`）

- **状态文件：** `~/.pi/agent/state/permission-groups/trusted-projects.json`（若设置了 `PI_CODING_AGENT_DIR`，则保存在 `<PI_CODING_AGENT_DIR>/state/permission-groups/trusted-projects.json`）。
- **格式：** JSON 对象，键为解析后的项目绝对路径（不支持 `~` 展开），值为 `{ "globalHash": string | null, "projectHash": string }`，分别记录全局配置文件（不存在时为 `null`）与项目配置文件的 SHA-256 哈希。
- **行为：**
  - 在受信任的 Pi 项目启动会话时，若存在项目配置文件且放宽了全局策略，Pi 会在 TUI 或 `pi2.nvim` 的 `ask` 浮窗中询问用户是否允许。允许后会将项目绝对路径与当前 `{ globalHash, projectHash }` 写入状态文件；拒绝时则在不放宽全局策略的前提下生效（若项目自定义策略类型未通过严格校验，则回退至仅全局策略）。
  - 后续启动会话时，若两个哈希均一致则直接放行且不再弹窗；若全局配置或项目配置任一发生变化，会重新检查新配置：若不再放宽全局策略，则自动静默更新哈希；否则再次向用户请求确认。
  - 在当前哈希受信任时，具体程度相同的规则打平时项目级终结规则优先于非项目级终结规则（即使项目规则更宽松），并允许项目配置放宽实现了 `compareConfigStrictness` 的第三方自定义策略类型。不会影响全局与内置之间的平局，也不影响独立的安全与沙箱校验。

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
  - 保留名不能作为组名：`"*"`、`"**"`、`"allow"`、`"deny"`、`"ask"`、`"allowRead"`、`"denyWrite"`。
  - 组名与策略类型名分属不同命名空间（例如可以把组命名为 `"tool"` 或 `"sandbox"`）。
  - 组在各层之间不可变：全局配置不能重定义 `"default"` 或第三方注册组；项目配置不能重定义全局组、内置组或第三方注册组。

---

## 组内配置项（`groups.<groupName>`）

| 配置项 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| [`allowedEnvironmentVariables`](#allowedenvironmentvariables) | `string[]` | `[]` | 本组策略允许通过 `${VAR}` 引用的环境变量白名单。 |
| [`reviewerChains`](#reviewerchains) | `Record<string, ReviewerChain>` | `{}`（内置 `default` 组定义了 `"review": { "pi2.nvim": {} }`） | 归属于本组的不可变审查器链，可通过 `<chain>` 或 `<group>.<chain>` 引用。 |
| [`tool`](#tool) | `Record<string, string \| Record<string, string>>` | 未命中时默认 `"review"` | Agent 工具调用的权限规则。 |
| [`userShell`](#usershell) | `string` | `"sandbox"` | 用户手动执行 `!` / `!!` 命令的策略。 |
| [`sandbox`](#sandbox) | `string \| SandboxConfig` | 未命中时默认 `"review"` | 操作系统级沙箱的网络、文件系统、Unix 套接字与无认证 SOCKS 代理规则。 |
| [`<customType>`](#自定义策略类型groupsgroupnamecustomtype) | 由扩展定义 | 类型的 `defaultTarget` 或 `"ask"` | 第三方扩展注册的自定义策略类型规则。 |

策略类型名不能包含 `.`；未知策略类型会报错。

### `allowedEnvironmentVariables`

- **类型：** 符合 `/^[A-Za-z_][A-Za-z0-9_]*$/` 的字符串数组。
- **默认值：** `[]`（默认不允许任何环境变量）。
- **行为：** 扩展绝不会隐式放行任何环境变量。组内规则使用的每一个 `${VAR}`（如 `tool` 路径 glob、`sandbox.filesystem` 中的 `${VAR}` / `${VAR}/...` 前缀、内置 `default.sandbox.unixSockets` 的 `${SSH_AUTH_SOCK}`，或 `sandbox.unauthenticatedSocksProxy` 的 `${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}`）都必须在此显式列出。

### `reviewerChains`

- **类型：** `object`，键为审查器链名，值为[审查器链配置对象](#审查器链配置项groupsgroupnamereviewerchainschainname)。
- **默认值：** `{}`（内置 `"default"` 组定义了 `default.review` 为 `{ "pi2.nvim": {} }`）。
- **不可变性与可见性：** 组及其审查器链跨层不可变。内置/注册审查器处于全局命名空间，内置/全局审查器链对项目配置均可见。
- **解析规则：**
  - 显式 `"<group>.<chain>"` 始终精确指向该组的审查器链（如 `"default.review"`、`"work.review"`）。
  - 裸名 `"<chain>"` 优先解析为当前引用方组下的 `<referencingGroup>.<chain>`，未定义时回退到 `<globalDefaultGroup>.<chain>`，最终回退到 `"default.<chain>"`。当被引用组中引用裸名 `"<chain>"` 时，同样优先解析为引用方组下的同名链，未定义时回退到全局链。
- **回退顺序：** 链内审查器按配置声明顺序依次回退，最后一个审查器（或空链 `{}`）始终回退到 `"ask"`。
- **项目平局校验（未信任项目放宽时）：** 项目规则指向项目定义的审查器链时，仅在满足以下条件时可在平局中胜出：（1）不比竞争的全局规则更宽松（`deny` > `ask` > 审查器链 > 路由 > `allow`）；（2）若竞争的全局规则也指向审查器链，包含任意非人工审查器的链始终视为比仅包含人工审查器的链更宽松（因此仅包含人工审查器的项目链不会视为放宽包含非人工审查器的全局链，而包含非人工审查器的项目链始终视为放宽仅包含人工审查器的全局链）；其余情况（两条链都仅包含人工审查器，或都包含非人工审查器）下，项目链必须按完全相同的顺序包含完全相同的审查器（数量、名称与顺序均一致），且每个对应审查器的 `compareConfigStrictness` 均返回 `"stricter"` 或 `"equal"`（未实现 `compareConfigStrictness` 或返回 `"looser"` / `"incomparable"` 的审查器按故障关闭视为放宽）。

### `tool`

- **类型：** `object`，键为工具选择器（精确工具名、工具名 glob，或等同于 `"**"` 的 `""`），值为目标字符串或参数映射对象。不支持数组。
- **未命中时的默认行为：** `"review"`。
- **字符串值（整工具规则）：**
  - 终结动作与审查器链：
    - `"allow"` — 放行本次调用，并对原名工具绕过沙箱（不绕过 `sandbox_*` 别名的沙箱检查）。
    - `"ask"` — 跳过审查器直接要求人工审批，通过后继续执行适用的沙箱限制。
    - `"<chain>"` 或 `"<group>.<chain>"`（如 `"review"`、`"default.review"`）— 调用对应审查器链，按顺序回退至 `"ask"`。
    - `"deny"` — 执行前立即拦截。
  - 同类型委托：`"<group>.tool"` 或裸 `"tool"`。
  - 跨类型沙箱路由：`"<group>.sandbox"` 或裸 `"sandbox"`。**仅对支持沙箱路由的精确工具名有效**：`read`、`write`、`edit`、`bash`、`powershell`、`grep`、`find`、`ls`、`fffind`、`ffgrep`、`fff-multi-grep`。对 glob（`*`/`**`）、`codemode`、任意扩展工具或 `sandbox_*` 别名配置沙箱路由属于配置错误。
  - 禁止的值：`"allowRead"`、`"denyWrite"`、裸审查器名称（除非声明为同名链），或指向 `userShell`。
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
  - `"<chain>"` 或 `"<group>.<chain>"`（如 `"review"`、`"default.review"`）— 调用对应审查器链，按顺序回退至 `"ask"`。
  - `"deny"` — 拦截。
  - `"<group>.userShell"` — 委托给另一个 `userShell` 策略。
  - `"<customType>"` 或 `"<group>.<customType>"` — 路由至第三方注册的自定义策略类型（传入 `{ command, cwd }`）。
- **禁止的值：** `"allowRead"`、`"denyWrite"`，以及直接或间接路由至 `tool` 或 `<group>.tool`。

### `sandbox`

- **类型：** `string`（简写）或包含 `network`、`filesystem`、`unixSockets`、`unauthenticatedSocksProxy` 任意子集的对象。
- **未命中时的默认行为：** 四类资源（`network`、`filesystem`、`unixSockets`、`unauthenticatedSocksProxy`）均默认 `"review"`。
- **字符串简写（`sandbox: "<value>"`）：**
  - 终结动作（`"allow"`、`"deny"`、`"ask"`；顶层 `sandbox` 不允许 `"allowRead"` 或 `"denyWrite"`）或审查器链（`"<chain>"` / `"<group>.<chain>"`，如 `"review"`）：同时作用于全部四类资源（`network: "*"`、`filesystem: "/"`、`unauthenticatedSocksProxy: "127.0.0.1:*"`、`unixSockets` 通配符）。
  - 策略目标（`"<group>.sandbox"` 或 `"sandbox"`）：四类资源统一通过 `""` 回退委托给该目标。
- **禁止的跨类型目标：** `sandbox` 规则不能直接或间接路由至 `tool`、`userShell`、`<group>.tool` 或 `<group>.userShell`。

#### `sandbox.network`

- **类型：** `string` 简写或 `Record<string, string>` 模式映射。
- **字符串简写：**
  - `"allow"`、`"deny"`、`"ask"` 或审查器链（`"<chain>"` / `"<group>.<chain>"`，如 `"review"`）— 作用于所有主机（`*`）。
  - `"<group>.sandbox"` 或 `"sandbox"` — 通过 `""` 回退委托。
  - 禁止 `"allowRead"` 与 `"denyWrite"`。
- **模式键（对象形式）：**
  - 精确域名、IPv4 或 IPv6（如 `"example.com"`、`"127.0.0.1"`、`"[::1]"`）。
  - 通配子域名（`"*.example.com"` — 仅匹配子域，不匹配根域 `example.com` 或 IP）。
  - `"*"` — **仅允许**与 `"deny"` 搭配（若要兜底 `allow`/`ask`/`review` 或委托，请使用字符串简写或 `""`）。
  - `""` — 通用回退（支持 `<group>.sandbox` 或终结动作）。

#### `sandbox.filesystem`

- **类型：** `string` 简写或 `Record<string, string>` 模式映射。
- **字符串简写：**
  - `"allow"`、`"allowRead"`、`"denyWrite"`、`"deny"`、`"ask"`、`"review"` — 作用于根目录 `"/"`。
  - `"<group>.sandbox"` 或 `"sandbox"` — 通过 `""` 回退委托。
- **模式键（对象形式）：**
  - 字面路径：项目相对路径（`"./"`、`"./.env"`）、主目录相对路径（`"~/.ssh"`）或绝对路径（`"/tmp"`、`"/"`）。
  - 子树路径：`<path>/**`（如 `"./**"`、`"/**"`）。
  - 环境变量前缀：当 `VAR` 已显式列入声明组的 `allowedEnvironmentVariables` 时，支持 `${VAR}` 或 `${VAR}/...`（含 `${VAR}/**` 或 glob 后缀）。变量值开头的 `~` / `~/` 会按主目录展开，包含控制字符、glob 元字符、`..` 路径段或不受支持反斜杠的变量值会被拒绝；用户与项目配置中未设置、为空或无效的变量均属于配置错误，内置 `default.sandbox` 中未设置或为空的可选变量会被安全忽略，而已设置但包含无效值（如控制字符、glob 元字符、`..` 路径段或不受支持的反斜杠）的变量会导致策略加载失败并报配置错误。
  - 平台 glob：POSIX 平台（macOS、Linux、Android）支持 `*`、`**`、`?`、`[...]`；Windows 仅 `*` 和 `?` 触发 glob。禁止包含 `..`、`\`、`{`、`}`、`(`、`)`、控制字符或非前缀形式的 `${...}`。
  - `""` — 通用回退（支持 `<group>.sandbox` 或 `"allow"`、`"allowRead"`、`"denyWrite"`、`"deny"`、`"ask"`、`"review"`）。
- **动作：** 只有 `sandbox.filesystem` 支持 `"allowRead"`（读取解析为 `"allow"`；写入交由其余匹配规则中最具体的规则决定，若无匹配则回退为 `"review"`）与 `"denyWrite"`（读取解析为 `"allow"`；写入直接解析为 `"deny"`，不再检查其他策略）。

#### `sandbox.unixSockets`

- **类型：** `string` 简写或 `Record<string, string>` 模式映射。
- **字符串简写：**
  - `"allow"` — 在 macOS 和 Linux 上启用 `allowAllUnixSockets`（Linux 下同时解除 `AF_VSOCK` 限制）。不能与显式 `deny` 或 `ask` Unix 套接字规则重叠。
  - `"deny"`、`"ask"`、`"review"` — 作为通配默认动作。
  - `"<group>.sandbox"` 或 `"sandbox"` — 通过 `""` 回退委托。
  - 禁止 `"allowRead"` 与 `"denyWrite"`。
- **模式键（对象形式）：**
  - 字面绝对/规范化套接字路径（不能为 `"/"`）或 `<path>/**` 子树。
  - `""` — 通用回退。
  - `${SSH_AUTH_SOCK}`（及其他环境变量）— 仅在内置 `default.sandbox` 且已列入 `allowedEnvironmentVariables` 时作为可选已验证套接字规则支持。该规则独立于 `sandbox.filesystem` 评估（仅受 `sandbox.unixSockets` 规则与套接字合法性校验约束），因此即使 `sandbox.filesystem` 默认为 `"review"` 或显式设置了 `"/**": "review"`，只要委托了 `unixSockets: "default.sandbox"` 即可生效，无需放宽为 `"/**": "allowRead"`。用户自定义规则不支持环境变量模式。
- **平台限制：** 按路径精确放行（`"allow"`）仅支持 macOS（`darwin`）。模型主动申请的 `sandboxAccess.unixSockets` 遵循同一规则：macOS 上传入 `"/"` 之下的精确字面路径，Linux / Android 上传入 `"*"` 并附带具体 `reason`（若存在更窄的 `deny` 规则则失败关闭）。

#### `sandbox.unauthenticatedSocksProxy`

- **类型：** `string` 简写或 `Record<string, string>` 模式映射。
- **未命中时的默认行为：** `"review"`。
- **字符串简写：**
  - `"allow"`、`"deny"`、`"ask"`、`"review"` — 作用于 `"127.0.0.1:*"`。
  - `"<group>.sandbox"` 或 `"sandbox"` — 通过 `""` 回退委托。
  - 禁止 `"allowRead"` 与 `"denyWrite"`。
- **模式键（对象形式）：**
  - 精确回环监听端点：`"127.0.0.1:<port>"`（端口 `1`–`65535`；`"localhost:<port>"` 会规范化为 `"127.0.0.1:<port>"`）。
  - 回环监听 glob：如 `"127.0.0.1:*"` 或 `"127.0.0.1:45[0-9]??"`（支持 `*`、`?` 和数字字符集）。
  - 运行时监听变量：`"${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}"`（必须列入声明组的 `allowedEnvironmentVariables`；仅从运行时托管监听器解析，不读写进程环境）。
  - `""` — 通用回退。
  - 拒绝裸 `"*"`、`"**"` 以及目标域名模式（如 `"*.example.com"`）。
- **模型主动申请：** Shell 工具可通过 `sandboxAccess.unauthenticatedSocksProxy` 传入 `"${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}"`、`"127.0.0.1:*"` 或 `"127.0.0.1:<port>"` 及必填 `reason` 进行启动前审批。预审批授权会与运行时 `CONNECT` 实时校验叠加，若实际绑定端口命中按端口的 `"deny"` 规则仍会失败关闭。

#### 在自定义配置中允许通过 SSH 使用 Git

省略的 `sandbox` 资源绝不会隐式继承 `default.sandbox`。如需在自定义配置组中允许通过 SSH 使用 Git，必须显式将对应的资源类型（`filesystem`、`unixSockets`、`unauthenticatedSocksProxy`，以及按需的 `network`）委托给 `default.sandbox`（或委托给转委 `default.sandbox` 的其他组），或者自行声明显式规则。

由于内置 `${SSH_AUTH_SOCK}` 规则独立于 `sandbox.filesystem` 评估（且 `default.sandbox` 已为 `~/.ssh/config`、`~/.ssh/authorized_keys`、`~/.ssh/known_hosts`、`~/.ssh/allowed_signers` 与常见 `.pub` 公钥提供了已验证的只读例外，并为 `~/.gitconfig`、`~/.config/git/{config,ignore,attributes}`、`~/.gitignore`、`~/.gitignore_global`、`~/.gitattributes`、`/etc/gitconfig`、`/etc/ssh/ssh_config`、`/etc/ssh/ssh_config.d` 及 `/etc/ssh/ssh_known_hosts` 提供了 `allowRead` 规则），即使 `sandbox.filesystem` 默认为 `"review"` 或设置了 `"/**": "review"`，委托 `unixSockets: "default.sandbox"` 与 `filesystem: "default.sandbox"` 也能正常工作，**无需**设置 `"/**": "allowRead"`。

委托给 `default.sandbox`：

```json
{
  "defaultGroup": "work",
  "groups": {
    "work": {
      "tool": { "": "default.tool" },
      "sandbox": {
        "network": { "": "default.sandbox", "github.com": "allow" },
        "filesystem": "default.sandbox",
        "unixSockets": "default.sandbox",
        "unauthenticatedSocksProxy": "default.sandbox"
      }
    }
  }
}
```

自行编写显式规则（注意 `${SSH_AUTH_SOCK}` 仅在内置 `default.sandbox` 中受支持，因此 macOS 上自定义的 `unixSockets` 规则必须填写字面无别名路径或 `<path>/**` 子树，且使用 `${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}` 须在 `allowedEnvironmentVariables` 中显式列出 `PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT`）：

```json
{
  "defaultGroup": "work",
  "groups": {
    "work": {
      "allowedEnvironmentVariables": ["PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT"],
      "tool": { "": "default.tool" },
      "sandbox": {
        "network": { "github.com": "allow" },
        "filesystem": {
          "/**": "allowRead",
          "./**": "allow",
          "~/.ssh": "deny",
          "~/.ssh/known_hosts": "denyWrite"
        },
        "unixSockets": {
          "/private/tmp/ssh-agent/**": "allow"
        },
        "unauthenticatedSocksProxy": {
          "${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}": "allow"
        }
      }
    }
  }
}
```

### 自定义策略类型（`groups.<groupName>.<customType>`）

- 由第三方 Pi 扩展通过 `@brglng/pi-permission-groups/api` 或 `pi.events` 注册。
- 规则 Schema 与终结动作集合由注册方的 `PolicyTypeDefinition` 决定。
- 项目配置中使用自定义策略类型时，要求该类型实现了 `compareConfigStrictness`；放宽全局规则需在 `trusted-projects.json` 中获得对应配置哈希的信任。

---

## 审查器链配置项（`groups.<groupName>.reviewerChains.<chainName>`）

审查器链名不能为空、不能有首尾空白、NUL 或 `.`，不能使用保留名（`allow`、`deny`、`ask`、`allowRead`、`denyWrite`、`allowedEnvironmentVariables`、`reviewerChains`、`__proto__`、`constructor`、`prototype`、`*`、`**`、`^`、`$`），也不能与策略类型（`<type>`）重名。

审查器链对象内的每个键要么是特殊组合键（`"^"` / `"$"`），要么是全局审查器名（内置 `"pi2.nvim"`、`"ai-reviewer"` 或第三方注册审查器）及其配置对象。链内审查器按声明顺序执行，最后一个审查器始终回退至 `"ask"`。

### 特殊组合键（`^` 与 `$`）

- `"^": "<chain>"` 或 `"^": "<group>.<chain>"` — 将目标链中的所有审查器前置拼接到当前链之前。
- `"$": "<chain>"` 或 `"$": "<group>.<chain>"` — 将目标链中的所有审查器追加拼接到当前链之后。
- 裸名 `"<chain>"` 优先在声明组内解析，未定义时回退到全局默认组，最终回退到 `"default"`；显式 `"<group>.<chain>"` 精确指向该组的链。未知链名和环引用都会报错。

### 内置 `pi2.nvim`

在 `pi2.nvim` 交互式 RPC 模式下，为符合条件的原生 `write` 与 `edit` 调用打开 Neovim 差异审查；其余情况回退到链中的下一个审查器（或 `"ask"`）。

配置为 `{}`——不接受任何配置键。`pi2.nvim` 标记为人工审查器（`isHuman: true`），其 `compareConfigStrictness` 始终返回 `"equal"`。

### 内置 `ai-reviewer`

故障关闭（fail-closed）的 AI 审查器（标记为非人工审查器，`isHuman: false`），直接调用对话模型（chat）或 Pi 决策模型（`classifier`）评估工具、沙箱或 Shell 请求，不暴露任何工具调用。

内置 `"review"` 链（`default.review`）仅包含 `{ "pi2.nvim": {} }`，**不会**启用 `ai-reviewer`。如需启用 `ai-reviewer`，必须在组的 `reviewerChains` 中手动配置（例如在入口组中定义 `review` 链并追加 `"default.review"` 作为回退）：

```json
{
  "defaultGroup": "work",
  "groups": {
    "work": {
      "reviewerChains": {
        "review": {
          "ai-reviewer": {
            "model": "openai/gpt-5-mini",
            "failureMode": "defer"
          },
          "$": "default.review"
        }
      },
      "tool": { "": "default.tool" },
      "sandbox": "default.sandbox"
    }
  }
}
```

| 配置项 | 类型 | 默认值 | 校验与约束 | 说明 |
| --- | --- | --- | --- | --- |
| `model` | `string` | `"current"` | 非空字符串 | `"current"`（当前会话 chat 模型）或显式 `"<provider>/<modelId>"` / `"<modelId>"`。 |
| `modelType` | `"auto" \| "chat" \| "classifier"` | `"auto"` | `"classifier"` 不能与 `model: "current"` 同时使用 | `"auto"` 优先解析 chat 模型，其次解析 Pi `classifier` 模型；`"chat"` 或 `"classifier"` 强制对应模式。 |
| `thinkingLevel` | `"off" \| "minimal" \| "low" \| "medium" \| "high" \| "xhigh" \| "max"` | `"low"` | 须为所列枚举值之一 | chat 模型的思考 / 推理强度。 |
| `timeoutMs` | `integer` | `300000` | `1`–`2147483647` | 单次审批总超时时间（毫秒，默认 5 分钟）。 |
| `maxTokens` | `integer` | `1024` | `>= 1` | chat 模型的最大输出 token 数。 |
| `maxContextTokens` | `integer` | `16000` | `>= 1` | 审查证据上下文的 token 上限（自动按模型 `contextWindow` 钳制，并为 `llama-cpp-classify` 双倍提示重复预留空间；按较旧 `toolCalls` → 较旧 `userMessages` → `repoRules`（补充规则 → 全局/祖先 → 工作区）→ `baseSystemPrompt` → 当前轮次 `toolCalls` → `humanApprovals` / `activeSessionGrants` → 截断 `userMessages` → 超大 `request` 字段顺序确定性裁剪）。助手正文/思考内容、压缩摘要及原始 `toolResult` 工具输出文本始终排除。 |
| `maxContextBytes` | `integer` | `64000` | `>= 1` | 审查证据上下文的 UTF-8 字节上限（在模型声明 `inputLimits.maxRequestBytes` 时自动钳制；沿同一多阶段优先级确定性裁剪）。 |
| `retries` | `integer` | `10` | `>= 0` | 在 `timeoutMs` 内对可重试瞬时错误 / 格式错误的重试次数。 |
| `retryDelayMs` | `integer` | `1000` | `0`–`2147483647` | 重试基础间隔（毫秒）。 |
| `failureMode` | `"deny" \| "defer"` | `"deny"` | 须为 `"deny"` 或 `"defer"` | 模型不可用或重试耗尽时的处理方式。 |
| `minConfidence` | `number` | 未设置 | `[0, 1]` 内的有限数字 | 仅对 `classifier` 模型生效：当 `allow` 裁决的 `outcome` 置信度低于该阈值时降级为 `fallback`。 |
| `widgetAutoHide` | `boolean` | `false` | 布尔值 | 空闲时是否自动隐藏编辑器上方 TUI Widget（`false` 保持显示 `idle`）。 |
| `widgetIdleDelayMs` | `integer` | `8000` | `0`–`2147483647` | 审批完成后延迟多少毫秒回到 `idle`（`widgetAutoHide` 为 `true` 时改为隐藏）；`0` 表示保持显示上次审批结果。 |
| `auditEnabled` | `boolean` | `true` | 布尔值 | 是否写入脱敏 JSONL 审计日志（权限 `0o600`）。 |
| `auditFile` | `string` | `~/.pi/agent/extensions/pi-permission-groups/ai-reviewer-audit.jsonl` | 非空文件路径字符串 | 自定义审计日志路径。 |

`ai-reviewer` 下任何未知键都会报错。

**`ai-reviewer` 的配置严格度比较规则（`compareConfigStrictness`）：** 将 `ai-reviewer` 配置与基线 `ai-reviewer` 配置对比时，若修改了 `model`、`modelType`、`thinkingLevel` 或 `auditFile` 则返回 `"incomparable"`；在有序字段中（`failureMode: "deny"` 严于 `"defer"`、`minConfidence`/`maxContextTokens`/`maxContextBytes` 越高越严、`auditEnabled: true` 严于 `false`，以及任一方使用 `failureMode: "defer"` 时更高的 `timeoutMs`/`maxTokens`/`retries` 与更低的 `retryDelayMs`），同时存在收紧与放宽返回 `"incomparable"`，仅放宽返回 `"looser"`，仅收紧返回 `"stricter"`，其余返回 `"equal"`。`"looser"` 与 `"incomparable"` 均视为放宽。

### 第三方审查器

- 通过 `@brglng/pi-permission-groups/api` 的 `registerReviewer` / `registerReviewers` 或 `"pi-permission-groups:register"` 注册。
- 接受由审查器的 `validateConfig` 校验的自定义配置键。
- 在未信任项目放宽时项目链与全局链打平时，未实现 `compareConfigStrictness` 的审查器按故障关闭视为放宽（全局链胜出）。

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
     - **动作 / 路由优先级：** `deny` > `ask` > 审查器链（如 `"review"`）> 跨类型路由（如 `"default.sandbox"`）> `allow` / `allowRead`（`denyWrite` 读取时解析为 `allow`、写入时解析为 `deny`）。
     - **层级优先级：** 项目 > 全局 > 内置 / 第三方（当当前项目配置哈希在 `trusted-projects.json` 中受信任时，项目级终结规则在平局时优先于非项目级终结规则，不受动作严格程度限制）。
     - **遍历顺序：** 以上仍相同时按稳定遍历顺序决出。
