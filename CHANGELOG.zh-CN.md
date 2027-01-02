# 版本历史

每一条记录都汇总了对应版本的需求与设计要点。新版本添加在最上方。

## [0.38.0] - 2027-01-02

### 新增

- 在 `extensions/default-config.json` 的 `default.sandbox.filesystem` 中为 `git commit` 与 `git push` 读取的非凭据 Git 配置及系统级 SSH 客户端配置文件新增内置 `allowRead` 规则（`~/.gitconfig`、`~/.config/git/config`、`~/.config/git/ignore`、`~/.config/git/attributes`、`~/.gitignore`、`~/.gitignore_global`、`~/.gitattributes`、`/etc/gitconfig`、`/etc/ssh/ssh_config`、`/etc/ssh/ssh_config.d`、`/etc/ssh/ssh_known_hosts`），对内置非项目目录的拒绝/只读规则统一采用通用规范化符号链接处理，并加入通用安全护栏：当目标涉及硬链接、特殊文件、循环符号链接，或落入跨策略层/委托组的任意非根受限路径时自动撤回该内置只读放行。

### 变更

- 将 `ai-reviewer` 默认上下文预算由 `maxContextTokens: 500000` / `maxContextBytes: 536870912` 下调至 `maxContextTokens: 64000` / `maxContextBytes: 256000`，在为保留后的工具描述、`repoRules`、当前轮次上下文、人工审批历史与多轮会话留足空间的同时控制长会话审核延迟（仍按目标模型的 `contextWindow` 与 `inputLimits.maxRequestBytes` 自动向下钳制，并支持按需调高）。
- 在 `ReviewContext.systemPrompt` 与 `ai-reviewer` 的 `baseContext.baseSystemPrompt` 中保留系统提示词的 `<tools>` 工具描述与 `<rules>` 使用规范（包含扩展注册的工具）——优先从 `before_agent_start` 的 `event.systemPromptOptions` 捕获（去除 `sections` 与 `forceSystemPrompt`）并结合实时的 `pi.getActiveTools()`/`pi.getAllTools()` 合并，不可用时回退至 `ctx.getSystemPromptOptions()` 或 `session_start` 快照——同时继续排除运行时 `before_agent_start` 扩展注入内容，并向审查模型明确说明这些工具仅属于被审查会话上下文、只作审查参考而非审查器自身可用的工具。

## [0.37.0] - 2027-01-02

### 新增

- 在 `session_start` 捕获会话原始基础 system prompt（不含 `before_agent_start` 扩展注入及扩展工具描述/规则）以及 `AGENTS.md` 和其他仓库规则文件（通过 `ReviewContext.systemPrompt` / `ReviewContext.repoRules` 传递 `RepoRuleFile`），将其置于 `ai-reviewer` 载荷开头的 `baseContext` 区块中（位于 `evidence` 与 `request` 之前），同时明确将 `repoRules` 视为仓库受控规则而非直接用户授权，不得绕过强制拒绝。
- 在 `ReviewContext` 中跟踪并传入会话级人工审批历史（`HumanApprovalRecord`，覆盖带 `once`/`session` 作用域与自定义拒绝理由的 `ask` 弹窗以及 `pi2.nvim` 等 `isHuman: true` 人工审查器）与当前生效会话授权摘要（`activeSessionGrants`），供 `ai-reviewer` 作为独立的 `humanApprovals` / `activeSessionGrants` 证据区块参考。
- 为 `ai-reviewer` 的 classifier 审查理由新增中文面向用户提示文本（`AI_REVIEWER_CLASSIFIER_REASON_DESCRIPTIONS_ZH`）及中文环境下的裁决/升级/截断提示；同时要求 chat 模型按当前环境语言返回 `rationale`（JSON 键名与枚举值保持英文）。

### 变更

- `ai-reviewer` 改为收集活跃分支的完整历史原始 `userMessages` 与 `toolCalls`（优先调用 `getBranch()`，同时仍排除压缩摘要与分支摘要），并在 `maxContextTokens` 与 `maxContextBytes` 超限时统一按「较旧 `toolCalls` → 较旧 `userMessages` → `repoRules`（补充规则 → 全局/祖先 → 工作区）→ `baseSystemPrompt` → 当前轮次 `toolCalls` → `humanApprovals` / `activeSessionGrants` → UTF-8 字节感知的 `userMessages` 头尾截断 → `request` 字段裁剪」顺序确定性裁剪。
- `ai-reviewer` 的有效预算计算同时动态读取目标模型的 `contextWindow`（针对 `llama-cpp-classify` 双倍提示重复自动折半预留）与 `inputLimits.maxRequestBytes`（扣除提示词/问题封装开销），并将 `maxContextBytes` 默认值从 `240000` 提高至 `536870912`（512 MiB），以避免默认上限低于模型自动获取到的限制。

### 安全

- 在 `ai-reviewer` 证据收集中无条件排除原始 `toolResult` 输出文本，切断不可信工具输出对审查模型发起二次间接提示词注入（Judge Injection）的攻击面。

## [0.36.0] - 2027-01-02

### 新增

- 支持 `sandboxAccess.unixSockets`（macOS 精确字面路径；Linux / Android `"*"` 通配并在存在更窄 `deny` 规则时失败关闭）与 `sandboxAccess.unauthenticatedSocksProxy`（`${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}`、`127.0.0.1:*` 或精确 `127.0.0.1:<port>`，与运行时 `CONNECT` 实时校验叠加）的启动前模型申请、审查器链（附带必填 `reason`）、人工审批弹窗（单次与会话授权，支持 TUI / `pi2.nvim` / 子代理中继）以及运行时授权注入。
- 基于 `@brglng/sandbox-runtime` 的 `InvocationDiagnostics`（`capabilities`）实现覆盖 `filesystem`、`unixSockets` 与 `unauthenticatedSocksProxy` 的三级（`exact` / `fuzzy` / `none`）拒绝诊断与恢复引导，在后端支持精确/模糊诊断且未观测到拒绝时不产生三级噪音。
- 在 `@brglng/pi-permission-groups/api` 的 `ReviewRequest` 类型中为 `sandbox.filesystem`、`sandbox.unixSockets` 与 `sandbox.unauthenticatedSocksProxy` 增加可选 `reason?: string` 字段。

### 变更

- 将 `filesystemAccess` 工具参数统一替换为 `sandboxAccess`（非 Shell 受限工具支持 `{ filesystem? }`；Shell 工具支持 `{ filesystem?, unixSockets?, unauthenticatedSocksProxy? }`）。
- 将内置 `default.sandbox.unixSockets` 中的可选 `${SSH_AUTH_SOCK}` 规则与 `sandbox.filesystem` 读取裁决解耦：即使 `sandbox.filesystem` 默认为 `review` 或拒绝工作区外的路径，委托 `unixSockets: "default.sandbox"` 仍可放行已验证的 SSH Agent 套接字（同时保留全部 `sandbox.unixSockets` 策略裁决、`allowedEnvironmentVariables` 校验及无别名套接字验证）。

### 修复

- 使 `/permission-groups get sandbox.unixSockets <path>` 与运行时 `unixSocketPaths()` 的套接字校验保持一致，仅在 `${SSH_AUTH_SOCK}` 指向已存在、无别名且单链接的真实 Unix 套接字时才匹配具体路径查询。

### 安全

- 在项目策略放宽检测中纳入内置环境变量 `sandbox.unixSockets` 规则（例如全局未放行 `${SSH_AUTH_SOCK}` 而项目配置新增 `unixSockets: "default.sandbox"` 委托，或移除了全局对当前活跃套接字路径的限制），防止通过静默刷新信任哈希提权访问宿主机 SSH Agent。
- 在 `extensions/default-config.json` 中恢复 `"./.ssh": "deny"` 与 `"~/.ssh": "deny"`（移除 `.ssh` 下冗余的单密钥 `id_*` 拒绝规则），仅对已验证的真实普通文件 `~/.ssh/config`、`~/.ssh/authorized_keys`、`~/.ssh/known_hosts`、`~/.ssh/allowed_signers` 及常见 `.pub` 公钥开出精确 `denyWrite` 例外。

## [0.35.0] - 2026-12-31

### 新增

- 新增 `/permission-groups get [<type>[.<subtype>] [<pattern> [<param-pattern>]]]`，可对照当前生效配置（含会话覆盖层、组委托链与未信任项目钳制）动态查询具体运行时输入或 glob / 通配符模式，并输出命中的精确规则、所属组名、配置文件路径与 1-based 行号（`sandbox.filesystem` 在读写裁决不同时分别展示 `read` 与 `write`）。
- 在 `/permission-groups set` 中实现与配置文件完全对齐的路由支持，包括 `ask`、裸与 `<group>.<chain>` 审查器链、`<group>.<type>` 与指向 `<defaultGroup>.<type>` 的裸 `<type>` 委托、`userShell` 会话规则、受支持作用域上的自定义策略目标以及 `sandbox` / `sandbox.<subtype>` 简写。

### 变更

- 在加载权限配置与执行 `/permission-groups set` 会话规则更新时，提前校验沙箱后端对已配置策略的可表达性与支持情况（包括文件系统规则编译、Unix socket 白名单/重叠与平台支持，以及 `unauthenticatedSocksProxy` 运行时支持），无法表达或支持时立即以 `PolicyConfigurationError` 向用户报错，而不再延迟到工具调用阶段才报错给模型。
- 在 `extensions/default-config.json` 的内置 `default.tool` 策略中添加 `"tool_search": "review"`。
- 重构 `/permission-groups` 斜杠命令语法与 Tab 补全为 `/permission-groups get ...`、`/permission-groups set <type>[.<subtype>] [<pattern> [<param-pattern>]] <target>` 与 `/permission-groups <yolo|enforce>`，并限制 `yolo` 与 `enforce` 仅可用于不带 `<pattern>` 的 `<type>[.<subtype>]`（及顶层 `/permission-groups yolo|enforce`）。
- 在 `registerSlashCommand` 中将 `get` 与 `set` 列为保留子命令名。

### 移除

- 从 `@brglng/pi-permission-groups/api` 移除 `PolicyTypeDefinition.slashCommand`（`PolicyTypeSlashCommand`、`PolicySlashCommandContext`）；自定义斜杠子命令统一改用 `registerSlashCommand` / `registerSlashCommands`。

### 修复

- 加固子代理权限状态中继以解决高负载下的瞬时 `Live parent permission state is unavailable.` 报错：将 `stateTimeoutMs` 从 `1500ms` 提高至 `5000ms`（服务端首帧超时 `10000ms`），对瞬时超时与意外断连增加有界退避重试（对 `ENOENT`/`ECONNREFUSED` 及父端显式返回 `null` 仍立即快速失败），并将 `serveApprovals` 并发上限从 `16` 提升至 `128`、为待审批连接单独设置 `64` 上限以避免阻塞 `state` 查询。
- 消除 `executeLs` 按目录条目逐项查询父状态的 O(N) 往返放大（同时避免 `ls.js` 吞掉单项 `stat` 异常导致静默漏掉目录项），并在 `decide()`、`takeNativeGuard()`、`executeRead()`、`executeWrite()`、`executeEdit()`、`executeSearch()` 与 `executeCompanion()` 中复用刚获取的新鲜状态以减少紧邻重复往返，同时保留写文件前与 `ls` 返回前的实时撤销校验。
- 优化 `discoverPi2SubsessionParents()` 在命中当前会话目录 `.pi2-subsessions.json` 后立即返回，避免同步扫描所有其他项目的 manifest；并在 `decide()` 审批异常捕获中保留 `Live parent permission state is unavailable.` 与 `Permission state changed` 原文，不再误报为 `Permission dialog failed`。

## [0.34.0] - 2026-12-28

### 新增

- 在 `ai-reviewer` 中支持所有第三方 Pi provider 与虚拟模型，包括原生 `Provider`（`pi.registerProvider(provider)`）、传统 `ProviderConfig`（`pi.registerProvider(name, config)`）、组合 provider，以及通过 `modelRegistry.streamSimple` 以全新独立上下文路由调用的虚拟模型（`pi.registerVirtualModel(...)`、`api: "pi-virtual"`）。

### 变更

- 将 `ai-reviewer` 配置项 `failureMode` 的取值 `"fallback"` 重命名为 `"defer"`（允许 `"deny" | "defer"`，默认为 `"deny"`）。

## [0.33.1] - 2026-12-27

### 修复

- 修复 `/` 需要审批时 macOS 受限搜索无法编译已验证的 SSH 文件读取例外的问题，保留根目录限制及更具体的拒绝规则。

## [0.33.0] - 2026-12-27

### 变更

- 调整 `extensions/default-config.json` 内置默认策略：将 `default.sandbox.network` 从 `allow` 改为 `review`，并从 `default.sandbox.filesystem` 移除 `"/tmp"` 与 `"/private/tmp"` 的放行规则。
- 将未声明的 `sandbox.unauthenticatedSocksProxy` 规则及配置中未声明的 `sandbox` 策略在 `unauthenticatedSocksEndpointDecision()`、运行时钳制与项目策略放宽检测中统一默认设为 `review`，并保留显式配置的 `ask` / `review` `unauthenticatedSocksProxy` 规则而不再将其降级为 `deny`。

### 修复

- 修复 `extensions/permission.ts` 中 `shellFilesystemRetryGuidance`、`missingWriteParents` 与受限搜索 `readable` 仅判断 `"ask"` 而遗漏审查器链（`review`）判定的问题，并在 `detectProjectPolicyLoosening` 中为 `sandbox.unixSockets` 与通配 `sandbox.network` 回退正确解析项目组的 `review` 默认链。

## [0.32.0] - 2026-12-26

### 新增

- 要求 `ReviewerDefinition` 显式声明 `isHuman: boolean`（内置 `pi2.nvim` 标记为 `isHuman: true`，内置 `ai-reviewer` 标记为 `isHuman: false`），并在审查器链放宽比较中始终将包含非人工审查器的链视为比仅包含人工审查器的链更宽松。

### 变更

- 将 `PolicyTypeDefinition` 与 `ReviewerDefinition` 上的 `isLooseningGlobal`（以及 `isAiReviewerLooseningGlobal`）替换为通用的 `compareConfigStrictness(config, baseline, ctx)`，返回 `"stricter" | "equal" | "looser" | "incomparable"`（`"looser"` 与 `"incomparable"` 按故障关闭视为放宽）。

## 0.31.0

- 移除全局 `allowProjectPolicyLooseningGlobal` 配置项，改为交互式信任提示与基于跨进程 Bakery 锁的持久化状态文件（`~/.pi/agent/state/permission-groups/trusted-projects.json`，仅接受规范化绝对路径键），分别记录全局与项目配置哈希，非放宽变更自动刷新、放宽变更重新提示，并对未获信任的项目放宽在运行时按 `tool`、`userShell`、`sandbox` 及自定义策略类型自动钳制。
- 在 `detectProjectPolicyLoosening` 中直接比较最终生效的项目策略与全局基线（对齐运行时 `globalOrigin > builtinOrigin` 与终结动作/路由优先级覆盖语义，将同类 `<group>.<type>` 委托追溯至最终终结规则，并在 loosening 提示信息中始终输出完整的 `<group>.<chain>` 审查器链名称）。
- 为 `sandbox.filesystem` 新增 `denyWrite` 终结动作（允许读取并直接拒绝写入、不再回退到其他规则），将 `denyWrite` 加入组名与策略类型保留字，并更新内置默认配置改用 `denyWrite`（同时通过 `${PI_CODING_AGENT_DIR}` 保护迁移后的配置与状态路径）。
- 将 `@brglng/pi-permission-groups/api` 中的 `PolicyTypeDefinition.terminalActions` 限制为内置 `TerminalAction`（`allow`、`deny`、`ask`、`allowRead`、`denyWrite`），移除自定义终结动作支持；移除旧版 `extensions/pi-permission-groups/config.json` 回退加载路径。
- 在非精确 Linux 沙箱后端上，为包含 glob 元字符的字面路径输出 `{ path, literal: true }` 条目，并新增有界 glob 探测与包含关系辅助函数。
- 改进 `ai-reviewer` 决策模型（`classifier`）处理：扩展带引号的原因说明、补充通知遥测、强化字符串类型校验，并强制执行硬拒绝与回退原因一致性规则。
- 将 `pi2.nvim` 浮窗提示宽度上限翻倍，并新增基于 `.pi2-subsessions.json` 的父中继发现机制，使 `pi2.nvim` 子会话可继承实时 YOLO / enforce 状态。

## 0.30.0

- 在 `buildSandboxFilesystem` 中，当根目录读取被拒绝或未获批时不再向 `denyWrite` 添加 `"/"`，避免 `@brglng/sandbox-runtime` 中 `denyWrite` 优先于 `allowWrite` 的规则覆盖获批的项目外 `filesystemAccess` 写入授权（及已允许的项目/临时目录写入）。
- 将 `allowRead` 在写入时的解析语义调整为交由其余匹配规则中最具体的规则决定，若无其余规则匹配则回退为 `review`（不再直接硬拒绝写入），使配置了 `"/**": "allowRead"` 的策略可以通过 `filesystemAccess` 审批项目外写入，同时保留显式 `deny` 祖先规则（如 `~/.ssh`）的写拒绝保护。

## 0.29.0

- 允许第三方扩展通过 `registerGroup` / `registerGroups` 以及 `"pi-permission-groups:register"` 中的 `groups` 注册多个不可变组，移除单组 `owner` / `createRegistrar` 限制。
- 收紧项目审查器链放宽检查（`allowProjectPolicyLooseningGlobal: false`）：与全局链竞争的项目链必须包含完全相同的审查器且顺序一致，并且每个对应审查器的 `isLooseningGlobal` 均判定为未放宽。
- 将内置 `model-reviewer`（审查器、`/permission-groups ai-reviewer` 子命令、Widget、详情键、审计日志路径、中继事件与模块/符号）重命名为 `ai-reviewer`。
- 更新 `@brglng/sandbox-runtime` 至 `0.0.93`（集成上游 `carderne/sandbox-runtime` `v0.0.83` 的按用户隔离沙箱临时目录修复）。

## 0.28.0

- 移除顶层 `reviewers` 链表配置，改为组内不可变的 `reviewerChains`（`groups.<groupName>.reviewerChains.<chainName>`），将内置 `review` 链（`{ "pi2.nvim": {} }`）移入 `groups.default.reviewerChains`，审查器本身仍保持全局命名空间。
- 支持按声明顺序回退至 `"ask"`（即使审查器名为纯数字也保留 JSON 源码顺序）、`"^"`/`"$"` 链式组合、裸 `<chain>` 解析（`<referencingGroup>.<chain>` → `<globalDefaultGroup>.<chain>` → `default.<chain>`，并在 `allowProjectPolicyLooseningGlobal: false` 下防止项目链放宽全局规则），以及显式 `<group>.<chain>` 目标。
- 修复通过通用回退键（`""`）委托给同类型 `<group>.<type>` 策略时丢失 `exactLiteral` 或未解析裸链/裸类型引用的问题。
- 移除 `model-reviewer` 的 `reviewFileEdits` 配置项（改由独立审查器链实现），在 Widget、工具文本与通知中保留 `<provider>/` 模型前缀（包含带 `/` 的 `responseModel` ID）、将前缀统一为小写 `model-reviewer`，并在无原因可展示时将编辑器上方 Widget 的主状态行置于第二行（第一行留空）。

## 0.27.0

- 禁止在策略规则（`tool`、`userShell`、`sandbox` 及自定义策略类型）中直接指向具名 `<reviewer>`；仅允许使用 `"review"` 调用已配置的审查器链。
- 当省略 `defaultGroup` 时，默认以 `groups` 中声明的第一个组作为该层的默认入口组（仅在未声明 `groups` 或为空时交由下一层决定），并对隐式选中的项目入口组继续执行自定义策略类型放松校验。

## 0.26.0

- 将默认配置文件路径迁移至 `config/permission-groups.json`（同时适用于 `<agent-dir>/config/permission-groups.json` 与 `.pi/config/permission-groups.json`），当新路径不存在时回退读取旧路径 `extensions/pi-permission-groups/config.json`。
- 将裸 `<type>` 目标改为按引用组动态解析（`<group>.<type>` 仍精确指向指定组），并在项目配置省略 `<type>` 时从当前活跃全局组的 `<type>` 继承且保留项目组作为引用上下文。
- 将未声明的 `tool` 与 `sandbox` 规则默认动作由 `ask` 改为 `review`（未认证 SOCKS 端点决策仍保持故障关闭默认 `deny`）。
- 为 `userShell` 支持 `review`、具名审查器以及通过 API 注册的自定义策略类型（省略 `userShell` 时默认指向当前组的 `sandbox`），并拒绝直接或间接路由至 `tool` / `<group>.tool`；同时禁止 `sandbox` 直接或间接路由至 `tool`、`userShell`、`<group>.tool` 或 `<group>.userShell`。
- 在 `pi2.nvim` RPC 模式下，为中继的子代理 `model-reviewer` 审查完成结果发送通知。
- 为 TUI 权限提示框设置受限高度并支持键盘与鼠标滚动、上下滚动指示及标题行截断，防止超长工具信息溢出屏幕；同时在 `pi2.nvim` `__pi_ask__` 浮窗中截断超长工具详情与审查备注。

## 0.25.1

- 将 `model-reviewer` 的 `maxContextBytes` 默认值调整为 `240000`，并移除针对 System One 模型的特殊字节上限处理。
- 调整 `model-reviewer` 编辑器上方 Widget 布局：主状态行显示在第一行，原因显示在第二行，无原因时（包括 `idle` 状态）第二行保持为空行。

## 0.25.0

- 优化 `model-reviewer` 编辑器上方 Widget 的宽度截断逻辑：始终保留右侧的 token 统计、耗时与调用次数在屏幕范围内显示，空间不足时仅截断中间的命令/目标内容。
- 新增 `widgetAutoHide`（布尔值，默认 `false`），并将 `widgetHideDelayMs` 更名为 `widgetIdleDelayMs`（默认 `8000` ms）：审批完成经过 `widgetIdleDelayMs` 后自动回到 `idle` 状态（`widgetAutoHide: true` 时改为自动隐藏）；设为 `0` 时保持显示上次审批结果。

## 0.24.0

- 引入链表式审查器（Reviewer）架构（`review` 动作与顶层 `reviewers` 链），将自动/差异审查与显式 `ask` 分离：内置注册 `pi2.nvim` 审查器（默认 `review` → `pi2.nvim` → `ask`），中继协议显式区分 `pi2DiffReview` 阶段，并在 `@brglng/pi-permission-groups/api` 中扩展第三方审查器注册、子命令注册与 `pi-permission-groups:decision` 终结裁决事件广播。
- 新增内置故障关闭（fail-closed）模型审查器 `model-reviewer`：同时支持对话模型与 Pi 决策（`classifier`）模型（`modelType`、`thinkingLevel`、`minConfidence`、默认 `reviewFileEdits: false`）；支持可配置 token 与 UTF-8 字节双重上下文预算（默认 `maxContextTokens: 500000` 并按模型 `contextWindow` 自动钳制，`maxContextBytes: 250000` 并为 System One 预留问题字节余量）；仅附带与请求相关且脱敏的工具结果；提供防符号链接与 FIFO 攻击的脱敏 `0o600` JSONL 审计日志及 `/permission-groups model-reviewer [audit]` 查看命令；支持通过 `pi.registerToolRenderer` 附着工具结果输出、`pi2.nvim` 普通通知，以及编辑器上方两行 Widget（可配置 `widgetHideDelayMs`、`idle` 状态、有效思考等级 `:<thinkingLevel>` 后缀与子代理状态中继）。
- 为 `PolicyTypeDefinition` 与 `ReviewerDefinition` 新增 `isLooseningGlobal` 回调（未提供时默认故障关闭，覆盖项目叠加与 `defaultGroup` 切换），并新增受 `allowProjectPolicyLooseningGlobal: true` 门控的 `^<reviewer>` / `$<reviewer>` 链表首尾插拔语法。
- 加固运行时鉴权与子代理中继：非 shell 工具命中 reviewer 路由的沙箱时按目标沙箱重新鉴权、异步 review（含公开 `review()`）完成后统一重校验取消/策略/会话版本/CWD、自定义类型沙箱委托保留具名 reviewer、以及在 `approval-relay.ts` 中实现带原子锁与 inode 校验的陈旧 Unix socket 自动恢复。

## 0.23.0

- 在沙箱启用且第三方扩展覆盖了当前活跃的受限工具时，动态注入 `<pi-permission-groups>` 系统提示词段落，引导模型改用对应的 `sandbox_*` 别名并在文件系统约束启用时说明 `filesystemAccess` 用法；随会话中策略切换自动更新，且保留其他扩展对系统提示词的修改。
- 将未命中的 `unixSocket()` 查询默认回落为 `ask`（与 `filesystem` 和 `network` 保持一致），并在 macOS 根目录读取默认为 `ask`（`denyRead`/`denyWrite` 包含 `/`）时允许精确普通文件的 FFF 读取授权。
- 将 `@brglng/sandbox-runtime` 固定为 `0.0.92`（在 macOS 与 Linux 上支持默认拒绝根目录读取并自动放行必需的系统只读路径）。

## 0.22.0

- 将策略配置迁移至单数 `defaultGroup` 与带类型键的 `groups.<group>.<type>` 结构（`tool`、`userShell`、`sandbox`），支持 `<group>.<type>` 目标、同组 `<type>` 简写以及独立的组名/策略类型名命名空间，并对内置、第三方与全局层强制不可变性。
- 移除旧版 `pass` 与 `passRead` 动作：`tool` 与 `userShell` 上的 `allow` 绕过沙箱，路由至 `<group>.sandbox` 受限运行，沙箱资源使用 `allow`/`allowRead`，且交互式审批中的 `Allow` 仅批准单条规则而不绕过沙箱。
- 支持 `userShell: "ask"`（在沙箱约束下进行单次命令审批，子会话自动转发至父会话审批），并将省略或未命中的规则默认回落为 `ask`（`userShell` 默认回落为当前组的 `sandbox`），不再隐式回落到 `default.<type>`。
- 强化路由与平局裁决约束：`tool` 仅可指向 `tool` 或受支持的 `sandbox` 路由，`userShell` 仅可指向 `userShell` 或 `sandbox`，`sandbox` 禁止直接或间接路由到 `tool`/`userShell`（允许在 `network`/`unauthenticatedSocksProxy` 上路由到自定义类型，禁止在 OS 编译的 `filesystem`/`unixSockets` 上使用自定义路由），且 `allowProjectPolicyLooseningGlobal` 仅作用于终结规则之间的平局并保证三方平局与遍历顺序无关。
- 新增第三方扩展 API（`@brglng/pi-permission-groups/api` 与 `pi.events` 的 `pi-permission-groups:ready` / `pi-permission-groups:register`），支持按 `owner` 限制每扩展最多注册一个组、延迟注册校验失败自动回滚、`getActivePolicy()` / `getEnforcement()` / 故障关闭的 `getLiveEnforcement(signal?)`，以及 `/permission-groups` 斜杠命令对扩展注册类型的支持。
- 将扩展许可证更换为 `MITNC-1.0`（MIT + NO CLAUDE License）。

## 0.21.0

- 将 `userShell` 提升为顶层 `/permission-groups` 作用域（`/permission-groups userShell yolo|enforce`，取代 `sandbox userShell`），并在 `userShell enforce` 启用时依然遵循配置的 `userShell: "allow"`。
- 统一沙箱文件系统审批提示文案为 `Allow read from` 与 `Allow read and write in`。
- 在 `/permission-groups` 会话规则更新通知中显示更新后的目标与动作（例如 `Permission rule updated for this session: tool bash -> allow.`）。
- 更新 npm 包描述与关键词，并将 `@brglng/sandbox-runtime` 固定为 `0.0.91`。

## 0.20.1

- 在 `README.md` 与 `README.zh-CN.md` 中更明确地说明 `allow` 与 `pass` 的判定语义（`allow` 允许并在当前规则终止判定；`pass` 允许当前规则并继续流向后续规则）。

## 0.20.0

- 移除 `filesystemAccess` 请求中的 `reason` 字段（仅保留 `path` 与 `kind`），并同步更新沙箱重试指引与文档。

## 0.19.0

- 禁止将 `userShell` 解析为 `ask`（命中时抛出 `PolicyConfigurationError`），将省略的 `userShell` 默认回落为 `pass`（强制启用沙箱），并移除操作员 shell 的命令审批弹窗。
- 新增保留的沙箱文件系统动作 `passRead`（读取解析为 `pass`、写入解析为 `deny`），允许在工具和沙箱资源的 `""` 回退键上直接使用终端动作，在 `extensions/default-config.json` 中默认放行 `/tmp`，并将内置读取／搜索工具规则（`read`、`grep`、`find`、`ls`、`ffgrep`、`fffind`）设为 `"pass"`。
- 改进权限审批提示：为支持参数匹配的工具新增独立的整工具会话授权选项（`[l]` `Allow \`<tool>\` in this session`，不绕过沙箱和 `deny` 规则），将不支持参数匹配工具的 `Allow in this session` 更名为 `Allow \`<tool>\` in this session`，在所有权限提示中用反引号包裹 `<tool>` 和 `<path>`，将 `read` 提示精简为路径与行范围，并干净返回已批准的 Pi2 差异审查结果。

## 0.18.2

- 移除 `extensions/permission.ts` 中所有工具拒绝路径上的 `terminate: true`（包括策略拒绝、沙箱拒绝、沙箱访问审批、参数校验错误及 Pi2 差异审查拒绝），避免工具被拒绝后终止当前轮次而必须等待用户输入才能继续。

## 0.18.1

- 在沙箱启用且未接管原名 `edit`／`write` 工具时，重定向至 `sandbox_edit`／`sandbox_write` 不再设置 `terminate: true`，避免终止当前轮次导致模型无法自动改用沙箱别名继续执行。

## 0.18.0

- 将 `""` 作为通用权限组回退键，适用于全部四个 `sandbox` 资源映射（`network`、`filesystem`、`unixSockets`、`unauthenticatedSocksProxy`）及所有 `tools.<tool>` 参数映射（路径工具、命令工具与 `codemode`），支持组回退与兜底规则在同一对象中共存（例如 `"filesystem": { "": "default", "/**": "allowRead" }`）；在顶层 `tools` 中 `""` 等价于 `"**"`；移除旧版重载在 `"*"`／`"**"` 上的具名回退特例。
- 将 `sandbox` 资源中的 `*` 与 `**` 语法与 `@brglng/sandbox-runtime` 对齐：对象形式的 `sandbox.network`（以及 `sandbox network` 会话规则）仅允许将裸 `"*"` 用于 `"deny"`，并将 `default-config.json` 中的 `sandbox.network` 改为字符串简写 `"pass"`；支持以 `/**` 结尾的后端文件系统 glob（如 `src/*/**`）并移除解析阶段的 Linux 富 glob 拒绝检查；拒绝 `unixSockets` 与 `unauthenticatedSocksProxy` 中的裸 `*`／`**`，并补充各平台（macOS、Linux/Android、Windows）键语义文档。

## 0.17.0

- 支持在对象形式的 `sandbox` 中为各个资源（`network`、`filesystem`、`unixSockets`、`unauthenticatedSocksProxy`）单独配置简写字符串（`allow`、`deny`、`ask`、`pass` 或可见的权限组名；`filesystem` 同时接受 `allowRead`），语义等同于对应资源的兜底键或具名回退键，并在解析阶段拒绝非文件系统资源上的 `allowRead`。

## 0.16.0

- 移除全局 `config.json` 顶层的 `trustedPi2Installation` 配置项与启动时预固定逻辑，改为按需从 `info.sourceInfo.path` 自动发现并固定位于工作区之外的配套搜索扩展入口（`grep`、`find`、`fffind`、`ffgrep`、`fff-multi-grep`），校验规范路径普通文件并在篡改时撤销信任（缺失 `sourceInfo.path` 时回退到全局 `@ff-labs/pi-fff`），自动支持晚于 `pi-permission-groups` 加载或动态注册工具的配套扩展。

## 0.15.1

- 恢复 `fff-multi-grep` 工具名（撤回误改的 `fff_multi_grep`），并对所有 FFF 工具（`fffind`、`ffgrep`、`fff-multi-grep`）按工具注册表存在性进行检查：仅当对应工具实际注册在 Pi 工具注册表中时才提供支持、别名与受限路由。

## 0.15.0

- 支持字符串形式的 `sandbox` 终端动作（`allow`、`ask`、`deny`、`pass`）与组引用，将 `userShell` 移至权限组顶层，省略的资源键默认回落到 `ask`（省略的项目沙箱键回落到全局 `defaultGroup`），使用 `/` 或 `/**` 表示全文件系统委派，并将 `allowProjectPolicyLooserThanGlobal` 重命名为 `allowProjectPolicyLooseningGlobal`。
- 在内置 `default` 组中默认拒绝常见的代理认证文件与敏感凭据路径。
- 改进权限提示选项：为基于路径的工具规则提供路径感知的会话授权（`Allow <tool> in <path> in this session`、`<dir>/*`、`<dir>/**`），并将沙箱文件系统审批拆分为只读与读写选项（`Allow read from <path>`、`Allow read and write for <path>` 及其会话和 `<dir>/*`、`<dir>/**` 变体），自动隐藏不可用或被策略拒绝的选项，并全部采用小写助记快捷键。
- 在长命令或长文件预览时保持 TUI 权限提示可见（支持裁切、滚轮滚动与点击展开／折叠），将文件系统执行直接委派给沙箱后端而不做预检查，将 `fff-multi-grep` 重命名为 `fff_multi_grep`，并固定 `@brglng/sandbox-runtime` `0.0.90`。

## 0.14.1

- 对所有策略解析为 `ask` 的 `filesystemAccess` 请求，先在扩展中向用户提示审批，再编译沙箱配置（包括 `{ path: "/", kind: "read" }` 根目录只读授权），并将可表达性检查延后至沙箱编译器／执行器阶段，使失败时返回完整的重试引导。
- 将不支持资源（`tools`、`sandbox.userShell`、`sandbox.network`、`sandbox.unixSockets`、`sandbox.unauthenticatedSocksProxy`）上的 `allowRead` 校验从配置解析阶段移至最终判定阶段（抛出 `PolicyConfigurationError`），使被遮蔽或不可达的 `allowRead` 规则不会导致配置加载失败。
- 使 `sandbox-policy.ts` 与 `policy.ts` 中的沙箱文件系统 glob 解析与当前运行平台上的 `@brglng/sandbox-runtime` 行为一致（POSIX 字符类、无效或未闭合方括号按字面处理、macOS 上 `deny`／`ask` glob 涵盖子树且不放宽读取授权，以及 Windows 上方括号按字面处理）。
- 修复沙箱 `filesystemAccess` 审批提示中 **Deny with Reason**（Pi TUI／选择器的 `ctx.ui.input` 输入框）以及 `pi2.nvim` 的 `ask` 浮窗自定义拒绝理由未生效的问题，在 `sandbox_*` 别名不可用时返回清晰区分的具体原因，并让 `sandbox_write` 与 `sandbox_edit` 复用第三方 `write`／`edit` TUI 预览渲染器（如 `pi-tidy`）。

## 0.14.0

- 无论原名工具归属如何，始终为全部 11 个受支持的工具提供 `sandbox_*` 别名（新增 `sandbox_read`、`sandbox_write` 与 `sandbox_edit`）。仅在工具由 Pi 内置提供（`builtin`）时接管原名工具，保留第三方覆盖实现，并将未接管的原名工具调用重定向到对应的 `sandbox_*` 别名及其注册参数结构。
- 在 macOS 和 Linux 上呈现完整的沙箱执行器诊断信息（错误码、失败路径或 Linux 路径提示、完整错误消息、包含 `filesystemAccess` 的注册参数结构以及部分副作用警告），包括沙箱内 shell 命令以非零状态退出时；仅在 `pi2.nvim` RPC 会话中显示 `pi2.nvim` 原生 Bash 特性提醒。
- 在扩展中请求 `filesystemAccess` 审批，并将获批请求直接交给沙箱执行器，不做审批前的编译预检；允许 `grep` 和 `find`（内置实现与 `pi2.nvim` 配套搜索）请求任意允许询问的 `filesystemAccess` 路径，并允许 `write` 请求父目录写入路径。
- 在 Linux 与 macOS 上同时启用 `pi2.nvim`（`sandbox_find`、`sandbox_grep`）与 `@ff-labs/pi-fff`（`sandbox_fffind`、`sandbox_ffgrep`、`sandbox_fff-multi-grep`）配套工作者进程，并在检测已注册的 FFF 工具时不检查工具来源。
- 固定 `@brglng/sandbox-runtime` `0.0.89`，移除非上游的 `supportsProbeFreeSandboxExecution` 检查，从内置 `default` 组移除 `"/**": "allowRead"`（同时允许用户／项目配置显式添加 `"/**": "allowRead"` 作为只读根目录基线），并将内置 `network` 与 `unixSockets` 默认动作调整为 `pass`。
- 将受信任的 `pi2.nvim` 安装路径配置移至全局 `config.json` 顶层的 `trustedPi2Installation`。

## 0.13.0

- 同时在原名和别名下对内置 Bash、PowerShell 及搜索工具实施沙箱隔离。仅在工具发现完成后包装 Pi 报告为内置的工具；保留可识别的 Pi2 及其他扩展覆盖实现，并在启用沙箱但无法保护原名入口时要求使用别名。
- 将原名工具与别名的文件系统审批分开管理。对请求多个路径的 shell 调用，仅对每个需要征求同意的不同路径逐一审批，不对已放行路径重复提示。
- 在授权请求的目录后，保留内置 `ls` 的条目与输出限制。报告受限 shell 的退出状态与独立输出流，不重新执行命令；原生搜索仅报告状态，不暴露原始搜索输出流。
- 要求沙箱运行时 0.0.86。对受管理的无身份验证 SOCKS 监听器，应用同等或更具体的网络规则控制监听器访问，将会话授权限定到匹配规则范围，并单独授权目标地址。

## 0.10.0

- 将 `default` 保留给不可修改的内置策略。通过 `defaultGroup` 选择具名权限组；项目组可回退到全局组，但不可重新定义它们。**迁移说明：** 将自定义 `default` 规则移至具名组并显式选择该组。
- 要求每个权限组在 `allowedEnvironmentVariables` 中列出其路径 glob 展开所使用的环境变量。相对项目的 glob 现在只匹配解析后位于项目内的目标，不匹配跳出项目的符号链接。
- `sandbox_bash` 统一采用 Pi 的内置 Bash 接口（包括在 Pi2 中），不再支持 Pi2 特有的 Bash 任务控制。当启用沙箱且原名工具被阻止时，请使用对应的沙箱别名。
- 为受保护的内置 `read`、`write` 和 `edit` 保留可配置的权限与审批，其 `pass` 与获批 `ask` 入口继续执行文件系统检查。启用文件系统强制执行时，实时注册表中检测到的第三方覆盖会被阻止（该机制假设注册稳定，不验证底层分发身份）。
- 保持已接受的 Pi2 文件差异审查受会话准入约束，并在关闭文件系统强制执行时对替换文件工具使用常规审批。

## 0.9.0

- 新增 `sandbox_bash`、`sandbox_grep`、`sandbox_find` 与 `sandbox_ls`，但不接管原名工具。**迁移说明：** 原名工具遵循常规权限策略，可能在操作系统沙箱外运行；需要隔离时请使用别名。
- 配置受信任的 Pi2 安装路径后，在独立沙箱中管理后台 Bash 任务并提供独立任务控制；任务清理遵循标准进程组保证，而非整棵任务树保证。
- 在受限 macOS 工作者进程中复用受信任的 Pi2 与 FFF 搜索工具。递归搜索可能暴露被拒绝的文件名或计数；`sandbox_ls` 在格式化前过滤被拒绝条目。Linux 上配套搜索按安全失败原则拒绝执行。
- 要求运行时 0.0.84 以提供经验证的 Linux／macOS 引导机制与精确 macOS 配套规则；无法保证这些条件时按安全失败原则拒绝启动，包括缺少受信任 Linux 引导机制的 Android／Termux 环境。

## 0.8.0

- 代理的 `bash` 与操作员的 `!`／`!!` 默认在操作系统沙箱中运行，要求 `@brglng/sandbox-runtime` 0.0.83 与可用的平台后端。不支持的后端或无法表达的规则按安全失败原则拒绝执行，不会回退到无沙箱 shell。原生文件工具检查请求路径；搜索工具仅检查起始范围，不逐个检查结果。
- 将常规工具的 `allow` 规则迁移为 `pass`，以跳过工具审批提示同时保留沙箱检查；仅在明确需要绕过时保留 `allow`。获批的工具 `ask` 仍应用沙箱。内置工具策略仅对 `read` 使用 `pass`，其他工具默认 `ask`。
- 将 `/permission-groups enable|disable` 替换为 `enforce|yolo`，支持按会话分别开关工具、文件系统、网络与操作员 shell 的强制执行。将权限组的 `sandbox.userShell` 设为 `false` 可在策略中为操作员 shell 关闭沙箱，而不影响代理 `bash`。
- 新增按组配置的文件系统、域名、Unix 套接字与无身份验证 SOCKS 规则（包含文件系统 `allowRead`）以及会话规则覆盖；新增 `sandbox_request_access` 以在不修改策略文件或覆盖拒绝规则的前提下，为 Bash 申请精确的一次性或会话文件系统授权。
- 运行中及新建的本地子代理遵循根会话当前的规则与强制执行模式。确认后的会话授权按原范围共享；一次性授权仅限当前调用。请重启既有 Pi 会话以保证父子会话采用相同中继协议。
- 运行时 0.0.83 支持网络未强制执行时的 Linux 仅文件系统包装、精确 macOS Unix 套接字授权，以及内置监听器按目标范围授权的无身份验证 SOCKS；常规网络授权仍适用于这些 SOCKS 连接。

## 0.7.0

- 将受支持的本地无头 Pi 子代理权限请求转发到交互式父会话。没有可用审批路由时按安全失败原则拒绝，会话授权仅保留在发起请求的子会话内。
- 使转发审批提示与 Pi TUI 和 `pi2.nvim` 中的直接审批提示保持一致（含 TUI 单键快捷键）。转发的 `pi2.nvim` 文件审查使用一次性快照，且仅授权原始提议。
- 新增全局配置 `approvalTimeoutMs` 控制转发请求超时，默认 `0`（不超时）；取消或断开连接均会阻止授权。

## 0.6.1

- 修复大型工作区中项目本地 `grep` 与 `ffgrep` 被误拒的问题。在单次判定内复用文件系统观察结果，取消遍历上限；跳过规则 glob 中的循环符号链接分支，而请求路径本身因符号链接循环无法解析时仍按安全失败原则拒绝。

## 0.6.0

- 随扩展提供 `extensions/default-config.json` 作为内置策略，并在 README 中链接。内置策略与文件策略共用同一套解析器和匹配器，且仅在两级配置均未判定时生效。
- 将内置文件系统检查替换为常规路径 glob。读取和搜索的 `./**` 兜底规则不再要求路径已存在或符号链接目标留在项目内；如依赖旧检查行为，请审查默认规则并添加显式策略。

## 0.5.0

- 支持有序 `tools` 数组以表达按工具例外与兜底规则；既有 `tools` 对象保留按具体程度匹配的语义。
- 按完整源码字面值（含空白与换行）匹配 `codemode` 策略键。
- 将会话授权范围限定到工具与精确路径、命令或源码（适用时）；其他工具则按工具名授权且忽略参数。已有策略拒绝仍优先。
- 新增当前会话的 `/permission-groups enable|disable` 命令，默认启用并在会话启动或重载时重置。
- 改进 Pi TUI 与 `pi2.nvim` 的审批预览与布局，并将原生编辑错误转发给模型。

## 0.4.1

- 将文件和搜索工具的会话审批限定到同一工具与路径，其他工具保持完整输入匹配。
- 允许内置 FFF 搜索在路径为空或 glob 过滤器的字面目录前缀可验证位于项目内时放行。
- 将 `pi2.nvim` 的 `ask` 浮窗自由文本回答直接用作拒绝理由，不再二次提示；标准 Pi 选择器保留独立的「Deny with Reason」选项。

## 0.4.0

- 对常规权限提示改用 `pi2.nvim` 原生 `ask` 浮窗，要求支持该浮窗的 `pi2.nvim` 版本，不提供旧版回退。
- 在 `pi2.nvim` 之外保留标准 Pi 选择器，对 `write` 与 `edit` 保留 `pi2.nvim` 差异审查；取消或无效回复均不授予权限。

## 0.3.1

- 仅依据 `path` 判定内置搜索工具；省略路径时默认使用当前项目目录，即使提供了游标也不例外。
- 补充具名组回退与 `pi2.nvim` 集成文档，并验证相对 `read`、`write`、`edit` 路径均以 Pi 工作目录为基准解析。

## 0.3.0

- 当配置策略未作判定时，默认对 `codemode` 使用 `allow`。
- 在文件系统 glob 匹配的两侧跟踪符号链接（包含中间跳与通配符分支），同一策略范围内通过链接触达的冲突 `deny` 优先。
- 在配置的路径 glob 中展开 `${NAME}` 与开头的 `~`，不对原始工具参数、工具名 glob 与命令 glob 做替换。
- 支持为 `grep`、`find`、`fffind`、`ffgrep` 和 `ls` 的范围配置路径 glob 映射；默认放行可验证的项目本地范围（`ls` 仅放行目录）、拒绝凭据路径、对项目外或不确定范围使用 `ask`；`fff-multi-grep` 保持仅支持整工具策略。
- 移除共享 `filesystem` 映射，改为在 `tools.read`、`tools.write`、`tools.edit` 中分别配置路径 glob；旧版 `filesystem` 与 `fallback` 键视为无效配置。
- 内置 `read` 拒绝常见凭据路径，并在 realpath 检查后放行项目内已存在的普通文件；无法验证的读取及所有 `write`、`edit` 和其他调用默认 `ask`。

## 0.2.0

- 移除按组回退行为，忽略旧版 `fallback` 值（含图校验阶段）；实际规则仍拒绝缺失的组引用与循环引用。
- 具名组无法判定时给出警告，并回到当前作用域的 `groups.default` 继续按优先级匹配；保留具名组优先级与初始嵌套未命中回落到文件系统规则的行为。
- 两级作用域均未判定时，对 `read`、`write`、`edit` 拒绝常见凭据路径，其余全部 `ask`（词法检查，不跟踪符号链接或解析命令）；信任与显式全局拒绝行为不变。
- 常规权限提示统一使用标准 Pi 选择对话框，忽略 `PI_PERMISSION_GROUPS_PI2_PICKER`；对写入和编辑保留 Pi2 差异审查。

## 0.1.0

### 需求

- 以 `@brglng/pi-permission-groups` 发布单个 Pi 扩展。
- 以全局与受信任项目的 JSON 配置替代硬编码权限规则，支持具名组、回退以及终端 `allow`、`deny`、`ask` 判定。
- 匹配工具名、`read`／`write`／`edit` 的文件路径以及 `bash`／`powershell` 的原始命令行（不解析 shell 语法）。
- 支持一次性与会话审批、附理由拒绝、Pi2 差异审查，以及在交互式 UI 可用时处理子调用请求。

### 策略设计

- 在会话启动和重载时加载 `<agent-dir>/extensions/pi-permission-groups/config.json`，以及（对受信任项目）`.pi/extensions/pi-permission-groups/config.json`。每个作用域从 `groups.default` 独立解析；项目判定优先，但不得覆盖全局 `deny`（除非全局配置设置 `allowProjectOverrideGlobalDeny: true`）。
- 依次检查工具规则、文件工具的 `filesystem`、权限组 `fallback`。未命中默认 `ask`；无效配置、未知引用和循环按安全失败原则拒绝。
- 精确匹配优先；匹配 glob 按完整 `**` 段更少、其他通配符更少、字面字符更多排序，配置顺序打破平局；对原始参数使用 Node 的 POSIX glob。

### 集成与职责划分

本仓库负责 Pi 扩展、Node 回归测试与 npm 清单；dotfiles 仓库负责 Pi2 启动器、自定义 Lua 选择器、RPC 路由与无头 Lua 测试。不要在 Lua 配置中重新引入同目录扩展或显式权限 `-e`。

扩展会串行化权限判定（含可选拒绝理由与完整差异审查），并在检查策略前校验编辑／写入输入。JSON 规则按作用域独立解析，文件位置、权限组解析与全局拒绝覆盖见 README.md。终端 `allow` 跳过交互审查（含 Pi2 差异审查）且无需 UI；`ask` 需要可用 UI；常规会话授权保存完整输入快照并在 `session_start` 时重置。

仅当 `ctx.mode === "rpc"` 且 `PI_NVIM_SCOPE_FILE` 非空时（Pi2 为包括子代理在内的 RPC 进程提供）使用 Pi2 差异协议。单纯的 `Accept` 绝不授权差异写入；结构化接受会汇报前端已完成的工作并阻止原工具调用以避免二次写入；顶层调用通过 `message_end` 钩子将已接受结果标记为成功。

常规菜单在标准 Pi2、其他 RPC 客户端与 TUI 中均保持可读；仅带 `PI_PERMISSION_GROUPS_PI2_PICKER=1` 的 Pi2 RPC 进程会收到保留空白的带标记标题。dotfiles 启动器仅为已配置的启动设置该标志，其诊断模式在不加载扩展代码的前提下解析扩展路径。迁移后请重启既有 Pi2 会话以清除旧扩展的缓存路径。

### 限制

会话审批不持久化，无头子进程没有审批中继。这不是操作系统级安全边界：它只覆盖到达 Pi `tool_call` 钩子的调用，不约束扩展、已放行工具或子进程执行的任意操作；规则检查原始参数而非规范路径或命令效果；Pi2 环境变量标记只用于选择前端协议，并非身份认证；没有响应 UI 客户端的 RPC 无法完成交互审批。

### 验证

- 在本仓库运行 `npm test` 与 `npm pack --dry-run`（模拟测试不要求已通过 npm 安装 Pi）。
- 在 dotfiles 根目录运行 `nvim --headless -u NONE -i NONE -l config/nvim/tests/pi2-permission-routing.lua` 与 `config/nvim/tests/pi2-permission-select.lua`，并确认启动器诊断 `--list-extensions-json` 通过全局 Pi 设置列出 `extensions/permission.ts`。
- 发布前在临时文件上手工冒烟测试 Pi TUI 与 Pi2 差异审查的接受／拒绝，检查与其他权限扩展的策略重叠，并验证与目标 Pi／Pi2 版本的兼容性。
