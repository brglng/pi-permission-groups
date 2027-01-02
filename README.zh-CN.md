# @brglng/pi-permission-groups

[![CI](https://github.com/brglng/pi-permission-groups/actions/workflows/release-validation.yml/badge.svg)](https://github.com/brglng/pi-permission-groups/actions/workflows/release-validation.yml)
[![npm](https://img.shields.io/npm/v/%40brglng%2Fpi-permission-groups)](https://www.npmjs.com/package/@brglng/pi-permission-groups)
[![Pi Package](https://img.shields.io/npm/dm/%40brglng%2Fpi-permission-groups?label=Pi&color=blueviolet)](https://pi.dev/packages/@brglng/pi-permission-groups)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

[English](README.md) | **简体中文**

[Pi](https://pi.dev) 权限控制扩展：

- **细粒度工具调用权限：** 精确控制哪些工具调用自动放行、进入审查、需要人工审批或直接拦截，支持按工具名、参数模式与沙箱资源匹配。
- **[灵活策略规则与组回退](#配置)：** 将内置默认策略、全局策略、受信任项目策略与临时会话规则自由组合为具名权限组，支持在任意层级委派与回退，并跨分支按具体程度裁决。
- **[沙箱](#沙箱)：** 基于 macOS Seatbelt 或 Linux bubblewrap，隔离 Agent 的 Shell 与搜索工具以及手动执行的 `!` / `!!` 命令。
- **模型主动申请沙箱权限：** 启用沙箱强制执行时，遇到路径、Unix 套接字或无认证 SOCKS 代理受限或需要改用沙箱别名不会终止当前轮次，而是返回分级结构化诊断与引导，使模型可以携带 `sandboxAccess` 沙箱权限参数主动申请或改用对应的 `sandbox_*` 工具重试。
- **[审查器链](#审查器reviewers)与内置 [AI 审查器](#内置-ai-reviewer)：** 在各权限组内（`groups.<groupName>.reviewerChains`）声明不可变的具名审查器链，按配置顺序回退至 `"ask"` 并支持 `"^"`/`"$"` 链式组合；内置 `"default.review"` 链与故障关闭的 `ai-reviewer`（支持普通对话模型与 Pi 决策/分类模型、脱敏审计日志及实时状态展示）。
- **[pi2.nvim](#pi2nvim-集成) 集成：** 可在 Pi 的 TUI 中直接审批，或在 `pi2.nvim` 中原生审查文件差异与审批浮窗。
- **[扩展 API](docs/extension-api.zh-CN.md)：** 支持注册自定义策略类型、不可变权限组、自定义审查器与 `/permission-groups` 子命令，并查询实时策略/强制执行状态或订阅终结裁决事件。

## 目录

- [安装](#安装)
- [配置](#配置)
- [斜杠命令](#斜杠命令)
- [沙箱](#沙箱)
- [审批](#审批)
- [子 Agent 审批](#子-agent-审批)
- [审查器（Reviewers）](#审查器reviewers)
- [pi2.nvim 集成](#pi2nvim-集成)
- [第三方扩展 API](#第三方扩展-api)
- [更新日志与许可证](#更新日志与许可证)
- [致谢](#致谢)

## 安装

**环境要求：** Node.js 22.19 或更高版本，以及兼容的 Pi。

### 快速开始

1. 任选以下一种方式安装（不要重复安装多份）：
   - **npm：** `pi install npm:@brglng/pi-permission-groups`
   - **本地代码库：** `pi install /absolute/path/to/pi-permission-groups`，或将该路径加入 `~/.pi/agent/settings.json` 的 `packages` 中。
2. 开箱即可直接使用[内置策略](#内置策略)；如需自定义，可添加[全局策略或受信任的项目策略](#配置)。
3. 使用[受保护的原生工具或沙箱别名](#沙箱)在沙箱中运行 Agent 的 Shell 和搜索调用，并用 [`/permission-groups`](#斜杠命令) 做当前会话的临时调整。

## 配置

关于所有配置项的键名、类型、默认值与校验规则的完整说明，请参阅 [配置参考（docs/configuration.zh-CN.md）](docs/configuration.zh-CN.md)。

策略文件存放在以下两个位置：

| 层级 | 路径 | 说明 |
| --- | --- | --- |
| 全局 | `~/.pi/agent/config/permission-groups.json` | 若设置了 `--agent-dir` 或 `PI_CODING_AGENT_DIR`，则以其代替 `~/.pi/agent`。 |
| 项目 | `.pi/config/permission-groups.json` | 相对于 Pi 当前工作目录；仅在 Pi 信任该项目时加载。 |

这两个文件会在会话启动和 `/reload` 时读取。文件不存在不会报错，但如果策略文件格式无效或无法读取，扩展会拦截工具调用并报告配置错误。

**规则判定流程：**

1. **会话规则优先：** 只要命中了临时会话规则，就一定覆盖配置文件中的规则。
2. **入口组选择：** `defaultGroup` 指定当前生效的入口组（省略时默认使用 `groups` 中声明的第一个组）：受信任项目的入口组覆盖全局配置的入口组，全局配置再覆盖 `"default"`。评估任意策略类型 `<type>` 时从 `"<defaultGroup>.<type>"` 开始（例如 `default.tool`、`default.userShell`、`default.sandbox`）。若项目定义的组省略了某个 `<type>`，则自动路由到全局的 `<type>`（并保留该项目组作为引用方组）。
3. **同类型可达分支按具体程度裁决：** 在同一策略类型内，会沿同类型 `<group>.<type>` 引用递归遍历，并将所有可达且命中的候选结果按具体程度统一比较，最具体的规则胜出（哪怕另一条更宽泛的规则是 `deny`）。跨类型引用（例如 `tool` 规则指向一个 `<group>.sandbox` 策略）对发起类型来说就是终结结果——最先到达的跨类型目标胜出，而更具体的同类型规则仍优先于较宽泛的跨类型路由。如果没有任何规则命中（或非项目 `defaultGroup` 省略了该策略类型），未声明的 `tool` 与 `sandbox` 规则默认回退为 `review`；`userShell` 默认回退为 `sandbox`（即当前组的 `sandbox` 策略，若未定义则为空沙箱且未声明资源默认 `review`）；未配置 `defaultTarget` 的自定义类型省略时默认回退为 `ask`。全局组除非显式引用，否则绝不会隐式回退到 `default.<type>`。
4. **具体程度相同时的决胜顺序：**
   - **动作 / 路由优先级：** `deny` > `ask` > `review` > 跨类型策略路由（如 `"default.sandbox"`）> `allow` / `allowRead`（在 `sandbox` 的 `filesystem` 中，`allowRead` 与 `denyWrite` 读取时均解析为 `allow`；写入时 `allowRead` 交由其余匹配规则中更具体者决定，若无其余规则匹配则回退为 `review`，而 `denyWrite` 直接解析为 `deny`，不再检查其他策略）
   - **层级优先级：** 项目 > 全局 > 内置 / 第三方（按该条规则本身定义在哪个层级计算，而非它所属的目标在哪里被引用）
   - **遍历顺序：** 若以上仍完全相同（以及同等具体程度的跨类型路由竞争），则按稳定的遍历顺序决定。
5. **允许项目规则放宽全局策略：** 当受信任的 Pi 项目配置放宽了全局策略时，Pi 会在启动会话时弹出确认（支持 TUI 与 `pi2.nvim` 的 `ask` 浮窗），并在批准后将解析后的项目绝对路径以及全局配置和项目配置各自的 SHA-256 哈希写入 `~/.pi/agent/state/permission-groups/trusted-projects.json`（若设置了 `PI_CODING_AGENT_DIR`，则写入 `<PI_CODING_AGENT_DIR>/state/permission-groups/trusted-projects.json`）。在当前哈希受信任时，具体程度打平的项目级终结规则可优先于非项目级终结规则（例如同等具体程度下，项目的 `allow` 可以盖过全局的 `ask` 或 `deny`）。若后续任一配置发生变化，Pi 会重新检查：若新配置不再放宽全局策略，则自动更新存储的哈希；否则再次请求用户确认。该机制不会改变全局与内置之间的平局规则，也不影响独立的安全校验和沙箱限制。

配置示例：

```json
{
  "groups": {
    "workspace": {
      "tool": {
        "read": { "private/**": "deny", "docs/**": "sandbox" },
        "write": { "generated/**": "allow" },
        "edit": { "vendor/**": "deny" },
        "bash": { "git status": "allow", "**": "sandbox" },
        "powershell": { "Get-Location": "allow" },
        "list-*": "allow"
      },
      "userShell": "sandbox",
      "sandbox": {
        "network": { "*.example.com": "allow", "private.example.com": "deny" },
        "filesystem": { "": "default.sandbox", "./**": "allow", "./.env": "deny" }
      }
    }
  }
}
```

### 组、策略类型、命名空间与不可变性

`groups` 下的每个条目都声明一个具名**组（group）**，直接将各**策略类型（type）**映射到对应的类型 Schema，并可选地附带 `allowedEnvironmentVariables` 数组：

- **内置策略类型：** `tool`、`userShell`、`sandbox`（策略类型名在所有组之间全局唯一）。
- **策略目标（`<group>.<type>` 与 `<type>` 简写）：** 通过 `"<group>.<type>"` 精确引用指定组的策略（如 `"default.tool"`、`"default.userShell"`、`"default.sandbox"`）。当规则动作写成不含 `.` 的已知策略类型名 `"<type>"`（例如在 `"global.tool"` 或 `"global.userShell"` 中写 `"sandbox"`）时，会动态路由回引用方组的 `"<type>"`（若引用方为项目组且省略了该 `"<type>"`，则继续回退到全局的 `"<type>"`）。组名和策略类型名均不得包含 `.`。
- **独立命名空间：** 组名与策略类型名处于相互独立的命名空间中——你可以定义一个名为 `"tool"` 或 `"sandbox"` 的组，而不会与内置策略类型 `"tool"` 或 `"sandbox"` 冲突。
- **默认入口（`defaultGroup`）：** 省略 `defaultGroup` 时，默认使用 `groups` 中声明的第一个组；若未声明 `groups` 或为空，则把入口选择权交给下一层。如果只是想切换到已经定义好的组，可以省略 `groups`。
- **跨层可见性与不可变性：** 内置策略类型（`tool`、`userShell`、`sandbox`）、内置 `"default"` 组、第三方注册的策略类型与组以及全局组均**不可变**——在后续注册或下层配置中尝试重定义或扩展已有组都会报错。受信任的项目配置可以引用全局、第三方和内置的 `"<group>.<type>"` 目标；全局配置不能引用项目组。
- **路由限制与配置校验：** 重复定义、引用不存在的目标、未知策略类型或循环引用都会触发配置错误。内置 `sandbox` 策略不得路由到 `tool` 或 `userShell`（无论直接还是间接），但可路由到 `sandbox` 或自定义策略类型；`userShell` 策略不得路由到 `tool`（无论直接还是间接），但可路由到 `userShell`、`sandbox` 或自定义策略类型；`tool` 策略只能路由到 `tool` 或 `sandbox`（且仅受支持的沙箱工具才能路由到 `sandbox`）。通过 API 注册的自定义类型由扩展自行校验路由约束，可引用内置或自定义目标。

### 工具规则结果

工具规则可以解析为终结动作（`allow`、`ask`、`deny`）、[审查器链](#审查器reviewers)（`<chain>` 或 `<group>.<chain>`，如 `review`、`default.review`）、同类型 `tool` 组（委托），或跨类型 `sandbox` 组（沙箱执行）。保留动作名（`allow`、`deny`、`ask`、`allowRead`、`denyWrite`）不能用作 `groups` 下的组名：

| 结果 | 含义 |
| --- | --- |
| `allow` | 允许此次调用，并对原名工具**绕过沙箱**。 |
| `<sandbox-group>` | 跳过工具审批，并在该 `sandbox` 组的沙箱约束下**受限运行**（例如 `"default.sandbox"`）。 |
| `<chain>` 或 `<group>.<chain>`（如 `review`、`default.review`） | 交由 `groups.<groupName>.reviewerChains` 中的具名[审查器链](#审查器reviewers)审批，按声明顺序回退并最终落到 `ask`。 |
| `ask` | 跳过审查器直接要求人工审批，通过后继续执行适用的沙箱限制（使用当前 `defaultGroup` 的 `sandbox` 策略）。 |
| `deny` | 在执行前直接拦截。 |

- **沙箱别名（`sandbox_*`）：** 调用 `sandbox_*` 别名本身即显式要求受限执行，因此原始工具上的 `allow` 只会跳过别名的工具审批提示，而不会绕过其沙箱检查。
- **受支持的沙箱路由：** 将工具选择器路由到 `sandbox` 组（在配置文件或 `/permission-groups set tool <tool-pattern> <sandbox-group>` 中）仅对支持沙箱路由的精确工具名有效（`read`、`write`、`edit`、`bash`、`powershell`、`grep`、`find`、`ls`、`fffind`、`ffgrep`、`fff-multi-grep`）——对 `codemode`、任意扩展工具、别名名称或 `*` / `**` 等 glob 指向 `sandbox` 组属于配置错误。如果路由到 `sandbox` 组的工具在调用时没有启用的沙箱路由（例如执行了 `/permission-groups set sandbox.filesystem yolo` 之后），调用会直接报错，绝不会退回到无沙箱执行。

### 参数匹配

给沙箱别名配规则时，请一律写原始工具名（例如写 `grep`，不要写 `sandbox_grep`）。内置、全局、项目和会话这四层的工具规则，全部按原始工具名进行字面匹配或 glob 匹配；直接以别名作为键的规则不会对别名调用生效。

- **字符串形式的规则**作用于整个工具，不检查参数。
- **对象形式的规则**按下表匹配对应参数。
- **会话级授权**始终匹配相同的原始工具名。根据工具类型不同，审批弹窗会提供精确参数授权、目录范围路径授权（`<dir>/*` 和 `<dir>/**`）以及/或整工具授权（``Allow `<tool>` in this session``，绝不绕过沙箱或 `deny` 规则）——详见[TUI 选项与预览](#tui-选项与预览)。

| 工具 | 配置规则（对象形式） | 会话授权选项 |
| --- | --- | --- |
| `read`、`write`、`edit` | 用路径 glob 匹配 `path` | 精确的 `path`、`<dir>/*`、`<dir>/**` 或整工具 |
| `grep`、`find`、`ffgrep`、`fffind`、`ls` | 用路径 glob 匹配 `path` 范围；忽略搜索关键词或模式 | 精确的 `path` 范围、`<dir>/*`、`<dir>/**` 或整工具；忽略搜索关键词或模式 |
| `bash`、`powershell` | 用 glob 匹配原始 `command` 字符串，不做 Shell 语法解析 | 精确完整的 `command`（含空白字符）或整工具 |
| `codemode` | 精确匹配完整 `code`（含空白字符和换行）；源码键为字面量，不是 glob | 精确完整的 `code`（含空白字符和换行）或整工具 |
| `fff-multi-grep` | 用路径 glob 匹配当前工作区（`.`） | 当前工作区（`.`）、`<dir>/*`、`<dir>/**` 或整工具；忽略搜索模式与过滤条件 |
| 其他所有工具 | 不支持参数映射，请使用字符串规则 | 仅整工具（``Allow `<tool>` in this session``）；忽略参数 |

对于搜索工具和 `ls`，省略 `path` 会按 `.` 处理；`ls` 的空字符串路径同样按 `.` 处理。策略规则评估的是搜索范围，而不是工具实际扫描或返回的单个文件。

例如，要在受信任项目中只放行一段精确的 `codemode` 代码，其余调用全部弹窗审批：

```json
{
  "groups": {
    "workspace": {
      "tool": { "codemode": { "text(1);\ntext(2);": "allow" } }
    }
  }
}
```

这样就只会放行这段完全一致的代码，其他 `codemode` 调用仍会提示审批，也不会影响其他工具。

#### 优先级与 Glob 语法

- **`tool` 对象：** 规则键必须是工具名或 glob 字符串，不支持数组。
- **整工具规则：** 像 `"read": "allow"`、`"write": "deny"`、`"read": "default.sandbox"`、`"ffgrep": "ask"` 这类规则无视路径，对整个工具生效。通用沙箱路径规则建议写在 `sandbox` 组里，特定工具的路径 glob 写在 `tool` 组里。
- **具体程度排序：**
  1. **工具选择器：** 精确工具名 > 工具名 glob。
  2. **参数匹配（同一工具选择器级别内）：** 精确参数 > 参数 glob > 整工具规则。
  3. **Glob 具体程度：** `**` 段越少越具体 > 其他通配符越少越具体 > 字面字符越多越具体。
- **Glob 规则说明：** 例如对 `src/private/secret.txt`，`src/private/*.txt` 比 `src/**/secret.txt` 更具体。Glob 统一采用 Node 的 POSIX 匹配规则（哪怕匹配的是原始命令字符串）：`*` 不会跨越 `/`，完整的 `**` 段才会跨目录。如果要写一个能覆盖带 `/` 名称的兜底工具 glob，请用 `"**"`。

#### 路径展开

- **主目录：** 开头的 `~` 或 `~/` 会展开为当前用户的主目录。
- **环境变量：** 在配置文件的工具参数路径 glob 键中，`${NAME}` 会从 Pi 的进程环境变量读取值，但前提是声明该规则的组已在 `allowedEnvironmentVariables` 中显式列出 `NAME`（例如 `"allowedEnvironmentVariables": ["DOCS_ROOT"]` 配合 `"${DOCS_ROOT}/**"`）。
- **校验规则：** `allowedEnvironmentVariables` 默认为空，只接受合法的 Shell 变量名。如果变量未在白名单中、未设置、为空，或值中包含不安全字符（如 glob 元字符），都会报配置错误。
- **展开范围：** 展开只在策略加载时发生，不会改写工具入参、工具选择器、命令键、源码键或沙箱规则。会话路径模式支持 `~`，但不支持 `${NAME}`。

#### 路径与符号链接匹配

相对路径（包括 `read`、`write`、`edit` 的入参）都基于 Pi 的当前工作目录（即当前项目目录）解析。沙箱文件系统规则使用独立的匹配与执行机制。

- **符号链接解析：** 规则侧和入参侧都会同时检查原始路径、中间的符号链接跳点以及最终目标，包括通配符分支内的符号链接。
- **工作区边界：** 项目内的符号链接可以命中项目内的目标（例如存在 `c -> d` 时，`*/e` 可以命中 `d/e`）。但如果项目内的符号链接指向工作区外部，即使按原始拼写也无法获得匹配放行。当然，如果路径本身明确写在工作区外且不涉及越界符号链接，依然可以正常匹配。
- **故障关闭保护：** 通过有效链接触及的 `deny` 规则优先拦截。如果该工具存在任何可能落到 `deny` 或 `ask` 的路径规则，非法路径遍历会直接失败关闭；否则视为不命中路径规则。请求路径中出现符号链接循环时一律失败关闭。

### 策略回退与委托

命中的选择器既可以直接给出终结动作，也可以把这次调用委托给另一个 `"<group>.<type>"` 策略目标：

- **只管可达性，不管优先级：** 引用目标只决定哪些分支可达，不改变最终规则的具体程度排名。如果被委托的分支里没有明确命中的规则，它不会产生任何效果（哪怕对应组定义了沙箱规则）。只有整棵可达树都没命中时，结果才会回退为 `ask`。前述符号链接与非法路径保护依然有效。
- **通用回退键（`""`）：** 使用空字符串 `""` 作为回退项，既可委托给另一个策略目标，也可直接指定回退终结动作：

| 作用域 | `""` 的行为 |
| --- | --- |
| `tool` 策略（顶层工具映射） | 等同于 `"**"`（匹配任意工具名，包括含 `/` 的名称，具体程度同为 `[1, 1, 0, 0]`；值可以是同类型 `<group>.tool` 目标、终结动作或参数映射对象）。 |
| `tool` 参数映射（路径工具、`bash` / `powershell`、`codemode`） | 通用回退。值可以是策略目标或终结动作（`allow`、`deny`、`ask`，或在受支持工具上指向 `<group>.sandbox` 目标；回退具体程度为 `[2]`，与字符串简写平级）。 |
| `sandbox` 资源映射（`network`、`filesystem`、`unixSockets`、`unauthenticatedSocksProxy`） | 通用回退。值可以是 `<group>.sandbox` 目标或终结动作（`allow`、`deny`、`ask`，`filesystem` 还支持 `allowRead` 和 `denyWrite`；回退具体程度为 `[2]`）。 |

- **保留键与直接竞争：** `""`、`"**"` 和 `"*"` 都不能作为组名或策略类型名，纯空白键（如 `"   "`）在任何位置都会被拒绝。`""` 回退在所属作用域内始终可达，它带入的终结规则会与本地规则直接按具体程度竞争——并不是「本地没命中时才去试」。由于 `""` 与路径模式互不冲突，你可以在同一个映射里同时组合委托与根目录规则，比如 `"filesystem": { "": "default.sandbox", "/**": "allowRead" }` 就能在保留内置文件系统基线和凭据保护的同时，让其他未匹配路径变为只读。
- **`*` 和 `**` 仅作模式语法：** 两者都不是特殊的命名回退键：
  - 在 `tool` 规则和命令参数中，`*` 不跨 `/`（匹配含 `/` 的名称请用 `""` 或 `"**"`）。
  - 在 `sandbox` 的 `filesystem` 规则中，`"*"` 和 `"**"` 保持沙箱运行时的 glob 语义（`"**"` 匹配当前工作目录下的文件）。
  - 在 `codemode` 中，除 `""` 外的所有源码键都严格按字面量匹配（包括 `"*"`）。
- **直接复用全局组：** 显式写出 `"<group>.<type>"` 目标即可。对于 `userShell`、简写的 `sandbox` 或简写的 `sandbox` 资源项，直接填目标即可——例如 `"userShell": "default.sandbox"`、`"sandbox": "default.sandbox"` 或 `"network": "default.sandbox"`。

举个例子，假设全局配置如下（无项目策略、无符号链接）：

```json
{
  "groups": {
    "workspace": {
      "tool": {
        "write": {
          "docs/index.md": "generated.tool",
          "docs/generated/**": "generated.tool",
          "docs/*.md": "ask",
          "docs/**": "deny"
        }
      }
    },
    "generated": {
      "tool": { "write": { "docs/generated/**": "allow" } }
    }
  }
}
```

| `write` 路径 | 判定结果 | 原因 |
| --- | --- | --- |
| `docs/generated/index.md` | `allow` | 终结规则 `docs/generated/**` 比 `docs/**` 更具体。 |
| `docs/index.md` | `ask` | `generated` 中没有匹配项，而 `docs/*.md` 比 `docs/**` 更具体。 |
| `docs/archive/index.md` | `deny` | 只命中了 `docs/**`。 |
| `notes.txt` | `review` | 没有任何可达的终结规则命中。受保护工具在审查/弹窗前还会先检查文件系统策略。 |

### 内置策略

不可修改的[内置配置](extensions/default-config.json)定义了 `default.tool`、`default.userShell` 和 `default.sandbox`，会在两个配置文件都未定义组且未覆盖 `defaultGroup` 时启用，也可以通过显式委托进入。其中可选的已验证 Unix 套接字规则和托管 SOCKS 监听规则，不会隐式授予其他沙箱组。

| 工具（`default.tool`） | 默认判定 |
| --- | --- |
| `read`、`grep`、`find`、`ls`、`ffgrep`、`fffind` | 路由至 `default.sandbox`（跳过工具审批，在 `default.sandbox` 约束下运行）。 |
| `codemode` | `allow`；扩展本身不会对 `codemode` 调用加沙箱。 |
| `write`、`edit`、`fff-multi-grep` 及其他原始工具 | `review`。 |

`default.userShell` 为 `"sandbox"`（将手动执行的 `!` / `!!` 命令路由至 `default.sandbox`，或在被其他组委托时路由回引用方组的 `sandbox`）。沙箱别名继承对应原始工具的策略。

- **内置沙箱基线（`default.sandbox`）：** 路由至 `default.sandbox` 只跳过工具审批，不跳过适用的沙箱检查。启用沙箱时，`default.sandbox` 的行为如下：
  - 对项目子树放行读写（`"./**": "allow"`），其余路径默认 `review`——包括 `/tmp`（macOS 上含 `/private/tmp`）——明确拒绝的凭据路径（如 `./.env`、`./.netrc`、`~/.ssh`）除外，除非用户或项目组显式配置了 `"/tmp": "allow"`、`"/**": "allowRead"`，或手动批准了根目录读取授权。
  - 将 `"network"` 设为 `"review"`，使未另行匹配的出网目标经由当前 `review` 链审批（并最终回退至交互确认），而不是自动放行。
  - 仅在主目录 `~/.ssh` 的拒绝规则中开出精确的 `denyWrite` 例外（`config`、`authorized_keys`、`known_hosts`、`allowed_signers` 及常见 `.pub` 公钥文件）。每个 `~/.ssh` 例外都要求配置路径上存在真实普通文件，且不能是符号链接或硬链接。项目内的 `.ssh` 仍保持拒绝，除非它本身就是主目录的 `.ssh`。
  - 为 `git commit` 与 `git push` 读取的非凭据 Git 配置与系统级 SSH 客户端配置文件提供只读（`allowRead`）放行（`~/.gitconfig`、`~/.config/git/config`、`~/.config/git/ignore`、`~/.config/git/attributes`、`~/.gitignore`、`~/.gitignore_global`、`~/.gitattributes`、`/etc/gitconfig`、`/etc/ssh/ssh_config`、`/etc/ssh/ssh_config.d`、`/etc/ssh/ssh_known_hosts`），同时保持 `~/.git-credentials`、`~/.config/git/credentials` 与 SSH 私钥拒绝（并对内置 `allowRead` 施加通用安全护栏：若涉及硬链接、特殊文件、循环符号链接，或解析目标落入任意非根受限路径/委托受限组，则自动撤回该内置只读放行）。
  - 将本扩展自身的全局与项目配置文件路径（`~/.pi/agent/config/permission-groups.json`、`./.pi/config/permission-groups.json`）以及 `~/.pi/agent/state/permission-groups/trusted-projects.json` 设为 `denyWrite`，允许读取同时直接禁止写入。
- **内置 `review` 链（`default.review`）：** `default.review` 仅包含 `{ "pi2.nvim": {} }`，**不会**默认启用 `ai-reviewer`。如需使用 `ai-reviewer`，必须在自定义组的 `reviewerChains` 中手动启用（见[内置 `ai-reviewer`](#内置-ai-reviewer)）。
- **凭据拒绝的适用范围：** 内置规则不是递归按文件名过滤凭据——嵌套目录里的凭据或变体文件名（例如 `./service/.env`、`./.env.staging`）需要另行配置规则。宽泛的自定义放行规则不会覆盖更具体的内置凭据拒绝；只有当前项目配置哈希已在 `trusted-projects.json` 中获得信任时，同等具体程度的项目规则才能胜出，且独立的沙箱校验依然生效。

## 斜杠命令

`/permission-groups` 斜杠命令用于动态查询生效规则、添加临时会话覆盖、切换强制执行模式以及调用扩展注册的子命令：

```text
/permission-groups get [<type>[.<subtype>] [<pattern> [<param-pattern>]]]
/permission-groups set <type>[.<subtype>] [<pattern> [<param-pattern>]] <yolo|enforce|allow|deny|ask|allowRead|denyWrite|<chain>|<group>.<chain>|<type>|<group>.<type>|...>
/permission-groups <yolo|enforce>
/permission-groups ai-reviewer [audit]
```

### 强制执行开关

可通过顶层命令或 `set <type>[.<subtype>]` 临时关闭（`yolo`）或恢复（`enforce`）任意层的强制执行（`yolo` 与 `enforce` 仅允许用于不带 `<pattern>` 的 `<type>[.<subtype>]` 或顶层命令）：

| 命令参数 | `yolo` 的效果 |
| --- | --- |
| `set tool yolo\|enforce` | 跳过工具规则判定、工具审批和 pi2.nvim 差异审查。 |
| `set sandbox.filesystem yolo\|enforce` | 跳过沙箱路径检查和文件系统审批提示。 |
| `set sandbox.network yolo\|enforce` | 对沙箱内的 Shell 调用停用域名检查、Unix 套接字限制和内置代理。 |
| `set userShell yolo\|enforce` | 让手动执行的 `!` / `!!` 命令在沙箱外运行。 |
| `set sandbox yolo\|enforce` | 同时关闭文件系统和网络两层沙箱。 |
| `set <custom-type> yolo\|enforce` | 关闭扩展注册的自定义策略类型的强制执行。 |
| `yolo\|enforce` | 同时关闭全部三层内置强制执行（`tool`、`sandbox.filesystem`、`sandbox.network`）。 |
| `ai-reviewer [audit]` | 打开脱敏后的 `ai-reviewer` 审计日志（TUI 中为可滚动浮层，`pi2.nvim` 下在 Neovim 中打开）。 |

切回 `enforce` 会恢复对应层的强制执行，并保留已有的会话规则和会话授权。

- **仅工具层开启 YOLO：** 沙箱工具仍会在所选沙箱中运行，这不等同于配置中的 `allow` 绕过。
- **只关闭一个沙箱资源层：** 另一层若仍启用，就会继续约束沙箱内的 Shell 调用，且仍需要可用的操作系统后端；Shell 调用绝不会退回到无沙箱执行。文件系统层处于 YOLO 时，工具参数中的内联文件系统权限申请无法生效。
- **关闭两个沙箱资源层：** 原始 Shell 和搜索工具回归普通工具策略，沙箱别名则停止运行。即便三层全部关闭，Pi 自身的工具校验以及其他扩展仍然照常生效。
- **用户 Shell 开关：** `set userShell yolo` 会跳过配置中的 `userShell` 规则，让手动执行的 `!` / `!!` 命令在沙箱外运行；`set userShell enforce` 会恢复按配置执行 `userShell` 规则（按原样遵循配置中的 `allow`、`deny`、`ask`、审查器链或 `sandbox` 组路由）。`userShell` 的两种切换都不影响 Agent 的 `bash` 或 `powershell`，全局切换或 `sandbox` 联合切换也不会重置它。如果两层沙箱都已关闭，无论此开关如何设置，用户 Shell 都会在沙箱外运行。启动或重新加载会话后，`userShell` 恢复为强制执行。

### 查询生效规则（`get`）

基于当前生效配置（含会话覆盖层、组委托链与未信任项目钳制）动态计算匹配结果，不修改任何状态：

```text
/permission-groups get
/permission-groups get <type>[.<subtype>]
/permission-groups get tool <tool-pattern> [<param-pattern>]
/permission-groups get sandbox.filesystem <path-pattern>
/permission-groups get sandbox.network <domain-pattern>
/permission-groups get sandbox.unixSockets <path-pattern>
/permission-groups get sandbox.unauthenticatedSocksProxy <listener-endpoint-pattern>
/permission-groups get <custom-type> [<pattern> [<param-pattern>]]
```

- **概览查询：** 裸 `get` 展示当前 `defaultGroup` 与各层强制执行状态；`get tool`、`get sandbox`、`get userShell` 和 `get <custom-type>` 展示该作用域的强制执行模式与生效目标及定义位置。
- **同时支持具体输入与通配模式：** `<pattern>` 和 `<param-pattern>` 既可传具体运行时值（如 `get tool bash "git push origin main"`、`get sandbox.filesystem ./.env`、`get sandbox.network api.example.com`），也可传 glob / 通配符模式（如 `get tool bash "git status *"`、`get sandbox.filesystem "./src/*.secret"`、`get sandbox.network "*.sub.example.com"`）。
- **精确溯源：** 输出解析后的最终目标、命中的规则键与原始目标、所属组名，以及定义所在文件路径与精确行号（1-based，或标记 `in session`、`extension-registered`、`built-in default`）；若经过委托或被未信任项目策略钳制，还会列出 `via:` 委托链与 `clamped from:` 原始规则。对于 `sandbox.filesystem`，当读写结果不同（如 `allowRead` 或 `denyWrite`）时会分别展示 `read` 与 `write` 的命中来源。

### 会话规则（`set`）

不用改策略文件，就能给当前会话添加临时规则。`set` 支持配置文件中的全部目标与路由语法，且语义完全一致：

```text
/permission-groups set tool <tool-pattern> [<param-pattern>] <target>
/permission-groups set userShell <target>
/permission-groups set sandbox <target>
/permission-groups set sandbox.filesystem [<path-pattern>] <target>
/permission-groups set sandbox.network [<domain-pattern>] <target>
/permission-groups set sandbox.unixSockets [<path-pattern>] <target>
/permission-groups set sandbox.unauthenticatedSocksProxy [<listener-endpoint-glob>] <target>
```

示例：

```text
/permission-groups set tool read "release notes/**" default.sandbox
/permission-groups set tool bash 'git push *' deny
/permission-groups set tool bash review
/permission-groups set tool bash tool
/permission-groups set userShell default.sandbox
/permission-groups set sandbox.filesystem "release notes/**" allowRead
/permission-groups set sandbox.network '*.example.com' allow
/permission-groups set sandbox deny
```

- **与配置完全对齐的路由能力：** `<target>` 支持终结动作（`allow`、`deny`、`ask`，以及 `sandbox.filesystem` 专属的 `allowRead` 和 `denyWrite`）、裸或带组前缀的审查器链（`review`、`default.review`、`<group>.<chain>`）、跨类型路由（受支持工具与 `userShell` 上的 `sandbox` / `<group>.sandbox`，以及 `userShell`、`sandbox.network`、`sandbox.unauthenticatedSocksProxy` 上合法的自定义策略类型），以及同类型委托（`<group>.<type>`，或直接写裸 `<type>` 如 `set tool bash tool`、`set userShell userShell`、`set sandbox sandbox` 以委托到 `<defaultGroup>.<type>`）。
- **引号与模式：** 每条命令指定一个模式（`tool` 可选附带 `<param-pattern>`）。模式包含空白字符时，用单引号或双引号括起来；匹配前会去掉外层引号并原样保留 glob 通配符。传入 `""` 可设置通用回退键；在 `sandbox` 或 `sandbox.<subtype>` 上省略 `<pattern>` 等同于配置中的字符串简写（如 `set sandbox allow` 或 `set sandbox.filesystem allowRead`）。
- **更新已有规则：** 重复使用同一个键会就地更新规则。对同一个工具选择器补充 `<param-pattern>` 会新增或替换对应参数条目；在整工具规则和参数映射之间切换时，新写法会替换旧写法。在会话层内部，更具体的会话模式始终优先于更宽泛的会话模式（包括 `""` 通用回退）。

会话规则优先级高于所有配置文件中的规则，**包括受保护的全局拒绝规则与未信任项目钳制**，但有以下几个边界：

- 工具层的 `allow` 会在工具规则处终止判定并让原名工具绕过沙箱，而在 `sandbox_*` 别名上只跳过工具审批提示，不会关闭沙箱限制。
- 沙箱规则只影响对应的沙箱资源，绝不会跳过工具审批提示。
- 相对路径规则始终锚定在发出该命令的会话工作目录下。
- 模式切换只影响后续判定，不会改动已经在运行中的进程的操作系统沙箱限制。
- 会话设置不会写入磁盘。启动、恢复或重新加载会话时，所有层都会重置为 `enforce`，并清空全部会话规则与授权。

## 沙箱

### Agent 工具路由

| 原始工具名 | 沙箱别名 | 受保护原生工具检查的层 |
| --- | --- | --- |
| `bash`、`powershell` | `sandbox_bash`、`sandbox_powershell` | 文件系统与网络（各自独立） |
| `grep`、`find`、`ls` | `sandbox_grep`、`sandbox_find`、`sandbox_ls` | 文件系统 |
| `read`、`write`、`edit` | `sandbox_read`、`sandbox_write`、`sandbox_edit` | 文件系统（原生路径检查） |
| `fffind`、`ffgrep`、`fff-multi-grep` | `sandbox_fffind`、`sandbox_ffgrep`、`sandbox_fff-multi-grep` | 无受保护原名路由；启用文件系统隔离时请改用别名（仅当注册表中存在对应 FFF 工具时提供） |

- **启动绑定：** 会话启动或重载后，扩展只接管由 Pi 原生提供的工具（即 `builtin`，未被第三方扩展覆盖）。绑定发生在首个 `before_agent_start` 阶段——此时所有 `session_start` 和 `resources_discover` 处理器均已完成，且早于 Pi 为该次请求筛选工具列表。
- **已接管 vs 未接管的原名路由：** 已接管的原名工具直接支持 `sandboxAccess`，不会重定向到 `sandbox_*`。未接管的原名工具在相关沙箱层启用且工具策略解析为 `sandbox` 组或 `ask`（或工具层已关闭）时会被拦截，并引导改用对应的 `sandbox_*` 别名及完整参数结构，而不会让模型重试原名工具。显式的工具 `allow` 会绕过沙箱，让原名工具直接无沙箱运行。
- **始终可用的别名：** 全部 11 个受支持工具（`bash`、`powershell`、`grep`、`find`、`ls`、`read`、`write`、`edit`、`fffind`、`ffgrep`、`fff-multi-grep`）无论原名工具是否被接管，都会提供对应的 `sandbox_*` 别名（FFF 工具仅在注册表中存在时支持）。相关沙箱层关闭后，归属明确的工具回归普通工具策略。只要所需的沙箱不可用，两条路由都绝不会降级为无沙箱执行。
- **操作系统隔离 vs 原生路径检查：** 受保护的 Shell 和搜索工具与对应的原生别名使用相同的检查逻辑，两者都遵循原始工具的策略。`ls` 和文件工具（`read`、`write`、`edit`）采用原生路径检查而非操作系统进程隔离，因此无法针对并发文件系统变更提供原子级防护。
- **Pi 1.8.0 归属检测限制：** SDK 会把通过 `baseToolsOverride` 传入的自定义工具也标记为 `builtin`，因此本扩展无法将其与原生工具区分，可能会将其替换。由于公开 API 不保证 Pi 最终分发的是哪一份实现，注册表归属检查属于尽力而为。模型运行必须等待启动绑定或重载完成——不支持在发现阶段或等待绑定/重载完成前启动运行。其他扩展应在发现阶段结束前完成对受保护原名工具和 `sandbox_*` 的注册；发现阶段之后（包括后续 `before_agent_start` 处理器中）的注册不受支持。
- **不支持的沙箱组路由：** 为没有受支持后续沙箱路由的工具选择器（如 `codemode`、任意第三方扩展工具、别名名称或 glob）配置 `sandbox` 组目标属于配置错误。对于 FFF 工具（`fffind`、`ffgrep`、`fff-multi-grep`），配置中的 `sandbox` 组目标是合法的，并经由对应的 `sandbox_*` 别名路由，而不是原始工具名。

### 别名可用性与选项

- **策略继承：** 每个别名都继承对应原始工具名的策略和命名沙箱。对别名的文件系统授权不能用于原名路由，反之亦然。原始工具上的 `allow` 只会跳过别名的工具审批提示，不会跳过它的沙箱。
- **选择与启用：** 全部 11 个受支持工具（`bash`、`powershell`、`grep`、`find`、`ls`、`read`、`write`、`edit`、`fffind`、`ffgrep`、`fff-multi-grep`）无论原名归属如何，都始终提供 `sandbox_*` 别名（FFF 工具仅在注册表中存在时支持）。别名会随符合条件的已选原名工具一并提供，也可以单独选用（例如 `pi --tools read,sandbox_bash`）。Pi 自身的工具白名单和排除列表依然生效——扩展不会激活被排除的原名工具，也不会覆盖已被占用的别名。
- **故障关闭：** 没有启用强制执行或缺少可用后端时，别名会直接失败关闭；伴生搜索别名还额外要求验证通过的原始实现。

| 别名 | 参数与行为 |
| --- | --- |
| `sandbox_bash`、`sandbox_powershell` | 保留原生参数（另增 `sandboxAccess`）、超时和返回格式，在操作系统沙箱内执行。 |
| `sandbox_grep`、`sandbox_find` | 保留原生选项；标准实现在沙箱内调用 `PATH` 中的 `rg` 或 `fd`。 |
| `sandbox_ls` | 保留原生参数结构与输出格式；需要启用文件系统强制执行。 |
| `sandbox_read`、`sandbox_write`、`sandbox_edit` | 保留原生参数结构与输出格式；在启用文件系统强制执行时执行原生路径检查。 |

- **pi2.nvim 说明：** 在 `pi2.nvim` 中运行时，`sandbox_bash` 的别名重定向和重试引导会附带提醒：`sandbox_bash` 只支持 Pi 内置 Bash 的能力，不支持 Pi2 Bash 的后台任务、超时截止或任务管理功能。
- **输出与错误处理：** 沙箱内的 Bash 和 PowerShell 调用保留 Pi 原生输出与错误信息；当报告沙箱拒绝或路径提示时，失败命令还会附带[文件系统重试引导](#shell-访问行为)。沙箱内的原生 `grep` 和 `find` 保留常规搜索结果和错误。如果是沙箱初始化、启动或私有传输通道出错，工具会单独呈现执行器的完整报错信息。仅凭命令输出或退出码不能判定执行器故障，命令也绝不会自动重试。

#### 选择 PowerShell

- 在 macOS 和 Linux 上，`sandbox_powershell` 从 `PATH` 的绝对路径条目运行 `pwsh`；如果 `pwsh` 或沙箱不可用，绝不会退回到无沙箱的 PowerShell。
- 如果原名 `powershell` 处于激活状态，其别名会像 `sandbox_bash` 一样一并提供。Pi 在 macOS 和 Linux 上默认不激活原名 `powershell`；若要单独启用该别名，可运行 `pi --tools read,sandbox_powershell`（注意 `--tools` 会替换整个工具列表，请把其他需要的工具也一并列出）。
- 常规的 `powershell` 工具审批、网络审批和文件系统策略仍然适用。一种 Shell 的内联授权不会自动适用于另一种 Shell。

### 伴生搜索工具（Pi2 与 FFF）

- **自动发现：** 当遇到 `grep`、`find`、`fffind`、`ffgrep` 或 `fff-multi-grep` 时，扩展会从工具注册表（`sourceInfo.path`）延迟发现伴生搜索扩展。无需在 `permission-groups.json` 中手动配置路径，即便扩展是在 `pi-permission-groups` 之后加载或动态注册工具，也能自动发现。
- **文件身份锁定：** 任何被发现的伴生入口，其 `sourceInfo.path` 都必须是位于当前工作区之外的绝对路径且指向规范的普通文件。首次发现时会锁定其文件身份（`realpath`、设备号、inode、大小和 ctime）；一旦文件被修改、替换、变成符号链接或落入工作区内，信任会被立即拒绝或撤销，Worker 也会拒绝运行它。
- **Pi2 搜索（`sandbox_grep`、`sandbox_find`）：** 验证通过后，在受限 Worker 内复用外部搜索工具的选项与实现（例如 Pi2 的 `extensions/search-tools.ts`）。启用文件系统隔离时请通过这些别名调用伴生搜索——如果 Pi2 搜索归属方无法通过验证，扩展不会偷偷换成原生搜索。关闭文件系统隔离后，原名搜索回归普通工具策略。Pi2 不会替换内置的 `ls` 工具。
- **FFF 搜索（`sandbox_fffind`、`sandbox_ffgrep`、`sandbox_fff-multi-grep`）：** 通过 `sourceInfo.path` 发现并锁定入口（从 `@ff-labs/pi-fff` 加载时会校验 `package.json`；若省略 `sourceInfo.path`，则回退到工作区外 Pi 全局安装的 `@ff-labs/pi-fff`），为注册表中存在的 FFF 工具暴露对应别名，并在受限 Worker 中运行锁定的实现。项目本地安装或工作区内的仿冒文件绝不会被加载。
- **仅返回帧化结果：** 伴生搜索只返回单次调用的帧化结果或错误。Worker 的标准输出承载协议数据，标准错误可能包含私有或无关的运行时信息，常驻 Worker 的退出码也不代表单次调用的退出状态——这些进程流和退出码都不会暴露出去。
- **平台与隐私：** 伴生 Worker（`pi2.nvim` 的 `sandbox_find` / `sandbox_grep` 和 `sandbox_ff*`）同时支持 **macOS 和 Linux**。Worker 只有在操作系统沙箱生效后才会加载已验证的扩展。被拒绝文件的内容受到保护，但目录枚举仍可能暴露被拒绝的文件名或数量。在 macOS 上，Worker 使用精确文件系统快照，且在没有活跃临时文件系统授权时可跨调用常驻 FFF Worker；在 Linux 上，Worker 使用标准 bind-mount 隔离，每次调用独立运行、不常驻。
- **策略校验：** 别名在所有平台上共享同一套 `sandboxAccess` 参数结构（Shell 工具支持 `filesystem`、`unixSockets` 与 `unauthenticatedSocksProxy`；非 Shell 受限工具仅支持 `filesystem`），遇到不支持的隔离配置会在请求权限前直接拒绝，绝不替换为无沙箱调用。路径策略在启动、复用以及返回结果前都会检查。在 macOS 上，凡是经过别名解析的策略路径，或依赖 glob 的文件系统授权/限制，都会被拒绝。
- **运行时规则：** 在 macOS 上，运行时基于同一份已校验的精确文件系统路径快照生成读写规则，不再二次解析路径；`deny` 优先，并保护被拒路径及其祖先不被移动，而已验证的公开 SSH 文件仍保持精确文件只读例外。在 Linux 上，每次调用应用标准 bind-mount 隔离。
- **FFF 工作区：** FFF 在私有 Worker 内对整个工作区建立索引，不使用外部共享数据库。请不要把主目录或文件系统根目录当作 Pi 的启动目录；FFF 仅支持相对于工作区的路径约束。
- **游标（Cursor）：** 在 macOS 上，只要 FFF Worker 仍在常驻（且无活跃临时授权），就可以用相同的工具和参数复用游标。一旦 Worker 退出、归属方/工作区/生效权限变化或空闲超时，游标就会失效。在 Linux 上（以及存在临时授权时），Worker 不会跨调用保留，因此返回的游标不可复用。

### 用户 Shell（`!` 与 `!!`）

Pi 中手动执行的 `!` / `!!` 命令由独立的 `userShell` 策略类型控制（默认入口为 `default.userShell`，路由至 `sandbox`）。在自定义 `defaultGroup` 中省略时，默认回退为 `sandbox`（即当前组的 `sandbox` 策略，若未定义则为空沙箱且未声明资源默认 `review`——绝不隐式回退到 `default.sandbox`）。它会应用当前启用的沙箱层，但不会触发 Agent 工具审批。`!!` 依然不会把输出送入 Agent 上下文。

| `userShell` 取值 | 效果 |
| --- | --- |
| `<group>.sandbox` 或 `sandbox` | 不弹窗，在指定的 `sandbox` 策略约束下运行（裸 `sandbox` 路由回引用方组的 `sandbox`；显式 `<group>.sandbox` 路由到精确组）。 |
| `<chain>` 或 `<group>.<chain>`（如 `review`、`default.review`） | 交由 `groups.<groupName>.reviewerChains` 中的具名[审查器链](#审查器reviewers)审批，按声明顺序回退并最终落到 `ask`。 |
| `ask` | 弹窗要求单次命令审批（`Allow` / `Deny`）；选择 `Allow` 后仍在沙箱约束下受限运行。 |
| `deny` | 直接拦截。 |
| `allow` | 在沙箱外运行。 |
| `<group>.userShell` | 委托给另一个可见的 `userShell` 策略。 |
| `<group>.<customType>` 或 `<customType>` | 路由到通过 API 注册的自定义策略类型（裸 `<customType>` 路由回引用方组的 `<customType>`），并传入 `{ command, cwd }`。 |

- **校验与优先级：** 将 `userShell` 配置为 `allowRead` / `denyWrite` 或直接/间接路由到 `tool` / `<group>.tool` 策略均属于配置错误。会话级的 `userShell` 开关保持最高优先权。
- **审批或沙箱不可用时：** 绝不会退回到无沙箱执行。需要额外审批的网络访问如果未被已有会话主机授权覆盖，会直接拒绝——不会弹第二次审批框。

### 沙箱资源规则

在组的 `sandbox` 项中，取值既可以写成包含各项资源的对象（`network`、`filesystem`、`unixSockets`、`unauthenticatedSocksProxy`），也可以写成简写字符串。同样地，对象形式 `sandbox` 下的每项资源既可以是「模式 -> 目标」映射，也可以是简写字符串：

| 写法 | 行为 |
| --- | --- |
| `sandbox: "<action>"`（`allow`、`deny`、`ask`） | 作为四项资源的最宽泛兜底规则生效（`network: "*"`、`filesystem: "/"`、`unauthenticatedSocksProxy: "127.0.0.1:*"` 以及全匹配 `unixSockets` 通配符）。此处不允许写 `allowRead` 或 `denyWrite`。 |
| `sandbox: "<group>.sandbox"` | 通过 `""` 将全部四项沙箱资源委托给该可见的 `sandbox` 策略。 |
| `sandbox.<resource>: "<action>"` | 作为该项资源的最宽泛兜底规则生效。`allowRead` 与 `denyWrite` 仅允许写在 `filesystem` 上；写在 `network`、`unixSockets`、`unauthenticatedSocksProxy` 上会在解析时报错。 |
| `sandbox.<resource>: "<group>.sandbox"` | 通过 `""` 将该项资源委托给指定可见的 `sandbox` 策略（例如 `"network": "default.sandbox"` 或 `"filesystem": "default.sandbox"`）。 |
| `sandbox.<resource>: { ... }` | 模式到目标的映射，值可填 `allow`、`deny`、`ask`、其他可见 `sandbox` 策略目标（`filesystem` 还支持 `allowRead` 和 `denyWrite`）。 |

- **省略资源不会隐式回退：** 任何省略的资源键（`network`、`filesystem`、`unixSockets`、`unauthenticatedSocksProxy`）都**不会**自动回退到 `"default.sandbox"` 或当前全局组。四类资源未命中时均默认回退到 `review`（Unix 套接字除非明确放行否则不会写入 OS 白名单；无认证 SOCKS 请求除非明确放行或拒绝否则进入 `review` / 审批）。如需复用，请用简写或 `""` 委托（例如 `"network": "default.sandbox"`、`"network": { "": "default.sandbox" }`、`"filesystem": { "": "default.sandbox", "/**": "allowRead" }` 或 `"sandbox": "default.sandbox"`）。
- **动作语义：** 在 `sandbox` 策略内，`allow` 授予对应的资源权限（在 `filesystem` 中同时允许读和写），`ask` 弹窗审批，`deny` 拦截。`allowRead` 和 `denyWrite` 是仅限 `filesystem` 的保留动作：两者在读取时均解析为 `allow`；写入时 `allowRead` 交由其余匹配规则中最具体的规则决定（若无其余规则匹配则回退为 `review`），而 `denyWrite` 直接拒绝写访问，不再检查其他策略。在 `tool`、`userShell` 或非 `filesystem` 沙箱资源中使用 `allowRead` 或 `denyWrite` 会在加载配置时报错。
- **生效的沙箱策略：** 当 `tool` 规则直接路由到某个 `sandbox` 策略时，本次调用评估该沙箱策略；否则使用当前 `defaultGroup` 的 `sandbox` 策略。资源引用本身只起门控作用，具体程度由最终命中的资源模式决定。工具审批与沙箱审批始终相互独立。

#### 网络（`network`）

- **模式语法：** 支持精确主机名/地址、`*.example.com`（匹配任意深度的子域名，不含根域名本身；`*.` 后至少要有两段标签），或用 `""` 做回退（组名或终结动作）。在对象映射和会话规则中，裸 `"*"` **只能**搭配 `"deny"` 使用（对应 `@brglng/sandbox-runtime` 的 `deniedDomains` 与 `allowedDomains` 架构），搭配 `allow`、`ask` 或组名均会被拒绝；裸 `"**"` 一律拒绝。如需兜底动作，请使用字符串简写（`"network": "allow"` / `"ask"` / `"deny"`）或 `""`。
- **优先级：** 精确匹配 > 更长的后缀匹配 > 兜底规则。
- **格式要求：** 仅支持 ASCII 主机名（国际化域名请转为 punycode），不支持端口、URL 协议头、路径或其他通配符语法。
- **内置行为：** `default.sandbox` 中内置的 `"network": "review"` 规则会将未另行匹配的合法目标交给当前 `review` 链审批（并最终回退至交互确认），不会自动放行。
- **审批：** 配置为 `ask` 的域名仍需审批；若审批通道不可用则直接拒绝。会话级授权只覆盖精确的主机名。

#### 文件系统（`filesystem`）

- **路径语法：** 支持字面路径（目录自动涵盖其子树）、以 `/**` 显式指明子树、glob 模式（`*`、`**`、`?`、`[...]`，包括带末尾 `/**` 的 glob 如 `src/*/**`），以及用于回退的 `""`（组名或终结动作，包括 `allowRead` 和 `denyWrite`）。路径可以是绝对路径、项目相对路径、以 `~/` 开头，或当 `VAR` 已显式列入声明组的 `allowedEnvironmentVariables` 时以 `${VAR}` / `${VAR}/...` 前缀开头。不支持未列入白名单的任意或非前缀变量替换以及 `..`（此限制不影响 `tool` 参数 glob）。
- **优先级：** 字面规则按最近匹配的祖先路径优先，内置根目录兜底排在最后。受支持的复杂 glob 优先于字面祖先，并在 glob 之间按具体程度排序。任意已解析路径拼写只要命中拒绝规则，访问就会被拦截。
- **原生检查：** 原生工具还会校验别名路径的文件系统身份（包括新建路径的已有父目录）；当未解析的拼写可能是别名时，会保守执行限制。

各操作系统（macOS、Linux、Windows）下的沙箱编译与执行差异详见[平台支持与运行要求](#平台支持与运行要求)。

#### Unix 套接字（`sandbox.unixSockets`）

只要启用了网络层，Unix 套接字默认全部拦截，除非规则明确放行。

- **模式语法：** 支持具体套接字路径、以 `/**` 结尾的显式子树（如 `/path/to/dir/**`），或用于回退的 `""`（组名或终结动作）。对象映射中不允许裸 `"*"`、`"**"`、`"/**"` 及其他 glob；兜底规则请用字符串简写（`"unixSockets": "allow"|"deny"|"ask"`）或 `""`。
- **macOS：** 搭配支持的运行时，字面路径可放行单个套接字，锁定的运行时还支持显式 `/**` 子树。相对路径基于项目解析，`~/` 基于主目录解析。经过别名的路径，以及后端无法表达「子树放行内嵌拒绝」的规则会被拒绝。字面套接字优先于子树，更窄的子树优先于更宽的子树。
- **Linux、Android 与 Windows：** 不支持按路径放行单个 Unix 套接字。
- **全放行（`allowAllUnixSockets`）：** 当字符串形式的 `sandbox` 或 `sandbox.unixSockets` 将 Unix 套接字解析为 `allow` 时，运行时会在 macOS 和 Linux 上启用 `allowAllUnixSockets`（在 Linux 上还会同时解除 `AF_VSOCK` 限制）。由于后端白名单无法在全放行里抠出拒绝项，任何与之重叠的显式 `deny` 或 `ask` 规则都会被拒绝。
- **规则校验：** `allowRead` 和 `denyWrite` 仅对文件系统有效——Unix 套接字规则若最终解析为 `allowRead` 或 `denyWrite` 属于配置错误（放行套接字并不能让它的协议变成只读）。用户自定义规则不支持环境变量模式，也不会被静默忽略。
- **内置 SSH Agent 例外：** 宿主 Pi 进程的 `SSH_AUTH_SOCK` 已显式列入内置组的 `allowedEnvironmentVariables`。它必须指向一个已存在的、绝对路径且无别名的套接字，并且独立于 `sandbox.filesystem` 评估（仅受 `sandbox.unixSockets` 规则与套接字校验约束）。如果该变量未设置、不可用、被 `sandbox.unixSockets` 策略限制或后端不支持精确套接字放行，只会忽略这一条内置例外，且该规则绝不会把环境变量注入隔离的工具环境中。
  - **安全提示：** 开放 Agent 套接字意味着沙箱内的命令可以请求使用 Agent 中已加载的密钥进行签名——请确保 Agent 里只加载了你打算委托的密钥。默认策略既不授予私钥文件读取权限，也不允许直接出网；通过 SSH 使用 Git 仍需要支持代理的传输方式和受信任的主机密钥（例如放在已放行的 `known_hosts` 中）。

#### 无认证 SOCKS 代理（`sandbox.unauthenticatedSocksProxy`）

这组规则匹配的是运行时持有的本地宿主机监听端点 `127.0.0.1:<assigned-port>`，而不是请求的目标域名。

- **端点写法：** 支持字面量（`127.0.0.1:45678`）、回环监听 glob（`127.0.0.1:*` 或 `127.0.0.1:45[0-9]??`）或用于回退的 `""`（组名或终结动作）。通配符支持 `*`、`?` 和简单数字字符集。`localhost:` 会直接规范化为 `127.0.0.1:`，不做 DNS 查询。主机和端口缺一不可；对象映射中拒绝裸 `"*"` 和 `"**"`（兜底规则请用字符串简写或 `""`）。
- **配置迁移：** 仅含目标域名的模式（如 `*.example.com`）会被拒绝。请将其移至 `sandbox.network`，只在确实需要免认证访问时再单独配监听端点规则。
- **各平台监听方式：** macOS 直接使用宿主机监听端口；Linux 上工作负载命名空间内的本地监听（端口 1080）通过 Unix 套接字桥接转发，但规则依然匹配分配的宿主机端点，而不是端口 1080 或桥接套接字路径。
- **内置规则：** 在支持的 macOS 和 Linux 运行时上，`"${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}": "allow"` 用于放行托管监听端点。这个整模式变量必须列入声明组的 `allowedEnvironmentVariables`；它只从运行时的监听端点解析，既不读取进程环境变量，也不写入进程环境。会话规则只接受字面端点或 glob，不支持变量。
- **优先级与网络规则交互：** 对已验证的无认证 CONNECT 监听端点，按以下顺序选出唯一一条端点决策：精确字面量 > 运行时变量 > glob（字面字符越多越优先，其次通配符越少越优先），并沿用相同的会话覆盖与平局规则。
  - 缺少 SOCKS 决策时默认回退为 `review`；SOCKS 为 `ask` 或 `review` 时会触发审查器链 / 监听端点审批（除非 `sandbox.network` 中针对 `127.0.0.1` 的同等或更具体规则为 `deny`）；SOCKS 为 `deny` 或遇到未知监听端点时拦截无认证访问。
  - SOCKS 为 `allow` 时放行该监听端点，除非 `sandbox.network` 中针对该主机配置了同等或更具体的规则（精确网络主机与精确 SOCKS 端点平级；网络 `*` 低于端点规则）。
  - 当 `sandbox.network` 规则胜出时：`deny` 拦截该次无认证 CONNECT，`allow` 放行监听端点，`ask` 触发监听端点审批。
- **审批范围：** **Allow** 仅覆盖单次 CONNECT；**Allow in this session** 仅覆盖相同的 SOCKS 选择器、胜出的网络 `ask` 规则和工具策略作用域——如果同一个选择器依然命中，它可以覆盖新分配的已验证托管端口，但精确端口绝不会授权给其他端口。两种选择都不会顺带批准目标域名，且实时拒绝规则会覆盖早先的批准。
- **强制要求认证：** 若想让所有托管端口都必须认证，请在声明组的 `allowedEnvironmentVariables` 中加入 `PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT`，并将其整模式选择器设为 `deny`。配置的端点 glob 压不过内置运行时选择器，但精确端点规则仍比它更优先。
- **适用范围与运行时说明：**
  - 无认证访问对所有能连上该回环监听端口的客户端都生效，不仅限于沙箱内命令。它不授予直接网络访问权——目标地址仍必须经 `sandbox.network` 独立授权。
  - HTTP 认证以及外部/上游代理不受影响。已认证的 SOCKS 连接走常规目标授权，不走这条监听端点门控。
  - 运行中的监听端口在独立的目标授权完成后会重新核对策略，不会再弹一次监听端点审批框。
  - 需要 sandbox runtime 0.0.86。Linux 下 Git over SSH 走 HTTP CONNECT 而非此可选 SOCKS 认证路径，且 Linux 无法使用 macOS 的 SSH Agent 套接字授权。

#### 在自定义配置中允许通过 SSH 使用 Git

由于省略的 `sandbox` 资源绝不会隐式回退到 `default.sandbox`，如果你想在自己的配置组中允许通过 SSH 使用 Git，必须**显式**将对应资源类型（`filesystem`、`unixSockets`、`unauthenticatedSocksProxy`，以及按需的 `network`）委托给 `default.sandbox`（或委托给某个会进一步委托给 `default.sandbox` 的组），**或者**自行编写显式规则。

方式一——将所需资源委托给 `default.sandbox`（或委托给转委 `default.sandbox` 的基础组），并在 `sandbox.network` 中放行目标 Git 主机（由于内置 `${SSH_AUTH_SOCK}` 独立于 `sandbox.filesystem` 评估，无需设置 `"/**": "allowRead"`）：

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

方式二——不委托给 `default.sandbox`，自行编写完整规则（注意 `${SSH_AUTH_SOCK}` 仅在内置 `default.sandbox` 中受支持，因此 macOS 上自行编写的 `unixSockets` 规则必须使用字面无别名套接字路径或 `<path>/**` 子树，且 `${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}` 必须列入 `allowedEnvironmentVariables`）：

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

### 平台支持与运行要求

沙箱键语法和各平台语义与 `@brglng/sandbox-runtime` 保持一致：

| 资源 / 键模式 | macOS（Seatbelt） | Linux / Android（bubblewrap） | Windows（`srt-win` / `mxc`） |
| --- | --- | --- | --- |
| `sandbox.filesystem` 字面路径或末尾 `/**` | 原生 Seatbelt `subpath` 规则（覆盖路径及其子树） | 原生 bind-mount（`--bind` / `--ro-bind`）与 `tmpfs` / `/dev/null` 遮罩 | 规范化具体路径 + ACL / 沙箱规则 |
| `sandbox.filesystem` 中的 `*`、`**`、`?`、`[...]`（含带末尾 `/**` 的 glob，如 `src/*/**`） | 实时 Seatbelt `regex` 规则（动态匹配新建文件）；`deny` / `ask` glob 同时覆盖其子树 | 启动时遍历静态基准目录展开为已存在的具体路径（启动时刻快照） | 仅 `*` 和 `?` 是 glob 元字符（`[` 和 `]` 视为普通文件名字符）；启动时不区分大小写展开 |
| `sandbox.network` 精确主机、`*.example.com`、裸 `*`（仅 `deny`）、字符串简写 | 基于代理的主机过滤（`*` 仅限 `deniedDomains`；拒绝 `**`） | 基于代理的主机过滤（`*` 仅限 `deniedDomains`；拒绝 `**`） | 基于代理的主机过滤（`*` 仅限 `deniedDomains`；拒绝 `**`） |
| `unixSockets` 字面路径、`/dir/**`、字符串简写 | 字面路径（`allowUnixSocketPaths`）、子树（`allowUnixSockets`）或全放行（`allowAllUnixSockets`）；拒绝裸 `*` / `**` | 拒绝按路径授权（`seccomp` 无法按路径过滤）；字符串简写 `allow` 开启 `allowAllUnixSockets`（同时解除 `AF_VSOCK` 限制）；拒绝裸 `*` / `**` | 拒绝按路径授权；拒绝裸 `*` / `**` |
| `unauthenticatedSocksProxy` `127.0.0.1:<port>`、`127.0.0.1:*`、字符串简写 | 匹配宿主机回环监听（支持 `*`、`?`、数字字符集）；拒绝裸 `*` / `**` | 匹配命名空间桥接背后的宿主机分配回环监听；拒绝裸 `*` / `**` | 未使用（无受限无认证 SOCKS 监听路径）；拒绝裸 `*` / `**` |
| 任意沙箱资源映射中的 `""` | 通用回退（组名或终结动作；`filesystem` 支持 `allowRead` 和 `denyWrite`） | 通用回退（组名或终结动作；`filesystem` 支持 `allowRead` 和 `denyWrite`） | 通用回退（组名或终结动作；`filesystem` 支持 `allowRead` 和 `denyWrite`） |

- **各平台 Glob 语义：** 沙箱文件系统 glob 解析遵循当前运行平台的沙箱后端规则。在 POSIX 平台（macOS、Linux、Android）上，`*` 匹配单个路径段内字符，`**` 跨路径段（`**/` 匹配零个或多个目录），`?` 匹配单个非分隔符字符，`[...]` 匹配字符集（`[...]` 内的 `^`、`!`、`*`、`?` 均按字面字符处理，非法或未闭合的方括号也按普通文本处理）。在 macOS 上，`deny` / `ask` glob 覆盖其子树，且不会放大 `allow` / `allowRead` 的读取权限。在 Windows 上，`[` 和 `]` 是字面字符，只有 `*` 和 `?` 会触发 glob 展开。
- **macOS Glob 约束：** 运行时会拒绝存在冲突的 glob 重叠、可能与拒绝规则相交的放行规则，以及与更窄写入授权冲突的只读规则。
- **Linux / Android 挂载机制：** 由于 bubblewrap 无法在运行时计算正则，glob 会在启动时对照文件系统一次性展开。挂载遮罩之外新出现的宿主机路径在下次启动前不会持续监控。已验证的 SSH 文件和受支持的只读快照会以只读方式单独挂载，不会顺带暴露所在目录的其他内容。
- **所有后端通用规则：** 若某个命名文件系统分支把复杂 glob 和另一条路径模式组合在一起，它们与门控的交集必须能确定地表达出来——支持完全相同的 glob 或包裹它的字面祖先门控；需要构造新模式的部分重叠或歧义门控会在编译期被拒绝。在无法保留优先级的情况下，字面拒绝子树内部的 `allow` 会被拒绝（前述已验证的内置精确公开 SSH 文件和受支持的 Linux / Android 快照除外）。与必需运行时路径冲突的限制一律失败关闭，无法表达的策略绝不会静默降级为更宽松的权限。

#### 操作系统后端要求

操作系统隔离由 `@brglng/sandbox-runtime` 提供。当运行时报告无法启动沙箱调用时，扩展绝不会退回到无沙箱重试。

- **macOS：** 需要可用的 `sandbox-exec`，以及配备受信任绝对路径引导程序的运行时。
- **Linux：** 需要运行时静态校验并使用系统 `bwrap`，配合 `/usr/bin` 或 `/bin` 下的绝对路径系统辅助工具及内置 seccomp 辅助程序。即使在仅文件系统模式下也需要 `socat`。启用网络隔离时，桥接进程会用固定 Shell 和环境启动；只有在套接字过滤器安装完成后，才会引入工作负载的 Shell 及其环境（包括 `PATH`）。
- **Linux 仅文件系统模式（`set sandbox.network yolo`）：** 运行时必须支持在不放弃文件系统隔离的前提下关闭 Unix 套接字拦截。
- **Android / Termux：** 沙箱启动依赖受信任的 Linux 引导机制，没有单独的 Termux 信任配置。
- **在 Linux 上使用本仓库项目策略：** 两个可写代码库目录必须同时存在：`~/github/brglng/pi-permission-groups` 和 `~/github/brglng/sandbox-runtime`。

### Shell 访问行为

- **读取：** 在内置默认策略下，根目录读取解析为 `ask`（见[后端对授权组合的限制](#后端对授权组合的限制)），因此在通过 `sandboxAccess.filesystem` 批准 `{ "path": "/", "kind": "read" }` 或显式配置根目录只读规则（如 `"/**": "allowRead"`）之前，沙箱 Shell 无法启动。根目录读取获准后，Shell 可读取项目外的普通路径；当前后端无法对工作区外的所有读取统一实施 `ask`，请按需为具体路径配置限制。
- **写入：** 除了运行时临时工作目录（如 `/tmp/agents`）和必需设备外，Shell 写入必须命中已放行路径。内置 `default.sandbox` 组不再默认授予运行时临时工作目录之外的 `/tmp`（macOS 上含 `/private/tmp`）写入权限；如需让 Shell 自由写入 `/tmp`，请在自定义组中显式添加 `"/tmp": "allow"`（macOS 上同时添加 `"/private/tmp": "allow"`）。显式限制必须能被执行，否则拒绝运行。这些例外仅适用于 Shell 调用，不适用于原生路径工具。
- **拒绝与三级重试引导：** 操作系统拦截文件系统、Unix 套接字或无认证 SOCKS 代理访问时**不会**同步弹出审批框（未预先声明的无认证 SOCKS 运行时 `CONNECT` 除外）。在 macOS 和 Linux 上，当沙箱执行器报错或拒绝访问时，工具会按后端诊断能力返回三级诊断与指引：
  - **一级（精确）：** 已验证的内核/代理拒绝记录（文件系统或 macOS Unix 套接字的 `kernel-denial`；无认证 SOCKS 代理的 `proxy-denial`），附带允许申请的 `sandboxAccess` 建议项（绝不建议硬性 `deny` 或已授权项）。
  - **二级（模糊）：** 后端无法提供精确路径/端点时的提示（如 Linux 的 `possible-blocked-write`、`possible-blocked-unix-socket` 或 `possible-blocked-unauthenticated-socks`），附带对应平台的 `sandboxAccess` 重试指引。
  - **三级（无诊断）：** 当命令失败且后端对某项未无条件放行的资源声明 `'none'` 诊断能力时，提示模型该后端无此类诊断，可结合具体 `reason` 携带 `sandboxAccess` 重试以供用户或审查器裁决（当后端支持精确/模糊诊断且未观测到拒绝时，绝不输出三级噪音）。
  - 每次失败还会附带执行器错误码与完整报错（如有）、部分副作用警告、重试/别名指引（若已接管原名工具，则携带 `sandboxAccess` 重试；未接管则改调 `sandbox_*`）以及目标工具完整的已注册参数结构。
  请先确认是否产生了部分副作用，确认安全后再重试。`sandboxAccess` 的评估与透传方式见[申请沙箱访问权限](#申请沙箱访问权限)。
- **诊断局限：** macOS 内核记录可能缺失或不完整，Linux 的写入尝试与套接字记录也仅供参考、并非确凿的拒绝证明。如果操作系统包装层与命令共用退出码和标准错误，且没有独立的受信任诊断，扩展无法区分是谁失败了，会原样返回常规工具结果（仅在后端对受限资源报告 `'none'` 能力时附加三级提示）。常驻搜索伴生进程的标准错误和退出码同样无法证明单次请求遭到文件系统拒绝。

### 申请沙箱访问权限

当操作需要超出当前生效策略放行范围的沙箱权限，且生效策略允许询问或审查时，可以在工具调用里传入 `sandboxAccess` 对象：

```json
{
  "command": "git fetch",
  "sandboxAccess": {
    "filesystem": [{"path": "review.txt", "kind": "read", "reason": "读取本地配置"}],
    "unixSockets": [{"path": "/tmp/agent.sock", "reason": "连接 SSH Agent"}],
    "unauthenticatedSocksProxy": [{"endpoint": "${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}", "reason": "使用托管沙箱 SOCKS 代理"}]
  }
}
```

- **`filesystem`**（所有受限工具）：`{ path, kind: "read" | "write", reason? }` 数组，仅接受精确字面路径（不支持 glob）。
- **`unixSockets`**（仅 Shell 工具，需启用网络隔离）：`{ path, reason }` 数组，必须提供非空 `reason`。macOS 上 `path` 必须是 `"/"` 之下的精确字面套接字路径；Linux / Android 上 `path` 必须为 `"*"`（Linux 无法按路径过滤 Unix 套接字，请在 `reason` 中说明预期套接字/IPC；若策略中存在更窄的 `deny` 规则则直接失败关闭）。
- **`unauthenticatedSocksProxy`**（仅 Shell 工具，需启用网络隔离）：`{ endpoint, reason }` 数组，必须提供非空 `reason`。`endpoint` 必须是 `"${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}"`、`"127.0.0.1:*"`（`"localhost:*"`）或 `"127.0.0.1:<port>"`（`"localhost:<port>"`）。预审批授权会与运行时 `CONNECT` 实时检查叠加，若实际绑定端口命中按端口的 `deny` 规则仍会失败关闭。

工具审批与沙箱资源审批彼此独立。`sandboxAccess` 不会改变工具策略对命令、搜索参数或操作路径的匹配方式，在无沙箱路由上会被直接拒绝。收到包含 `sandboxAccess` 的调用时，扩展会先按策略评估（`deny` 拦截、`review` 携带 `reason` 执行审查器链、`ask` 携带 `reason` 在扩展内弹窗审批、`allow` 放行），再把获批的请求直接交给沙箱执行器，不做能否编译或成功的预检；如果执行器因任何原因再次失败，会返回同样的重试/别名指引。

- **沙箱内 Shell 调用：** `filesystem`、`unixSockets` 与 `unauthenticatedSocksProxy` 均在启动前完成审批。每项不同的 `ask` / `review` 请求都需要单独审批，`allow` 项不会弹窗。Shell 的目录授权覆盖其子树——能申请单文件时尽量申请单文件。
- **沙箱内 `grep` 与 `find`（原生及 Pi2 伴生）：** 接受一个或多个面向 `ask` 路径的 `sandboxAccess.filesystem` 请求（不限于匹配 `input.path`，即使省略 `path` 也可以传）。
- **受保护的 `ls`、`read`、`write`、`edit`（原名工具及 `sandbox_*` 别名）：** 通过工具自身的文件系统审批弹窗接受 `sandboxAccess.filesystem` 请求（包括省略 `path` 的 `ls` 和 `write` 所需的父目录）。
- **拒绝处理：** 只有 `ask` / `review` 级别的访问会弹窗——硬性 `deny` 无法审批通过。被拒请求会终止该次操作。选择 **Deny with Reason**（在 Pi TUI / 选择器中）或在 `pi2.nvim` 的 `ask` 浮窗中输入自定义内容，会把你的理由直接反馈给 Agent。

#### 沙箱内 FFF 的权限申请

- FFF 接受工作区内的精确 `read` 声明，不受查询路径过滤器限制。但 FFF 建立索引时仍会检查整个工作区的访问权限——局部声明既不能替代全局检查，也不会放大它的授权范围。
- 在 macOS 上，需要审批的文件必须是已存在的规范普通文件，硬链接数为 1，且命中精确字面 `ask` 规则。获批的请求直接交给沙箱执行器，审批前不做编译预检，也不探测配置是否生效；明确失败时绝不会退回到更宽泛的权限。
- 目录请求覆盖其子树；如果合并后的配置无法保留被拒的后代路径，FFF 会直接拒绝。在 macOS 上，带有临时文件系统授权的 Worker 用完即毁，游标不能复用；在 Linux 上，伴生 Worker 本就不跨调用保留。

#### 授权范围与有效期

- 单次调用选项（**Allow read from `` `<path>` ``** / **Allow read and write in `` `<path>` ``**）只对当前这一次调用有效。会话授权选项在相同的工具、沙箱策略、工作目录和访问类型下，覆盖精确路径（`<path>`）、目录直接文件子项（`<dir>/*`）或目录及整个子树（`<dir>/**`），但绝不会覆盖显式的 `deny` 规则。
- Shell 和 FFF 调用如果要复用已获批的权限，必须在后续调用中再次显式声明。例如，之前批准过 FFF 工作区根目录，后续调用不重新声明根目录仍无法通过根目录检查。
- 只要会话策略规则发生变化，或会话启动、恢复、重载，所有文件系统会话授权都会重置。请同步重启已有的父会话与子会话，确保它们使用一致的审批协议。工具审批永远不会修改磁盘上的策略文件。

#### 后端对授权组合的限制

在 Linux 和 Android 上，Shell 授权的目标路径必须已经存在；配置的可写根目录也必须已存在，除非已被某个已存在的可写目录覆盖。

以下策略与授权组合无法安全编译：

- 文件系统根目录读取最终落为 `deny`，或落为未获批的 `ask`（包括省略 `"/**": "allowRead"` 的内置默认配置）。当根目录读取解析为 `ask` 时，通过 `sandboxAccess.filesystem` 显式申请 `{ "path": "/", "kind": "read" }` 会在扩展内弹窗，批准后即可满足只读根基线且不放宽显式拒绝；若既无批准授权也无显式 `"/**": "allowRead"` 规则，编译器会以 `Failed path: "/"` 失败关闭。通配符委托不能为沙箱内 FFF 提供精确文件审批来源。
- 位于显式 `deny` 或 `ask` 根目录之下的授权。
- 包含显式限制或写入授权的只读目录授权。
- 覆盖了必需运行时写入路径的限制规则。
- Linux / Android 上位于 `/dev` 或 `/proc` 中的限制规则。

遇到上述任一情况，Shell 都会直接拒绝执行并报出冲突路径——请收窄或移除冲突规则。在可写项目根目录之下配置 `deny` 是受支持的。

### 进行中的调用与会话切换

Pi 可能会在一批工具调用实际开始前就先把它们全部批准。

- **存在进行中的原名工具授权时：** 父会话会拒绝权限变更以及会话切换或分叉，请等 Pi 报告完成或取消后再重试。
- **会话切换或分叉一旦开始：** 原名工具准入通道即刻关闭。如果其他扩展取消了该切换或切换失败，请运行 `/reload` 重新打开准入（Pi 不会把切换失败通知给本扩展）。只要沙箱仍能执行策略，沙箱别名就始终可用。
- **重载与崩溃行为：** `/reload` 不会清空进行中的授权。子会话会持续重试上报完成状态，直到父会话确认。如果 Pi 始终未确认完成（例如发生崩溃），父会话会在整个进程生命周期内将该授权保持为未决状态——连接断开并不证明调用已经停止。跨完整的 Pi 进程重启不保留跟踪状态。

## 审批

`allow` 无需弹窗直接运行（无 UI 环境也一样）；`deny` 直接拦截；无头（headless）模式下的 `ask` 会被拦截，除非存在受支持的父会话代为审批。

### TUI 选项与预览

在 Pi 的 TUI 中，`ask` 提示提供助记快捷键（方向键、`j` / `k` 和 Enter 同样可用，Esc 取消）：

| 提示类型 | 快捷键与选项 |
| --- | --- |
| **命令/代码类工具规则**（`bash`、`powershell`、`codemode`） | `[a]` Allow · `[s]` Allow in this session · `[l]` Allow `` `<tool>` `` in this session · `[d]` Deny · `[r]` Deny with Reason |
| **基于路径的工具规则**（`read`、`write`、`edit`、`grep`、`find`、`ls`、FFF 工具） | `[a]` Allow · `[s]` Allow `` `<tool>` `` in `` `<path>` `` in this session · `[f]` Allow `` `<tool>` `` in `` `<dir>/*` `` in this session（仅直接子项）· `[t]` Allow `` `<tool>` `` in `` `<dir>/**` `` in this session（目录及整个子树）· `[l]` Allow `` `<tool>` `` in this session · `[d]` Deny · `[r]` Deny with Reason |
| **其他工具规则**（MCP 工具、自定义工具） | `[a]` Allow · `[s]` Allow `` `<tool>` `` in this session · `[d]` Deny · `[r]` Deny with Reason |
| **被覆盖的工具、缺少参数与沙箱网络** | `[a]` Allow · `[s]` Allow in this session · `[d]` Deny · `[r]` Deny with Reason |
| **沙箱文件系统读取**（`sandbox read`） | `[a]` Allow read from `` `<path>` `` · `[s]` Allow read from `` `<path>` `` in this session · `[f]` Allow read from `` `<dir>/*` `` in this session · `[t]` Allow read from `` `<dir>/**` `` in this session · `[d]` Deny · `[r]` Deny with Reason |
| **沙箱文件系统写入**（`sandbox write`） | `[w]` Allow read and write in `` `<path>` `` · `[e]` Allow read and write in `` `<path>` `` in this session · `[c]` Allow read and write in `` `<dir>/*` `` in this session · `[b]` Allow read and write in `` `<dir>/**` `` in this session · `[d]` Deny · `[r]` Deny with Reason |

- 这里的 `<dir>` 对文件类路径指其父目录，对目录类路径指 `<path>` 本身。
- 只读请求不会提供读写选项，写入请求不会提供只读选项；被策略禁止的选项（例如策略拒绝的目录）会自动隐藏；FFF 内部工作区索引提示也会隐藏 `<dir>/*` 和 `<dir>/**`。
- 针对已授权 `<dir>` 内单个路径的显式 `deny` 规则，优先级永远高于 `<dir>/*` 和 `<dir>/**` 会话授权。
- 权限弹窗中的每一个 `Allow ...` 选项都仅批准该单条规则（单次或当前会话），绝不表示绕过沙箱。

**审批预览：**

| 工具 | 弹窗中展示的内容 |
| --- | --- |
| `bash`、`powershell` | 放在圆角边框中的命令本身，不带标题，续行不加缩进。 |
| `edit`、`write` | 在提问上方展示文件预览。 |
| `read` | 仅展示路径和请求的行号范围。 |
| 其他工具 | 放在圆角边框中的结构化参数（粗体键名 + 字面值）。 |

- `edit` 和 `write` 使用 Pi 内置渲染器，或已安装的第三方渲染器（如 [pi-tidy](https://github.com/Andy8647/pi-tidy)，若可用）。如果当前渲染器尚未初始化，对话框会回退到 Pi 内置渲染器，避免把拟修改文本打印两遍。弹窗打开期间，Pi 的工具展开快捷键（默认 Ctrl+O）依然可用。
- `read` 的常规内容预览在批准后出现；其他使用结构化参数提示的工具，其常规工具调用预览同样在批准后展示。

### 复用工具审批

会话授权的具体覆盖范围见[参数匹配](#参数匹配)。

- 精确路径授权不会扩散到别名路径、其他拼写，或同一 glob 匹配到的其他路径。目录授权（`<dir>/*` 和 `<dir>/**`）覆盖 `<dir>` 的直接子项或整个子树，整工具授权（``Allow `<tool>` in this session``）覆盖该工具的所有调用，但不会绕过沙箱或 `deny` 规则。
- 如果必需的路径无效，或必需的 `command` / `code` 缺失或为空白，该次调用无法生成可复用的授权。
- 授权无法覆盖策略中的 `deny`，且在会话启动或重载时失效。

## 子 Agent 审批

### 父会话与子会话

- **两端都要加载：** 子会话也必须加载本扩展——只在父会话加载不会对子会话生效。
- **父会话 UI 路由：** 带有受支持父会话身份的本地 Pi 子会话会直接使用父会话的 UI，即使子会话自身有 UI。如果声明的父会话不可用，子会话会直接拦截，不会复用之前的审批，也不会回退到自己的 UI。
- **在根会话统一控制：** 在根会话里管理覆盖规则和模式切换即可。所有子会话（包括已在运行和多层嵌套的子会话）在后续判定中都会实时沿用你当前的强制执行模式、规则和精确授权。但不会为正在运行中的 Shell 命令重新挂载文件系统沙箱。
- **共享会话授权：** 会话级审批（**Allow ... in this session**，包括精确路径、`<dir>/*`、`<dir>/**`、整工具和沙箱文件系统会话选项）会在根会话共享经验证的转发授权。其他会话必须匹配同一作用域（包括相对工具路径键的发起工作目录，以及 Shell 授权对应的沙箱和命令）。单次调用的审批（**Allow**、**Allow read from `` `<path>` ``**、**Allow read and write in `` `<path>` ``**）从不共享。

### 不同宿主中的行为

- **pi2.nvim 原生子 Agent：** 分离的子会话带有 Neovim RPC UI，但没有独立聊天标签页。如果审批进入队列而未自动弹出，运行 `:PiAttention` 即可。该机制直接使用宿主 UI，不要求子会话具备可由模型调用的 `ask` 工具。
- **搭配 pi-intercom 的 pi-subagents：** 本地后台 Pi 子会话利用 `pi-subagents` 0.90.0 提供的父会话身份，通过同用户 Unix 套接字把 `ask` 请求转发给交互式父会话。Intercom 消息本身不是审批。如果父会话运行在 pi2.nvim 中，用 `:PiAttention` 处理排队的审查与弹窗。转发不支持无头前台运行器、远程运行器或非 Pi 运行器。未声明存活父会话身份的宿主在自身有 UI 时仍使用自己的 UI。
- **billion-context-pi：** 其内置的 `acp_delegate` 以 print 或 JSON 模式启动子会话，无法进行交互式审批。设置 `"delegate": false` 时，审批行为取决于实际启动子会话的扩展。

### 转发审查与超时

- **转发的文件审查：** 对于转发的 `edit` 和 `write` 审查，Neovim 打开的是一份临时副本。你只能按原样接受或拒绝——编辑差异后再接受无法授权该调用。只有子会话在重新核对原始路径和基础内容后，才能把获批修改落盘到真实目标。
- **超时与断连：** 在全局权限 JSON 中设置 `"approvalTimeoutMs"` 可以限制转发请求的最长等待时间（默认 `0`，不超时）。父会话断开或子会话取消都会使请求无法获得授权。转发机制不是沙箱，无法防备以同一操作系统用户身份运行的其他进程。
- **无头运行：** 将受支持的工具路由到 `sandbox` 组（例如 `"default.sandbox"`）以跳过工具审批同时保留沙箱检查，使用受保护工具或其 `sandbox_*` 别名，并尽量把资源授权范围收窄。

## 审查器（Reviewers）

策略规则将具名审查器链与 `"ask"` 明确区分：

- `"ask"` 不经过任何审查器，直接弹出人工审批（也是唯一可以授予会话级授权的路径）。
- 在任意权限组内 `"reviewerChains"`（`groups.<groupName>.reviewerChains.<chainName>`）声明的具名审查器链都可以直接作为策略目标引用（适用于 `tool`、`userShell`、`sandbox` 及自定义策略类型），既可用裸名 `"<chain>"` 也可用显式 `"<group>.<chain>"`。内置 `"default"` 组提供了 `"default.review"`（`{ "pi2.nvim": {} }`）。

在各权限组的 `"reviewerChains"` 下声明多条具名审查器链：

```json
{
  "defaultGroup": "work",
  "groups": {
    "work": {
      "reviewerChains": {
        "aiReview": {
          "ai-reviewer": {
            "model": "openrouter/~typesafe/jev-latest"
          },
          "$": "review"
        }
      },
      "tool": {
        "write": "aiReview",
        "edit": "default.review"
      }
    }
  }
}
```

- **组内命名空间与解析规则：** 显式 `"<group>.<chain>"` 始终精确指向对应组的审查器链（例如 `"default.review"` 或 `"work.review"`）。裸名 `"<chain>"` 优先解析为当前引用方组下的 `<referencingGroup>.<chain>`，若未定义则回退到全局默认组的 `<globalDefaultGroup>.<chain>`，最终回退到 `"default.<chain>"`。当被引用组中引用裸名 `"<chain>"` 时，同样优先解析为引用方组下的同名链，未定义时回退到全局链。
- **按声明顺序回退至 `"ask"`：** 链内审查器按配置顺序依次执行。任一审查器返回 `{ decision: "fallback", reason? }` 时继续执行下一个审查器；最后一个审查器仍未决（或空链 `{}`）时始终回退到 `"ask"`，并在弹窗中展示最后一条回退理由。
- **链组合（`"^"` 与 `"$"`）：** 在任意审查器链中，`"^": "<chain>"` 可将另一条可见链前置拼接到当前链之前，`"$": "<chain>"` 可将其追加拼接到当前链之后（支持裸名 `"<chain>"` 与显式 `"<group>.<chain>"`；环引用与未知链名会报错）。
- **命名空间与不可变性：** 审查器链归属于各组的命名空间（`<group>.<chain>`），链名不能与内置终结动作（`allow`、`deny`、`ask`、`allowRead`、`denyWrite`）、策略类型（`<type>`）或 `"allowedEnvironmentVariables"` / `"reviewerChains"` 冲突；审查器本身仍处于独立的全局命名空间。组及其审查器链跨层不可变；内置/注册审查器与全局审查器链对项目配置均可见。
- **单次授权与故障关闭：** 审查器只能单次放行、拒绝（可选附理由）或回退，绝不能授予会话级授权。未捕获的审查器异常一律故障关闭（`deny`）。
- **项目规则与放宽信任：** 受信任的项目配置可在项目组内声明 `reviewerChains` 并在项目规则中引用。当项目当前配置哈希未在 `trusted-projects.json` 中获得信任时，指向审查器链的项目规则在具体程度打平时仅在满足以下条件时胜出：（1）不比竞争的全局规则更宽松（`deny` > `ask` > 审查器链 > 路由 > `allow`）；（2）若竞争的全局规则同样指向某条审查器链，包含任意非人工审查器的链始终视为比仅包含人工审查器的链更宽松；其余情况（两条链都仅包含人工审查器，或都包含非人工审查器）下，项目链必须与全局链包含完全相同的审查器且顺序一致，且每个对应审查器的 `compareConfigStrictness` 均返回 `"stricter"` 或 `"equal"`（未实现 `compareConfigStrictness` 或返回 `"looser"` / `"incomparable"` 的审查器按故障关闭视为放宽）。

### 内置 `ai-reviewer`

`ai-reviewer` 是内置的故障关闭（fail-closed）AI 审查器，支持直接调用普通对话模型（chat）或 Pi 决策模型（`classifier`），完全不暴露工具调用，并在请求前按结构化顺序提供会话上下文：被审查会话的基础 system prompt（保留内置与扩展工具描述及使用规范——并向审查模型明确说明这些仅是被审查会话上下文中的可用工具、仅作审查参考而非审查器自身工具——同时排除运行时 `before_agent_start` 扩展注入内容）、`AGENTS.md` 及其他仓库规则文件、活跃分支的完整历史原始用户消息与工具调用，以及仅限人工的历史审批结果与当前会话授权（始终排除原始 `toolResult` 工具输出文本、Agent 压缩摘要以及助手正文/思考内容）。

> **注意：** 内置 `"review"` 链（`default.review`）仅包含 `{ "pi2.nvim": {} }`，**不会**启用 `ai-reviewer`。用户必须在配置中手动启用——例如在自己的组中定义 `review` 链，让裸 `"review"`（包括委托给 `default.tool` / `default.sandbox` 的规则以及未声明规则的默认回退）先经过 `ai-reviewer`，再回退至 `default.review`：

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

| 配置项 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `model` | `string` | `"current"` | `"current"`（当前会话 chat 模型）或显式 `"<provider>/<modelId>"` / `"<modelId>"`。 |
| `modelType` | `"auto" \| "chat" \| "classifier"` | `"auto"` | 模型解析模式。`"auto"` 优先查已注册 chat 模型，未命中再查 Pi 决策（`classifier`）模型；`"classifier"` 强制按决策模型解析（不可与 `model: "current"` 同时使用）。 |
| `thinkingLevel` | `"off" \| "minimal" \| "low" \| "medium" \| "high" \| "xhigh" \| "max"` | `"low"` | chat 模型的思考 / 推理强度。 |
| `timeoutMs` | `number` | `300000` | 单次审批总超时时间（毫秒，默认 5 分钟）。 |
| `maxTokens` | `number` | `1024` | chat 模型的最大输出 token 数。 |
| `maxContextTokens` | `number` | `64000` | 审查证据上下文的 token 上限（会自动按目标模型的 `contextWindow` 钳制，并为 `llama-cpp-classify` 的双倍提示重复预留空间；超限时按较旧 `toolCalls` → 较旧 `userMessages` → `repoRules`（补充规则 → 全局/祖先 → 工作区）→ `baseSystemPrompt` → 当前轮次 `toolCalls` → `humanApprovals` / `activeSessionGrants` → 截断 `userMessages` → 超大 `request` 字段的优先级确定性裁剪，并写入 `omissions`）。助手正文/思考内容、压缩摘要及原始 `toolResult` 工具输出文本始终排除。 |
| `maxContextBytes` | `number` | `256000` | 审查证据上下文的 UTF-8 字节上限（在目标模型声明 `inputLimits.maxRequestBytes` 时自动钳制；超限时与 `maxContextTokens` 沿同一多阶段优先级确定性裁剪）。 |
| `retries` | `number` | `10` | 在 `timeoutMs` 内对可重试瞬时错误 / 格式错误的重试次数。 |
| `retryDelayMs` | `number` | `1000` | 重试基础间隔（毫秒）。 |
| `failureMode` | `"deny" \| "defer"` | `"deny"` | 模型不可用或重试耗尽时的处理方式。 |
| `minConfidence` | `number`（`0`–`1`） | 未设置 | 对决策（`classifier`）模型生效：当 `allow` 裁决的 `outcome` 置信度低于该阈值时自动降级为 `fallback`。 |
| `widgetAutoHide` | `boolean` | `false` | 空闲时是否自动隐藏编辑器上方 Widget；默认 `false`（保持显示为 `idle`）。 |
| `widgetIdleDelayMs` | `number` | `8000` | 审批完成后延迟多少毫秒回到 `idle` 状态（当 `widgetAutoHide` 为 `true` 时改为隐藏）；`0` 表示保持显示上次审批结果。 |
| `auditEnabled` | `boolean` | `true` | 是否写入脱敏 JSONL 审计日志（权限 `0o600`）。 |
| `auditFile` | `string` | `~/.pi/agent/extensions/pi-permission-groups/ai-reviewer-audit.jsonl` | 自定义审计日志路径。 |

- **展示方式：** 在 Pi TUI 中，编辑器上方 Widget 会实时以淡字和分色状态显示目标、理由与状态，工具调用的审批结果通过 `pi.registerToolRenderer` 直接附着在工具输出下方（可随 `pi-tidy` 等折叠插件一并收起，且不污染发给主模型的上下文）。在 `pi2.nvim` 中通过普通 `ui.notify` 通知展示审批结果。
- **审计查看：** 运行 `/permission-groups ai-reviewer` 或 `/permission-groups ai-reviewer audit` 查看最近的脱敏审计记录。

## pi2.nvim 集成

此集成需要支持原生浮窗的 pi2.nvim 版本，但不要求其可由模型调用的 `ask` 工具。无需额外配置：`allow` 直接运行无需审查，`deny` 直接拦截。分离的子会话行为见[子 Agent 审批](#子-agent-审批)。

### 文件差异审查

`pi2.nvim` 已注册为内置审查器（`"pi2.nvim"`），也是 `extensions/default-config.json` 中内置 `"review"` 链的默认审查器。当 pi2.nvim 以交互式 RPC 模式启动 Pi 时，对符合条件的原生 `write` 或 `edit` 命中包含 `"pi2.nvim"` 的审查器链会打开 Neovim 差异审查；其他工具或非 pi2 会话会回退到链中的下一个审查器（或 `"ask"`）。启用文件系统强制执行时，路径必须先通过文件系统策略检查才会进入审查。

- 你可以按原样接受、修改后接受，或直接拒绝；审查备注会回传给 Agent。
- Neovim 审查的是临时副本。扩展在应用审批结果前会重新核对真实目标和基础内容，并在执行原生文件访问前再次检查策略。这些用户态检查不是原子操作，不能防备并发文件系统变更。
- 实时文件预览要求源文件为大小不超过 1 MiB 的 UTF-8 普通文件。

### 原生审批浮窗

其他触发 `ask` 的调用会打开 pi2.nvim 的原生 `ask` 浮窗，提供与 [TUI](#tui-选项与预览) 相同的选项（包括路径感知的工具选项与沙箱文件系统读/写选项），但不包含 **Deny with Reason**。

- `bash` 和 `powershell` 只显示命令本身，不带 `command:` 前缀；其他工具按 `{key: value}` 形式展示参数。两类预览都会把换行替换为空格。
- 若要附带理由拒绝，请选择内置的「自己输入…」。输入的文字会作为拒绝理由发回给 Agent，绝不会放行调用。如果禁用了自由输入，仍可直接点 **Deny** 无理由拒绝；取消弹窗同样会拦截调用。

## 第三方扩展 API

第三方 Pi 扩展可以注册自定义策略类型、多个不可变组、自定义审查器以及 `/permission-groups` 子命令，并可评估生效策略或订阅终结裁决事件。完整 API 说明与示例请参阅 [docs/extension-api.zh-CN.md](docs/extension-api.zh-CN.md)。

## 更新日志与许可证

发布要求与设计演变请参阅[更新日志](CHANGELOG.zh-CN.md)。本项目基于 [MITNC-1.0](LICENSE)（MIT + NO CLAUDE License）许可证发布。

## 致谢

- 感谢 [`carderne/pi-sandbox`](https://github.com/carderne/pi-sandbox)，本扩展参考了其在 Pi 中集成操作系统级沙箱的实现。
- 感谢 [`carderne/sandbox-runtime`](https://github.com/carderne/sandbox-runtime) 作为 `@brglng/sandbox-runtime` 所基于的上游操作系统级沙箱运行时。
- 感谢 [`@erichll/pi-auto-review`](https://github.com/erichll/pi-packages/tree/main/packages/pi-auto-review)，本扩展参考了其实现来设计内置 `ai-reviewer`（包括不可信证据构建、严格 JSON 裁决解析、脱敏审计日志以及审批状态展示）。
