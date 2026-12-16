# @brglng/pi-permission-groups

[English](README.md) | **简体中文**

这是一个 [Pi](https://pi.dev) 扩展，用于控制哪些工具调用可以执行、哪些需要审批、哪些会被阻止。它利用操作系统沙箱限制代理的 shell 和搜索工具，以及操作者的 `!`／`!!` 命令，并与 [pi2.nvim](#pi2nvim-integration) 集成，以便在 Neovim 中审查差异。

## 安装

**要求：** Node.js 22.19 或更新版本，以及兼容的 Pi 安装。

### 快速入门

1. 任选以下一种方式安装，不要重复安装：
   - **npm：** `pi install npm:@brglng/pi-permission-groups`
   - **本地检出：** `pi install /absolute/path/to/pi-permission-groups`，或将该路径添加到 `~/.pi/agent/settings.json` 的 `packages` 中。
2. 先使用[内置策略](#built-in-policy)。要自定义策略，请添加[全局策略或受信任的项目策略](#configuration)。
3. 使用[受保护的内置工具或沙箱别名](#sandbox)在沙箱内执行代理的 shell 和搜索调用。使用 [`/permission-groups`](#slash-command) 临时修改当前会话的设置。

<a name="slash-command"></a>

## 斜杠命令

操作者可以临时关闭（`yolo`）或恢复（`enforce`）以下任一范围的强制执行：

| 命令参数 | `yolo` 的效果 |
| --- | --- |
| `tool yolo\|enforce` | 跳过工具规则判定、工具审批和 pi2.nvim 差异审查。 |
| `sandbox filesystem yolo\|enforce` | 跳过沙箱路径检查和文件系统审批提示。 |
| `sandbox network yolo\|enforce` | 对沙箱内的 shell 调用停用域名检查、Unix 套接字限制和内置代理。 |
| `sandbox userShell yolo\|enforce` | 在沙箱外执行操作者的 `!`／`!!` 命令。 |
| `sandbox yolo\|enforce` | 同时关闭两个沙箱资源层。 |
| `yolo\|enforce` | 同时关闭全部三个层。 |

将这些参数放在 `/permission-groups` 之后。`enforce` 会恢复选定层的强制执行，并沿用已有的会话规则和授权。

- **仅工具层启用 YOLO：** 沙箱工具仍使用选定的沙箱。这不等同于配置中的 `pass` 规则。
- **关闭一个资源层：** 另一层若仍启用，就会继续约束沙箱内的 shell 调用，并且需要可用的操作系统后端。shell 调用不会退回到沙箱外执行。文件系统层启用 YOLO 时，调用内的文件系统访问请求无法获得授权。
- **关闭两个资源层：** 原始 shell 和搜索工具遵循常规工具策略；沙箱别名无法执行。三个层全部关闭时，Pi 自身的工具校验和其他扩展仍然生效。
- **操作者 shell 覆盖设置：** `sandbox userShell enforce` 将配置中的 `allow` 视为 `pass`，但不会覆盖 `ask` 或 `deny`。`userShell` 的两种模式都不会改变代理的 `bash` 或 `powershell`。全局切换或同时切换两个资源层都不会重置这一覆盖设置。如果两个资源层都关闭，无论覆盖设置如何，操作者的 shell 都在沙箱外运行。启动或重新加载会话后，`userShell` 恢复由配置决定的行为。

### 会话规则

无需编辑任何策略文件即可添加规则：

```text
/permission-groups tool allow|deny|pass <tool-pattern> [<argument-pattern> ...]
/permission-groups sandbox filesystem allow|allowRead|deny|pass <path-pattern> ...
/permission-groups sandbox network allow|deny|pass <domain-pattern> ...
/permission-groups sandbox unixSockets allow|deny|pass <path-pattern> ...
/permission-groups sandbox unauthenticatedSocksProxy allow|deny|pass <listener-endpoint-glob> ...
```

示例：

```text
/permission-groups tool pass read "release notes/**" docs/**
/permission-groups tool deny bash 'git push *'
/permission-groups sandbox filesystem allowRead "release notes/**" docs
/permission-groups sandbox network allow '*.example.com' api.example.net
```

- **用引号括起含空白字符的模式。** 单引号和双引号均可。引号将多个词组合在一起；匹配器收到的模式保留其中的 glob 字符，但不包含外层引号。
- **每条工具命令只使用一个选择器。** 可选的参数模式按「任一匹配」处理，使用与配置中的参数映射相同的匹配和校验规则，包括对 `codemode` 源码字符串的精确匹配。
- **使用相同的键更新规则。** 对于工具选择器，提供参数会添加或替换相应条目；在整工具规则和参数映射之间切换时，新形式会替换旧形式。相同的工具键和资源键会就地更新。其他情况遵循配置的具体程度排序，并在并列时保持原有顺序。

会话规则优先于配置规则，**包括受保护的全局拒绝规则**。会话规则有以下限制：

- 工具规则中的 `allow` 会跳过符合条件的调用的工具审批提示，但不能放行已阻止的原名调用，也不能关闭 `sandbox_*` 别名的强制执行。
- 沙箱规则只影响对应资源，不会跳过工具审批提示。
- 相对路径规则始终以添加该规则的会话为基准。
- 模式切换只影响之后的判定，不会改变运行中进程受到的操作系统限制。
- 会话设置不会保存。启动、恢复或重新加载会话时，所有层都会恢复强制执行，会话规则和授权也会清空。

<a name="configuration"></a>

## 配置

- 全局：`~/.pi/agent/extensions/pi-permission-groups/config.json`。如果用 `--agent-dir` 或 `PI_CODING_AGENT_DIR` 启动 Pi，则以指定的代理目录取代 `~/.pi/agent`。
- 项目：Pi 当前工作目录下的 `.pi/extensions/pi-permission-groups/config.json`，仅在 Pi 信任该项目时加载。

启动会话或执行 `/reload` 时读取这些文件。文件可以不存在。如果策略无效或无法读取，扩展会阻止调用并报告配置错误。

匹配的会话规则优先于配置。否则，先选择受信任项目的 `defaultGroup`；项目未指定时选择全局的 `defaultGroup`，两者均未指定时选择内置的 `default`。比较从该入口可达的所有匹配分支的终止规则。更具体的规则优先，即使另一条较宽泛的规则是 `deny`。如果没有终止规则作出判定，结果为 `ask`，不会自动尝试其他入口组。

具体程度相同时，先比较动作（`deny` > `ask` > `pass` > `allow`），再比较来源层（项目 > 全局 > 内置）。**全局**文件可以设置 `"allowProjectPolicyLooseningGlobal": true`（默认 `false`），让同样具体的项目终止规则优先于非项目终止规则，即使项目规则更宽松。例如，项目的 `allow` 可以优先于同样具体的全局 `ask` 或 `deny`。该选项不会改变全局与内置规则之间的优先顺序。来源层取决于实际作出判定的规则定义在哪里，而不是从哪里引用该组。其他条件均相同时，保持确定的遍历顺序。该选项只改变规则排序，不影响独立的安全检查或隔离检查。

```json
{
  "defaultGroup": "workspace",
  "groups": {
    "workspace": {
      "tools": {
        "read": { "private/**": "deny", "docs/**": "allow" },
        "write": { "generated/**": "allow" },
        "edit": { "vendor/**": "deny" },
        "bash": { "git status": "allow" },
        "powershell": { "Get-Location": "allow" },
        "list-*": "allow"
      },
      "userShell": "pass",
      "sandbox": {
        "network": { "*.example.com": "pass", "private.example.com": "deny" },
        "filesystem": { "/**": "default", "./**": "pass", "./.env": "deny" }
      }
    }
  }
}
```

### 选择权限组

- 省略 `defaultGroup` 时，由下一层选择入口组。显式设置 `defaultGroup` 时，可以选择 `default` 或其他可见组。如果只需选择已定义的组，可以省略 `groups`。
- 受信任的项目文件可以在 `defaultGroup` 和规则中引用全局组，但不能重新定义它们。全局文件不能引用项目组。
- 重复定义、引用不存在的组和循环引用都会导致配置错误。
- 不能重新定义内置的 `default` 组。要迁移外部配置中的 `groups.default`，请先重命名该组，再将 `defaultGroup` 设为新名称。

### 工具规则动作

这些动作是最终判定结果，不是可以在 `groups` 下声明的组名。

| 动作 | 工具判定 |
| --- | --- |
| `allow` | 跳过符合条件的调用的工具审批提示。 |
| `pass` | 跳过工具审批提示，保留受支持的沙箱执行路径。 |
| `ask` | 要求审批，并保留适用的路径检查。 |
| `deny` | 在执行前阻止调用。 |

对于受保护的 `read`、`write` 和 `edit`，`allow` 还会跳过该次调用的文件系统策略检查。它不能放行已阻止的原名调用。对于受保护的 shell 和搜索工具，`allow` 与别名一样，只跳过工具审批提示，保留已启用的沙箱检查。`pass` 要求当前启用的层提供受支持的沙箱执行路径；若没有，调用会报错并被拒绝，绝不会在沙箱外运行。

<a name="parameter-matching"></a>

### 参数匹配

请使用原名配置沙箱别名，例如使用 `grep`，而不是 `sandbox_grep`。内置、全局、项目和会话工具规则均按字面值或 glob 匹配原名。以别名为键的规则不决定该别名的调用。规则值为字符串时，匹配整个工具，不检查参数；规则值为对象时，检查下表列出的参数。会话授权始终要求工具原名完全相同，同时满足表中列出的参数匹配条件。

| 工具 | 配置（规则值为对象） | `Allow in this session` |
| --- | --- | --- |
| `read`、`write`、`edit` | `path` 与路径 glob 匹配 | `path` 必须完全相同 |
| `grep`、`find`、`ffgrep`、`fffind`、`ls` | `path` 指定的范围与路径 glob 匹配；忽略搜索模式 | `path` 指定的范围必须完全相同；忽略搜索模式 |
| `bash`、`powershell` | 原始 `command` 与 glob 匹配，不进行 shell 解析 | 完整的 `command` 必须完全相同，包括空白字符 |
| `codemode` | 完整的 `code` 必须完全相同，包括空白字符和换行；源码键是字面值，不是 glob | 完整的 `code` 必须完全相同，包括空白字符和换行 |
| `fff-multi-grep` | 当前工作区（`.`）与路径 glob 匹配 | 当前工作区；忽略模式和约束 |
| 其他所有工具 | 不支持参数映射；请使用字符串值规则 | 只匹配工具名称；忽略参数 |

搜索工具和 `ls` 省略 `path` 时，按 `.` 处理；`ls` 的空路径也按 `.` 处理。策略规则检查的是调用范围，而不是工具访问或返回的每个文件。

例如，要在受信任项目中放行一段 `codemode` 代码，而对其他调用请求审批，请使用以下项目配置：

```json
{
  "defaultGroup": "workspace",
  "groups": {
    "workspace": {
      "tools": { "codemode": { "text(1);\ntext(2);": "allow" } }
    }
  }
}
```

这会放行完全相同的代码片段，对其他 `codemode` 调用请求审批，且不匹配其他工具。

#### 顺序与 glob 匹配

- **`tools` 对象：** 使用工具名称或 glob 作为键；不支持数组。
- **整工具规则示例：** `"read": "allow"`、`"write": "deny"` 和 `"ffgrep": "ask"` 均不区分路径。共享的沙箱路径规则用 `sandbox.filesystem`，特定工具的 glob 用 `tools`。

先比较作出判定的规则的工具选择器：精确名称优先于 glob。选择器具体程度相同时，精确参数优先于参数 glob，而参数 glob 优先于不限制参数的规则。匹配的 glob 依次按以下标准排序：

1. `**` 路径段更少。
2. 其他通配符更少。
3. 字面字符更多。

例如，对于 `src/private/secret.txt`，`src/private/*.txt` 优先于 `src/**/secret.txt`。即使匹配的是原始命令字符串，glob 也使用 Node 的 POSIX 匹配规则：`*` 不跨越斜杠分隔的路径段；单独占一段的 `**` 可以跨越多个目录。要匹配所有工具名称（包括含斜杠的名称），请使用 `"**"`。

#### 路径展开

- 以 `~` 或 `~/` 开头时，以主目录为基准。
- 在配置的工具参数路径 glob 键中，只有当该组在 `allowedEnvironmentVariables` 中列出了 `NAME` 时，`${NAME}` 才会从 Pi 进程的环境中取值。例如，将 `"allowedEnvironmentVariables": ["DOCS_ROOT"]` 与 glob `"${DOCS_ROOT}/**"` 搭配使用。
- 列表只接受 shell 变量名，默认不允许任何变量。未列出的变量，或者值未设置、为空或不安全（例如含有 glob 元字符）的变量，都会导致配置错误。
- 展开在加载策略时发生，不会改写工具输入、工具选择器、命令键、源码键或沙箱规则。会话路径模式接受 `~`，但不接受 `${NAME}`。

#### 路径与符号链接匹配

相对路径（包括 `read`、`write` 和 `edit` 的输入路径）以 Pi 的工作目录（当前项目目录）为基准解析。沙箱文件系统规则独立匹配和执行。

- 路径匹配会同时检查规则和输入两侧的原始路径、中间经过的符号链接和最终目标，包括通配符分支中的链接。
- 项目内的链接可以匹配项目内的目标：借助 `c -> d`，`*/e` 可以匹配 `d/e`。指向工作区外的项目链接无法促成匹配，即使按其原始写法也不行。显式指定的工作区外路径仍可在不经过符号链接时匹配。
- 经有效链接匹配到的冲突 `deny` 优先。若该工具存在可能匹配到 `deny` 或 `ask` 的路径规则，则无效的路径遍历会导致拒绝；否则，路径规则不匹配。请求路径中有符号链接循环时，一律拒绝。

### 权限组回退

匹配的选择器可以直接判定，或将同一次调用交给具名组。引用只决定分支能否到达，不影响排序。没有显式判定规则的分支不参与比较，即使该分支有沙箱规则。只有整个适用规则树都没有判定时，才返回 `ask`。上述符号链接及无效路径保护仍然适用。

使用空字符串键 `""` 作为通用的权限组回退键：

| 范围 | `""` 的行为 |
| --- | --- |
| `groups.<name>.tools`（顶层工具映射） | `"**"` 的别名（匹配任意工具名，包括含 `/` 的名称；具体程度与 `"**"` 同为 `[1, 1, 0, 0]`；值可以是组名、终止动作或对象形式的参数规则）。 |
| `tools.<tool>` 参数映射（路径工具、`bash`/`powershell`、`codemode`） | 通用权限组回退键。值**必须**是组名（解析配置时会拒绝终止动作）。 |
| `sandbox.network`、`sandbox.filesystem`、`sandbox.unixSockets`、`sandbox.unauthenticatedSocksProxy` | 通用权限组回退键。值**必须**是组名（解析配置时会拒绝终止动作）。 |

`""`、`"*"` 和 `"**"` 都不能用作组名，仅含空白字符的键（例如 `"   "`）在任何位置都会被拒绝。`""` 回退分支在对应范围内始终可达，其终止规则与本组匹配的规则一起比较，并非仅在未匹配时使用。由于 `""` 与路径模式相互独立，你可以在同一映射中同时委托和配置根路径规则——例如 `"filesystem": { "": "default", "/**": "allowRead" }` 既保留内置文件系统基线与凭据保护，又将其他未匹配路径设为只读。

`*` 和 `**` 在所有位置都严格遵循纯模式语法，不再承担特殊的命名回退职责：
- 在 `tools` 和命令参数中，`*` 不跨越 `/`（匹配含 `/` 的名称请使用 `""` 或 `"**"`）。
- 在 `sandbox.filesystem` 中，`"**"` 保持沙箱运行时的原始 glob 语义（仅匹配当前工作目录下的文件）。
- 在 `codemode` 中，除 `""` 外的源码键始终按字面值匹配（包括 `"*"`）。

若要复用全局规则，请显式指定其组名。顶层 `userShell`、字符串形式的 `sandbox` 或字符串形式的 `sandbox.<resource>` 直接使用组名，例如 `"userShell": "default"`、`"sandbox": "default"`（通过 `""` 委托全部四项沙箱资源，不影响 `userShell`），或在 `sandbox` 内写 `"network": "default"`。

例如，将以下内容放入全局文件，并假定没有项目策略或符号链接：

```json
{
  "defaultGroup": "workspace",
  "groups": {
    "workspace": {
      "tools": {
        "write": {
          "docs/index.md": "generated",
          "docs/generated/**": "generated",
          "docs/*.md": "ask",
          "docs/**": "deny"
        }
      }
    },
    "generated": {
      "tools": { "write": { "docs/generated/**": "allow" } }
    }
  }
}
```

| `write` 路径 | 判定 | 原因 |
| --- | --- | --- |
| `docs/generated/index.md` | `allow` | 实际作出判定的 `docs/generated/**` 规则比 `docs/**` 更具体。 |
| `docs/index.md` | `ask` | `generated` 中没有匹配项，而 `docs/*.md` 比 `docs/**` 更具体。 |
| `docs/archive/index.md` | `deny` | 只有 `docs/**` 匹配。 |
| `notes.txt` | `ask` | 没有可达的终止规则匹配。受保护的工具会在提示审批前检查文件系统策略。 |

<a name="sandbox"></a>

### 沙箱

#### 代理工具的调用入口

| 原名工具 | 沙箱别名 | 受保护的内置工具所执行的检查 |
| --- | --- | --- |
| `bash`、`powershell` | `sandbox_bash`、`sandbox_powershell` | 文件系统和网络分别检查 |
| `grep`、`find`、`ls` | `sandbox_grep`、`sandbox_find`、`sandbox_ls` | 文件系统 |
| `read`、`write`、`edit` | `sandbox_read`、`sandbox_write`、`sandbox_edit` | 文件系统（原生路径检查；`allow` 跳过这些检查） |
| `fffind`、`ffgrep`、`fff-multi-grep` | `sandbox_fffind`、`sandbox_ffgrep`、`sandbox_fff-multi-grep` | 没有受保护的原名入口；启用文件系统强制执行时请使用别名（每个 FFF 工具仅在工具注册表中存在时才受支持） |

- 启动或重新加载后，本扩展仅在原名工具由 Pi 提供（`builtin`，未被第三方扩展覆盖）时接管它：该绑定在首次 `before_agent_start` 中完成，此时所有 `session_start` 和 `resources_discover` 处理程序均已执行完毕，而 Pi 尚未为该请求选定工具。接管后，原名工具直接提供 `filesystemAccess`，且不会重定向到 `sandbox_*`。未被接管时，只要相关沙箱层处于启用状态，原名调用一律被阻止（包括安装包装之前），不受工具策略影响，并附带对应 `sandbox_*` 别名及其注册参数结构引导改用别名（不会提示模型重试原名工具）。全部 11 个受支持的工具（`bash`、`powershell`、`grep`、`find`、`ls`、`read`、`write`、`edit`、`fffind`、`ffgrep`、`fff-multi-grep`）无论原名归属如何，都会始终提供对应的 `sandbox_*` 别名（其中各 FFF 工具仅在该工具存在于工具注册表中时才受支持）。相关层关闭后，归属明确的工具遵循常规工具策略。需要隔离但无法实现时，原名和别名调用均不会回退到沙箱外运行。
- 受保护的 shell 和搜索工具采用与其标准别名相同的检查，两种调用均使用原名工具的策略。`ls` 和文件工具使用原生路径检查，不使用操作系统进程隔离。这些检查并非原子操作，不能防止并发的文件系统变更。
- **Pi 1.8.0 的归属限制：** SDK 可能将通过 `baseToolsOverride` 提供的自定义工具标为 `builtin`。本扩展无法将其与真正的内置工具区分开来，可能会替换它们。工具归属检查是尽力而为的：公开 API 无法核验 Pi 实际保留并用于分派调用的实现。模型运行必须等待启动绑定或重载完成；不支持在资源发现期间或等待绑定或重载完成之前启动模型。其他扩展必须在资源发现结束前完成对受保护的原名及 `sandbox_*` 名称的注册。不支持其他扩展在资源发现之后注册这些名称，包括在稍后执行的 `before_agent_start` 处理程序中注册。
- `pass` 不会为以原名调用的 FFF 工具、`codemode` 或任意扩展工具提供沙箱执行路径。

#### 待完成的调用与会话变更

Pi 可以在任何工具开始执行之前批准整批调用。

- **原名工具的授权尚未结清时**，父会话会拒绝权限变更、会话切换或派生。请等 Pi 报告调用已完成或已取消后再试。
- **开始切换或派生会话后**，将不再接受新的原名工具调用。如果其他扩展取消了该转换，或转换因其他原因失败，请执行 `/reload` 以重新接受调用：Pi 不会向本扩展报告转换失败。只要沙箱能够执行相应策略，沙箱别名就仍然可用。
- **重新加载不会清除尚未结清的授权。** 子会话会反复发送完成报告，直到父会话确认。如果 Pi 始终未确认完成（例如崩溃后），父会话会在其进程整个生命周期内保留这笔未结授权。连接断开并不能证明调用已停止。完整重启 Pi 进程后，不会保留这些跟踪记录。

#### 别名的可用性与选项

- 别名沿用原名工具的策略和具名沙箱。通过别名获得的文件系统授权不能用于原名调用，反之亦然。原名工具的 `allow` 会跳过别名的工具审批提示，但不会跳过沙箱限制。
- 全部 11 个受支持的工具（`bash`、`powershell`、`grep`、`find`、`ls`、`read`、`write`、`edit`、`fffind`、`ffgrep`、`fff-multi-grep`）无论原名工具归属如何，都会始终提供对应的 `sandbox_*` 别名（其中各 FFF 工具仅在该工具存在于工具注册表中时才受支持）。选中符合条件的原名工具时会同时提供其别名，也可单独选择别名，例如 `pi --tools read,sandbox_bash`。仍须遵守 Pi 的允许列表和排除规则。扩展不会启用已排除的原名工具，也不会覆盖已被占用的别名。强制执行未启用或后端不可用时会拒绝执行；伴随搜索别名还必须能验证原始实现。

| 别名 | 选项与行为 |
| --- | --- |
| `sandbox_bash`、`sandbox_powershell` | 沿用原生工具的参数（另加 `filesystemAccess`）、超时和结果格式。在操作系统沙箱内执行。 |
| `sandbox_grep`、`sandbox_find` | 沿用原生工具的选项；标准实现会在沙箱内使用 `PATH` 中的 `rg` 或 `fd`。 |
| `sandbox_ls` | 沿用原生工具的参数结构和输出格式；要求启用文件系统强制执行。 |
| `sandbox_read`、`sandbox_write`、`sandbox_edit` | 沿用原生工具的参数结构和输出格式；在启用文件系统强制执行时使用原生路径检查。 |

在 `pi2.nvim` 中运行时，针对 `sandbox_bash` 的别名重定向和重试提示会提醒：`sandbox_bash` 只支持 Pi 内置 Bash 工具的功能，不支持 Pi2 的 Bash 功能（例如后台任务、截止时间或任务控制）。

受限的 Bash 和 PowerShell 调用保留 Pi 原有的输出和错误行为。报告沙箱拒绝或路径提示时，失败结果还可能包含文件系统权限重试提示。受限的原生 `grep` 和 `find` 保留原有的搜索结果和错误。沙箱设置、启动或内部传输失败时，工具会单独报告执行器的完整错误消息。仅凭命令输出或退出状态不能判定执行器是否失败。命令绝不会自动重试。

##### 选择 PowerShell

- 在 macOS 和 Linux 上，`sandbox_powershell` 从 `PATH` 的绝对路径条目中运行 `pwsh`。如果 `pwsh` 或沙箱不可用，绝不会退回到在沙箱外运行 PowerShell。
- 原名工具 `powershell` 启用时，提供其别名的方式与 `sandbox_bash` 相同。Pi 在 macOS 和 Linux 上通常不会启用原名工具 `powershell`。要单独选用别名，请运行 `pi --tools read,sandbox_powershell`。该命令会替换工具列表，请同时列出需要的其他工具。
- 常规的 `powershell` 工具审批和网络审批，以及文件系统策略，仍然适用。一个 shell 调用内的访问授权不适用于另一种 shell。

#### Pi2 和 FFF 配套搜索

当工具注册表中出现 `grep`、`find`、`fffind`、`ffgrep` 或 `fff-multi-grep` 时，扩展会按需从 `sourceInfo.path` 自动发现并固定配套搜索扩展入口，无需在 `config.json` 中手动配置安装路径；在 `pi-permission-groups` 之后加载或动态注册工具的扩展也会被自动发现。

任何自动发现的配套入口都必须是位于当前工作区之外、规范路径上的绝对路径普通文件。扩展在首次发现时会固定其文件身份（`realpath`、设备号、inode、大小与 ctime）；如果文件位于工作区内，或之后被修改、替换、改为符号链接，信任会被拒绝或撤销，工作者进程不会加载它。

当外部搜索工具（例如 Pi2 的 `extensions/search-tools.ts`）的入口通过验证时，`sandbox_grep` 和 `sandbox_find` 会在受限工作者进程中复用该工具的选项与实现。要求文件系统隔离时，请通过这些别名使用配套搜索。如果无法验证 Pi2 搜索工具，扩展不会改用 Pi 内置搜索。关闭文件系统隔离时，原名搜索工具仍遵循常规工具策略。Pi2 不会替换内置的 `ls` 工具。

对于 FFF 工具（`fffind`、`ffgrep`、`fff-multi-grep`），扩展会从 `sourceInfo.path` 自动发现并固定入口（若来自 `@ff-labs/pi-fff` 包则同时校验并固定 `package.json`；当缺少 `sourceInfo.path` 时回退到工作区之外 Pi 全局 npm 目录中的 `@ff-labs/pi-fff`），为工具注册表中实际存在的工具提供对应的 `sandbox_fffind`、`sandbox_ffgrep` 和 `sandbox_fff-multi-grep`，并在受限工作者进程中运行固定后的实现。项目工作区内的安装和仿冒文件不会被工作者进程加载。

配套搜索只返回本次调用的协议结果或错误。工作进程的 stdout 用于传输协议帧，stderr 可能包含私有运行时输出或其他调用的输出；常驻工作进程的退出状态也不是单次调用的退出码。因此不会展示这些进程流或退出状态。

- **平台与隐私：** 配套工作者进程（`pi2.nvim` 的 `sandbox_find`／`sandbox_grep` 以及 `sandbox_ff*`）**同时支持 macOS 和 Linux**。工作者进程仅在操作系统沙箱生效之后加载经过验证的扩展。被拒绝访问的文件内容仍受保护，但枚举可能暴露这些文件的名称或数量。在 macOS 上，工作者进程使用精确文件系统快照，且在没有临时文件系统授权时可跨调用保留 FFF 工作者进程；在 Linux 上，工作者进程使用标准的绑定挂载隔离，按次启动并在每次调用结束后销毁，不跨调用保留工作者进程。
- **策略检查：** 别名在所有平台上使用相同的 `filesystemAccess` 参数结构。若不支持所需的隔离，会在请求访问权限前拒绝调用，绝不改用沙箱外的调用。启动或复用工作者进程前，以及返回结果前，都会检查路径策略。在 macOS 上，经由别名解析的策略路径，以及依赖 glob 的文件系统授权或限制，都会被拒绝。
- **运行时规则：** 在 macOS 上，运行时根据同一份已验证的精确文件系统路径快照生成读写规则，不会重新解析路径；拒绝规则优先，并保护被拒绝的路径及其祖先路径不被移动，已验证的 SSH 公共文件仍保留针对具体文件的读取例外。在 Linux 上，每次调用采用标准的绑定挂载隔离。
- **FFF 工作区：** FFF 在独立的工作者进程中为整个工作区建立索引，不使用环境中已有的数据库。请在主目录和文件系统根目录之外启动 Pi；仅支持相对于工作区的路径约束。
- **游标：** 在 macOS 上，未附带临时授权而保留 FFF 工作者进程时，可使用相同的工具和参数复用游标；工作者退出、工具归属变化、工作区变化、有效权限变化或空闲超时，都会使游标失效。在 Linux 上（以及附带临时文件系统授权时），工作者进程不跨调用保留，因此返回的游标不可复用。

#### 操作者 shell（`!` 和 `!!`）

Pi 的操作者 shell 默认使用操作系统沙箱。它采用已启用的沙箱层及命令选定的权限组，但不会请求代理工具审批。`!!` 仍然不会将输出纳入代理的上下文。

| `userShell` 的值 | 效果 |
| --- | --- |
| `pass` | 不提示审批，直接在沙箱内运行。 |
| `ask` | 先交互式请求审批，再在沙箱内运行。 |
| `deny` | 阻止。 |
| `allow` | 在沙箱外运行。 |
| 可见的组名 | 解析该组的 `userShell`，不引入沙箱资源规则。 |

- **优先顺序：** 所有适用的 `userShell` 规则视为同样具体，按相同的动作和来源层优先规则比较。只有可达时才比较内置的 `pass`。操作员 shell 的会话开关仍优先。
- **审批或沙箱不可用：** 命令不会退回到沙箱外执行。需要单独审批的网络访问会被拒绝，除非已有会话授权涵盖该主机；不会再弹出一次审批提示。
- **旧版布尔值：** 请用 `pass` 代替 `true`，用 `allow` 代替 `false`。

#### 沙箱资源规则

在 `groups.<name>` 中，`sandbox` 可以是包含各项资源配置的对象（`network`、`filesystem`、`unixSockets`、`unauthenticatedSocksProxy`），也可以是简写字符串：

- **终止动作（`allow`、`deny`、`ask`、`pass`）：** 作为最宽泛的兜底规则应用于全部四项沙箱资源（`network: "*"`、`filesystem: "/"`、`unauthenticatedSocksProxy: "127.0.0.1:*"` 以及 `unixSockets` 兜底通配），不影响顶层 `userShell`。`sandbox` 不接受 `allowRead`。
- **可见的组名：** 通过 `""` 将全部四项沙箱资源委托给该组，不影响 `userShell`。

在对象形式的 `sandbox` 中，每个资源键（`network`、`filesystem`、`unixSockets`、`unauthenticatedSocksProxy`）既可以是模式到目标的映射对象，也可以是简写字符串：

- **终止动作（`allow`、`deny`、`ask`、`pass`，以及仅限 `filesystem` 的 `allowRead`）：** 作为该资源最宽泛的兜底规则（`network` 兜底规则、`filesystem: "/"`、`unauthenticatedSocksProxy: "127.0.0.1:*"` 或 `unixSockets` 兜底通配）。`sandbox.filesystem` 接受 `allowRead`，而 `network`、`unixSockets` 和 `unauthenticatedSocksProxy` 在解析配置时会拒绝 `allowRead`。
- **可见的组名：** 通过 `""` 将此资源委托给指定组，不影响 `userShell`（例如 `"network": "default"` 或 `"filesystem": "default"`）。

任何省略的资源键（`network`、`filesystem`、`unixSockets`、`unauthenticatedSocksProxy`）都**不会**自动回退到 `"default"` 或上一层的活动组——未匹配的判定统一回退到 `ask`（Unix 套接字与未认证 SOCKS 在未显式允许时不授予权限）。如需将某项资源委派给其他组，请显式写出简写组名或 `""` 回退键（例如 `"network": "default"`、`"network": { "": "default" }`、`"filesystem": { "": "default", "/**": "allowRead" }`，或 `"sandbox": "default"`）。以下资源映射接受 `pass`、`allow`、`deny`、`ask` 或该文件中可见的其他组名。

- **范围：** 在所有规则类型中，`pass` 均表示「放行当前规则并继续检查其他规则」（无沙箱工具除外：无沙箱工具最终解析为 `pass` 属于配置错误）。沙箱规则中的 `pass` 和 `allow` 只放行匹配的资源检查；对于文件系统规则，两者均允许读写。`allowRead` 允许读取、拒绝写入，并且不会提示申请授权。`allowRead` 是保留动作名（不能用作组名），仅在最终解析于 `sandbox.filesystem` 时有效；在 `tools`、`userShell` 或其他沙箱资源（`network`、`unixSockets`、`unauthenticatedSocksProxy`）中配置 `allowRead`，或在无沙箱工具上配置 `pass`，只有当判定**最终解析**为 `allowRead` 或 `pass` 时才报错，若被遮蔽或不可达则不报错。
- **权限组叠加：** 所有匹配工具分支可达且具有沙箱规则的组都与选定的入口组一起参与比较，即使该分支未赢得工具判定。资源规则中的组引用只决定能否到达，具体程度由实际判定的资源模式决定。工具审批与沙箱审批仍相互独立。

##### 网络（`sandbox.network`）

- **模式：** 可使用精确的主机名或地址、`*.example.com`（匹配任意层级的子域名，但不匹配根域名；`*.` 后至少需要两段标签），或用 `""` 进行权限组回退。在对象映射（及会话规则）中，单独的 `"*"` **仅**接受 `"deny"`（与 `@brglng/sandbox-runtime` 的 `deniedDomains` 与 `allowedDomains` 校验保持一致），用于 `allow`、`pass`、`ask` 或组名时会被拒绝；单独的 `"**"` 始终被拒绝。如需非 `deny` 的兜底动作，请使用字符串简写（例如 `"network": "pass"`、`"allow"`、`"ask"` 或 `"deny"`）。精确匹配优先，其次是较长的后缀，最后是兜底规则。
- **语法：** 使用 ASCII 主机名（国际化域名用 Punycode）。不支持端口、URL 协议方案、URL 路径或其他通配符语法。
- **默认行为：** 随扩展提供的 `"network": "pass"` 规则允许通过运行时的代理访问未匹配到其他规则的有效目的地，不允许直接建立出站连接。
- **审批：** 配置中的 `ask` 规则仍需审批。无法发起审批时，访问会被拒绝。会话授权只涵盖完全相同的主机。

##### 文件系统（`sandbox.filesystem`）

- **路径：** 使用字面路径（目录涵盖其子树）、追加 `/**` 显式指定子树、使用 glob 模式（`*`、`**`、`?`、`[...]`，包括带尾部 `/**` 的 glob 例如 `src/*/**`），或使用 `""` 进行权限组回退。路径可以是绝对路径、相对于项目的路径，也可以以 `~/` 开头。不支持变量替换或 `..`。这些限制不改变 `tools` 的参数 glob 匹配。
- **优先顺序：** 字面规则中最接近目标的匹配祖先路径优先，内置根路径兜底规则排在最后。受支持的复杂 glob 优先于字面祖先规则，并按 glob 的具体程度排序。只要任一解析出的路径写法被判定为拒绝，就会阻止访问。
- **原生检查：** 原生工具还会检查别名指向的文件系统对象，包括新路径中已存在的父路径；如果尚未解析的路径写法可能是某路径的别名，也会从严执行限制。

操作系统沙箱的限制见[各平台的文件系统支持](#filesystem-support-by-platform)。

##### Unix 套接字（`sandbox.unixSockets`）

网络层启用时，Unix 套接字默认被阻止，除非有规则允许访问。

- **模式：** 使用具体的套接字路径、以 `/**` 结尾的显式子树（如 `/path/to/dir/**`），或使用 `""` 进行权限组回退。对象映射中拒绝单独的 `"*"`、单独的 `"**"`、`"/**"` 及其他 glob 语法；全局兜底规则请使用字符串简写（`"unixSockets": "allow"|"deny"|"ask"|"pass"`）。
- **macOS：** 运行时具备相应能力时，字面路径可以放行一个套接字路径；固定版本的运行时也支持用 `/**` 显式指定子树。相对路径以项目为基准，`~/` 以主目录为基准。经由别名的路径以及含有后端无法表达的受限子路径的子树授权都会被拒绝。字面套接字路径优先于子树，较窄的匹配子树先于较宽的子树。
- **Linux、Android 和 Windows：** 无法按路径授予 Unix 套接字访问权限。
- **全部放行（`allowAllUnixSockets`）：** 当字符串形式的 `sandbox` 或 `sandbox.unixSockets` 将 Unix 套接字解析为 `allow` 或 `pass` 时，运行时会在 macOS 和 Linux 上启用 `allowAllUnixSockets`（在 Linux 上同时放开 `AF_VSOCK`）。若存在与之重叠的显式 `deny` 或 `ask` Unix 套接字规则，配置会被拒绝，因为后端白名单无法在全放行规则中挖出拒绝例外。
- **规则：** `allowRead` 仅对文件系统规则有效（Unix 套接字规则最终解析为 `allowRead` 属于配置错误；放行套接字并不会让其协议变为只读）。用户配置的规则不支持环境变量模式，也不会被悄悄忽略。

**随扩展提供的 SSH 代理例外。** 宿主 Pi 进程的 `SSH_AUTH_SOCK` 已明确列在随扩展提供的权限组的 `allowedEnvironmentVariables` 中。其值必须是某个现有套接字的绝对路径，且不能经由别名。变量未设置或不可用、策略禁止访问，或者后端不支持精确的套接字规则时，只会省略这一条随附的例外。该规则不会将变量注入隔离的工具环境。

获得代理套接字访问权限后，沙箱内的命令便可请求使用代理中的密钥签名。请使用包含你愿意委托给这些命令的密钥的代理。默认策略不授予私钥读取权限，也不允许直接建立出站网络连接。通过 SSH 使用 Git 仍需要支持代理的传输方式及受信任的主机密钥（例如允许访问的 `known_hosts` 文件中的密钥）。

##### 无身份验证的 SOCKS 代理（`sandbox.unauthenticatedSocksProxy`）

这些规则匹配运行时管理的宿主监听端点 `127.0.0.1:<assigned-port>`，而非请求的目的地。

- **端点：** 使用诸如 `127.0.0.1:45678` 的字面值、`127.0.0.1:*` 或 `127.0.0.1:45[0-9]??` 等回环监听端点 glob，或使用 `""` 进行权限组回退。支持的运算符包括 `*`、`?` 和简单的数字字符类。`localhost:` 会直接规范化为 `127.0.0.1:`，不进行 DNS 查询。主机和端口都必不可少；对象映射中拒绝单独的 `"*"` 和 `"**"`（兜底 `127.0.0.1:*` 规则请使用字符串简写）。
- **迁移：** 只包含目的地的模式（例如 `*.example.com`）会被拒绝。请将这类模式移至 `sandbox.network`；只有确实要允许无身份验证访问时，才另外添加监听端点规则。
- **各平台的监听方式：** macOS 直接使用宿主监听端点。在 Linux 上，工作负载所在命名空间内的监听端点（端口 1080）通过 Unix 套接字桥接转发。规则仍匹配分配的宿主端点，不匹配端口 1080 或桥接套接字的路径。
- **随扩展提供的规则：** 在具备相应能力的 macOS 和 Linux 运行时上，`"${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}": "pass"` 放行受管理的监听端点。这个占整个模式的变量必须列在声明该规则的组的 `allowedEnvironmentVariables` 中。其值只取自运行时的监听端点，既不从任何进程环境读取，也不写入其中。会话规则使用字面端点或 glob，不使用变量。

对已验证的无身份验证 CONNECT 监听端点，只选择一个判定。精确字面值优先于运行时变量，运行时变量优先于 glob；glob 之间先比较字面字符数量（更多优先），再比较通配符数量（更少优先）。会话优先级与同等具体程度的比较规则相同。没有 SOCKS 判定、SOCKS 判定为 `deny` 或 `ask`，或监听端点未知时，都不允许免身份验证。SOCKS 的 `allow` 或 `pass` 放行监听端点，除非 `sandbox.network` 中有同等或更具体的规则匹配该监听主机。精确网络主机规则与精确 SOCKS 端点规则同等具体；网络 `*` 不如端点规则具体。优先的网络规则为 `deny` 时拒绝免身份验证的 CONNECT，为 `allow` 或 `pass` 时放行，为 `ask` 时提示审批监听端点。

“Allow”（允许）仅适用于一次 CONNECT。“Allow in this session”（在本会话中允许）仅适用于同一 SOCKS 选择器、生效的网络 `ask` 规则和工具策略范围。如果新端口仍匹配该选择器，且已验证由运行时管理，则可以复用授权；精确端口规则绝不授权其他端口。两种选择都不授予访问请求目的地的权限；当前的拒绝规则优先于已有授权。

如需对受管理的所有端口要求身份验证，请在声明组的白名单中显式列出 `PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT`，并将其作为整个选择器设置为 `deny`。配置中的端点 glob 不会优先于内置运行时选择器，精确的端点规则仍优先。
无身份验证适用于任何能访问回环监听端点的客户端，不仅限于沙箱内的命令。它不会授予直接访问网络的权限：目的地仍须由 `sandbox.network` 单独授权。HTTP 身份验证以及外部或上游代理不受影响。已认证的 SOCKS 请求仍按普通目的地策略授权，不经过此监听端点检查。

运行中的监听端点会在目的地单独获批后重新检查策略，不会再次提示审批监听端点。此检查需要沙箱运行时 0.0.86。在 Linux 上，通过 SSH 使用 Git 采用 HTTP CONNECT，而非这条可选的 SOCKS 身份验证路径。Linux 无法使用 macOS 的 SSH 代理套接字授权。

<a name="filesystem-support-by-platform"></a>

#### 各平台的文件系统支持

沙箱键语法与平台语义与 `@brglng/sandbox-runtime` 保持一致：

| 资源／键模式 | macOS（Seatbelt） | Linux／Android（bubblewrap） | Windows（`srt-win`／`mxc`） |
| --- | --- | --- | --- |
| `sandbox.filesystem` 字面路径或尾部 `/**` | 原生 Seatbelt `subpath` 规则（涵盖该路径及其子树） | 原生绑定挂载（`--bind`／`--ro-bind`）及 `tmpfs`／`/dev/null` 遮蔽 | 规范化后的具体路径，应用 ACL／沙箱规则 |
| `sandbox.filesystem` `*`、`**`、`?`、`[...]`（含 `src/*/**` 等带尾部 `/**` 的 glob） | 实时 Seatbelt `regex` 规则（动态匹配新建文件）；`deny`／`ask` glob 同时涵盖其子树 | 启动时从静态基目录遍历展开为已存在的具体路径（启动时快照） | 仅 `*` 和 `?` 为 glob 元字符（`[` 和 `]` 视为普通文件名字符）；启动时按不区分大小写展开 |
| `sandbox.network` 精确主机、`*.example.com`、单独 `*`（仅 `deny`）、字符串简写 | 基于代理的主机过滤（`*` 仅用于 `deniedDomains`；拒绝 `**`） | 基于代理的主机过滤（`*` 仅用于 `deniedDomains`；拒绝 `**`） | 基于代理的主机过滤（`*` 仅用于 `deniedDomains`；拒绝 `**`） |
| `sandbox.unixSockets` 字面路径、`/dir/**`、字符串简写 | 字面路径（`allowUnixSocketPaths`）、子树（`allowUnixSockets`）或全放行（`allowAllUnixSockets`）；拒绝单独 `*`／`**` | 拒绝按路径授权（`seccomp` 无法按路径过滤）；字符串简写 `allow`／`pass` 启用 `allowAllUnixSockets`（同时放开 `AF_VSOCK`）；拒绝单独 `*`／`**` | 拒绝按路径授权；拒绝单独 `*`／`**` |
| `sandbox.unauthenticatedSocksProxy` `127.0.0.1:<port>`、`127.0.0.1:*`、字符串简写 | 匹配宿主回环监听端点（`*`、`?`、数字字符类）；拒绝单独 `*`／`**` | 匹配命名空间桥接背后的宿主分配回环监听端点；拒绝单独 `*`／`**` | 未使用（无对应的作用域免认证 SOCKS 监听路径）；拒绝单独 `*`／`**` |
| 任意沙箱资源映射中的 `""` | 通用权限组回退键（仅接受组名） | 通用权限组回退键（仅接受组名） | 通用权限组回退键（仅接受组名） |

- **各平台 glob 语义：** 沙箱文件系统 glob 的解析遵循当前运行平台对应的沙箱后端规则。在 POSIX 平台（macOS、Linux、Android）上，`*` 匹配单个路径段，`**` 跨越路径段（`**/` 匹配零个或多个目录），`?` 匹配单个非分隔符字符，`[...]` 匹配字符集合（`[...]` 内的 `^`、`!`、`*`、`?` 均按字面字符处理，无效或未闭合的方括号按字面文本处理）；在 macOS 上，`deny`／`ask` glob 会涵盖其子树，同时不放宽 `allow`／`pass`／`allowRead` 的读取授权。在 Windows 上，`[` 和 `]` 视为普通字面字符，仅 `*` 和 `?` 触发 glob 展开。
- **macOS glob：** 运行时会拒绝重叠且冲突的 glob、可能与拒绝规则相交的授权，以及与更窄范围的写入授权冲突的只读规则。
- **Linux／Android 挂载：** 由于 bubblewrap 无法在运行时执行正则匹配，glob 会在启动时针对文件系统展开。未被拒绝挂载覆盖的宿主新路径不会受到持续监控，直到重新启动沙箱。经过验证的 SSH 文件和受支持的只读快照以只读方式挂载，不会暴露目录的其余内容。
- **所有后端均适用：** 含复杂 glob 的具名规则必须能表达它与引用条件的交集。支持相同的 glob 或完全包围它的字面路径，无法确定的重叠会在编译时被拒绝。如果无法保留优先级，则拒绝在按字面路径禁止访问的子树内部放行；上述经过验证的内置精确 SSH 公共文件与受支持的 Linux／Android 快照除外。限制与运行时必需路径冲突时，拒绝执行。无法表达的策略不会悄悄退回到更宽松的权限。

#### 操作系统后端要求

操作系统沙箱使用 `@brglng/sandbox-runtime`。运行时报告无法在沙箱内启动调用时，扩展不会在沙箱外重试。

- **macOS：** 需要可用的 `sandbox-exec`，以及具备受信任的绝对路径启动程序的运行时。
- **Linux：** 运行时必须静态验证系统的 `bwrap`，并在实际启动时使用该程序；此外还需要 `/usr/bin` 或 `/bin` 中以绝对路径指定的系统辅助程序，以及运行时随附的 seccomp 辅助程序。即使在仅文件系统模式下，检查也需要 `socat`。启用网络强制执行时，桥接进程使用固定的 shell 和环境启动。只有安装套接字过滤器后，才会引入工作负载的 shell 及其环境（包括 `PATH`）。
- **Linux 仅文件系统模式（`sandbox network yolo`）：** 运行时必须支持在不取消文件系统隔离的情况下关闭 Unix 套接字阻止机制。
- **Android／Termux：** 在沙箱内启动需要使用受信任的 Linux 引导机制；没有独立的 Termux 信任配置。

在 Linux 上使用本仓库的项目策略时，两个可写的检出目录必须都存在：`~/github/brglng/pi-permission-groups` 和 `~/github/brglng/sandbox-runtime`。

#### 已知限制：macOS 沙箱隔离

强制启用沙箱时，扩展只信任固定路径 `/usr/bin/sandbox-exec`：它必须是可执行的普通文件，且它和各级父目录都必须由 root 所有、不能是符号链接，且不能设置组或其他用户的写权限位。任一检查失败，工具都不会运行。

此检查仅使用 POSIX 元数据，依赖 macOS 系统宗卷的保护，不检查 ACL，也不会探测 `sandbox-exec` 是否实际执行隔离配置。在某些 macOS 启动环境中，包括某些通过 Node.js 启动的环境，`sandbox-exec` 可能接受配置却不执行限制。这同样适用于精确的普通文件授权。依赖 macOS 沙箱进行隔离前，请先独立验证当前启动环境中的隔离是否有效。

#### Shell 访问

- **读取：** shell 通常可以读取普通路径，包括项目之外的路径。当前后端无法对工作区之外的所有读取统一要求审批；可为具体路径配置限制。
- **写入：** 除了运行时的临时工作空间（例如 `/tmp/agents`）和必需的设备，shell 必须写入已获允许的路径。`/tmp` 没有通用写入授权。仍必须能够执行显式限制，否则会拒绝执行。这些例外只适用于 shell 调用，不适用于原生路径工具。

操作系统拒绝文件系统访问时，**不会**同步打开审批对话框。在 macOS 和 Linux 上，当沙箱执行器失败或拒绝文件系统访问（包括非零退出时伴随 macOS `kernel-denial` 或 Linux `possible-blocked-write` 路径提示）时，工具会呈现失败路径或路径提示（如有）、执行器错误码和完整错误消息、部分副作用警告、重试或别名引导（如果原名工具由本扩展接管，则带 `filesystemAccess` 重试同一工具；未接管则改用对应的 `sandbox_*` 别名），以及目标工具完整的注册参数结构。请先检查是否已有部分副作用，只在安全时重试。当工具调用包含 `filesystemAccess` 时，扩展会按策略评估（`deny` 阻止、`ask` 在扩展中提示审批、`allow`／`pass` 放行），并将获批的请求直接交给沙箱执行器，不做能否编译或成功的预检；如果执行器因任何原因再次失败，会返回相同的引导信息。

macOS 内核记录可能不可用或不完整。Linux 写入尝试记录仅供参考，不能证明访问被拒绝。如果操作系统包装程序与命令共享退出状态和标准错误，且没有单独的可信诊断，扩展无法区分失败来源，会保留原有工具结果。持久搜索工作者的标准错误和退出状态无法验证单次请求是否遭到文件系统拒绝。不要根据标准输出或标准错误推断该请求什么权限。

#### 请求文件系统访问权限

如果你通过其他途径确认了确切路径和访问类型，并且生效的策略允许请求审批，请在工具调用中添加 `filesystemAccess`。该字段可包含一个或多个对象，每个对象都有 `path`、`kind`（`read` 或 `write`）和 `reason`。例如：

```json
{
  "command": "cat review.txt",
  "filesystemAccess": [{"path": "review.txt", "kind": "read", "reason": "Read the requested review notes"}]
}
```

工具审批和文件系统审批相互独立。`filesystemAccess` 不会改变工具策略匹配命令、搜索参数或操作路径的方式，也不适用于沙箱外的调用入口。当工具调用包含 `filesystemAccess` 时，扩展按策略评估（`deny` 阻止、`ask` 在扩展中提示审批、`allow`／`pass` 放行），并将获批的请求直接交给沙箱执行器，不做能否编译或成功的预检；如果执行器因任何原因再次失败，会返回相同的重试或别名引导。

- **沙箱内的 shell 调用：** 审批在启动前进行。不要在请求中使用 glob。每项不同的 `ask` 请求需要单独审批，`allow` 路径不会提示审批。shell 的目录授权涵盖其子树；能请求单个文件时，请优先这样做。
- **沙箱内的 `grep` 和 `find`（内置实现与 Pi2 配套搜索）：** 可为允许询问的路径提供一个或多个 `filesystemAccess` 请求（不限于匹配 `input.path`，且省略 `path` 时也可使用）。
- **受保护的 `ls`、`read`、`write`、`edit`（原名工具及 `sandbox_*` 别名）：** 同样接受 `filesystemAccess` 请求（包括省略 `path` 的 `ls` 以及 `write` 的父目录），使用该工具的文件系统审批提示。
- **拒绝：** 只有判定为 `ask` 的访问才会提示审批。强制拒绝的访问以及对 `allowRead` 路径的写入均不能获批。请求一旦被拒绝，操作就不会执行；在 Pi TUI／选择器中选择 **Deny with Reason** 或在 `pi2.nvim` 的 `ask` 浮窗中输入自定义文本，都会将你填写的拒绝理由返回给代理。

##### 沙箱内的 FFF 请求

- FFF 接受对工作区内精确路径的 `read` 声明，不受查询路径过滤器影响。建立索引时仍会检查整个工作区的访问权限。范围较窄的声明不会取代这一检查，也不会扩大授权范围。
- 在 macOS 上，需要审批的文件必须是现有的普通文件，路径必须是规范路径，文件只能有一个硬链接，并且有精确的字面 `ask` 规则。审批通过后，请求直接交给沙箱执行器，不会在提示审批前预检策略能否编译，也不会探测授权是否生效。若收到明确错误，不会改用更宽松的配置。
- 目录请求涵盖其子树。如果合并后的沙箱配置无法保留对下级路径的拒绝规则，FFF 会拒绝执行。在 macOS 上，获得临时文件系统授权的工作者进程会在调用结束后被丢弃，因此其游标无法复用；在 Linux 上，配套工作者进程始终按次运行，不跨调用保留。

##### 授权的范围与有效期

- `Allow` 仅涵盖本次调用。`Allow in this session` 仅涵盖工具、沙箱策略、工作目录、路径和访问类型均相同的调用。
- shell 和 FFF 调用必须再次声明已获批的请求，才能复用授权。FFF 工作区根目录的审批无法满足后续调用的根目录检查，除非该调用再次声明该根目录。
- 更改会话策略规则，或启动、恢复、重新加载会话时，文件系统会话授权会被清空。请一并重启现有的父会话和子会话，使它们采用相同的审批协议。工具审批不会修改策略文件。

##### 后端的授权限制

在 Linux 和 Android 上，shell 授权的目标必须已经存在。配置为可写的根路径也必须存在，除非它已经位于一个现有的可写目录内。

有些组合无法安全地转换为后端规则：

- 文件系统根目录读取的有效判定为 `deny`，或为未获批准的 `ask`（包括省略了 `"/**": "allowRead"` 的内置默认配置）。当根目录读取解析为 `ask` 时，在 `filesystemAccess` 中显式请求 `{ "path": "/", "kind": "read", "reason": "..." }` 会在扩展内提示审批，批准后即可作为只读根目录基线生效，且不会放宽显式拒绝规则；若既无获批授权也无显式 `"/**": "allowRead"` 规则，编译器会按安全失败原则拒绝执行并报告 `Failed path: "/"`。通过通配符委托不会产生受限 FFF 所需的精确文件审批依据。
- 授权位于显式拒绝或标记为 `ask` 的根路径下。
- 只读目录授权包含显式限制或写入授权。
- 限制覆盖运行时必须写入的路径。
- 在 Linux／Android 上限制 `/dev` 或 `/proc` 内的路径。

遇到这些情况，会拒绝运行 shell，并报告冲突路径。请缩小冲突规则的范围或将其移除。支持在可写的项目根目录下设置拒绝规则。

<a name="built-in-policy"></a>

### 内置策略

当全局和受信任的项目都未选择入口，或规则显式委托给内置组时，才采用不可修改的[内置配置](extensions/default-config.json)。其中的可选 Unix 套接字与受管理的 SOCKS 监听器规则不会隐式授权给其他入口组。

| 工具 | 默认判定 |
| --- | --- |
| `read`、`grep`、`find`、`ls`、`ffgrep`、`fffind` | 项目根目录及其下级路径使用 `pass`；其他情况下，通过校验的调用使用 `ask`。 |
| `codemode` | `allow`；本扩展不会为该调用本身提供沙箱隔离。 |
| `write`、`edit`、`fff-multi-grep` 及其他原名工具 | `ask`。 |

沙箱别名继承对应原名工具的策略。

未指定路径的搜索使用项目根目录。项目之外的路径（包括经由符号链接跳出项目的路径）以及无法确定的范围，均不符合 `pass` 的条件。对不受支持的调用入口配置 `pass`（包括 `codemode` 和没有受保护实现的搜索工具）会报错，而不会按原生方式执行。

`pass` 跳过的是工具审批，不会跳过适用的沙箱检查。沙箱适用时，随扩展提供的文件系统策略会：

- 允许在项目子树内读写，项目之外默认解析为 `ask`（明确拒绝访问的凭据路径除外，例如 `./.env`、`./.netrc` 和 `~/.ssh`），除非用户或项目组显式配置 `"/**": "allowRead"` 或在扩展内批准根目录只读授权。
- 只将精确指定为 `allowRead` 的文件排除在主目录的 SSH 拒绝规则之外，包括 `authorized_keys`、`known_hosts` 和选定的公钥。每项例外都要求配置路径上存在普通文件，且不涉及符号链接或硬链接。项目的 `.ssh` 仍被拒绝访问，除非它就是主目录下实际的 `.ssh` 目录。

这并不是按凭据文件名递归过滤的机制。嵌套目录中的凭据和使用其他名称的文件（例如 `./service/.env` 或 `./.env.staging`）需要显式规则。宽泛的自定义授权不会覆盖更具体的内置凭据拒绝。只有启用 `allowProjectPolicyLooseningGlobal`，同样具体的项目规则才可能优先；独立的隔离检查仍然适用。

## 审批

`allow` 不提示审批，即使没有 UI 也会运行。`deny` 会阻止调用。没有 UI 时，`ask` 会阻止调用，除非有受支持的父会话可以审批。

### TUI 审批选项与预览

在 Pi 的 TUI 中，`ask` 提供助记快捷键（也可使用方向键、`j`/`k` 和 Enter 键操作；Esc 键用于取消）：

- **通用工具规则**（`bash`、`powershell`、`codemode`、MCP 工具、被覆盖的工具）和**沙箱网络规则**：**`[a] Allow`**、**`[s] Allow in this session`**、**`[d] Deny`** 和 **`[r] Deny with Reason`**。
- **基于路径的工具规则**（`read`、`write`、`edit`、`grep`、`find`、`ls`、FFF 工具）：**`[a] Allow`**、**`[s] Allow <tool> in <path> in this session`**、**`[f] Allow <tool> in <dir>/* in this session`**（仅直接子项）、**`[t] Allow <tool> in <dir>/** in this session`**（目录及其整个子树）、**`[d] Deny`** 和 **`[r] Deny with Reason`**。对于类文件路径，`<dir>` 是其父目录；对于类目录路径，`<dir>` 是 `<path>` 本身。
- **沙箱文件系统规则**（`sandbox read` / `sandbox write`）：**`[a] Allow read from <path>`**、**`[w] Allow read and write for <path>`**、**`[s] Allow read from <path> in this session`**、**`[e] Allow read and write for <path> in this session`**、**`[f] Allow read in <dir>/* in this session`**、**`[c] Allow read and write in <dir>/* in this session`**、**`[t] Allow read in <dir>/** in this session`**、**`[b] Allow read and write in <dir>/** in this session`**、**`[d] Deny`** 和 **`[r] Deny with Reason`**。无法满足当前请求的选项（例如写请求上的只读选项）或被策略拒绝的选项（例如 FFF 工具上的 `read and write` 或策略拒绝的目录）会自动隐藏；FFF 内部工作区索引提示不会显示 `<dir>/*` 和 `<dir>/**`。

已授权目录 `<dir>` 内针对单个路径的显式 `deny` 规则始终优先于 `<dir>/*` 和 `<dir>/**` 会话授权。

| 工具 | 审批提示显示的内容 |
| --- | --- |
| `bash`、`powershell` | 在圆角框中显示命令，不加标签，续行也不额外缩进。 |
| `edit`、`write` | 在审批问题上方显示文件预览。 |
| `read` | 仅显示路径和请求的行范围。 |
| 其他工具 | 在圆角框中显示结构化参数，键用粗体，值按字面显示。 |

- `edit` 和 `write` 使用 Pi 的内置渲染器，或使用可用的已安装渲染器（如 [pi-tidy](https://github.com/Andy8647/pi-tidy)）。如果当前渲染器尚未初始化，对话框会使用 Pi 的渲染器，而不是将拟议文本打印两次。审批提示打开时，Pi 的工具展开快捷键（默认为 Ctrl+O）仍可使用。
- 常规的 `read` 预览会在批准后出现。对于审批提示显示结构化参数的其他工具，常规工具调用预览也要等批准后才会出现。

### 复用工具审批

会话授权涵盖的范围见[参数匹配](#parameter-matching)。

- 路径授权不涵盖别名、其他写法或同一 glob 匹配的其他路径。
- 如果必需的路径无效，或者必需的 `command` 或 `code` 缺失或为空白，该调用就无法创建可复用的授权。
- 授权不会覆盖策略拒绝，并在启动或重新加载会话时失效。

<a name="subagent-approval"></a>

## 子代理审批

### 父会话与子会话

- 在子会话中加载本扩展。仅在父会话中加载，不会对子会话执行策略。
- 具有受支持的父会话身份的本地 Pi 子会话会使用父会话的 UI，即使子会话自己也有 UI。如果声明的父会话不可用，子会话会阻止调用，而不会复用先前的审批或退回到自己的 UI。
- 请在根会话管理覆盖规则和模式切换。子会话（包括已存在的子会话和嵌套子会话）在后续判定中使用操作者当前的强制执行模式、规则和精确授权。这不会为正在运行的 shell 命令重新挂载文件系统沙箱。
- `Allow in this session` 会在根会话共享经过验证的转发授权。其他会话必须匹配完全相同的范围，包括相对工具路径键对应的发起会话工作目录，以及 shell 授权对应的沙箱和命令。单次调用的 `Allow` 授权从不共享。

### 不同宿主中的行为

- **pi2.nvim 原生子代理：** 子会话具有 Neovim RPC UI，但分离后没有聊天标签页。如果审批进入队列而没有自动打开，请使用 `:PiAttention`。此操作使用宿主的 UI，不需要子会话提供可由模型调用的 `ask` 工具。
- **搭配 pi-intercom 的 pi-subagents：** 本地后台 Pi 子会话使用 `pi-subagents` 0.90.0 提供的父会话身份，通过同一用户的 Unix 套接字将 `ask` 请求转发给交互式父会话。Intercom 消息不属于审批。如果父会话由 pi2.nvim 托管，请使用 `:PiAttention` 打开排队的审查和提示。转发不支持无 UI 的前台运行方式、远程运行器或非 Pi 运行器。没有声明活动父会话身份的宿主，仍会在自身 UI 可用时使用该 UI。
- **billion-context-pi：** 其内置的 `acp_delegate` 以 print 或 JSON 模式启动子会话，这两种模式无法使用交互式审批。设置 `"delegate": false` 时，审批行为取决于启动子会话的扩展。

### 转发审查与超时

对于转发的 `edit` 和 `write` 审查，Neovim 会审查一份临时副本。可以按原样接受或拒绝提议；编辑差异后再接受，无法为调用授予权限。只有子会话可以将获批的提议应用到实际目标，并且必须先重新检查原始路径和基础内容。

在全局权限 JSON 中设置 `"approvalTimeoutMs"`，可限制转发请求的等待时间。默认值为 `0`（不超时）。父会话断开连接或子会话取消请求，都会使该请求无法授予权限。转发机制并非沙箱，不能隔离以同一操作系统用户身份运行的其他进程。

对于无 UI 的运行，请在受支持的调用入口上使用 `pass`，以跳过工具审批提示但保留沙箱检查；需要隔离时，请使用受保护的工具或其 `sandbox_*` 别名，并尽量缩小资源授权范围。

<a name="pi2nvim-integration"></a>

## pi2.nvim 集成

此集成需要支持原生浮窗的 pi2.nvim 版本，但不依赖其可由模型调用的 `ask` 工具。无需配置单独的策略：`allow` 无需审查即可运行，`deny` 会阻止调用。对于分离的子会话，请参阅[子代理审批](#subagent-approval)。

### 文件差异审查

当 pi2.nvim 以交互式 RPC 模式启动 Pi 时，对符合条件的原生 `write` 或 `edit` 执行 `ask` 会打开 Neovim 差异审查，而不是标准审批对话框。启用文件系统强制执行时，必须先由文件系统策略放行路径，才能进行审查。

- 可以原样接受提议、修改后接受，或拒绝提议。审查备注会发送给代理。
- Neovim 会审查一份临时副本。扩展在应用审批结果前重新校验实际目标和基础内容，并在执行原生文件访问前再次检查策略。这些用户空间检查并非原子操作，不能防止并发的文件系统变更。
- 实时文件预览要求源文件是大小不超过 1 MiB 的 UTF-8 普通文件。

### 原生审批浮窗

对于其他需要 `ask` 的调用，pi2.nvim 会打开原生 `ask` 浮窗，提供 **`Allow`**、**`Allow in this session`** 和 **`Deny`** 选项。

- `bash` 和 `powershell` 只显示命令本身，不显示 `command:` 标签。其他工具的参数以 `{key: value}` 形式显示。两类预览都将换行替换为空格。
- 要附理由拒绝，请选择内置选项 `Type your own answer…`（中文为 `自己输入…`）。文本会作为拒绝理由发送给代理，绝不会为调用授予权限。如果禁用了自由输入，仍可使用 `Deny` 直接拒绝，无需提供理由。取消也会阻止调用。

## 版本历史与许可证

发布要求和设计请参阅[版本历史](https://github.com/brglng/pi-permission-groups/blob/main/HISTORY.zh-CN.md)。本项目采用 MPL-2.0 许可证。
