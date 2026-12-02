# 禁止联网模式（offline-mode）

一个独立的 **Agent 预设（Agent Preset）**：本地工具照常可用，但**除调用大模型外**，这个会话里的工具及其子进程不能访问互联网。它不改标准模式，也不影响同一进程里其他会话。

思路与纯聊天模式相同：预设决定挂载哪些工具；本插件在这个预设内再加执行层与网络层的强制拦截。

## 使用

1. 安装本 bundle（见下方"安装"）。
2. **新建会话**，在模式/预设选择器里选择 **禁止联网模式**（`offline`）。
3. 该会话立即生效；切回标准模式即恢复联网。

## 模式里挂载什么

保留标准预设里的本地能力：

- `pwsh`（Windows）或 `bash`（其他平台）、`read` / `write` / `edit` / `glob` / `grep`
- 后台任务、技能、目标、计划模式、压缩
- `ask_user_question`、`todo_write`、`present`、Office 工具

**不挂载**：`web_search` / `web_fetch`、MCP、浏览器、子代理 / workflow / Ralph、定时任务、持久终端、插件市场。这些工具在预设里根本不存在；同名全局工具还会被隐藏并在执行层拒绝。

## 三层拦截

| 层 | 做什么 |
|---|---|
| 可见性 | `ctx.tools.restrict()` 把名称属于网络能力族的全局工具从该预设会话里隐藏（`mcp__*`、`web_*`、`browser_*`、`terminal_*`、`subagent*`、`workflow*`、`schedule_*` 等）。 |
| 执行 | 单调 guard 拒绝上述工具的任何调用；`tools/pre-execute` 还会拦截明显的联网 shell 命令（`curl`、`wget`、`Invoke-WebRequest`、`npm install`、`git clone`、`docker pull`、`ssh` 等），返回可读的拒绝原因。 |
| 出网 | 每次工具执行都进入一个 `AsyncLocalStorage` 的"离线作用域"。进程内的 `fetch` / `http(s).request` / `net.connect` / `tls.connect` / `WebSocket` 在这个作用域内只放行回环地址与 `allowHosts`；从该作用域 spawn 的每个子进程都会拿到黑洞代理（`127.0.0.1:9`）和 `NODE_OPTIONS=--require guard-child.cjs`，Node 子进程里的 HTTP(S)、TCP/TLS、DNS、fetch 同样被拦。 |

模型请求不在工具执行作用域内，所以**不需要把模型端点写进 `allowHosts`**；本地网关（`127.0.0.1`）本来就被放行。

## 安装

本目录是一个 DSH bundle（`dsh.bundle.patch`）。带一个安装脚本，只改 profile 的 `package.json`（自动备份）并建 `@local` junction，不碰 `cordis.patch.yml`，也不会停止正在运行的 DSH：

```powershell
node install.mjs --profile web        # 安装：写依赖、启用 bundle、建 junction
node verify.mjs --profile web         # 只读校验：组合结果里必须有 preset-offline
```

安装后**重启 DSH web**，新建会话时选择「禁止联网模式」。

手工安装等价于：

1. 在 `profiles/web/package.json` 的 `dependencies` 加入 `"@local/offline-mode": "link:<本仓库的绝对路径>"`；
2. 在 `dsh.profile.bundles` 追加 `"@local/offline-mode"`；
3. 建 junction：`profiles/web/node_modules/@local/offline-mode` → 本目录。

在依赖与 junction 已就绪、但不想把 bundle 写进 `dsh.profile.bundles` 时，也可以用一次性 overlay 验证：

```powershell
dsh --profile web --patch <本仓库绝对路径>\cordis.patch.yml web --port 3099
```

## 配置

预设内 `offline-mode` 行的配置：

| 字段 | 默认 | 含义 |
|---|---|---|
| `allowHosts` | `[]` | 额外放行的主机（精确匹配或子域后缀）。回环始终放行。 |
| `blockShellNetworkCommands` | `true` | 是否在执行前拦截明显的联网 shell 命令。 |
| `denyTools` | `[]` | 额外拒绝的工具名（精确）。 |
| `allowTools` | `[]` | 覆盖默认拒绝列表的白名单（精确）。 |
| `denyPatterns` | `[]` | 额外拒绝的正则（字符串形式）。 |
| `shellTools` | `bash,pwsh,shell,run_command` | 需要做命令文本筛查的工具名。 |

`allowHosts` 只影响出网守卫；`blockShellNetworkCommands` 仍会按命令文本拦截 `curl` / `git clone` 这类明显联网命令。要让 shell 直接访问 `allowHosts` 里的主机，把 `blockShellNetworkCommands` 设为 `false`（子进程守卫仍会拦住不在 `allowHosts` 里的目标）。

## 验证

- 模式内让模型调用 `web_fetch`：工具不存在，调用会得到 `UNKNOWN_TOOL`。
- 让模型执行 `pwsh -Command "curl https://example.com"`：被 `tools/pre-execute` 拒绝，或被子进程守卫拒绝，错误码 `OFFLINE_MODE_BLOCKED`。
- 让模型执行 `pwsh -Command "node -e \"fetch('https://example.com')\""`：被 `tools/pre-execute` 的命令筛查拒绝（`node -e` + `fetch` 属于明显联网命令）。
- 让模型执行一个**脚本文件**（命令文本里不含 fetch/http）：命令筛查放行，但 Node 子进程守卫在脚本内拦截，输出 `ERR OFFLINE_MODE_BLOCKED`。
- 让模型读写本地文件、跑 `node --version`、处理 docx：正常工作。
- 模型本身仍能回复：模型请求不受工具作用域影响。

## 边界（务必读）

这是**按会话生效**的模式：它拦的是「禁止联网模式」会话里的工具执行及其子进程。DSH 进程自身的后台服务（遥测、插件市场、自动更新）和同一进程里的其他会话不在拦截范围；其他会话仍可正常联网。需要整机或整个 DSH 进程断网时，请叠加防火墙/TUN 或在断网环境里运行。

这不是操作系统防火墙，而是**进程内 + Node 子进程**的协作式守卫。

- **非 Node 子进程**（Python、PowerShell 5.1、原生程序）主要靠 `HTTP_PROXY` / `HTTPS_PROXY` 黑洞代理与命令筛查。会读代理变量的工具（curl、git、npm、pip、PowerShell 7）会被拦住；自己实现 socket、或忽略代理变量的运行时（Windows PowerShell 5.1、部分原生程序）可能绕过。
- **预先启动的进程**（例如 DSH 启动时拉起的 MCP stdio 服务器）不在子进程环境注入的覆盖范围内；本模式通过隐藏/拒绝其工具来避免使用它们。
- **写文件不受限**：这是联网边界，不是文件沙箱；仍受当前 DSH 文件策略约束。
- **刻意绕过**：模型可以写一个脚本、用未被 patch 的原生网络库、或替换全局 API。真正需要"绝对断网"时，请叠加 Windows 防火墙出站规则、TUN/代理全局拦截，或在断网虚拟机里运行。

## 日志

启用时输出一次：

```
[offline-mode] 禁止联网模式已启用：除模型调用外，工具及其子进程的互联网访问将被阻止（仅允许本机回环地址）
```

被拦截时，工具结果里会出现 `[offline-mode] 禁止联网模式已阻止访问 …`，错误码 `OFFLINE_MODE_BLOCKED`。
