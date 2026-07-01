# AgentWall

AgentWall 是一个面向 Windows 10/11 的本地 AI Coding Agent 安全客户端。它把命令分析、密钥扫描、Prompt 注入扫描、Diff 审查、受控会话、待审批闭环、系统托盘、本地通知和审计落库放到同一个桌面应用里，目标不是替代 Agent，而是在本机开发环境里给 Agent 加上一层可见、可控、可审计的安全边界。

这个仓库当前是一个可运行、可构建、可打包的桌面版 MVP。README 重点说明三件事：

- 这个项目现在已经能做什么
- 哪些能力只是部分完成
- 哪些能力还没有真正落地

## 项目定位

典型的 AI Coding Agent 在本地执行时，会遇到几类高风险动作：

- 读取 `.env`、私钥、令牌、数据库连接串等敏感内容
- 执行安装脚本、管道命令、编码混淆命令、强制推送、计划任务等危险操作
- 访问未知外网目标或绕过既定网络策略
- 在项目文档中被恶意 Prompt 注入影响行为
- 直接改动代码后缺乏统一审计和复核

AgentWall 的思路不是“做一个 Web 仪表盘”，而是做一个真正跑在 Windows 本机上的安全客户端，把本地文件、进程、通知、托盘、受控会话和审计数据库连接起来。

## 当前能力

### 已实现

- Windows 桌面客户端，基于 Tauri v2 + React + Rust
- 本地 SQLite 初始化与持久化
- Agent 检测与手动添加
- 项目管理、当前项目切换、项目级策略切换
- 命令风险分析与命令审计事件生成
- 密钥扫描与统一脱敏展示
- Prompt 注入扫描
- Git Diff 安全审查
- 审计日志查询、筛选、详情、清空、JSON/HTML 导出
- Guard 启停与健康检查
- 受控 Agent 会话启动/停止
- Shim 命令拦截与安全降级
- `pending approval` 真等待闭环
- 系统托盘菜单
- 本地通知
- Windows Service 的安装、启动、停止、重启、自启动与状态查询
- 仪表盘摘要联动真实 Guard 状态
- 右上角关闭动作拦截，支持弹窗选择最小化到托盘或直接退出

### 部分实现

- 本地 HTTP/HTTPS 代理目前是 MVP：
  - 支持 HTTP 转发
  - 支持 HTTPS `CONNECT` 隧道
  - 不做 HTTPS MITM
  - 未知目标可进入审批等待
- 设置页大部分已接入 SQLite 持久化，但仍有少量字段只是展示态
- 高级防护页已经能展示 Service、能力状态、活动会话和进程树概览，但更深层的系统级防护还未全部落地
- 审批闭环已经能等待 UI 决策继续执行，但审批的长期持久化与恢复机制仍可继续补强

### 尚未真正完成

- Job Object 级别的受控进程树治理
- ETW 事件采集
- Windows Firewall 规则创建与清理闭环
- 文件访问实时监控
- Service IPC 的完整体系
- allowlist / blocklist 的完整 UI 与策略联动闭环

## 核心模块

### 1. Dashboard

仪表盘展示当前安全状态、审计摘要、保护模块状态和近期事件。当前版本已经联动后端摘要，不再是纯静态面板。

### 2. Command Guard

命令守卫会对输入命令做本地规则分析，给出风险等级、解释、建议和命中规则。高风险命令可以生成审计事件，并在需要时进入审批流程。

### 3. Secret Shield

密钥防护会扫描当前项目中的敏感路径和可疑凭据，结果统一做脱敏处理，避免在界面和导出报告中直接泄露真实 secret。

### 4. Prompt Injection Scanner

扫描项目中的 `README`、`AGENTS`、`CLAUDE`、`GEMINI`、脚本和文档类文件，识别越权、泄密、绕过审批、静默执行等注入风险。

### 5. Diff Review

对当前 Git 工作区的 `diff` 做本地安全审查，重点检查危险执行、网络外联、认证处理、混淆和安装脚本风险。

### 6. Guard / Shim / Approval

这是 AgentWall 最关键的一段链路：

- 启动受控会话时生成 session
- 注入环境变量
- 生成 shim
- Agent 通过 shim 进入 Guard 判定
- 判定结果可能为 allow / deny / ask / monitor
- 当结果为 `ask` 时，流程会真实等待用户在 UI 中审批，而不是只做前端假弹窗

### 7. Tray / Notification / Close Flow

桌面版支持：

- 系统托盘菜单
- 审批出现时的本地通知
- 点击窗口关闭按钮时弹出动作选择
- 选择最小化到托盘或直接退出

### 8. Windows Service

项目已经接入 Windows Service 的安装与管理基础能力，适合作为后续更深层本地防护的承载层。

## 技术栈

- Tauri v2
- React 19
- TypeScript
- Vite
- Zustand
- Tailwind CSS v4
- Rust
- rusqlite bundled SQLite
- tiny_http
- sysinfo
- windows-service

## 项目结构

```text
agentwall/
  src/                      前端页面、组件、状态管理
  src/components/           通用组件、布局、弹窗、图表
  src/pages/                Dashboard、CommandGuard、Settings 等页面
  src/store/                Zustand stores
  src/lib/                  API 封装、类型、格式化、mock fallback
  src-tauri/                Tauri 与 Rust 后端
  src-tauri/src/            commands、guard、scanner、service、db 等模块
  src-tauri/src/bin/        agentwall-guard / shim / service 可执行入口
  src-tauri/migrations/     SQLite schema
  src-tauri/policies/       内置策略
  docs/                     阶段审计与测试文档
```

## 运行环境

推荐环境：

- Windows 10 或 Windows 11
- 已安装 Node.js
- 已安装 Rust toolchain
- 已安装 WebView2 Runtime

说明：

- 仓库可以在浏览器开发模式下跑前端页面
- 但完整能力依赖 Tauri 桌面容器
- Service、Tray、Notification、窗口关闭控制、受控会话、Guard/Shim 等功能都不是纯网页能力

## 快速开始

### 安装依赖

```bash
npm install
```

### 启动前端开发服务器

```bash
npm run dev
```

默认地址：

```text
http://localhost:1420
```

### 启动 Tauri 桌面开发模式

```bash
npm run tauri dev
```

如果你要验证托盘、关闭行为、通知、Guard/Shim、Service 等能力，应优先使用桌面模式，而不是只看网页端。

## 构建与打包

### 前端构建

```bash
npm run build
```

### 桌面安装包构建

```bash
npm run tauri build
```

当前配置会生成 MSI 安装包，默认输出位置类似：

```text
src-tauri/target/release/bundle/msi/AgentWall_0.1.0_x64_en-US.msi
```

## 常用检查命令

```bash
npm run typecheck
npm run build
cargo check --manifest-path src-tauri/Cargo.toml
cargo test --manifest-path src-tauri/Cargo.toml
```

也可以直接执行：

```bash
npm run check
npm run test
```

## 为什么不是纯网页项目

这个问题需要讲清楚。AgentWall 不是“网页加一些说明页”，而是一个依赖本机系统能力的桌面客户端。以下能力在纯网页端并不成立，或者只能做到演示级 UI：

- 系统托盘
- 原生本地通知
- 窗口关闭拦截与最小化到托盘
- 受控 Agent 进程启动与结束
- Shim 文件生成与本机 PATH 注入
- Guard 本地监听
- Windows Service 管理
- 本地 SQLite 审计数据库

所以：

- 只在网页端看页面，适合开发 UI
- 要验证真实安全链路，必须跑 Tauri 桌面版
- 要验证 Service 相关能力，通常还需要管理员权限

## 当前实现边界

为了避免 README 写得太“满”，这里把边界单独列出来。

### 已经具备真实闭环的部分

- 命令风险分析
- 审计事件写入
- 密钥扫描与脱敏
- Prompt 注入扫描
- Diff 审查
- Guard 启停
- 审批等待闭环
- Tray / Notification / Close Flow
- Service 基础控制

### 还处于 MVP 或半闭环的部分

- 本地代理策略
- 审批长期持久化
- 高级防护完整性评估
- 设置页全部字段的系统联动

### 仍是后续阶段目标的部分

- ETW
- Job Object
- 文件监控
- Firewall 深度治理
- 更强的会话级网络策略

## 文档

仓库内已有阶段性文档：

- [docs/STAGE5_FUNCTION_AUDIT.md](docs/STAGE5_FUNCTION_AUDIT.md)
- [docs/STAGE5_E2E_TESTING.md](docs/STAGE5_E2E_TESTING.md)

如果这些文档里还存在历史编码问题，建议后续单独清理；README 以当前这份为准。

## 开发说明

### 前端

- 页面在 `src/pages`
- 公共组件在 `src/components`
- 跨页面状态主要通过 Zustand 管理
- Tauri 调用统一收口到 `src/lib/api.ts`

### 后端

- Tauri commands 在 `src-tauri/src/commands.rs`
- 应用入口与命令注册在 `src-tauri/src/lib.rs`
- 审计、扫描、策略、Guard、Service 分别在独立 Rust 模块

### 打包说明

当前 `src-tauri/tauri.conf.json` 中已经启用了 MSI 目标：

```json
"bundle": {
  "active": true,
  "targets": ["msi"]
}
```

如果后续需要产出更多安装格式，可以再扩展打包目标。

## 安全原则

- 默认优先本地分析，不依赖外部 LLM 做安全判断
- 默认优先脱敏展示，不在日志与导出中泄露真实密钥
- 默认不做 HTTPS MITM，不安装根证书
- 默认不静默提权，Service 操作明确要求管理员权限
- 高风险动作尽量进入可见审批，而不是黑箱继续执行

## 路线建议

如果继续把 AgentWall 往“可长期使用的 Windows 本地安全产品”推进，下一阶段最值得优先补齐的是：

1. 审批状态持久化与恢复
2. 代理流量审计落库和项目级策略联动
3. allowlist / blocklist 真正接入 UI 与后端策略
4. Job Object 级受控进程树
5. 文件监控
6. ETW / Firewall 更深层集成

## 许可与说明

当前仓库更接近一个持续迭代中的产品原型，而不是已经完全收口的正式发行版。阅读、构建和二次开发时，建议始终以“桌面端本地安全客户端”这个定位理解它，而不是把它当成一个纯前端项目。
