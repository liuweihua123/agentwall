# AgentWall 第五阶段功能实现审计报告

## 1. 总体结论

AgentWall 当前可以作为本地优先的 AI Coding Agent 安全 MVP 演示：React/Tauri 前端、Rust commands、SQLite 初始化、Agent/项目/策略/审计/扫描/Guard/ Shim/Service 状态等核心链路已经存在并可构建。

主要结论：

- 已完成：基础 UI、SQLite 初始化、Agent 检测/手动添加、项目管理、策略中心、命令风险分析、密钥扫描、Prompt 注入扫描、Diff 审查、审计日志、Guard health、Shim 安全降级、Windows Service 状态/安装控制、进程树轮询展示。
- 部分完成：受控 Agent 会话、命令审批、网络防火墙、本地代理、高级防护完整性检查、系统托盘和通知。
- 只有 UI 或预留：Job Object、ETW、Firewall 规则创建/清理、文件访问监控、Service IPC。
- 使用 mock 数据：`src/lib/mockData.ts` 仍作为前端后端不可用时的 fallback；普通客户端设置已改为 SQLite 读取和保存。
- 高风险已修复：密钥扫描先脱敏再匹配导致漏报、audit_events 写库前未统一脱敏、Guard token 未校验、Guard 缺 `/api/proxy/check` 最小接口、npm 缺少检查脚本、Rust 核心规则缺测试。

## 2. 项目能否启动

状态：已完成。

- `npm run dev` 可启动 Vite，默认地址 `http://localhost:1420/`。
- `npm run tauri dev` 由 Tauri 配置触发前端 dev server 并启动桌面窗口。
- 注意：Tauri/Rust 首次编译在 Windows 上耗时较长，可能受内存和 WebView2 环境影响。

## 3. 项目能否构建

状态：已完成。

已验证：

- `npm run typecheck` 通过。
- `npm run build` 通过。
- `cargo check` 通过。
- `cargo test` 通过，7 个 Rust 核心规则测试全绿。
- `cargo check --bins` 在前一轮验证通过。

## 4. 前端页面实现情况

| 页面 | 状态 | 涉及文件 | 实现情况 | 缺失点 | 是否立即修复 |
|---|---|---|---|---|---|
| 安全总览 Dashboard | 已完成 | `src/pages/Dashboard.tsx` | 从 `get_dashboard_summary` 聚合真实数据 | 网络文案仍写“预留” | P2 |
| 受保护 Agent | 部分完成 | `src/pages/Agents.tsx` | 检测、手动添加、Guard、会话列表可用；Shim ask 会阻塞等待审批 | pending approval 尚未持久化，事件落库仍需补齐 | P1/P2 |
| 项目沙箱 | 已完成 | `src/pages/ProjectSandbox.tsx` | 项目增删、当前项目、策略切换 | 路径合法性检查较弱 | P2 |
| 命令守卫 | 部分完成 | `src/pages/CommandGuard.tsx` | 分析、审计事件、审批弹窗；Shim 触发 approval 进入 UI 轮询并唤醒执行 | approval 尚未持久化 | P1 |
| 密钥保护 | 已完成 | `src/pages/SecretShield.tsx` | 当前项目扫描、findings、脱敏展示 | 规则库可继续扩展 | P2 |
| 网络防火墙 | 部分完成 | `src/pages/NetworkFirewall.tsx` | 网络目标分析、审计写入、策略联动、本机代理 MVP；未知代理目标等待审批 | 代理尚未落库 network_events，缺会话级策略上下文 | P1/P2 |
| Prompt 注入扫描 | 已完成 | `src/pages/PromptInjectionScanner.tsx` | 本地规则扫描、行号、findings | 规则库可扩展 | P2 |
| Diff 安全审查 | 已完成 | `src/pages/DiffReview.tsx` | Git diff 本地扫描、findings | 非 Git 错误由 toast 显示，页面内提示可更细 | P2 |
| 审计日志 | 已完成 | `src/pages/AuditLogs.tsx` | 真实 SQLite、筛选、详情、导出、清空确认 | 无分页 | P2 |
| 策略中心 | 已完成 | `src/pages/PolicyCenter.tsx` | DB 策略读取、项目策略切换 | 策略编辑 UI 还不完整 | P2 |
| 设置 | 部分完成 | `src/pages/Settings.tsx` | SQLite 持久化、Windows 用户级开机启动、日志保留、命令 Shim、高风险弹窗、审计导出脱敏偏好、Service 控制 | 语言/主题/数据目录只读展示；真实 HTTP 代理未实现 | P2 |
| 高级防护 | 部分完成 | `src/pages/AdvancedProtection.tsx` | Service、capabilities、进程树轮询 | Job/ETW/Firewall/File monitor 为降级/预留 | P2 |

## 5. Tauri commands 实现情况

状态汇总：

- 已完成：agents、projects、policies、audit_events、findings、dashboard、command analysis、network analysis、Guard start/stop/status、Service status/control、process tree 查询。
- 部分完成：launch/stop protected agent、Shim/Guard command check、network events。
- 未实现或预留：Service IPC、Job Object、ETW、Firewall 规则、文件监控。

核心 commands 已注册在 `src-tauri/src/lib.rs`，集中封装在 `src/lib/api.ts`。未发现页面直接调用 `invoke`。

## 6. Rust 模块实现情况

| 模块 | 状态 | 当前实现 | 缺失点 |
|---|---|---|---|
| `db.rs` | 已完成 | app data 下 SQLite 初始化、seed、connect | migration 版本管理可增强 |
| `agents.rs` | 已完成 | PATH 和常见目录检测 Claude/Codex/Gemini/OpenCode | 更广安装路径可补 |
| `policy.rs` | 已完成 | 4 套内置策略 | 自定义策略编辑不足 |
| `command_guard.rs` | 已完成 | 本地规则、策略联动 | 规则库可扩展 |
| `secret_shield.rs` | 已完成 | 统一脱敏、密钥扫描、敏感路径 | 熵检测未实现 |
| `network_guard.rs` | 部分完成 | 网络目标策略决策 | 非真实代理 |
| `scanner.rs` | 已完成 | Prompt 注入规则扫描 | 规则库可扩展 |
| `diff_review.rs` | 已完成 | Git diff 规则扫描 | 语言感知分析未实现 |
| `session.rs` | 部分完成 | 会话结构、Shim 目录和 shim 文件生成 | approval 持久化和恢复未完成 |
| `process_guard.rs` | 部分完成 | sysinfo 轮询进程树、process_events | 未发现未通过 shim 的子进程 |
| `service_control.rs` | 部分完成 | Service 安装/启动/状态/heartbeat | 无 named pipe IPC |
| `agentwall-guard.rs` | 部分完成 | health、token、command/proxy check、pending approval 内存队列、阻塞等待和超时拒绝 | approval 尚未落 SQLite |
| `agentwall-shim.rs` | 部分完成 | Guard 决策、真实命令转发、安全降级；ask 等待 Guard 最终 allow/deny | Guard 不可用时仍按安全降级处理 |
| `agentwall-service.rs` | 部分完成 | Windows Service heartbeat | 无策略/会话 IPC |

## 7. SQLite 数据库实现情况

状态：已完成基础 schema。

`src-tauri/migrations/001_init.sql` 创建：

- `agents`
- `projects`
- `audit_events`
- `policies`
- `allowlist`
- `blocklist`
- `findings`
- `app_meta`
- `agent_sessions`
- `pending_approvals`
- `network_events`
- `command_events`
- `settings`
- `service_status`
- `process_events`
- `file_events`
- `firewall_rules`
- `etw_events`
- `protection_capabilities`

真实读写：

- 已读写：agents、projects、audit_events、policies、findings、agent_sessions、command_events、network_events、service_status、process_events、protection_capabilities、settings seed。
- 尚未真实业务读写：pending_approvals、file_events、firewall_rules、etw_events、allowlist/blocklist。

## 8. 第一阶段 UI 功能检查

状态：已完成。

- 左侧导航存在并可切换。
- 当前页面高亮由 `NavLink` 控制。
- 页面大多具备 loading / empty / toast error 状态。
- 未发现 lorem ipsum。
- 中文文案整体完整。
- 风险等级和状态标签由 `RiskBadge`/`StatusBadge` 等组件统一。
- 弹窗可打开关闭：Command/Secret/Network dialog 由全局 store 控制。

需要后续修复：

- `Settings` 普通配置已持久化到 SQLite；语言、主题和数据目录当前作为只读状态展示。
- 个别按钮用 `window.confirm`，可后续替换为统一 `ConfirmDialog`。

## 9. 第二阶段本地 MVP 功能检查

状态：大部分已完成。

- SQLite 初始化：已完成。
- Agent 检测：已完成，未安装时显示未检测到。
- 手动添加 Agent：已完成并写 SQLite。
- 项目管理：已完成，添加项目生成审计事件。
- 策略中心：已完成，策略写 DB 并联动命令/网络分析。
- 命令风险分析：已完成，危险命令只分析不执行。
- 密钥保护：已完成，已修复漏报和统一脱敏。
- Prompt 注入扫描：已完成。
- Diff 审查：已完成。
- 审计日志：已完成，导出前二次脱敏。

## 10. 第三阶段 Guard / Shim / Proxy 功能检查

| 功能 | 状态 | 当前实现 | 缺失 |
|---|---|---|---|
| Guard health | 已完成 | `GET /api/health`，监听 `127.0.0.1` | health 不要求 token |
| Guard token | 部分完成 | command/proxy/reload 要求 `X-AgentWall-Token` | token 未持久化，也不应持久化 |
| `/api/shim/command` | 部分完成 | 返回 allow/deny/monitor；ask 会创建 approval 并等待 UI 决策 | approval 只在 Guard 进程内存中 |
| `/api/proxy/check` | 部分完成 | host 策略决策 | 未接项目级 allowlist/blocklist |
| `/api/approvals` | 只有后端空壳 | 返回空数组 | 无 approval 状态机 |
| 受控会话 | 部分完成 | 创建 session、注入环境变量、启动/停止 | 没有 Job Object |
| PATH Shim | 部分完成 | 生成 shim exe/cmd，避免递归，Guard 不通时安全降级 | 不写入 command_events，因为 shim 独立进程无 DB |
| 本地代理 | 部分完成 | HTTP 转发和 HTTPS CONNECT 隧道，不做 MITM；未知目标等待审批 | 缺会话策略上下文和 network_events 落库 |
| 系统托盘/通知 | 部分完成 | Tauri tray 菜单、显示主窗口、退出；审批出现时优先触发 Tauri 原生通知，Web Notification 降级 | Windows 通知在开发模式下可能显示宿主进程名称/图标 |

## 11. 第四阶段 Windows 高级防护功能检查

| 功能 | 状态 | 当前实现 | 缺失 |
|---|---|---|---|
| Windows Service | 部分完成，需要管理员权限 | install/start/stop/restart/autostart/status/heartbeat | 无 IPC |
| Service IPC | 未实现 | 无 named pipe/local IPC | 后续 |
| 进程树监管 | 部分完成 | sysinfo 轮询 root pid tree | 无子进程事件持续采集 |
| Job Object | 未实现/降级 | capability 标记 planned | 后续 |
| ETW | 未实现/降级 | capability 标记 available/planned | 后续 |
| Firewall 增强 | 未实现/降级 | capability 检测管理员状态 | 无规则创建/清理 |
| 文件访问监控 | 未实现/降级 | schema 存在 | 无 monitor |
| 防护完整性 | 部分完成 | AdvancedProtection 汇总 capability | 无覆盖率算法 |

## 12. 仍在使用 mock 数据的地方

- `src/lib/mockData.ts`：提供 `emptySummary`、`fallbackPolicies`、`mockSettings`。
- `src/lib/api.ts`：后端不可用时 `listPolicies` 和 `getDashboardSummary` fallback 到 mock。
- `src/store/appStore.ts`：`mockSettings` 仅作为后端不可用前的初始 fallback，启动后优先读取 SQLite 设置。

结论：mock 主要作为 fallback，不再驱动核心安全数据或设置保存。

## 13. 只有按钮但没有逻辑的地方

- TopBar 全局防护开关：已联动 Guard 启停；不直接控制 Windows Service。
- 设置页普通开关：已持久化，`autoLaunch`、`commandShim`、`highRiskDialog`、`redactLogs` 和 `retentionDays` 已有运行联动；`localProxy` 仅为策略标记。
- Network dialog：仍是模拟对话，可更新 audit event result，但不连接真实代理流。
- Command approval dialog：可修改 audit event result，但不唤醒已阻塞 shim。

## 14. 只有 TODO 没有实现的地方

源码中未发现 `TODO` 残留。预留/降级能力集中在 capability 文案和高级防护页面中。

## 15. 高风险问题

已修复：

- 密钥扫描先脱敏后匹配，导致假密钥/真实密钥可能漏报。
- audit_events 写入前未统一脱敏。
- Guard 生成 token 但 command endpoint 未校验。
- Guard 已包含 `/api/proxy/check` 最小策略接口。

仍存在：

- pending approval 真等待闭环已实现；Shim 和代理对 `ask` 会等待 UI 决策，120 秒超时拒绝。当前 approval 未持久化。
- 本地代理已实现最小转发，但缺完整审计落库和项目策略上下文；网络防火墙仍不能拦截绕过代理的所有 Agent 网络行为。

## 16. 中风险问题

- 本地代理开关已注入 `HTTP_PROXY` / `HTTPS_PROXY`，但代理策略仍是 MVP 白名单规则。
- allowlist/blocklist 表存在但未联动 UI 和策略。
- Dashboard 网络/高级防护部分仍有预留文案。
- Guard/shim 独立二进制没有 DB 访问，shim 命令事件不能直接写 command_events。

## 17. 低风险问题

- 没有分页。
- 没有 ESLint/Vitest。
- UI 局部按钮仍使用 `window.confirm`。
- README 之前没有第五阶段状态说明。

## 18. 已修复问题

- 修复并验证源码 UTF-8 中文。
- 移除调试源码读取 command。
- 新增网络策略 Tauri commands 和页面接入。
- 新增 Shim 文件生成与 `.cmd` wrapper。
- 新增 Guard command decision、token 校验、proxy check 和 pending approval 等待闭环。
- 新增命令/网络结构化事件写入。
- 扩展 Diff 风险规则。
- 扩展统一脱敏规则。
- 新增普通客户端设置 SQLite 持久化和部分运行联动。
- 修复 CommandGuard 路由空白页问题。
- TopBar 防护开关联动 Guard 启停。
- 新增 Guard 本机 HTTP/HTTPS 代理 MVP，支持 HTTP 转发和 HTTPS CONNECT。
- 新增 `npm run typecheck`、`npm run check`、`npm run test`。
- 新增 7 个 Rust 核心规则测试。

## 19. 尚未修复问题

- 代理会话级策略上下文和 network_events 落库。
- pending approval SQLite 持久化、恢复和审计落库。
- Service named pipe IPC。
- Job Object。
- ETW。
- Firewall 规则创建/清理。
- 文件访问监控。
- 通知点击后的深链打开审批详情。
- allowlist/blocklist UI 与策略联动。

## 20. 下一阶段建议

优先顺序：

1. 将 pending approval 状态机持久化：Guard 创建 approval，Shim/代理等待，UI 轮询/决策，超时拒绝，并写入 SQLite 审计。
2. 实现本地 HTTP/HTTPS CONNECT 代理，不做 HTTPS MITM，不安装根证书。
3. 将 allowlist/blocklist 接入网络策略和 UI。
4. 给 settings 做 SQLite 持久化。
5. 实现 Job Object 管理受控会话进程树。
6. 实现文件事件轻量监控，仅限当前项目和敏感路径。
7. 再考虑 ETW/Firewall 增强，全部保持用户主动启用和可审计。
