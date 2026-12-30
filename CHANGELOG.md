# 更新日志

按版本记录面向用户的变化、升级注意事项和已知限制。安装和网络恢复步骤见 [README](README.md)。

## [1.2.0] — 2026-12-31

### 新增

- 内置 10 项安全 Scriptlet（`+js(...)` 模板资源）：`noopjs`、`set-constant`、`abort-on-property-read`、`abort-on-property-write`、`no-setTimeout-if`、`no-setInterval-if`、`no-window-open-if`、`remove-attr`、`remove-class`、`addEventListener-defuser` 及常见别名；全部使用 `ResourceType::Template` 隔离（不可用于网络重定向）、无 `eval` / `new Function`，并支持 `#@#+js(...)` 例外规则。
- 桌面端 DOM Shield 接入外部订阅中的域名元素隐藏规则，与内置及用户规则合并去重并设置上限（256 条），遵循 `#@#` 与 `~domain` 作用域。
- 新增离线性能基准与验收工具集：`perf_large_rules`（支持真实订阅与内存/热重载/快照评估）、`perf_cold_start`（分阶段冷启动耗时与内存采样）、`scripts/soak-windows.ps1`（支持 `http` 与 `mixed`：HTTP/SSE/SOCKS5/HTTPS MITM/DNS 场景）、以及离线无头 Chrome HTTPS MITM + DOM 验收夹具（`src-tauri/examples/mitm_browser_lab.rs` 与 `scripts/verify-mitm-dom.mjs`）。

### 改进

- SQLite 统计写入改为 256 条内存批量事务写入，增加指数退避重试、待写队列上限、WAL 自动 checkpoint / 大小上限和按小时历史压缩维护；统计查询迁移至 `spawn_blocking`，并按数据版本与小时桶跳过空闲轮询。
- DNS 服务新增 512 并发上限、按代际/域名/查询类型合并的 singleflight 未命中缓存、`clear_cache()` 代际隔离、UDP 来源地址与事务 ID 校验、TCP/DoT 超时与帧长限制；DoH 客户端按 endpoint/bootstrap/代理复用连接池并采用有界流式读取（禁止自动重定向和自动解压）。
- 将白名单从重量级 `CompiledAdblock` 拆分为独立 `ArcSwap` 热状态；仅修改白名单或与代理无关的设置时，不再触发完整规则引擎重编译或重建上游 `reqwest::Client`。
- 加固 Windows 原生 `GetExtendedTcpTable` 进程归因查找：补充边界检查、对齐校验、缓冲重试上限、精确元组匹配、IPv6 scope ID 网络字节序处理，并收敛至有界 `spawn_blocking`。
- 收敛代理路径等待上限：首字节读取 5s、HTTP 请求头 30s、SOCKS5 协商总时限 10s、TLS 协商共享截止时间 10s；SOCKS5 调整为先完成解析再查询进程归属。
- 为日志队列、文本字段与 stealth action 设置严格长度/数量边界，并在诊断与 soak 采样中暴露 `LogBus` 与 `StatsDb` 队列压力指标。

### 修复

- 修复桌面端 HTTPS MITM 仅注入域名级 Cosmetic CSS 而遗漏通用类/ID 选择器（如 `##.ad-banner`、`##.sponsored-ad`）的问题；改为单次解码 HTML 后结合 `hidden_class_id_selectors` 补齐通用隐藏规则，同时遵循 `generichide` 与 `#@#` 例外，未注入时保持原始压缩字节透传。
- 修复剩余 Rustls deprecation 警告，达成 `cargo clippy --all-targets --offline --locked -- -D warnings` 零警告基线。

## [1.1.0] — 2026-12-30

### 升级提示

- Windows x64 提供 EXE 和 MSI 两种安装包，均未进行代码签名。请从本仓库下载并使用随附的 `SHA256SUMS.txt` 核对文件。
- 从 v1.0.0 升级时，先恢复系统 DNS、关闭代理接管并从托盘退出，再使用同类型安装包升级。保留应用数据，升级后重新加载浏览器扩展。
- 使用旧版 Firefox 扩展的用户请替换旧 XPI。本版补齐了桌面通信权限，随包 XPI 仍为未签名构建，仅供临时加载测试。

### 新增

- Windows 代理与 DNS 共用独立恢复进程。主进程异常退出后尝试恢复原设置，并检查备份归属，避免旧进程覆盖新一轮接管。
- DNS 防护页显示实际监听端口及待恢复提示，接管前检查 IPv4、IPv6 的 UDP 和 TCP 端口。
- EXE 和 MSI 支持按需清除当前用户数据。普通卸载清理本次安装的浏览器通信注册项，升级时保留数据。

### 改进

- 上传和非 HTML 响应改为流式转发；HTML 注入最多缓冲 8 MiB，超过上限继续透传。上游读取采用 300 秒空闲超时，减少长连接中断。带正文的请求不自动重放。
- Windows 切换代理时，即使旧端口仍在线也会重新选择上游。网卡或 IP 地址变化后刷新内部 DNS 缓存，丢弃过期网络的迟到响应。
- 浏览器扩展支持离线过滤、重连补同步和并发去重。桌面端已连接但未实际接管系统代理时，扩展保留网络过滤。
- 增加百度搜索推广、哔哩哔哩首页浮层、网易和新浪新闻广告位的站点规则。扩展支持订阅中的元素隐藏规则，以及排除域名和隐藏例外。

### 修复

- 分别恢复 IPv4 和 IPv6 DNS，保留用户在接管期间修改的另一地址族设置。网卡身份变化或恢复失败时保留备份。
- 修复 HTTPS 上游隧道未先建立 TLS 的问题。Windows curl 默认透传 HTTPS；本地根证书卸载失败时报告错误并停止重新生成。
- 使用公共后缀列表判断第三方域名，修复 `co.uk` 等多段后缀误判。规则订阅更新采用临时文件替换，降低更新失败导致原文件丢失的风险。
- 修复无效选择器影响相邻规则、扩展关闭保护或加白后元素仍然隐藏，以及内嵌框架误用主文档过滤规则的问题。
- 修复重复启动打开多个桌面窗口、Firefox 扩展打包内容过期以及安装后扩展资源目录识别问题。

### 已知限制

- 同时结束整个进程树或断电后，可能需要重新启动 AdGod 才能恢复网络设置。恢复系统 DNS 需要管理员权限。
- 双向同步采用增量合并，单端删除的条目可能重新出现。桌面端掉线后，扩展需等到下一次状态检查才能切回独立过滤。
- 网站结构和广告投放会变化。本版未验证所有视频贴片广告、登录态页面或所有第三方代理的 TUN 模式。

## [1.0.0] — 2026-12-28

- 发布 Windows x64 的 EXE 和 MSI 安装包，包含 Chrome、Edge、Firefox 扩展资源。
- 提供本地代理、DNS 过滤、可选 HTTPS 解密、自定义规则、订阅、白名单、过滤日志和统计。
- 桌面端首次启动时为当前用户注册 Native Messaging Host。

[1.2.0]: https://github.com/lhflowersbloom/AdGod/releases/tag/v1.2.0
[1.1.0]: https://github.com/lhflowersbloom/AdGod/releases/tag/v1.1.0
[1.0.0]: https://github.com/lhflowersbloom/AdGod/releases/tag/v1.0.0
