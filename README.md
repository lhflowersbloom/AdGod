# AdGod Desktop

Windows 广告过滤与隐私防护工具。桌面端通过本地代理、DNS 和 Windows WFP 动态会话过滤请求，并通过内置网页助手（Closed Shadow DOM）在任意浏览器内直接提供站点暂停与可视化元素屏蔽，无需安装浏览器扩展。

- **专注 Windows 桌面端性能与长期稳定性**：353k 真实订阅规则二进制快照缓存与低内存模式、无锁配置读取、独立 SQLite 批量预聚合与历史压缩。
- **完整协议与页面拦截**：支持客户端 HTTP/2（`h2`）与 WebSocket（`ws://` / `wss://`）MITM、安全 `+js(...)` Scriptlet、按次 `nonce` CSP 重写与外部订阅 DOM Shield。
- **崩溃自动恢复与事务安全**：独立 `--proxy-guard` 进程恢复系统代理与 IPv4/IPv6 双栈 DNS，WFP 动态会话退出/强杀自动清除，订阅与威胁库更新支持校验、回滚与重启恢复。
- **内置网页助手（零扩展安装）**：开启 HTTPS 过滤后自动向顶层网页注入轻量悬浮盾牌（Trusted-Types 合规），支持一键放行当前站点、穿透浮层/iframe 点选屏蔽元素与快速跳转桌面端。

**[下载最新版](https://github.com/lhflowersbloom/AdGod-Desktop/releases/latest) · [更新日志](CHANGELOG.md) · [反馈问题](https://github.com/lhflowersbloom/AdGod-Desktop/issues)**

## 下载与升级

适用于 Windows 10 / 11 x64，需要 [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/)。提供 EXE 与 MSI 两种安装包，选择一个即可。

| v1.3.0 下载 | 适用场景 |
| --- | --- |
| [EXE 安装程序](https://github.com/lhflowersbloom/AdGod-Desktop/releases/download/v1.3.0/AdGod_1.3.0_x64-setup.exe) | 为当前用户安装，推荐个人使用 |
| [MSI 安装包](https://github.com/lhflowersbloom/AdGod-Desktop/releases/download/v1.3.0/AdGod_1.3.0_x64_en-US.msi) | 使用 Windows Installer 进行计算机级安装 |
| [SHA256SUMS.txt](https://github.com/lhflowersbloom/AdGod-Desktop/releases/download/v1.3.0/SHA256SUMS.txt) | 用 `Get-FileHash .\文件名 -Algorithm SHA256` 核对下载文件 |

本版 EXE 和 MSI 未进行代码签名，Windows 可能提示发布者未知。请从本仓库的 Releases 页面下载并核对校验值。哈希校验只能确认文件一致性，不能验证发布者身份。

**从旧版升级**：可在「设置 → 支持与关于」一键导出 `.json` 配置备份（自动排除本地 CA 私钥/证书，导入前自动备份旧配置），恢复系统 DNS、关闭代理接管并从托盘退出 AdGod，再运行与原安装方式相同的安装包。升级时请保留应用数据。新版已内置免装网页助手，若浏览器中曾加载旧版扩展可自行移除。

## 选择使用方式

| 目标 | 操作 | 需要注意 |
| --- | --- | --- |
| 过滤使用 Windows 系统代理的应用 | 启动桌面端，确认过滤规则和系统代理设置，再开启保护 | 默认本地代理为 `127.0.0.1:18080`；自行连接网络的应用可能不经过代理 |
| 按域名拦截 | 在 DNS 防护中选择 UDP、DoH 或 DoT 上游 | 默认监听 `5353`；接管系统 DNS 需管理员权限和可用的 `53` 端口 |
| 过滤 HTTPS 路径、网页元素与使用内置网页助手 | 阅读下方风险说明后，按需安装本地根证书并启用 HTTPS 过滤 | 只对经过 AdGod 且允许解密的连接生效 |
| Windows WFP 内核级过滤与按进程防火墙 | 点击「以管理员身份重启」后，在「设置 → 网络与 HTTPS」或「应用管理」按需开启 | 纯用户态动态会话（零驱动）；退出或崩溃时内核自动清除全部规则 |

可以在过滤日志中按应用和域名排查误拦截。页面异常时，先通过右下角网页助手或白名单临时放行并刷新，再针对具体请求调整规则。请只使用可信来源的订阅和用户脚本。

## 内置网页助手

开启保护和 HTTPS 过滤后，AdGod 会向非局域网的顶层 HTML 页面注入轻量级 Closed Shadow DOM 悬浮盾牌（默认启用，可在「保护」或「设置 → 网络与 HTTPS」中关闭），无需安装浏览器扩展：

- **一键放行 / 恢复**：直接切换当前站点白名单并自动刷新页面；
- **可视化元素屏蔽**：支持滚轮或上下方向键穿透浮层/iframe，支持 `!important` 隐藏预览与可选屏蔽第三方 `iframe` 来源域名；
- **安全约束**：仅拦截同源 `POST /__adgod_assistant`，校验按站点随机生成的 `X-AdGod-Assistant` token，且仅允许修改当前请求域名。

## Windows WFP 防火墙与提权

基于 Windows 原生 Filtering Platform 动态会话（`FWPM_SESSION_FLAG_DYNAMIC`），**不安装任何第三方内核驱动**；AdGod 正常退出、崩溃或被强杀时，Windows 内核会自动撤销全部规则：

- **阻断 QUIC（UDP 443）**：引导浏览器平滑回退到 TCP HTTP/2，提高 HTTPS 广告与脚本过滤覆盖率（自动放行回环与局域网）；
- **防绕过本地 DNS（53 / 853）**：仅在接管系统 DNS 且成功监听 `53` 端口时生效，防止其他进程直连外部明文/DoT DNS 绕过过滤；
- **上游代理自动豁免**：检测到本机 Clash / Mihomo / v2rayN 等上游代理时，通过本地 TCP 监听表反查可执行文件路径并自动加入高优先级 `PERMIT` 白名单（权重 `12`），避免误伤代理自身流量；
- **按进程一键断网**：在「应用管理」详情页可开启「禁止此应用联网（WFP）」（权重 `8`），并在本地 HTTP/HTTPS/SOCKS5/WebSocket 代理入口同步拦截，防止通过回环代理绕过；
- **一键提权**：非管理员模式下，DNS 53 端口卡片、WFP 卡片与「应用管理」详情页均提供「以管理员身份重启」按钮（`runas` + `--wait-pid` 无缝交接单实例锁）。

## 代理、证书与隐私

- **上游代理**：手动地址优先。自动串联每 5 秒检查 Windows 代理和常用本机端口，切换只影响新连接。支持 HTTP、HTTPS 和 SOCKS5；`https://` 表示连接到上游代理本身时使用 TLS。若网络要求所有请求经过上游，请检查直连回退设置。
- **HTTPS 解密**：安装 AdGod 根 CA 并启用解密后，AdGod 能读取相应 HTTPS 请求与响应。请仅在本人有权管理的设备和网络上启用。关闭保护不会移除已信任的证书。Windows 上私钥由 DPAPI 保护，请勿分享 `certs` 目录。
- **浏览器信任**：Chrome、Edge 通常使用 Windows 证书存储。Firefox 若不信任本机根证书，可启用 AdGod 的 Firefox 信任选项并完全重启浏览器。该选项可能修改当前用户策略或 Firefox 配置目录的 `user.js`，也可在 `about:config` 检查 `security.enterprise_roots.enabled`。
- **兼容性**：Windows `curl.exe` 默认通过隧道直接验证站点证书，仍可按域名过滤。对证书固定或严格检查吊销信息的应用，可关闭该应用的 HTTPS 解密。
- **本地数据与备份**：配置、用户规则、脚本、统计数据库、证书和恢复备份位于 `%APPDATA%\AdGod\AdGod\data\`。在「设置 → 支持与关于」中支持一键导出/导入 `.json` 配置备份（含严格校验并自动排除 CA 私钥/证书，导入前自动备份至 `backups\`）；导出的诊断日志包包含 `wfpStatus` / `wfpDesired` 快照。反馈问题前请隐去敏感网址、账户信息和个人配置。

## 网络恢复与卸载

接管系统代理或 DNS 后，任务管理器中可能出现额外的 `adgod.exe --proxy-guard` 恢复进程。主进程异常退出时，它会尝试恢复仍由本次接管管理的设置。整个进程树被结束、断电或网卡不可用时，可能需要手动恢复。

1. **退出后无法联网**：保留 `proxy_backup.json` 和 `dns_backup.json`。重新启动 AdGod，让程序尝试恢复代理；此前接管过 DNS 的用户请以管理员身份启动，在 DNS 防护页检查恢复提示。不要直接删除备份或把所有网卡重置为 DHCP。
2. **正常退出**：从托盘退出，确认系统代理和 DNS 已恢复。正常退出会恢复网卡 DNS，下次启动需手动重新接管。
3. **准备卸载**：先恢复代理和 DNS，关闭不再需要的 Firefox 信任设置，在 AdGod 中卸载本地根证书，再从托盘退出。如浏览器内曾加载旧版扩展，可自行移除。
4. **选择是否删除数据**：普通卸载清理当前用户中指向本次安装的浏览器注册项，保留配置和缓存。彻底清理会删除当前用户的规则、脚本、统计、CA 文件和 WebView2 缓存。若仍有未恢复的网络备份或受信任的本地 CA，清理会中止。

EXE 卸载向导可勾选删除应用数据。以下命令也会**删除当前用户数据**，请先备份，并按实际安装方式二选一：

```powershell
# EXE：在安装目录中执行
.\uninstall.exe /S /DELETEAPPDATA

# MSI：指定当前安装版本的 MSI 文件
msiexec /x ".\AdGod_1.3.0_x64_en-US.msi" DELETEAPPDATA=1
```

## 开发与测试

桌面界面位于 `src/`（React），后端位于 `src-tauri/src/`（Rust、Tauri）。Windows 构建需要 Node.js 20+、npm、Rust stable，以及 Visual Studio 2022 Build Tools 的“使用 C++ 的桌面开发”和 Windows SDK。

```powershell
git clone https://github.com/lhflowersbloom/AdGod-Desktop.git
cd AdGod-Desktop
npm ci
npm run tauri dev
```

退出开发进程后，可运行以下检查并构建安装包：

```powershell
cargo test --manifest-path src-tauri/Cargo.toml --locked --lib
powershell -NoProfile -File src-tauri/tests/dns_config.tests.ps1
npm run build
npm run tauri build
```

安装包输出至 `src-tauri/target/release/bundle/nsis/` 和 `src-tauri/target/release/bundle/msi/`。涉及真实网卡、系统代理或证书存储的测试建议使用可回滚的虚拟机。

## 反馈与致谢

[提交问题](https://github.com/lhflowersbloom/AdGod-Desktop/issues)时，请附上 AdGod、Windows 和浏览器版本，说明使用的过滤模式、复现步骤及关闭保护后的差异。

本项目基于 [IHaveForgetten/AdGod](https://github.com/IHaveForgetten/AdGod) 继续开发，感谢原作者的设计与实现。感谢 OpenCode、GPT-6.3 Astra 和 Antigravity 协助开发与测试。第三方依赖及规则内容遵循各自的许可与使用条款。

AdGod 按现状提供，供学习、研究和个人使用。代理、DNS、证书及脚本可能影响联网、隐私和网站功能。请遵守当地法律、网络管理规定和服务条款，仅在获得授权的范围内使用，并自行承担配置及使用风险。
