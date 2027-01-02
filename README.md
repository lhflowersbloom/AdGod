# AdGod Desktop

Windows 广告过滤与隐私防护工具。桌面端通过本地代理、DNS 和 Windows WFP 动态会话过滤请求，并通过内置网页助手（Closed Shadow DOM）在任意浏览器内直接提供站点暂停与可视化元素屏蔽，无需安装浏览器扩展。

- **专注 Windows 桌面端性能与长期稳定性**：353k 真实订阅规则二进制快照缓存与低内存模式、无锁配置读取、独立 SQLite 批量预聚合与历史压缩。
- **完整协议与页面拦截**：支持客户端 HTTP/2（`h2`）与 WebSocket（`ws://` / `wss://`）MITM、安全 `+js(...)` Scriptlet、按次 `nonce` CSP 重写与外部订阅 DOM Shield。
- **崩溃自动恢复与事务安全**：独立 `--proxy-guard` 进程恢复系统代理与 IPv4/IPv6 双栈 DNS，WFP 动态会话退出/强杀自动清除，订阅与威胁库更新支持校验、回滚与重启恢复。
- **内置网页助手（零扩展安装）**：开启 HTTPS 过滤后自动向顶层网页注入轻量悬浮盾牌（Trusted-Types 合规），支持一键放行当前站点、穿透浮层/iframe 点选屏蔽元素与快速跳转桌面端。
- **一键体检与规则可解释性**：设置页提供 10 项一键自检（权限、系统代理、本地监听、根证书、DNS、WFP、规则引擎等）并给出可执行建议；广告拦截页可按来源查看网络/元素隐藏/不支持规则统计、真实不支持规则样本，以及最近 30 次订阅更新差异（新增/删除规则数与样本、失败原因）。
- **应用共存引导**：自动识别本机上游代理、系统代理被接管状态与 TUN/Fake-IP 直连应用，并给出一键夺回系统代理、自动串联、纳管应用等建议与快捷操作。
- **需要认证的上游代理**：支持带用户名/密码的 HTTP / HTTPS CONNECT / SOCKS5（RFC 1929）上游代理；凭据使用 Windows DPAPI 加密保存在当前用户下，不写入 `settings.json`、配置备份、诊断包或日志。
- **更新提示与轻量前端**：启动后后台检查 GitHub Releases 最新正式版，发现新版本时在主页显示提示横幅，也可在设置页手动检查；除首页外的 10 个页面按需懒加载，过滤日志与实时统计独立订阅更新。

**[下载最新版](https://github.com/lhflowersbloom/AdGod-Desktop/releases/latest) · [更新日志](CHANGELOG.md) · [反馈问题](https://github.com/lhflowersbloom/AdGod-Desktop/issues)**

## 下载

适用于 Windows 10 / 11 x64，需要 [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/)。提供 EXE 与 MSI 两种安装包，选择一个即可。

| v1.5.0 下载 | 适用场景 |
| --- | --- |
| [EXE 安装程序](https://github.com/lhflowersbloom/AdGod-Desktop/releases/download/v1.5.0/AdGod_1.5.0_x64-setup.exe) | 为当前用户安装，推荐个人使用 |
| [MSI 安装包](https://github.com/lhflowersbloom/AdGod-Desktop/releases/download/v1.5.0/AdGod_1.5.0_x64_en-US.msi) | 使用 Windows Installer 进行计算机级安装 |
| [SHA256SUMS.txt](https://github.com/lhflowersbloom/AdGod-Desktop/releases/download/v1.5.0/SHA256SUMS.txt) | 用 `Get-FileHash .\文件名 -Algorithm SHA256` 核对下载文件 |

本版 EXE 和 MSI 未进行代码签名，Windows 可能提示发布者未知。请从本仓库的 Releases 页面下载并核对校验值。哈希校验只能确认文件一致性，不能验证发布者身份。

## 使用方式（推荐开启 WFP 完整防护）

1. **安装根证书并启用 HTTPS 过滤**：解锁 HTTPS 路径拦截、元素隐藏与 Scriptlet，并自动向非局域网顶层网页注入内置网页助手（免装浏览器扩展，可在页面右下角一键放行站点或点选屏蔽元素）。
2. **一键提权并开启 WFP 动态防护**：点击「以管理员身份重启」后，在「DNS 保护」接管系统 `53` 端口，并在「设置 → 网络与 HTTPS」开启 Windows WFP 选项（阻断 QUIC 与 DNS 绕过，自动豁免本机 Clash / Mihomo / v2rayN 等上游代理）；还可在「应用管理」按进程一键断网。WFP 基于纯用户态动态会话（零内核驱动），退出或强杀后自动撤销全部规则。

默认本地代理为 `127.0.0.1:18080`，DNS 服务默认监听 `5353`。遇到误拦截时可在过滤日志中排查，或通过网页助手 / 白名单临时放行并刷新。请只使用可信来源的订阅和用户脚本。

## 代理、证书与隐私

- **上游代理**：手动地址优先。自动串联每 5 秒检查 Windows 代理和常用本机端口，切换只影响新连接。支持 HTTP、HTTPS 和 SOCKS5；`https://` 表示连接到上游代理本身时使用 TLS。需要在「设置 → 网络与 HTTPS」先保存不带用户名和密码的手动代理地址，再到「上游代理认证」中保存凭据（使用 Windows DPAPI 加密并绑定当前用户与手动代理地址）；测试连通性会自动复用已保存凭据。若网络要求所有请求经过上游，请检查直连回退设置。
- **HTTPS 解密**：安装 AdGod 根 CA 并启用解密后，AdGod 能读取相应 HTTPS 请求与响应。请仅在本人有权管理的设备和网络上启用。关闭保护不会移除已信任的证书。Windows 上私钥由 DPAPI 保护，请勿分享 `certs` 目录。
- **浏览器信任**：Chrome、Edge 通常使用 Windows 证书存储。Firefox 若不信任本机根证书，可启用 AdGod 的 Firefox 信任选项并完全重启浏览器。该选项可能修改当前用户策略或 Firefox 配置目录的 `user.js`，也可在 `about:config` 检查 `security.enterprise_roots.enabled`。
- **兼容性**：Windows `curl.exe` 默认通过隧道直接验证站点证书，仍可按域名过滤。对证书固定或严格检查吊销信息的应用，可关闭该应用的 HTTPS 解密。
- **本地数据与备份**：配置、用户规则、脚本、统计数据库、证书、DPAPI 加密的上游代理凭据文件和恢复备份位于 `%APPDATA%\AdGod\AdGod\data\`。在「设置 → 支持与关于」中支持一键导出/导入 `.json` 配置备份（含严格校验并自动排除 CA 私钥/证书及上游代理凭据，导入前自动备份至 `backups\`）；导出的诊断日志包包含 `wfpStatus` / `wfpDesired` 快照、一键体检结果与代理凭据状态（仅是否已配置/已匹配，不含用户名或密码）。反馈问题前请隐去敏感网址、账户信息和个人配置。

## 网络恢复与卸载

接管系统代理或 DNS 后，任务管理器中可能出现额外的 `adgod.exe --proxy-guard` 恢复进程。主进程异常退出时，它会尝试恢复仍由本次接管管理的设置。整个进程树被结束、断电或网卡不可用时，可能需要手动恢复。

1. **退出后无法联网**：保留 `proxy_backup.json` 和 `dns_backup.json`。重新启动 AdGod，让程序尝试恢复代理；此前接管过 DNS 的用户请以管理员身份启动，在 DNS 防护页检查恢复提示。不要直接删除备份或把所有网卡重置为 DHCP。
2. **正常退出**：从托盘退出，确认系统代理和 DNS 已恢复。正常退出会恢复网卡 DNS，下次启动需手动重新接管。
3. **准备卸载**：先恢复代理和 DNS，关闭不再需要的 Firefox 信任设置，在 AdGod 中卸载本地根证书，再从托盘退出。
4. **选择是否删除数据**：普通卸载保留配置和缓存；彻底清理会删除当前用户的规则、脚本、统计、CA 文件和 WebView2 缓存。若仍有未恢复的网络备份或受信任的本地 CA，清理会中止。

EXE 卸载向导可勾选删除应用数据。以下命令也会**删除当前用户数据**，请先备份，并按实际安装方式二选一：

```powershell
# EXE：在安装目录中执行
.\uninstall.exe /S /DELETEAPPDATA

# MSI：指定当前安装版本的 MSI 文件
msiexec /x ".\AdGod_1.5.0_x64_en-US.msi" DELETEAPPDATA=1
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
