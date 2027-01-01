# AdGod Desktop

Windows 广告过滤与隐私防护工具。桌面端通过本地代理和 DNS 过滤请求，浏览器扩展负责隐藏页面广告、选择元素和管理站点规则。两者可以独立使用，也可以同步用户规则和白名单。

- **专注 Windows 桌面端性能与长期稳定性**：353k 真实订阅规则二进制快照缓存与低内存模式、无锁配置读取、独立 SQLite 批量预聚合与历史压缩。
- **完整协议与页面拦截**：支持客户端 HTTP/2（`h2`）与 WebSocket（`ws://` / `wss://`）MITM、桌面与扩展对齐的 10 项安全 `+js(...)` Scriptlet、按次 `nonce` CSP 重写与外部订阅 DOM Shield。
- **崩溃自动恢复与事务安全**：独立 `--proxy-guard` 进程恢复系统代理与 IPv4/IPv6 双栈 DNS，订阅与威胁库更新支持校验、回滚与重启恢复。
- **标准扩展联动**：通过 Native Messaging Host 与 Chrome / Edge / Firefox 扩展双向同步（MSI 只读安装目录自动同步扩展到用户可写目录）。

**[下载最新版](https://github.com/lhflowersbloom/AdGod-Desktop/releases/latest) · [更新日志](CHANGELOG.md) · [反馈问题](https://github.com/lhflowersbloom/AdGod-Desktop/issues)**

## 下载与升级

适用于 Windows 10 / 11 x64，需要 [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/)。两个安装包都包含 Chrome、Edge 和 Firefox 扩展资源，选择一个即可。

| v1.2.3 下载 | 适用场景 |
| --- | --- |
| [EXE 安装程序](https://github.com/lhflowersbloom/AdGod-Desktop/releases/download/v1.2.3/AdGod_1.2.3_x64-setup.exe) | 为当前用户安装，推荐个人使用 |
| [MSI 安装包](https://github.com/lhflowersbloom/AdGod-Desktop/releases/download/v1.2.3/AdGod_1.2.3_x64_en-US.msi) | 使用 Windows Installer 进行计算机级安装 |
| [SHA256SUMS.txt](https://github.com/lhflowersbloom/AdGod-Desktop/releases/download/v1.2.3/SHA256SUMS.txt) | 用 `Get-FileHash .\文件名 -Algorithm SHA256` 核对下载文件 |

本版 EXE 和 MSI 未进行代码签名，Windows 可能提示发布者未知。请从本仓库的 Releases 页面下载并核对校验值。哈希校验只能确认文件一致性，不能验证发布者身份。

**从旧版升级**：先备份自定义规则和脚本，恢复系统 DNS、关闭代理接管，从托盘退出 AdGod，再运行与原安装方式相同的安装包。升级时请保留应用数据。更新后启动桌面端，并在扩展管理页重新加载扩展。如果以前复制过扩展目录，请同步替换旧副本。

## 选择使用方式

| 目标 | 操作 | 需要注意 |
| --- | --- | --- |
| 只过滤网页 | 安装浏览器扩展，选择独立模式 | 无需更改系统代理、DNS 或安装根证书 |
| 过滤使用 Windows 系统代理的应用 | 启动桌面端，确认过滤规则和系统代理设置，再开启保护 | 默认本地代理为 `127.0.0.1:18080`；自行连接网络的应用可能不经过代理 |
| 按域名拦截 | 在 DNS 防护中选择 UDP、DoH 或 DoT 上游 | 默认监听 `5353`；接管系统 DNS 需管理员权限和可用的 `53` 端口 |
| 过滤 HTTPS 路径和响应内容 | 阅读下方风险说明后，按需安装本地根证书并启用 HTTPS 过滤 | 只对经过 AdGod 且允许解密的连接生效 |

可以在过滤日志中按应用和域名排查误拦截。页面异常时，先将该站点临时加入白名单并刷新，再针对具体请求调整规则。请只使用可信来源的订阅和用户脚本。

## 浏览器扩展

安装桌面端后先启动一次，完成当前用户的 Native Messaging 注册。下列路径以 `adgod.exe` 所在目录为起点。

- **Chrome / Edge**：打开 `chrome://extensions` 或 `edge://extensions`，启用开发者模式，选择“加载已解压的扩展程序”，选中桌面端展示的扩展目录（EXE 通常为 `_up_\extension\dist`；MSI 安装至只读目录时会自动同步到 `%APPDATA%\AdGod\AdGod\data\extensions\chrome`）。保留该目录，浏览器之后仍会读取它。
- **Firefox**：随包提供的 `_up_\extension\adgod-firefox.xpi` 未经 Mozilla 签名。可在 `about:debugging#/runtime/this-firefox` 中临时加载该文件，重启 Firefox 后需重新加载。标准版的长期安装需要签名版本。

在扩展设置中检查桌面端连接状态。首次连接失败时，请完全退出浏览器再打开，确认桌面和浏览器使用同一 Windows 账户。

**同步与离线行为**：自动模式会在检测到桌面端接管过滤后暂停扩展的网络规则，断开后恢复本地过滤。状态刷新有延迟，可打开扩展面板主动检查。双向同步追加缺少的规则和白名单域名，保留已有规则的启用状态和备注。只在一端删除条目，另一端的副本可能在下次同步时重新加入。

## 代理、证书与隐私

- **上游代理**：手动地址优先。自动串联每 5 秒检查 Windows 代理和常用本机端口，切换只影响新连接。支持 HTTP、HTTPS 和 SOCKS5；`https://` 表示连接到上游代理本身时使用 TLS。若网络要求所有请求经过上游，请检查直连回退设置。
- **HTTPS 解密**：安装 AdGod 根 CA 并启用解密后，AdGod 能读取相应 HTTPS 请求与响应。请仅在本人有权管理的设备和网络上启用。关闭保护不会移除已信任的证书。Windows 上私钥由 DPAPI 保护，请勿分享 `certs` 目录。
- **浏览器信任**：Chrome、Edge 通常使用 Windows 证书存储。Firefox 若不信任本机根证书，可启用 AdGod 的 Firefox 信任选项并完全重启浏览器。该选项可能修改当前用户策略或 Firefox 配置目录的 `user.js`，也可在 `about:config` 检查 `security.enterprise_roots.enabled`。
- **兼容性**：Windows `curl.exe` 默认通过隧道直接验证站点证书，仍可按域名过滤。对证书固定或严格检查吊销信息的应用，可关闭该应用的 HTTPS 解密。
- **本地数据**：配置、用户规则、脚本、统计数据库、证书、恢复备份和浏览器通信清单位于 `%APPDATA%\AdGod\AdGod\data\`。Native Messaging 不隔离同一用户下的其他本地进程。反馈问题前请隐去敏感网址、账户信息和个人配置。

## 网络恢复与卸载

接管系统代理或 DNS 后，任务管理器中可能出现额外的 `adgod.exe --proxy-guard` 恢复进程。主进程异常退出时，它会尝试恢复仍由本次接管管理的设置。整个进程树被结束、断电或网卡不可用时，可能需要手动恢复。

1. **退出后无法联网**：保留 `proxy_backup.json` 和 `dns_backup.json`。重新启动 AdGod，让程序尝试恢复代理；此前接管过 DNS 的用户请以管理员身份启动，在 DNS 防护页检查恢复提示。不要直接删除备份或把所有网卡重置为 DHCP。
2. **正常退出**：从托盘退出，确认系统代理和 DNS 已恢复。正常退出会恢复网卡 DNS，下次启动需手动重新接管。
3. **准备卸载**：先恢复代理和 DNS，关闭不再需要的 Firefox 信任设置，在 AdGod 中卸载本地根证书，再从托盘退出。浏览器内加载的扩展需单独移除。
4. **选择是否删除数据**：普通卸载清理当前用户中指向本次安装的浏览器注册项，保留配置和缓存。彻底清理会删除当前用户的规则、脚本、统计、CA 文件和 WebView2 缓存。若仍有未恢复的网络备份或受信任的本地 CA，清理会中止。

EXE 卸载向导可勾选删除应用数据。以下命令也会**删除当前用户数据**，请先备份，并按实际安装方式二选一：

```powershell
# EXE：在安装目录中执行
.\uninstall.exe /S /DELETEAPPDATA

# MSI：指定当前安装版本的 MSI 文件
msiexec /x ".\AdGod_1.2.3_x64_en-US.msi" DELETEAPPDATA=1
```

## 开发与测试

桌面界面位于 `src/`（React），后端位于 `src-tauri/src/`（Rust、Tauri），扩展源码及打包工具位于 `extension/`。Windows 构建需要 Node.js 20+、npm、Rust stable、Python 3，以及 Visual Studio 2022 Build Tools 的“使用 C++ 的桌面开发”和 Windows SDK。

```powershell
git clone https://github.com/lhflowersbloom/AdGod-Desktop.git
cd AdGod-Desktop
npm ci
npm run ext:build:all
npm run tauri dev
```

退出开发进程后，可运行以下检查并构建安装包：

```powershell
cargo test --manifest-path src-tauri/Cargo.toml --locked --lib
powershell -NoProfile -File src-tauri/tests/dns_config.tests.ps1
npm run ext:test:sync
npm run ext:verify:all
npm run tauri build
```

打包会自动重建并检查两套扩展。安装包输出至 `src-tauri/target/release/bundle/nsis/` 和 `src-tauri/target/release/bundle/msi/`。涉及真实网卡、系统代理或证书存储的测试建议使用可回滚的虚拟机。

## 反馈与致谢

[提交问题](https://github.com/lhflowersbloom/AdGod-Desktop/issues)时，请附上 AdGod、Windows 和浏览器版本，说明使用的过滤模式、复现步骤及关闭保护后的差异。

本项目基于 [IHaveForgetten/AdGod](https://github.com/IHaveForgetten/AdGod) 继续开发，感谢原作者的设计与实现。感谢 OpenCode、GPT-6.3 Astra 和 Antigravity 协助开发与测试。第三方依赖及规则内容遵循各自的许可与使用条款。

AdGod 按现状提供，供学习、研究和个人使用。代理、DNS、证书及脚本可能影响联网、隐私和网站功能。请遵守当地法律、网络管理规定和服务条款，仅在获得授权的范围内使用，并自行承担配置及使用风险。
