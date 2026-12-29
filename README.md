# AdGod

AdGod 是一个面向 Windows 的桌面广告拦截与隐私防护工具，使用 Rust、Tauri 和 React 构建，并提供 Chrome、Edge 与 Firefox 浏览器扩展。

项目仍在持续开发。系统代理、DNS 接管、HTTPS 解密和浏览器证书设置都会改变设备或浏览器的网络行为，使用前请确认自己理解这些影响。

## 主要功能

- 广告、跟踪器和恶意域名拦截
- CSS 元素隐藏、元素选择器和网页脚本
- URL 追踪参数清理与基础隐私防护
- 本地 DNS 过滤，支持 UDP、DoH、DoT 和 DNS 规则
- 本地 HTTP/HTTPS 代理，可选 HTTPS 解密
- 自定义规则、过滤订阅和网站白名单
- 按应用查看网络请求、过滤日志和统计数据
- Chrome、Edge、Firefox MV3 浏览器扩展
- 桌面端与浏览器扩展之间的 Native Messaging 联动

## 安装与首次使用

从 [GitHub Releases](https://github.com/lhflowersbloom/AdGod/releases) 下载 Windows 安装包。安装后启动 AdGod，再根据需要开启以下功能：

1. **广告过滤**：先确认规则集和保护开关状态。
2. **HTTPS 过滤**：只有在接受本地 HTTPS 解密和根证书风险后，才安装 AdGod 根 CA。
3. **系统代理**：开启后，Windows 网络流量会经过 AdGod 的本地代理。
4. **系统 DNS**：开启 DNS 接管可能需要管理员权限；关闭时 AdGod 会尝试恢复之前保存的 DNS 设置。
5. **浏览器扩展**：安装随桌面端提供的扩展，并按浏览器提示授予网站访问权限。

关闭 AdGod 的保护功能后，已经安装的根证书不会自动删除。需要时请在设置中单独卸载 AdGod 根 CA。

Windows 接管系统代理时会启动一个额外的 `adgod.exe --proxy-guard` 进程。主进程异常退出后，它会尝试恢复接管前的代理，并保留外部修改。若同时结束整个进程树或系统断电，恢复可能要等到下次启动。请勿手动删除 `proxy_backup.json`。

以管理员身份接管系统 DNS 时也会启用该恢复进程。主进程异常退出后，它只恢复本次接管且仍指向本机的 DNS 设置。若整个进程树被结束、断电或网卡暂不可用，请保留 `dns_backup.json`，重新以管理员身份启动 AdGod，检查 DNS 防护页的监听端口和恢复提示。正常退出会恢复网卡 DNS，下次启动需手动重新接管。

Windows `curl.exe` 默认使用 HTTPS 隧道，由 curl 直接验证网站证书，避免本地签发的证书缺少吊销信息导致 Schannel 连接失败。域名过滤仍然有效，HTTPS 路径和响应内容不参与过滤。按应用显式开启 curl 的 HTTPS 解密会覆盖此默认值。

## 上游代理与网络切换

手动上游优先于自动检测。开启自动串联且没有指定手动地址时，AdGod 每 5 秒重新检查 Windows 代理设置。Windows 已指向 AdGod 时，会先检查接管前保存的上游；没有可用的系统代理时，再检查常用的本机代理端口。切换只影响新请求，已有连接不会自动迁移。

`http://` 表示以明文 HTTP 连接代理，仍可通过 CONNECT 转发 HTTPS 网站。`https://` 表示先验证上游代理的 TLS 证书，再发送 CONNECT；使用内置的公共根证书列表。使用本地代理软件时，请按其实际监听协议填写地址。Windows 网卡或 IP 地址发生变化时，AdGod 会清理内部 DNS 缓存，避免沿用旧网络的解析结果。

## Windows 卸载与数据清理

卸载前，请先恢复系统 DNS 和代理，在设置中卸载已安装的 AdGod 根证书，再从托盘退出程序。普通卸载会移除当前用户下指向本次安装的 Chrome、Edge、Firefox Native Messaging 注册项，保留配置、规则、统计和缓存，便于重装。

- **EXE（NSIS）**：在卸载向导中勾选删除应用数据；静默卸载时使用 `uninstall.exe /S /DELETEAPPDATA`。
- **MSI**：使用 `msiexec /x "AdGod_1.0.0_x64_en-US.msi" DELETEAPPDATA=1`。请使用实际安装包的路径。MSI 按计算机安装，清理范围仅限执行卸载的用户。

选择删除数据会清除 AdGod 配置、用户规则和脚本、统计数据库、本地 CA 文件及 WebView2 缓存。请提前备份需要保留的内容。若仍有未恢复的网络备份或本地 CA 仍受信任，清理会中止。正常更新不会触发这项清理。

## 浏览器根证书信任

导入 AdGod 根证书后，Chrome 和 Edge 通常会直接使用 Windows 当前用户的根证书存储，打开浏览器即可使用 HTTPS 过滤。

Firefox 默认不读取 Windows 根证书。开启“让 Firefox 自动信任 Windows 根证书”后，完全重启 Firefox 即可生效。

AdGod 优先写入当前用户的 Firefox 企业策略：

   ```text
   HKCU\Software\Policies\Mozilla\Firefox\Certificates
   ImportEnterpriseRoots = 1
   ```

如果注册表写入被拒绝，程序会自动改写 Firefox 配置目录中的 `user.js`。不需要手动运行配套脚本；关闭设置时，AdGod 会清理自己写入的内容。

如果设置未生效，可在 Firefox 的 `about:config` 中检查 `security.enterprise_roots.enabled`，或手动导入 AdGod 导出的 `.crt` 文件。

## 权限、安全与隐私

- HTTPS 解密会使 AdGod 能够读取经过代理的 HTTPS 请求内容。只在信任本程序和本机运行环境时启用。
- AdGod 根 CA 的私钥属于高敏感凭据，禁止分享给他人。Windows 上私钥使用 DPAPI 保护。
- 用户脚本会在匹配的网页中执行。只添加来自可信来源的脚本。
- 远程过滤规则和用户脚本只允许通过 HTTPS 下载，并限制下载内容大小。
- 系统 DNS 接管需要管理员权限。没有可用的恢复快照时，AdGod 不会直接把网卡重置为 DHCP。
- 系统代理恢复前会检查当前代理值。用户自行修改代理后，AdGod 会保留该修改，避免覆盖用户的新设置。
- 浏览器扩展和桌面端通过 Native Messaging 与本地通信。该机制不能防止同一 Windows 用户下的恶意进程访问用户级资源。
- 规则订阅、威胁库、代理上游和用户脚本可能影响网络可用性，请保留必要的白名单和恢复方式。

## 系统要求

运行已发布的 Windows 版本通常需要：

- Windows 10 或 Windows 11 x64
- Microsoft Edge WebView2 Runtime
- 使用系统 DNS 接管时的管理员权限

从源码构建还需要：

- Node.js 18 或更高版本，建议使用 Node.js 20 LTS
- npm
- Rust stable
- Visual Studio Build Tools 2022，包含 **Desktop development with C++** 和 Windows SDK
- Python 3（仅用于 Firefox XPI 打包脚本）

## 从源码运行

```powershell
git clone https://github.com/lhflowersbloom/AdGod.git
cd AdGod
npm install

# 构建 Chrome/Edge 与 Firefox 扩展
npm run ext:build:all

# 启动桌面端开发模式
npm run tauri dev
```

桌面端启动时会为当前 Windows 用户注册浏览器 Native Messaging Host。浏览器首次发现注册项后，可能需要完全退出并重新启动。

扩展的双向同步采用增量合并：追加缺少的用户规则和白名单域名，已有规则保留各自的启用状态和备注。仅从一端的列表删除条目后，另一端的副本可能在下次同步时重新加入。开启自动同步后，桌面端断开时扩展使用本地规则，重新连接时会尝试补同步。独立模式下可手动同步。

## 构建安装包

```powershell
npm install
$env:CARGO_INCREMENTAL = "0"
npm run tauri build
```

桌面端打包前会自动重建两套扩展，并核对 Native Messaging 权限、扩展清单及 Firefox XPI 内的后台脚本。Firefox 本地构建的 XPI 未经 Mozilla 签名，开发测试可临时加载，正式分发需另行签名。

安装包输出目录：

```text
src-tauri/target/release/bundle/msi/
src-tauri/target/release/bundle/nsis/
```

## 检查与测试

```powershell
cargo check --manifest-path src-tauri/Cargo.toml
cargo check --manifest-path src-tauri/Cargo.toml --release
cargo test --manifest-path src-tauri/Cargo.toml -- --nocapture

npm run build
npm run ext:test:sync
npm run ext:verify:all
```

## 数据目录

Windows 当前用户的数据目录为：

```text
%APPDATA%\AdGod\AdGod\data\
```

其中可能包含：

- `settings.json`：应用设置
- `certs\`：AdGod 根证书和私钥
- `filters\`：下载的过滤规则
- `stats.db`：统计数据库
- `proxy_backup.json`：系统代理恢复快照
- `dns_backup.json`：网卡 DNS 恢复快照
- `native-messaging-host-*.json`：浏览器 Native Messaging Host 清单

备份或删除这些文件前，请先退出 AdGod，并确认自己不再需要其中的证书、设置和恢复快照。

## 项目结构

```text
src/                 React 桌面端界面
src-tauri/src/       Rust 后端、过滤引擎、代理、DNS 和 Windows 集成
extension/src/       Chrome、Edge、Firefox MV3 扩展源码
extension/scripts/   扩展构建、规则生成、XPI 打包和验证脚本
```

## 免责声明

AdGod 按现状提供，仅供学习、研究和个人使用。使用者应自行判断其是否适合自己的设备、网络环境和数据处理需求。

使用 AdGod 可能导致网页内容变化、网络连接失败、证书提示变化、代理或 DNS 配置变化，以及第三方服务对请求行为的限制。因安装、配置、规则订阅、用户脚本、HTTPS 解密、证书管理、系统代理或 DNS 接管造成的数据丢失、隐私泄露、服务中断、账号限制、设备异常或其他损失，应由使用者自行承担责任。

请勿在没有授权的设备、网络或账户上进行流量拦截、HTTPS 解密或证书安装。请遵守所在地区的法律法规、网络管理规定、软件许可协议和目标网站的使用条款。

## 致谢

- 本项目 fork 自原作者的 [IHaveForgetten/AdGod](https://github.com/IHaveForgetten/AdGod)，感谢原作者提供项目基础、设计思路和已有实现；本仓库在此基础上继续开发和维护。
- 感谢 [OpenCode](https://opencode.ai/) 与 GPT-6.3 Astra 协助本次代码重构、问题分析、文档整理和验证工作。

第三方依赖和规则内容仍以各自项目的许可证、版权声明和使用条款为准。

## 项目状态与反馈

项目仍在迭代。使用前请保留必要的系统代理、DNS 和证书恢复手段，并通过 [Issues](https://github.com/lhflowersbloom/AdGod/issues) 反馈可复现的问题。
