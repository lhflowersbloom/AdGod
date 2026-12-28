# AdGod

**Windows 桌面广告拦截与隐私防护工具**，由 Rust、Tauri 和 React 构建，并提供 Chrome、Edge、Firefox 浏览器扩展。

> 个人项目，仍在开发中。系统代理、系统 DNS 和 HTTPS 解密会影响整台设备或浏览器的网络行为。请先阅读下方的安全说明，再启用相关功能。

## 下载

Windows x64 安装包可从 [GitHub Releases](https://github.com/lhflowersbloom/AdGod/releases) 获取：

- **NSIS 安装程序**：`AdGod_<版本>_x64-setup.exe`
- **MSI 安装程序**：`AdGod_<版本>_x64_en-US.msi`

配套浏览器扩展会随 Windows 安装包一起打包。也可以在 [扩展目录](extension/README.md) 查看独立构建和加载方法。

## 功能

- **广告与跟踪拦截**：基于 Rust `adblock` 引擎，支持内置规则、订阅列表、自定义规则和站点白名单。
- **网页元素过滤**：CSS 隐藏规则、动态 DOM 防护和元素选择器。
- **隐私保护**：追踪参数清理、请求头调整、第三方 Cookie 处理和 WebRTC 防护。
- **DNS 过滤**：本地 DNS 服务，支持 DoH、DoT、UDP 上游、缓存及 DNS 规则。可选接管 Windows 网卡 DNS。
- **浏览安全**：本地威胁域名库、远程更新和临时放行。
- **本地代理与 HTTPS 过滤**：支持域名级过滤、可选 HTTPS 解密，以及与本机代理软件串联。
- **应用与日志**：按应用配置流量处理，查看实时过滤日志和 SQLite 统计。
- **浏览器扩展**：可独立运行，也可与桌面端同步规则和白名单。

## 浏览器扩展联动

桌面端和扩展通过浏览器 **Native Messaging** 与 Windows **Named Pipe** 通信。扩展不会直接向网页开放桌面端控制接口；桌面端启动后会为当前 Windows 用户注册 Native Messaging Host。

- Chrome / Edge 扩展使用固定扩展 ID，并由 Host 清单限制允许的 Origin。
- Firefox 使用 `adgod-adblocker@adgod.app` 扩展 ID。
- 桌面端不可用时，扩展仍可独立使用自身的 MV3 规则集。

Native Messaging 限制了网页和普通 localhost HTTP 请求的访问面。它不是同一 Windows 用户下恶意进程的安全沙箱；有能力操控当前用户进程或管道的本地程序仍可能处于同一信任边界。

## 安全与权限说明

- **HTTPS 解密是可选功能**。启用后，AdGod 会使用本地根 CA 为连接签发证书。只有在理解并接受这一点时才安装根证书；不要把该 CA 证书或私钥分享给他人。
- Windows 上 CA 私钥使用 **DPAPI** 保护。旧版明文私钥会在首次读取时迁移。非 Windows 开发环境使用明文回退。
- 手动上游代理目前拒绝带用户名或密码的地址，避免把凭据明文写入配置。请在代理软件中提供本机无认证入口。
- 远程规则与用户脚本下载要求 HTTPS，并拒绝本机/内网目标和自动重定向；下载内容限制为 16 MB。
- 接管系统 DNS 需要管理员权限。AdGod 会保存活动网卡的 DNS 状态，关闭接管时尝试恢复原设置；若没有快照，会拒绝直接重置为 DHCP。
- Windows 系统代理恢复时会检查当前值。若用户在 AdGod 运行期间自行更改代理，AdGod 会保留新值。
- 用户脚本会在匹配网页中执行，等同于把脚本作者加入该网页的信任范围。只安装你信任的脚本。

## 系统要求

- Windows 10 / 11 x64
- WebView2 Runtime
- 开发构建：Node.js 18+（建议 Node.js 20 LTS）、npm、Rust stable
- Rust/Tauri Windows 构建：Visual Studio Build Tools 2022，勾选 **Desktop development with C++** 和 Windows SDK
- Firefox XPI 打包脚本需要 Python 3

## 从源码运行

```powershell
git clone https://github.com/lhflowersbloom/AdGod.git
cd AdGod
npm install

# 构建 Chrome/Edge 与 Firefox 扩展，以及 Firefox XPI
npm run ext:build:all

# 启动桌面端开发模式
npm run tauri dev
```

桌面端会在启动时注册 Native Messaging Host。浏览器首次发现新注册项时，可能需要完全退出并重启浏览器。

## 构建安装包

先生成扩展产物，再构建 Tauri 安装包：

```powershell
npm install
npm run ext:build:all
$env:CARGO_INCREMENTAL = "0"
npm run tauri build
```

产物位于：

```text
src-tauri/target/release/bundle/msi/
src-tauri/target/release/bundle/nsis/
```

## 测试与检查

```powershell
$env:CARGO_INCREMENTAL = "0"
cargo check --manifest-path src-tauri/Cargo.toml
cargo check --manifest-path src-tauri/Cargo.toml --release
cargo test --manifest-path src-tauri/Cargo.toml -- --nocapture

npm run build
npm run ext:test
npm run ext:test:firefox
```

Rust 测试中有一个联网冒烟测试默认忽略；其余测试按仓库当前测试集执行。

## 数据目录

当前 Windows `directories` 解析的数据目录为：

```text
%APPDATA%\AdGod\AdGod\data\
```

常见文件包括：

- `settings.json`：应用设置
- `certs\adgod-ca.crt`、`certs\adgod-ca.key`：根 CA 文件（Windows 私钥为 DPAPI 密文）
- `filters\`：下载的过滤规则
- `stats.db`：统计数据库
- `proxy_backup.json`：系统代理恢复快照
- `dns_backup.json`：网卡 DNS 恢复快照
- `native-messaging-host-*.json`：浏览器 Native Messaging Host 清单

## 项目结构

```text
src/                 React 桌面端界面
src-tauri/src/       Rust 后端、过滤引擎、代理、DNS、系统集成与 Native Messaging
extension/src/       Chrome、Edge、Firefox MV3 扩展源码
extension/scripts/   扩展构建、规则集生成、XPI 打包和验证脚本
```

## 项目状态

项目正在迭代中。欢迎通过 [Issues](https://github.com/lhflowersbloom/AdGod/issues) 报告问题或提出建议。使用前请自行评估网络过滤、证书安装及用户脚本执行带来的影响。
