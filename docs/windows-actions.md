# Windows 自动化构建与验收

在 GitHub 的 Actions 页面选择工作流，点击 **Run workflow** 并选择 `main`。首次运行选择 **Windows packages** 并保留 `cold=true`。此方式不创建 Release，不修改正式版或预发布版。

| 工作流 | 触发 | 输出 |
| --- | --- | --- |
| CI | main 推送、PR、手动、发布复用 | 三台独立 Windows Runner 分别跑前端与扩展、Rust 库测试与 DNS mock、Clippy |
| Windows packages | 手动或新的 `v*` 标签 | 两天有效的 EXE、MSI、ZIP、XPI、SHA256SUMS.txt 产物包 |
| Offline browser checks | 手动、发布复用 | Chrome/Edge 离线 DOM 报告保留三天；Firefox 常规验收必须通过，首次安装立即导航单独标记为非阻塞 |
| Windows stability | 手动 | `mixed` 或 `http`，2/10/30/120/240 分钟；CSV 和元数据保留七天 |

标签须与内部版本一致。例如项目版本 `1.2.4` 对应 `v1.2.4` 或 `v1.2.4-rc.1`。新标签通过 CI、浏览器测试和构建后才创建草稿，后缀为 `-rc.N`、`-alpha.N`、`-beta.N` 的草稿标记为预发布。只给创建草稿的独立 Job 仓库写权限。发布前补齐升级说明、已知问题，核验 SHA-256，在本地 Hyper-V 做安装、代理和 DNS 恢复测试后人工发布。不要重推旧标签。

每个 Windows Job 使用全新环境。关闭增量编译及开发、测试调试符号，仅缓存 npm 和 Cargo 下载内容。`cold=true` 跳过 Actions 缓存，但托管镜像仍含预装工具。`scripts/runner-space.py` 在步骤摘要中按卷记录初始、当前、最小可用空间和最大净下降量。主要编译命令每两秒采样一次，安装依赖仅在阶段边界采样，可能遗漏瞬时峰值。查看 `build` 的 Step Summary；若最大净下降超过 10 GiB 或剩余低于 3 GiB，复核链接期峰值和缓存设置。临时产物到期前请下载必要的测试证据。

本地清理前先归档 `src-tauri/target/soak-*`、根目录的测试 JSON 和 `release/bundle`。测试用的历史安装程序需放回 `scripts/*guest.ps1` 和 `scripts/test-hyperv-msi.ps1` 约定的位置，并核对脚本内的哈希。Hyper-V 只保留干净系统、浏览器基线和本轮必要的临时检查点，确认基线可恢复后用 Hyper-V 管理器清理临时分支。不要直接删除差分盘。
