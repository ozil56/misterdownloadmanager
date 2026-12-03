# Mister Download Manager LAN

**让局域网里的多台电脑协同完成同一个下载任务。**

这是 [Mister Download Manager](https://github.com/anefzaoui/misterdownloadmanager) 的局域网协同版。发起机把文件的不同字节范围分给空闲协作机，各台机器分别从源站下载，发起机通过局域网收回分片并组装文件。

**[下载 Windows x64 完整安装包](https://github.com/ozil56/misterdownloadmanager-lan/releases/download/lan-0.5.2-9651f17b/MisterDownloadManager-LAN-0.5.2-9651f17b-windows-x64-setup.exe)** · [SHA-256 校验文件](https://github.com/ozil56/misterdownloadmanager-lan/releases/download/lan-0.5.2-9651f17b/MisterDownloadManager-LAN-0.5.2-9651f17b-windows-x64-setup.exe.sha256) · [最新发布](https://github.com/ozil56/misterdownloadmanager-lan/releases/latest) · [English](#english)

当前安装包为 **0.5.2 LAN（9651f17b）**，适用于 Windows x64，未签名。

## LAN 版新增功能

| 功能 | 实际行为 |
| --- | --- |
| 自动发现 | 只在用户选择的私有 IPv4 网段上协同。支持 `/16` 扫描，可在已有路由的情况下发现其他 `/24` 上的设备。 |
| 自适应分片 | 根据协作机实测速率调整分片，收尾时缩小分片。整份文件在 4 MiB 及以下时由发起机下载。 |
| 故障恢复 | 协作机忙碌、停滞或断开时，发起机可回收分片、改派其他设备或自行补完。 |
| 可见的协作状态 | 设置页显示扫描状态和发现的设备。下载进度窗显示正在协作的设备及回传量，完成后的文件属性记录累计协助量。 |

## 开始使用

1. 在参与的电脑上安装 LAN 版。打开 **选项 → 协同**，勾选 **参与局域网协同下载**。协同默认关闭。
2. 只有一个可用网段时会自动勾选。有多个网段时，选择彼此可达的网段。找到的设备会在扫描过程中陆续显示。
3. 在任意一台电脑上开始下载。其他空闲设备可以领到分片，也可以发起自己的任务。

协同适用于大于 4 MiB、支持字节范围请求、提供强 ETag 和已知文件长度的公开 HTTP/HTTPS 直链。跨子网协作需要双向路由和 UDP、TCP **48632** 通行。如果多台电脑共享同一个外网总限速，协作吞吐仍受该上限约束。[详细设置和故障排查](docs/lan-cooperation.md)

## English

**Mister Download Manager LAN** is a fork that lets computers on a local network download different parts of the same file. Idle peers fetch ranges from the origin, and the initiating computer reassembles the file. The LAN build includes opt-in discovery across routed private subnets, adaptive range sizes, stalled range recovery, and per-download transfer totals.

Install the LAN build on participating PCs and turn on LAN cooperation under **Options → Cooperation**. Choose a reachable subnet and start a public HTTP/HTTPS download with byte-range support, a strong ETag, and a known size above 4 MiB. [Download the Windows x64 installer](https://github.com/ozil56/misterdownloadmanager-lan/releases/latest)

## 源码与许可

桌面程序可通过 `cargo build --release --locked -p mdm-app --bin misterdownloadmanager` 构建。局域网发现和分片传输的实现位于 [crates/lan](crates/lan)。浏览器扩展由上游维护，可从 [Chrome Web Store](https://chromewebstore.google.com/detail/mister-download-manager/ejoleppdfgjdndddcjoehopknmlglojp) 或 [Firefox Add-ons](https://addons.mozilla.org/firefox/addon/mister-download-manager/) 获取。

基于 Ahmed Nefzaoui 和上游贡献者的 Mister Download Manager。保留了[上游项目说明与贡献者名单](README.upstream.md)。项目采用 [GPL-3.0-or-later](LICENSE)。
