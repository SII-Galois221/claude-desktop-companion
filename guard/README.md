# Claude 家宽保护 1.8.2 · macOS 分享版

[下载安装包](https://github.com/SII-Galois221/claude-desktop-companion/releases/download/v1.8.2/Claude-Guard-1.8.2-macOS.zip) · [SHA-256](https://github.com/SII-Galois221/claude-desktop-companion/releases/download/v1.8.2/Claude-Guard-1.8.2-macOS.zip.sha256) · [发布说明](https://github.com/SII-Galois221/claude-desktop-companion/releases/tag/v1.8.2)

支持 Apple 芯片和 Intel，最低 macOS 13。沿用 1.7.x 分享版的应用标识、用户数据目录和后台服务。项目独立开发，与 Anthropic 无隶属关系。监测会在确认故障后退出 Claude，可能中断任务。它不能保证网络隔离或账号状态。

## 从分享版 1.7.0 或 1.7.1 升级

1. 先保存工作，等备份或导入结束。停止 Claude Desktop、Orca 里的 Claude 任务以及终端和 tmux 里的 Claude Code。退出菜单栏里的“Claude 家宽保护”。
2. 保留旧版安装包或将旧应用压缩留作回滚。下载上面的 macOS ZIP，解压后把“Claude 家宽保护.app”拖到“应用程序”，选择替换。保留应用名和原安装位置。不要同时运行两版，也不需要卸载 Clash 或 LuLu。
3. 打开新版，确认版本为 1.8.2。已登记且配置没变的 Mac 会自动读取原配置。此时没有 Claude 进程，蓝色“待机”正常。再启动 Claude，点菜单栏状态，确认监测正常、出口与预期一致。需要时在“备份与导入”里确认原记录可见。
4. 若提示首次配置，先核对是否登录了原来的 macOS 用户、是否装对分享版。**不要删除用户数据目录**。若提示配置变化，核对本机的分流、DNS、出口和中转组后，在“停止监测”→“配置监测…”中重新核验。不要直接改配置指纹。

回滚时，先退出新版并用旧版应用替换。配置、历史索引和备份保存在本机 `~/Library/Application Support/Claude-Guard-Share/`。应用替换不会迁移或清空此目录。回滚应用不会撤销在新版中执行的历史导入或中转切换。

## 下载校验与启动

- 点击名为 `Claude-Guard-1.8.2-macOS.zip` 的发布附件。GitHub 自动生成的 Source code 需要自行编译。
- 将 ZIP 和同名的 .sha256 文件放在下载目录，再在终端执行下面的命令。结果应为 OK。
  ```sh
  cd ~/Downloads
  shasum -a 256 -c Claude-Guard-1.8.2-macOS.zip.sha256
  ```
- 本版使用本地临时签名，未经 Apple 公证。首次打开可能收到系统提示。仅在确认来源和校验值后，按 macOS“隐私与安全性”中的提示处理。无需关闭 Gatekeeper 或系统完整性保护。
- 需要 Python 3.11 或更新版本。程序检查 /opt/homebrew/bin/python3、/usr/local/bin/python3 和 /usr/bin/python3，也支持沿用 CLAUDE_COMPANION_PYTHON。复用已有 Python 即可。使用监测功能还需要系统 Ruby、curl 和已配置的 Clash Verge Rev。

## 这次更新

| 情况 | 1.8.2 的行为 |
| --- | --- |
| 本机查询超时 | 黄色复核状态。通过专用入口重新核实出口，匹配时暂时保留会话。连续至少三轮无法完成本机检查，且出口重复验证失败或验证任务达到 15 秒，才请求退出。本机配置持续 60 秒无法核实时仍会退出。 |
| 确认出口不符、TUN 关闭、专用端口拒绝连接 | 进入保护退出流程。通常先请求正常结束，约 2 秒后会尝试强制结束仍存活的已确认进程。 |
| 线路复查失败 | 在复查窗口内并行测试最多两条美国中转。通过原家宽的出口核对后才可能切换。切换后再核验，约 6 秒仍无法确认则退出。无可用备用时按原策略处理。 |
| 使用 Orca | 识别当前用户 Orca 版本目录内签名符合要求的原生 Claude Code。仍支持本机官方终端与 tmux 任务。不会按名称批量退出 Orca、终端或其他模型。 |

Guard 可通过本机 Mihomo 控制接口更改现有手动中转组的选择，共用同一组的其他应用也可能受影响。正常时不会定时轮换。自动切换至少间隔 120 秒，刚失败的中转在本次运行中避用 10 分钟。备用探测使用签名符合要求的 Clash Verge Mihomo 内核，只将连接候选中转的第一跳绑定到当前上联网卡。不能验证的备用会被放弃。菜单栏“暂停”或退出应用会停止自动监测及切换。

## 首次使用与边界

单用本地 Code 备份功能时无须准备代理。首次在 Claude 登录并使用本地 Code 后，可在“备份与导入”登记当前账号。全部账号合计保留最近两份完整备份。普通网页会话不在备份范围内。导入限已验证的 Claude Desktop 版本，19.x 可在结构检查通过后备份，暂未开放导入。Guard 版本与 Claude Desktop 版本独立。

启用监测前需要自己的网络配置。本包不包含订阅、代理、系统 DNS 服务、登录启动项、防火墙或任何人的配置数据，也不会安装或重置这些组件。

- 官方客户端位于 /Applications/Claude.app。使用 Clash Verge Rev 的规则模式、TUN、自动路由、any:53 DNS 劫持、fake-ip 及 find-process-mode: always。控制套接字为 /tmp/verge/verge-mihomo.sock。
- 专用入口 127.0.0.1:17897 只在本机监听，类型为 HTTP 或 mixed。它绑定家宽 Shadowsocks 节点，节点的 dialer-proxy 指向已选择美国中转的 select 组。Claude Desktop 已启用的 egressProxyUrl 应指向 http://127.0.0.1:17897。
- 前 20 条规则的顺序见应用内 Contents/Resources/pinned_routes.py。七个域名后缀的加密 DNS 均应指向同一家宽。用自己的已核实出口 IPv4 完成“配置监测…”，无需提交账号密码。
- 本机监测会检查配置文件、进程和连接元数据，并向 Cloudflare、Google、Apple 等站点发送网络探测。活动连接只是抽样。请勿分享本机数据目录、实时连接截图、代理原始配置或个人聊天记录。

## 从仓库构建

在仓库根目录运行下列命令，需要 Xcode 命令行工具和 Python 3.11+。成品和校验文件在 guard/dist/。

```sh
git pull --ff-only
bash guard/build.sh
bash guard/test.sh
```
