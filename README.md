# NetAgent · 内网链路体检

[![release](https://img.shields.io/github/v/release/s9797456/netAgent)](https://github.com/s9797456/netAgent/releases)
[![license](https://img.shields.io/github/license/s9797456/netAgent)](LICENSE)

macOS / Windows 桌面端网络体检代理：自动发现网络环境、分层探测、识别应用连接、导出诊断包，可选本地大模型分析。面向「只有一台电脑、没有监控系统」的小团队 IT。

## 下载

- macOS：见 [Releases](https://github.com/s9797456/netAgent/releases) 的 dmg / zip / pkg
- Windows：下载 portable zip，解压运行 NetAgent.exe

dmg 未签名，首次打开请右键 → 打开，或执行：

    xattr -dr com.apple.quarantine /Applications/NetAgent.app

## 它解决什么

出问题时，先回答「断在哪一层」，而不是让人逐个 ping：

- 终端 → 网口 → 网关 → 运营商 → DNS → 应用，六层同时探测
- 断点层用「从下往上第一个异常层」定位，附证据与置信度
- 矛盾场景有专门规则：网关不可达但外网正常 → 判本机路由/策略，不误判出口
- 能区分「设备宕机」与「本机到网关不可达」

## 功能

- 自动发现：网关、DNS、WiFi/有线接口、MAC、IP、链路速率
- 探针：ICMP、TCP 端口、DNS 解析、HTTPS 首字节
- 应用连接：进程识别 Top 10–15，状态分布、远端端口、SYN_SENT / CLOSE_WAIT
- 全链路图与分段耗时；按需逐跳诊断（traceroute，失败回退 ping TTL 扫描）
- 本机路由证据：IPv4 / IPv6 默认路由分开看、ifscope、ARP、utun、launchd 服务
- 诊断包：一键复制 Markdown（默认脱敏），按日期导出 CSV / Markdown
- 本地 LLM：Ollama / LM Studio / llama.cpp，只访问 127.0.0.1
- 托盘常驻、开机自启、异常通知、同类告警去重

## 数据与隐私

- 默认只连本机与诊断目标；不上传任何数据
- 诊断包默认脱敏：内网 IP 打码、MAC 替换、内网域名替换
- 可选的 LLM API 模式需要手动填 Key（优先系统钥匙串），发送前有明确提示

## 快速开始

    npm install
    npm start
    node scripts/collect-once.js
    node scripts/analyze-once.js

## 目录结构

    src/collector.js     采集：系统命令 + 网络探测（纯 Node）
    src/analyzer.js      六层判定与根因
    src/consistency.js   出口一致性（时区/语言/出口 IP/DNS）
    src/faq.js           排障知识库
    src/main.js          Electron 主进程、IPC、导出
    src/secret.js        LLM Key 存储（safeStorage）
    src/renderer/        界面（原生 JS）
    scripts/             单次采集/分析脚本

## 构建

    npm run dist:mac     # macOS dmg
    npm run dist:win     # Windows NSIS（在 Windows 上构建）

未签名包的打开方式见上文。

## 签名状态

当前发布包为 **ad-hoc 签名**，未使用 Developer ID、未公证，Gatekeeper 仍会提示"无法验证开发者"（右键 → 打开即可）。正式签名与公证步骤见 [docs/SIGNING.md](docs/SIGNING.md)。

## 已知限制

- 交换机端口错包、AP 信道利用率、ICMP 丢包率细节，本机代理拿不到
- 部分应用把日志写在沙盒容器或不落盘，扫不到时显示「未发现日志」
- Windows 便携包未在 Windows 实机验证

## 贡献 / 许可

见 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [SECURITY.md](SECURITY.md)。[MIT](LICENSE) 许可。
