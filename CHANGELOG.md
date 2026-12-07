# Changelog

## v0.1.0 — 2026-12-07

首个公开版本。

### 新增
- 自动发现网关、DNS、WiFi/有线接口与 MAC/IP/速率
- 六层探测：终端 / 接入 / 交换 / 网关 / ISP / 应用
- 应用连接识别（Top 10–15）、SYN_SENT / CLOSE_WAIT 检查
- 全链路图、分段耗时、按需逐跳诊断（traceroute，失败回退 TTL 扫描）
- 本机路由 / ifscope / ARP / utun / VPN 服务证据采集
- 诊断包一键复制（默认脱敏）与按日期导出 CSV / Markdown
- 本地 LLM 分析（Ollama / LM Studio / llama.cpp）
- 可选 LLM API 模式（Key 优先存系统钥匙串，发送前明确提示）
- 托盘常驻、开机自启、异常通知、告警去重
- 启动小窗与进度条，数据就绪后再显示主界面

### 已知限制
- 交换机端口错包、AP 信道利用率无法从本机获取
- Windows 便携包未在 Windows 实机验证
- 发布包未签名
