# Contributing

感谢参与。提交前请确认：

## 开发环境

- Node.js 22+
- npm 10+
- macOS / Windows / Linux

## 本地开发

    npm install
    npm start
    node scripts/collect-once.js    # 只跑一次采集
    node scripts/analyze-once.js    # 采集 + 分析

## 构建

    npm run dist:mac   # macOS dmg
    npm run dist:win   # Windows NSIS（需在 Windows 构建）

未签名环境下 macOS 需右键打开，Windows 会提示未知发布者。

## 提交规范

- 一个 PR 只做一件事，附上复现步骤或验证方式
- 提交信息用祈使句，说明"为什么"而不只是"改了什么"
- 不提交 node_modules、dist、缓存目录与任何本机状态文件

## 数据与隐私红线

- 不提交真实的内网 IP、MAC、主机名、公司域名或任何截图
- 新增诊断字段时，必须同时把它写进脱敏逻辑（IP / MAC / 内网域名）
- 不引入云端默认外发；任何外部请求必须显式、可关闭、有提示

## 代码结构

- src/collector.js：采集（纯 Node，无第三方依赖）
- src/analyzer.js：分层判定
- src/consistency.js：出口一致性
- src/faq.js：排障知识库
- src/main.js：Electron 主进程、IPC、导出
- src/renderer/：界面
