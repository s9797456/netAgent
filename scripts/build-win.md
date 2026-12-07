# Windows 打包说明

在 Windows 10/11（或 GitHub Actions windows-latest）上：

~~~powershell
cd net-agent
npm install
npm run dist:win
~~~

产物：dist\NetAgent Setup 0.1.0.exe（NSIS 安装包）。

如需自定义图标：把 256x256 的 icon.ico 放到 build/icon.ico 再打包。
