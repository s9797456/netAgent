# macOS 签名与公证

## 当前状态

发布包里的 `.app` 与 `.dmg` 是 **ad-hoc 签名**（`codesign --sign -`），不是 Developer ID 签名，也没有公证。

- `codesign -dv --verbose=2 dist/mac-arm64/NetAgent.app` → `Signature=adhoc`
- Gatekeeper 对下载的包仍会提示"无法验证开发者"，需要右键 → 打开
- ad-hoc 只保证包内完整性，不建立开发者身份

## 正式签名需要的材料

1. Apple Developer Program 会员（个人或公司）
2. **Developer ID Application** 证书，导出为 `.p12`
3. 公证凭据二选一：
   - Apple ID + App-Specific Password + Team ID
   - App Store Connect API Key（`.p8` + Key ID + Issuer ID）

## 签名 + 公证

把证书与凭据放进环境变量，然后正常打包：

    export CSC_LINK=/path/DeveloperID.p12
    export CSC_KEY_PASSWORD='证书密码'
    export APPLE_ID='you@example.com'
    export APPLE_APP_SPECIFIC_PASSWORD='xxxx-xxxx-xxxx-xxxx'
    export APPLE_TEAM_ID='ABCDE12345'
    npm run dist:mac

electron-builder 会签 `.app`、签 `.dmg` 并提交公证。公证完成后建议装订票据：

    xcrun stapler staple dist/NetAgent-0.1.0-arm64.dmg
    spctl -a -vvv -t install dist/NetAgent-0.1.0-arm64.dmg

## 验证

    codesign -dv --verbose=4 dist/mac-arm64/NetAgent.app
    codesign --verify --deep --strict dist/mac-arm64/NetAgent.app
    spctl -a -vvv -t exec dist/mac-arm64/NetAgent.app

## 正式签名时需要打开的开关

当前 `package.json` 里 `mac.hardenedRuntime` 为 `false`，因为 ad-hoc + hardened runtime 容易导致 Electron 辅助进程启动失败。拿到 Developer ID 后改为 true，并保留 entitlements（已放在 `build/entitlements.mac.plist`）。

## 无证书时的 ad-hoc 构建

    npm run dist:mac:adhoc

会打包 app、ad-hoc 签名、用 `hdiutil makehybrid` 生成 dmg（绕开沙箱禁止的 `hdiutil create`），再签 dmg。
