"use strict";
const { execFileSync } = require("node:child_process");

// 对产物 dmg 做 ad-hoc 签名（正式签名时由 electron-builder 处理）
exports.default = async function (buildResult) {
  if (process.platform !== "darwin") return;
  const identity = process.env.CSC_NAME || "";
  if (identity && identity !== "-") return;
  for (const f of buildResult.artifacts || []) {
    if (!f.endsWith(".dmg")) continue;
    try {
      execFileSync("codesign", ["--force", "--sign", "-", f], { stdio: "inherit" });
      console.log("[sign] ad-hoc signed dmg:", f);
    } catch (e) {
      console.error("[sign] dmg ad-hoc failed:", e.message);
    }
  }
};
