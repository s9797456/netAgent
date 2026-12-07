"use strict";
const { execFileSync } = require("node:child_process");
const path = require("node:path");

// 无 Developer ID 时做 ad-hoc 签名；有 CSC_NAME/identity 时交给 electron-builder
exports.default = async function (context) {
  if (context.electronPlatformName !== "darwin") return;
  const product = context.packager.appInfo.productFilename;
  const app = path.join(context.appOutDir, product + ".app");
  const identity = process.env.CSC_NAME || "";
  if (identity && identity !== "-") {
    console.log("[sign] real identity configured, skip ad-hoc");
    return;
  }
  try {
    execFileSync("codesign", ["--force", "--deep", "--sign", "-", app], { stdio: "inherit" });
    console.log("[sign] ad-hoc signed:", app);
  } catch (e) {
    console.error("[sign] ad-hoc failed:", e.message);
  }
};
