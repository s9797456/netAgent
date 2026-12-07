"use strict";
const { safeStorage, app } = require("electron");
const fs = require("node:fs");
const path = require("node:path");
const PLAIN = "PLAIN:";

function keyFile() { return path.join(app.getPath("userData"), "llm-key.bin"); }
function available() { try { return safeStorage.isEncryptionAvailable(); } catch (e) { return false; } }
function setKey(k) {
  const val = String(k);
  if (available()) {
    try {
      fs.writeFileSync(keyFile(), safeStorage.encryptString(val), { mode: 0o600 });
      return { ok: true, storage: "safeStorage" };
    } catch (e) {}
  }
  try {
    fs.writeFileSync(keyFile(), Buffer.from(PLAIN + val, "utf8"), { mode: 0o600 });
    return { ok: true, storage: "plaintext", warning: "系统钥匙串不可用，Key 以 600 权限明文保存在本机文件中" };
  } catch (e) { return { ok: false, err: String(e && e.message || e).slice(0, 100) }; }
}
function getKey() {
  try {
    const f = keyFile();
    if (!fs.existsSync(f)) return "";
    const buf = fs.readFileSync(f);
    if (buf.slice(0, PLAIN.length).toString("utf8") === PLAIN) return buf.slice(PLAIN.length).toString("utf8");
    return safeStorage.decryptString(buf) || "";
  } catch (e) { return ""; }
}
function hasKey() { return !!getKey(); }
function storage() { return available() ? "safeStorage" : "plaintext"; }
function clearKey() { try { fs.unlinkSync(keyFile()); } catch (e) {} return true; }
module.exports = { available, setKey, getKey, hasKey, storage, clearKey };
