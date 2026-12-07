"use strict";
const { app, BrowserWindow, Tray, Menu, ipcMain, nativeImage, Notification, shell, clipboard } = require("electron");
const path = require("node:path");
const fs = require("node:fs");
const zlib = require("node:zlib");
const Store = require("./store");
const { collect, traceroute } = require("./collector");
const { analyze, LAYERS, PROBES } = require("./analyzer");
const secret = require("./secret");

let win = null, launchWin = null, tray = null, store = null, timer = null;
let revealed = false, revealTimer = null;
const llmCache = { at: 0, baseUrl: "", result: null };
let running = false, quitting = false, nextAt = 0, lastState = null;
const cache = { logs: {} };

function pad(n) { return n < 10 ? "0" + n : "" + n; }
function fmt(t) {
  const d = new Date(t);
  return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + " " + pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds());
}
function stamp() { const d = new Date(); return d.getFullYear() + pad(d.getMonth() + 1) + pad(d.getDate()) + "-" + pad(d.getHours()) + pad(d.getMinutes()); }
function dayDir(t) { const d = new Date(t || Date.now()); return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()); }
const traceCache = { at: 0, key: "", result: null };
let badStreak = { layer: null, n: 0 };

function redactText(s) {
  return String(s || "")
    .replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, function (m, a, b, c, d) {
      const priv = a === "10" || (a === "192" && b === "168") || (a === "172" && Number(b) >= 16 && Number(b) <= 31) || a === "127";
      return a + "." + b + "." + (priv ? "x" : "*") + ".x";
    })
    .replace(/\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b/gi, "xx:xx:xx:xx:xx:xx")
    .replace(/\b[a-z0-9-]+(\.[a-z0-9-]+)*\.(local|lan|corp|internal|intra|home)\b/gi, "host-internal");
}

async function fetchJsonLocal(url, timeoutMs, headers) {
  const ctrl = new AbortController();
  const timer = setTimeout(function () { try { ctrl.abort(); } catch (e) {} }, timeoutMs || 3000);
  try {
    const r = await fetch(url, { signal: ctrl.signal, headers: Object.assign({ accept: "application/json" }, headers || {}) });
    if (!r.ok) return null;
    return await r.json();
  } catch (e) { return null; } finally { clearTimeout(timer); }
}

async function probeLlm(baseUrl, mode) {
  const base = String(baseUrl || "http://127.0.0.1:11434").replace(/\/+$/, "");
  if (mode === "api") {
    const key = secret.getKey();
    if (!key) return { ok: false, kind: "api", baseUrl: base, models: [], err: "未配置 API Key" };
    let j = await fetchJsonLocal(base + "/models", 8000, { authorization: "Bearer " + key });
    if (j && Array.isArray(j.data)) return { ok: true, kind: "api", baseUrl: base, models: j.data.map(function (m) { return m.id; }).filter(Boolean) };
    if (j && Array.isArray(j.models)) return { ok: true, kind: "api", baseUrl: base, models: j.models.map(function (m) { return m.id || m.name; }).filter(Boolean) };
    return { ok: false, kind: "api", baseUrl: base, models: [], err: "API 不可用：检查地址、Key 与网络（401/404/超时）" };
  }
  if (!/^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?(\/|$)/.test(base)) {
    return { ok: false, kind: "", baseUrl: base, models: [], err: "本地模式只允许 127.0.0.1 / localhost" };
  }
  let j = await fetchJsonLocal(base + "/api/tags", 2500);
  if (j && Array.isArray(j.models)) {
    return { ok: true, kind: "ollama", baseUrl: base, models: j.models.map(function (m) { return m.name; }).filter(Boolean) };
  }
  j = await fetchJsonLocal(base + "/v1/models", 2500);
  if (j && Array.isArray(j.data)) {
    return { ok: true, kind: "openai", baseUrl: base, models: j.data.map(function (m) { return m.id; }).filter(Boolean) };
  }
  return { ok: false, kind: "", baseUrl: base, models: [], err: "未发现本地模型服务（Ollama :11434 / LM Studio :1234 / llama.cpp :8080）" };
}

async function runLlm(opts) {
  const o = opts || {};
  if (!lastState || !lastState.analysis) return { ok: false, err: "暂无诊断数据" };
  const cfg = Object.assign({}, (store.settings().llm || {}), o);
  const mode = cfg.mode === "api" ? "api" : "local";
  let det = llmCache.result;
  if (!det || llmCache.baseUrl !== cfg.baseUrl || llmCache.mode !== mode || Date.now() - llmCache.at > 30000) {
    det = await probeLlm(cfg.baseUrl, mode);
    llmCache.at = Date.now(); llmCache.baseUrl = cfg.baseUrl; llmCache.mode = mode; llmCache.result = det;
  }
  if (!det.ok) return { ok: false, err: det.err };
  const model = cfg.model || det.models[0];
  if (!model) return { ok: false, err: "没有可用模型，请先选择或填写模型名" };
  const diagnosis = buildDiagnosis(lastState, cfg.redact !== false);
  const question = o.question || "请基于诊断包判断：1) 断点层是否成立，有无更近的替代解释；2) 还缺什么证据才能定论；3) 给 IT 的处置顺序，每条可执行。没有给出的数据不要编造。";
  const messages = [
    { role: "system", content: "你是企业网络运维专家。只依据给出的诊断包推理；数据缺口要明确指出；不确定就说不确定，不要编造数值。" },
    { role: "user", content: diagnosis + "\n\n---\n" + question }
  ];
  const t0 = Date.now();
  const ctrl = new AbortController();
  const timer = setTimeout(function () { try { ctrl.abort(); } catch (e) {} }, 180000);
  try {
    let text = "";
    if (det.kind === "ollama") {
      const res = await fetch(det.baseUrl + "/api/chat", { method: "POST", signal: ctrl.signal, headers: { "content-type": "application/json" }, body: JSON.stringify({ model: model, messages: messages, stream: false, options: { temperature: 0.2 } }) });
      if (!res.ok) return { ok: false, err: "本地模型返回 HTTP " + res.status };
      const j = await res.json();
      text = j.message && j.message.content;
    } else if (det.kind === "api") {
      const key = secret.getKey();
      if (!key) return { ok: false, err: "未配置 API Key" };
      const urls = [det.baseUrl + "/chat/completions", det.baseUrl + "/v1/chat/completions"];
      let lastErr = "";
      for (const u of urls) {
        const res = await fetch(u, { method: "POST", signal: ctrl.signal, headers: { "content-type": "application/json", authorization: "Bearer " + key }, body: JSON.stringify({ model: model, messages: messages, temperature: 0.2, stream: false }) });
        if (!res.ok) { lastErr = "HTTP " + res.status + (res.status === 401 ? "（Key 无效或未授权）" : ""); continue; }
        const j = await res.json();
        text = j.choices && j.choices[0] && j.choices[0].message && j.choices[0].message.content;
        if (text) break;
      }
      if (!text) return { ok: false, err: lastErr || "API 返回为空" };
    } else {
      const res = await fetch(det.baseUrl + "/v1/chat/completions", { method: "POST", signal: ctrl.signal, headers: { "content-type": "application/json" }, body: JSON.stringify({ model: model, messages: messages, temperature: 0.2, stream: false }) });
      if (!res.ok) return { ok: false, err: "本地模型返回 HTTP " + res.status };
      const j = await res.json();
      text = j.choices && j.choices[0] && j.choices[0].message && j.choices[0].message.content;
    }
    if (!text) return { ok: false, err: "模型返回为空" };
    return { ok: true, text: text, model: model, kind: det.kind, ms: Date.now() - t0 };
  } catch (e) {
    return { ok: false, err: String(e && e.message || e).slice(0, 120) };
  } finally { clearTimeout(timer); }
}

function buildDiagnosis(state, redact) {
  const a = state.analysis, s = state.sample, ii = (s.net && s.net.ifaceInfo) || {};
  const out = [];
  out.push("# 网络诊断包 " + fmt(s.t));
  out.push("");
  out.push("## 结论");
  out.push("- " + a.verdict.title + "（置信度 " + a.verdict.confidence + "）");
  out.push("- " + (a.verdict.detail || ""));
  out.push("");
  out.push("## 接口");
  out.push("- 主机 " + s.host.name + " · " + (s.host.platform || "") + " · " + (ii.kind === "wifi" ? "WiFi" : "有线") + " " + (ii.name || "") + " · MAC " + (ii.mac || "—") + " · IP " + (ii.ipv4 || "—") + (ii.speed ? " · " + ii.speed : ""));
  const rt = (s.net && s.net.route) || {};
  out.push("- 网关 " + (s.net.gateway || "未发现") + " · DNS " + (s.net.dns || []).slice(0, 3).join(", "));
  if (rt.routeIface) out.push("- 到网关路由接口 " + rt.routeIface + (s.net.iface && rt.routeIface !== s.net.iface ? "（与出口网卡 " + s.net.iface + " 不一致）" : ""));
  if (rt.arpState) out.push("- 网关 ARP " + (rt.arpState === "incomplete" ? "incomplete" : rt.arpMac || "已解析"));
  if (rt.utuns && rt.utuns.length) out.push("- 虚拟接口 " + rt.utuns.join("、") + (rt.utuns4 && rt.utuns4.length ? "（IPv4：" + rt.utuns4.map(function (x) { return x.name + " " + x.ipv4; }).join("、") + "）" : ""));
  if (rt.ifscopeOk === false) out.push("- 专属路由（ifscope）：缺失（" + (rt.ifscopeText || "not in table") + "）");
  else if (rt.ifscopeOk) out.push("- 专属路由（ifscope）：正常");
  if (rt.routeTable && rt.routeTable.length) out.push("- 路由表：" + rt.routeTable.slice(0, 6).join(" ｜ "));
  if (rt.vpnServices && rt.vpnServices.length) out.push("- 已启用 VPN：" + rt.vpnServices.join("、"));
  if (s.net.tunnelApps && s.net.tunnelApps.length) out.push("- 疑似隧道进程：" + s.net.tunnelApps.join("、"));
  if (rt.defaultV4 && rt.defaultV4.length) out.push("- IPv4 默认路由：" + rt.defaultV4.join(" ｜ "));
  if (rt.defaultV6 && rt.defaultV6.length) out.push("- IPv6 默认路由：" + rt.defaultV6.join(" ｜ "));
  if (rt.utunAddrs && rt.utunAddrs.length) out.push("- utun 地址：" + rt.utunAddrs.map(function (x) { return x.name + (x.ipv4 ? " v4=" + x.ipv4 : " 无IPv4") + (x.ipv6 ? " v6=" + x.ipv6 : ""); }).join("；"));
  if (rt.launchd && rt.launchd.length) out.push("- launchd 服务：" + rt.launchd.join(" ｜ "));
  const v4viaUtun = (rt.defaultV4 || []).some(function (l) { return /utun|tun\d/.test(l); });
  const anyV4Utun = (rt.utunAddrs || []).some(function (x) { return !!x.ipv4; });
  out.push("- 判断：" + (v4viaUtun ? "IPv4 默认路由指向 utun，存在 IPv4 路由劫持。" : (anyV4Utun ? "utun 有 IPv4 地址但默认路由未走它，需看具体网段路由。" : "IPv4 默认路由走物理网卡，utun 无 IPv4——当前没有 IPv4 劫持；IPv6 默认路由走 utun 不能解释 IPv4 网关不可达。")));

  const syn = s.net.synSent || [];
  if (syn.length) {
    out.push("");
    out.push("## SYN_SENT 目标");
    const byApp = {};
    syn.forEach(function (x) { (byApp[x.app || "未知"] = byApp[x.app || "未知"] || []).push(String(x.remote || "").split(":")[0]); });
    Object.keys(byApp).slice(0, 5).forEach(function (app) {
      const ips = Array.from(new Set(byApp[app])).slice(0, 4);
      out.push("- " + app + "（" + byApp[app].length + " 条）：" + ips.join("、"));
    });
    const prefix = String(s.net.gateway || "").split(".").slice(0, 2).join(".");
    const sameNet = syn.some(function (x) { return String(x.remote || "").indexOf(prefix + ".") === 0; });
    out.push("- 判断：" + (sameNet ? "含网关同网段目标，可能与网关不可达同源。" : "目标均为公网地址，与网关不可达是独立问题。"));
  }
  out.push("");
  out.push("## 分层状态");
  (a.layers || []).forEach(function (e) {
    out.push("- " + e.id + "：" + e.status + (e.median != null ? "（" + Math.round(e.median) + "ms）" : "") + (e.reason ? " — " + e.reason : ""));
  });
  out.push("");
  out.push("## 探针实测");
  Object.keys(s.probes || {}).forEach(function (id) {
    const p = s.probes[id], st = (a.stats || {})[id] || {};
    out.push("- " + id + "：" + (p.ok ? "通" : "失败") + " · " + (p.ms == null ? "—" : Math.round(p.ms) + "ms") + (p.loss != null ? " · 丢包 " + p.loss + "%" : "") + " · 基线 " + (st.baseline == null ? "—" : Math.round(st.baseline) + "ms") + (p.err ? " · " + p.err : ""));
  });
  if ((s.apps || []).length) {
    out.push("");
    out.push("## 应用连接（Top " + s.apps.length + "）");
    s.apps.forEach(function (x) {
      out.push("- " + x.name + "：" + x.total + " 条 · " + Object.keys(x.states).map(function (k) { return k + " " + x.states[k]; }).join(" / ") + " · " + (x.reason || ""));
    });
  }
  if (s.appLogs && s.appLogs.samples && s.appLogs.samples.length) {
    out.push("");
    out.push("## 应用日志报错");
    s.appLogs.samples.slice(0, 8).forEach(function (x) { out.push("- [" + x.cat + "] " + x.app + "：" + x.line); });
  }
  if (a.faq && a.faq.length) {
    out.push("");
    out.push("## 命中的排障条目");
    a.faq.forEach(function (f) { out.push("- " + f.title + "：症状 " + f.symptoms + "；处置：" + f.steps.join(" ")); });
  }
  out.push("");
  out.push("## 请 AI 分析");
  out.push("1. 断点层是否成立，有无更近的替代解释；");
  out.push("2. 还缺什么证据才能定论；");
  out.push("3. 给 IT 的处置顺序（每条可执行）。");
  out.push("数据缺口：浏览器/本机代理拿不到交换机端口错包、AP 信道利用率、ICMP 丢包率细节，缺失项不要编造。");
  const text = out.join("\n");
  return redact ? redactText(text) : text;
}

// ---------- tray icon ----------
function crc32(buf) {
  let c, crc = 0xffffffff;
  for (let n = 0; n < buf.length; n++) {
    c = (crc ^ buf[n]) & 0xff;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crc = (crc >>> 8) ^ c;
  }
  return (crc ^ 0xffffffff) >>> 0;
}
function pngChunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length, 0);
  const t = Buffer.from(type, "ascii");
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(Buffer.concat([t, data])), 0);
  return Buffer.concat([len, t, data, crc]);
}
function dotIcon(hex) {
  const size = 16, r = parseInt(hex.slice(1, 3), 16), g = parseInt(hex.slice(3, 5), 16), b = parseInt(hex.slice(5, 7), 16);
  const raw = Buffer.alloc(size * (1 + size * 4));
  for (let y = 0; y < size; y++) {
    raw[y * (1 + size * 4)] = 0;
    for (let x = 0; x < size; x++) {
      const dx = x - 7.5, dy = y - 7.5;
      const inside = dx * dx + dy * dy <= 40;
      const o = y * (1 + size * 4) + 1 + x * 4;
      raw[o] = r; raw[o + 1] = g; raw[o + 2] = b; raw[o + 3] = inside ? 255 : 0;
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0); ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; ihdr[9] = 6; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  const png = Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", zlib.deflateSync(raw)),
    pngChunk("IEND", Buffer.alloc(0))
  ]);
  return nativeImage.createFromBuffer(png);
}
const COLORS = { ok: "#16a34a", degraded: "#d97706", down: "#dc2626", unknown: "#64748b" };

// ---------- exports ----------
function csvEscape(v) { const s = String(v == null ? "" : v); return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; }
function buildCsv(state) {
  const a = state.analysis, s = state.sample;
  const head = ["时间", "层级", "状态", "根因结论", "置信度", "探针", "目标", "结果", "中位ms", "失败率pct", "丢包pct", "基线ms", "网关", "DNS", "接入", "接口", "MAC", "IP"];
  const rows = [head];
  LAYERS.forEach(function (L) {
    const ev = a.layers.filter(function (x) { return x.id === L.id; })[0];
    (ev && ev.evidence.length ? ev.evidence : ["—"]).forEach(function (line) {
      const ii = s.net.ifaceInfo || {};
      rows.push([fmt(s.t), L.name, ev ? ev.status : "unknown", a.verdict.title, a.verdict.confidence, line, "", "", ev && ev.median != null ? Math.round(ev.median) : "", ev ? ev.failRate : "", "", "", s.net.gateway || "", (s.net.dns || []).slice(0, 3).join(" "), s.net.wifi ? (s.net.wifi.ssid + " " + (s.net.wifi.rssi == null ? "" : s.net.wifi.rssi + "dBm")) : "有线/未知", (ii.kind || "") + " " + (ii.name || ""), ii.mac || "", ii.ipv4 || ""]);
    });
  });
  const layerName = {}; LAYERS.forEach(function (l) { layerName[l.id] = l.name; });
  const ii2 = (s.net && s.net.ifaceInfo) || {};
  const rt2 = (s.net && s.net.route) || {};
  rows.push([fmt(s.t), "本机环境", "路由", a.verdict.title, a.verdict.confidence, "到网关路由接口", s.net.gateway || "", rt2.routeIface || "未采集", "", "", "", "", s.net.gateway || "", "", "", (ii2.kind || "") + " " + (ii2.name || ""), ii2.mac || "", ii2.ipv4 || ""]);
  rows.push([fmt(s.t), "本机环境", "路由", a.verdict.title, a.verdict.confidence, "专属路由(ifscope)", "", rt2.ifscopeOk === false ? "缺失" : (rt2.ifscopeOk ? "正常" : "未采集"), "", "", "", "", s.net.gateway || "", "", "", "", "", ""]);
  rows.push([fmt(s.t), "本机环境", "路由", a.verdict.title, a.verdict.confidence, "网关 ARP", s.net.gateway || "", rt2.arpState === "incomplete" ? "incomplete" : (rt2.arpMac || "未采集"), "", "", "", "", s.net.gateway || "", "", "", "", "", ""]);
  (s.net.synSent || []).slice(0, 20).forEach(function (x) {
    rows.push([fmt(s.t), "本机环境", "SYN_SENT", a.verdict.title, a.verdict.confidence, x.app || "未知", x.remote || "", "SYN_SENT", "", "", "", "", s.net.gateway || "", "", "", "", "", ""]);
  });
  Object.keys(s.probes || {}).forEach(function (id) {
    const p = s.probes[id], meta = PROBES[id] || { name: id, layer: "" }, st = (a.stats || {})[id] || {};
    const target = meta.layer === "gateway" ? (s.net.gateway || "") : (meta.layer === "isp" ? "223.5.5.5" : (meta.layer === "app" ? "open.feishu.cn" : ""));
    rows.push([fmt(s.t), layerName[meta.layer] || meta.layer, "探针", a.verdict.title, a.verdict.confidence, meta.name, target, p.ok ? "通" : "失败",
      p.ms == null ? "" : Math.round(p.ms), st.failRate == null ? "" : st.failRate, p.loss == null ? "" : p.loss, st.baseline == null ? "" : Math.round(st.baseline),
      s.net.gateway || "", (s.net.dns || []).slice(0, 3).join(" "), s.net.wifi ? (s.net.wifi.ssid || "WiFi") : "有线/未知", (ii2.kind || "") + " " + (ii2.name || ""), ii2.mac || "", ii2.ipv4 || ""]);
  });
  return "\ufeff" + rows.map(function (r) { return r.map(csvEscape).join(","); }).join("\r\n");
}
function buildMd(state) {
  const a = state.analysis, s = state.sample;
  const out = [];
  out.push("# 网络体检报告 " + fmt(s.t));
  out.push("");
  out.push("- 结论：" + a.verdict.title + "（置信度 " + a.verdict.confidence + "）");
  out.push("- 主机：" + s.host.name + " · 网关 " + (s.net.gateway || "未发现") + " · DNS " + (s.net.dns || []).slice(0, 3).join(", "));
  out.push("- 接入：" + (s.net.wifi ? ("WiFi " + s.net.wifi.ssid + " " + (s.net.wifi.rssi == null ? "" : s.net.wifi.rssi + "dBm")) : "有线/未知"));
  out.push("");
  out.push("## 分层");
  a.layers.forEach(function (e) { out.push("- " + e.name + "：" + e.status + (e.median != null ? "（" + Math.round(e.median) + "ms）" : "") + (e.reason ? " — " + e.reason : "")); });
  out.push("");
  out.push("## 证据");
  (a.verdict.evidence || []).forEach(function (x) { out.push("- " + x); });
  out.push("");
  out.push("## 建议");
  (a.verdict.suggestions || []).forEach(function (x, i) { out.push((i + 1) + ". " + x); });
  if (s.apps && s.apps.length) {
    out.push("");
    out.push("## 应用连接");
    s.apps.forEach(function (x) { out.push("- " + x.name + "：" + x.total + " 条 · " + Object.keys(x.states).map(function (k) { return k + " " + x.states[k]; }).join(" / ")); });
  }
  return out.join("\n");
}
function exportDirFor(t) {
  const d = path.join(store.exportDir, dayDir(t));
  fs.mkdirSync(d, { recursive: true });
  return d;
}
function writeExport(name, text) {
  const p = path.join(exportDirFor(Date.now()), name);
  fs.writeFileSync(p, text);
  return p;
}

// ---------- collect ----------
async function round(manual) {
  if (running) return lastState;
  running = true; broadcast();
  try {
    const settings = store.settings();
    const sample = await collect(settings, cache.logs, function (pct, label) { sendBoot(pct, label); });
    const history = store.rounds().slice();
    const analysis = analyze(sample, history, settings);
    sendBoot(100, "准备界面");
    const persist = Object.assign({}, sample, { apps: (sample.apps || []).map(function (x) { const c = Object.assign({}, x); delete c.detail; return c; }) });
    store.pushRound(persist);

    const inc = analysis.verdict;
    const settingsNow0 = store.settings();
    const isBad = inc.code === "break" && (inc.level === "down" || inc.confidence !== "low");
    const consecutiveNeeded = Math.max(1, Number(settingsNow0.consecutive) || 2);
    if (isBad) {
      if (badStreak.layer === inc.layer) badStreak.n++;
      else badStreak = { layer: inc.layer, n: 1 };
    } else {
      badStreak = { layer: null, n: 0 };
    }
    let exported = null;
    if (isBad && badStreak.n >= consecutiveNeeded) {
      const last = store.lastIncident();
      const dedupeMin = Math.max(1, Number(settingsNow0.dedupeMin) || 10);
      const fresh = !last || (Date.now() - last.t > dedupeMin * 60000) || last.layer !== inc.layer;
      if (fresh) {
        store.addIncident({ t: sample.t, layer: inc.layer, title: inc.title, detail: inc.detail, confidence: inc.confidence });
        if (Notification.isSupported()) new Notification({ title: "网络异常：" + inc.title, body: inc.detail.slice(0, 120) }).show();
      }
      try { exported = writeExport("incident-" + stamp() + ".csv", buildCsv({ sample: sample, analysis: analysis })); } catch (e) {}
    }

    const settingsNow = store.settings();
    nextAt = Date.now() + Math.max(15, settingsNow.interval) * 1000;
    lastState = { sample: sample, analysis: analysis, settings: publicSettings(), nextAt: nextAt, running: false, exported: exported, incidents: store.data.incidents.slice(0, 20) };
    updateTray();
    broadcast();
    revealMain();
    try {
      const llmCfg = store.settings().llm || {};
      if (isBad && llmCfg.auto && lastState) {
        runLlm({}).then(function (r) {
          if (r && r.ok && lastState) { lastState.llmAuto = { at: Date.now(), model: r.model, text: r.text }; broadcast(); }
        }).catch(function () {});
      }
    } catch (e) {}
    schedule();
  } catch (e) {
    console.error("round failed", e);
  } finally {
    running = false;
  }
  return lastState;
}

function schedule() {
  if (timer) clearTimeout(timer);
  const s = store.settings();
  if (s.paused) { nextAt = 0; broadcast(); return; }
  const iv = Math.max(15, Number(s.interval) || 60) * 1000;
  nextAt = Date.now() + iv;
  timer = setTimeout(function () { round(false); }, iv);
}

function broadcast() {
  if (win && !win.isDestroyed()) win.webContents.send("state", lastState || { booting: true });
}

// ---------- window / tray ----------
function showWindow() {
  if (!win) return;
  try { if (win.isMinimized()) win.restore(); } catch (e) {}
  win.show();
  win.focus();
  try { app.focus({ steal: true }); } catch (e) {}
}
function sendBoot(pct, label) {
  [win, launchWin].forEach(function (w) {
    if (w && !w.isDestroyed()) { try { w.webContents.send("boot", { pct: pct, label: label }); } catch (e) {} }
  });
}
function fade(w, from, to, ms, done) {
  if (!w || w.isDestroyed()) { if (done) done(); return; }
  const t0 = Date.now();
  (function step() {
    if (!w || w.isDestroyed()) { if (done) done(); return; }
    const k = Math.min(1, (Date.now() - t0) / ms);
    try { w.setOpacity(from + (to - from) * k); } catch (e) {}
    if (k < 1) setTimeout(step, 16); else if (done) done();
  })();
}
function revealMain() {
  if (revealed) return;
  revealed = true;
  if (revealTimer) { clearTimeout(revealTimer); revealTimer = null; }
  if (launchWin && !launchWin.isDestroyed()) {
    fade(launchWin, 1, 0, 220, function () { try { launchWin.close(); } catch (e) {} });
  }
  if (win && !win.isDestroyed()) {
    try { win.setOpacity(0); } catch (e) {}
    win.show();
    fade(win, 0, 1, 320);
  }
}
function createLaunch() {
  launchWin = new BrowserWindow({
    width: 340, height: 216, frame: false, transparent: true, resizable: false, movable: true,
    show: false, skipTaskbar: true, alwaysOnTop: true, hasShadow: false,
    webPreferences: { preload: path.join(__dirname, "preload.js"), contextIsolation: true, nodeIntegration: false }
  });
  launchWin.loadFile(path.join(__dirname, "renderer", "launch.html"));
  launchWin.once("ready-to-show", function () { try { launchWin.show(); } catch (e) {} });
  launchWin.on("closed", function () { launchWin = null; });
}
function createWindow() {
  win = new BrowserWindow({
    width: 1280, height: 860, minWidth: 980, minHeight: 640, show: false,
    title: "内网链路体检",
    backgroundColor: "#eef2f8",
    webPreferences: { preload: path.join(__dirname, "preload.js"), contextIsolation: true, nodeIntegration: false }
  });
  win.loadFile(path.join(__dirname, "renderer", "index.html"));
  if (process.env.NETAGENT_DEBUG) {
    win.webContents.on("console-message", function (_e, level, msg) { console.log("[renderer:" + level + "]", msg); });
    win.webContents.on("render-process-gone", function (_e, d) { console.log("[renderer-gone]", JSON.stringify(d)); });
  }
  win.on("close", function (e) {
    if (!quitting) { e.preventDefault(); win.hide(); }
  });
  win.on("show", function () { try { app.dock && app.dock.show(); } catch (e) {} });
}
function updateTray() {
  if (!tray) return;
  const lvl = lastState && lastState.analysis ? lastState.analysis.verdict.level : "unknown";
  try { tray.setImage(dotIcon(COLORS[lvl] || COLORS.unknown)); } catch (e) {}
  const title = lastState && lastState.analysis ? lastState.analysis.verdict.title : "采集中…";
  tray.setToolTip("内网链路体检 · " + title);
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: "显示面板", click: function () { showWindow(); } },
    { label: "立即采集", click: function () { round(true); } },
    { label: store.settings().paused ? "继续自动采集" : "暂停自动采集", click: function () { store.setSettings({ paused: !store.settings().paused }); schedule(); } },
    { type: "separator" },
    { label: "导出 CSV", click: function () { if (lastState) writeExport("manual-" + stamp() + ".csv", buildCsv(lastState)); } },
    { label: "打开导出目录", click: function () { shell.openPath(store.exportDir); } },
    { type: "separator" },
    { label: "退出", click: function () { quitting = true; app.quit(); } }
  ]));
}

// ---------- ipc ----------
function publicSettings() {
  const s = JSON.parse(JSON.stringify(store.settings()));
  s.llm = Object.assign({}, s.llm, { hasKey: secret.hasKey(), keyStorage: secret.storage() });
  return s;
}
ipcMain.handle("state:get", function () { return lastState || { booting: true }; });
ipcMain.handle("collect:now", function () { return round(true); });
ipcMain.handle("settings:get", function () { return publicSettings(); });
ipcMain.handle("settings:set", function (_e, patch) {
  const p = Object.assign({}, patch || {});
  let keyRes = null;
  if (p.llm) {
    const llmPatch = Object.assign({}, p.llm);
    if (llmPatch.clearKey) { secret.clearKey(); delete llmPatch.clearKey; }
    if (typeof llmPatch.apiKey === "string") {
      if (llmPatch.apiKey.trim()) keyRes = secret.setKey(llmPatch.apiKey.trim());
      delete llmPatch.apiKey;
    }
    p.llm = llmPatch;
  }
  store.setSettings(p);
  try { app.setLoginItemSettings({ openAtLogin: !!store.settings().autoStart }); } catch (e) {}
  schedule();
  broadcast();
  const out = publicSettings();
  if (keyRes && !keyRes.ok) out.llm.keyError = keyRes.err;
  if (keyRes && keyRes.warning) out.llm.keyWarning = keyRes.warning;
  return out;
});
ipcMain.handle("llm:detect", function (_e, opts) {
  const cfg = store.settings().llm || {};
  const o = typeof opts === "string" ? { baseUrl: opts } : (opts || {});
  return probeLlm(o.baseUrl || cfg.baseUrl, o.mode || cfg.mode);
});
ipcMain.handle("llm:analyze", function (_e, opts) { return runLlm(opts); });
ipcMain.handle("llm:key-info", function () { return { hasKey: secret.hasKey(), storage: secret.storage(), encryption: secret.available() }; });
ipcMain.handle("export:csv", function () { return lastState ? writeExport("manual-" + stamp() + ".csv", buildCsv(lastState)) : null; });
ipcMain.handle("export:md", function () { return lastState ? writeExport("report-" + stamp() + ".md", buildMd(lastState)) : null; });
ipcMain.handle("export:diagnosis", function (_e, redact) { return lastState ? writeExport("diagnosis-" + stamp() + ".md", buildDiagnosis(lastState, redact !== false)) : null; });
ipcMain.handle("diagnosis:copy", function (_e, redact) {
  if (!lastState) return false;
  clipboard.writeText(buildDiagnosis(lastState, redact !== false));
  return true;
});
ipcMain.handle("open:exports", function () { return shell.openPath(exportDirFor(Date.now())); });
ipcMain.handle("trace:run", async function (_e, target) {
  const key = target || (lastState && lastState.sample && lastState.sample.net && lastState.sample.net.gateway) || "open.feishu.cn";
  if (traceCache.result && Date.now() - traceCache.at < 10 * 60000 && traceCache.key === key) return traceCache.result;
  const r = await traceroute(key, 20, 30000);
  traceCache.at = Date.now(); traceCache.key = key; traceCache.result = r;
  return r;
});

// ---------- lifecycle ----------
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) { app.quit(); } else {
  app.on("second-instance", function () {
    // 已有实例：只唤起窗口，新进程立即退出
    showWindow();
  });
  app.whenReady().then(function () {
    store = new Store(app.getPath("userData"));
    createLaunch();
    createWindow();
    revealTimer = setTimeout(function () { revealMain(); }, 30000);
    tray = new Tray(dotIcon(COLORS.unknown));
    updateTray();
    try { app.setLoginItemSettings({ openAtLogin: !!store.settings().autoStart }); } catch (e) {}
    if (process.platform === "win32") { try { app.setAppUserModelId("com.internal.netagent"); } catch (e) {} }
    win.webContents.once("did-finish-load", function () { broadcast(); round(true); });
    app.on("activate", function () { showWindow(); });
  });
  app.on("window-all-closed", function () { if (process.platform !== "darwin") { /* keep in tray */ } });
  app.on("before-quit", function () { quitting = true; });
}
