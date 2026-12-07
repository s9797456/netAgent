"use strict";
const { execFile } = require("node:child_process");
const dns = require("node:dns").promises;
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const IS_WIN = process.platform === "win32";
const IS_MAC = process.platform === "darwin";

function run(cmd, args, opts) {
  return new Promise(function (resolve) {
    const o = opts || {};
    try {
      execFile(cmd, args, { timeout: o.timeout || 15000, maxBuffer: 8 * 1024 * 1024, windowsHide: true }, function (err, stdout, stderr) {
        resolve({ code: err ? (err.code || 1) : 0, stdout: String(stdout || ""), stderr: String(stderr || ""), err: err || null });
      });
    } catch (e) {
      resolve({ code: 1, stdout: "", stderr: String(e && e.message || e), err: e });
    }
  });
}

function num(v) { const n = parseFloat(v); return isFinite(n) ? n : null; }

function decodeName(s) {
  return String(s || "").replace(/\\x([0-9a-fA-F]{2})/g, function (_, h) { return String.fromCharCode(parseInt(h, 16)); });
}

async function ping(host, count, timeoutMs) {
  const n = count || 4;
  const args = IS_WIN ? ["-n", String(n), "-w", "1000", host] : ["-c", String(n), "-W", String(timeoutMs || 1500), host];
  const r = await run("ping", args, { timeout: (timeoutMs || 1500) * n + 4000 });
  const text = r.stdout + "\n" + r.stderr;
  let loss = null, avg = null;
  let m = text.match(/(\d+(?:\.\d+)?)%\s*(?:packet\s*loss|丢失)/i);
  if (m) loss = num(m[1]);
  m = text.match(/(?:min\/avg\/max|平均)\s*=\s*([\d.]+)\/([\d.]+)/i);
  if (m) avg = num(m[2]);
  if (avg === null) { m = text.match(/Average\s*=\s*(\d+)ms/i); if (m) avg = num(m[1]); }
  if (avg === null) { m = text.match(/time[=<]\s*([\d.]+)\s*ms/i); if (m) avg = num(m[1]); }
  const ok = loss !== null ? loss < 100 : /ttl=/i.test(text);
  let err = "";
  if (loss === 100) err = "100% 丢包";
  else if (/No route to host|Host is down|Network is unreachable/i.test(text)) err = "主机/网络不可达";
  else if (/unknown host|Name or service not known/i.test(text)) err = "域名解析失败";
  return { ok: ok && loss !== 100, ms: avg, loss: loss, err: err, raw: text.slice(0, 400) };
}

async function tcpConnect(host, port, timeoutMs) {
  const net = require("node:net");
  return new Promise(function (resolve) {
    const t0 = Date.now();
    let done = false;
    const sock = new net.Socket();
    function finish(ok, err) {
      if (done) return; done = true;
      try { sock.destroy(); } catch (e) {}
      resolve({ ok: ok, ms: Date.now() - t0, err: err || "" });
    }
    sock.setTimeout(timeoutMs || 3000);
    sock.once("connect", function () { finish(true, ""); });
    sock.once("timeout", function () { finish(false, "timeout"); });
    sock.once("error", function (e) { finish(false, String((e && e.code) || e).slice(0, 60)); });
    try { sock.connect(port, host); } catch (e) { finish(false, String(e && e.message || e)); }
  });
}

async function resolveTiming(domain) {
  const t0 = Date.now();
  try {
    const addrs = await dns.lookup(domain, { all: true });
    return { ok: true, ms: Date.now() - t0, addrs: addrs.slice(0, 4).map(function (a) { return a.address; }) };
  } catch (e) {
    return { ok: false, ms: Date.now() - t0, err: String((e && e.code) || e).slice(0, 60) };
  }
}

async function httpTiming(url, timeoutMs) {
  const t0 = Date.now();
  const ctrl = new AbortController();
  const timer = setTimeout(function () { try { ctrl.abort(); } catch (e) {} }, timeoutMs || 8000);
  try {
    const res = await fetch(url, { method: "GET", redirect: "follow", signal: ctrl.signal, headers: { "user-agent": "NetAgent/0.1" } });
    try { await res.arrayBuffer(); } catch (e) {}
    return { ok: res.status < 500, ms: Date.now() - t0, status: res.status };
  } catch (e) {
    return { ok: false, ms: Date.now() - t0, err: String((e && e.name) || e).slice(0, 60) };
  } finally { clearTimeout(timer); }
}

async function discoverDarwin() {
  const out = { gateway: null, iface: null, dns: [], wifi: null, wired: null };
  const r = await run("route", ["-n", "get", "default"], { timeout: 4000 });
  const m = r.stdout.match(/gateway:\s*([^\s]+)/); if (m) out.gateway = m[1];
  const i = r.stdout.match(/interface:\s*([^\s]+)/); if (i) out.iface = i[1];
  const d = await run("scutil", ["--dns"], { timeout: 4000 });
  const seen = {};
  d.stdout.split("\n").forEach(function (line) {
    const mm = line.match(/nameserver\[\d+\]\s*:\s*([^\s]+)/);
    if (mm && !seen[mm[1]]) { seen[mm[1]] = 1; out.dns.push(mm[1]); }
  });
  if (out.iface) {
    const w = await run("networksetup", ["-getairportnetwork", out.iface], { timeout: 4000 });
    const wm = w.stdout.match(/Current Wi-Fi Network:\s*(.+)/);
    if (wm) out.wifi = { ssid: wm[1].trim(), rssi: null, signal: null, channel: null };
    else if (/not associated|未关联/i.test(w.stdout)) out.wired = null;
  }
  if (out.wifi) {
    const sp = await run("system_profiler", ["SPAirPortDataType", "-json"], { timeout: 12000 });
    try {
      const j = JSON.parse(sp.stdout || "{}");
      const arr = j.SPAirPortDataType || [];
      for (const it of arr) {
        const nets = (it.spairport_networks || []);
        if (nets.length) {
          const n = nets[0];
          out.wifi.ssid = n._name || out.wifi.ssid;
          out.wifi.channel = n.spairport_channel || out.wifi.channel;
          const sig = n.spairport_signal_noise || "";
          const sm = String(sig).match(/(-?\d+)\s*dBm/);
          if (sm) out.wifi.rssi = parseInt(sm[1], 10);
        }
      }
    } catch (e) {}
  }
  return out;
}

async function discoverWin() {
  const out = { gateway: null, iface: null, dns: [], wifi: null, wired: null };
  const ps = [
    "$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1;",
    "$d = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {$_.ServerAddresses} | Select-Object -First 1;",
    "@{ gw = $r.NextHop; iface = $r.InterfaceAlias; dns = $d.ServerAddresses } | ConvertTo-Json -Compress"
  ].join(" ");
  const r = await run("powershell", ["-NoProfile", "-NonInteractive", "-Command", ps], { timeout: 12000 });
  try {
    const j = JSON.parse(r.stdout.trim() || "{}");
    out.gateway = j.gw || null; out.iface = j.iface || null;
    out.dns = Array.isArray(j.dns) ? j.dns : (j.dns ? [j.dns] : []);
  } catch (e) {}
  const w = await run("netsh", ["wlan", "show", "interfaces"], { timeout: 6000 });
  const wt = w.stdout;
  const ssid = wt.match(/SSID\s*:\s*(.+)/i);
  if (ssid) {
    out.wifi = { ssid: ssid[1].trim(), rssi: null, signal: null, channel: null };
    const sig = wt.match(/(?:Signal|信号)\s*:\s*(\d+)%/i);
    if (sig) {
      const pct = parseInt(sig[1], 10);
      out.wifi.signal = pct;
      out.wifi.rssi = Math.round((pct / 2) - 100);
    }
    const ch = wt.match(/(?:Channel|信道)\s*:\s*(\d+)/i);
    if (ch) out.wifi.channel = ch[1];
  }
  return out;
}

async function discoverLinux() {
  const out = { gateway: null, iface: null, dns: [], wifi: null, wired: null };
  const r = await run("ip", ["route", "show", "default"], { timeout: 4000 });
  const m = r.stdout.match(/default via\s+([^\s]+)\s+dev\s+([^\s]+)/);
  if (m) { out.gateway = m[1]; out.iface = m[2]; }
  try {
    const rc = fs.readFileSync("/etc/resolv.conf", "utf8");
    rc.split("\n").forEach(function (l) { const mm = l.match(/^nameserver\s+([^\s]+)/); if (mm) out.dns.push(mm[1]); });
  } catch (e) {}
  if (out.iface) {
    const iw = await run("iw", ["dev", out.iface, "link"], { timeout: 4000 });
    if (/Connected to/i.test(iw.stdout)) {
      out.wifi = { ssid: (iw.stdout.match(/SSID:\s*(.+)/) || [])[1] || null, rssi: null, signal: null };
      const s = iw.stdout.match(/signal:\s*(-?\d+)/); if (s) out.wifi.rssi = parseInt(s[1], 10);
    }
  }
  return out;
}

function parseLsof(text) {
  const out = [];
  String(text || "").split("\n").forEach(function (line) {
    if (!/TCP\s/.test(line)) return;
    const parts = line.trim().split(/\s+/);
    const tcpIdx = parts.indexOf("TCP");
    if (tcpIdx < 0) return;
    const name = parts[tcpIdx + 1] || "";
    if (!name) return;
    const state = String(parts[tcpIdx + 2] || "").replace(/[()]/g, "");
    const clean = name.replace(/\s*\([^)]*\)\s*$/, "");
    const arrow = clean.split("->");
    const remote = arrow[1] || "";
    const rp = remote.split(":").pop();
    const lp = (arrow[0] || "").split(":").pop();
    out.push({ cmd: decodeName(parts[0]), pid: Number(parts[1]) || 0, state: state, local: arrow[0] || "", localPort: Number(lp) || 0, remote: remote, remotePort: Number(rp) || 0 });
  });
  return out;
}

function parseNetstat(text) {
  const out = [];
  String(text || "").split("\n").forEach(function (line) {
    const m = line.match(/^\s*TCP\s+(\S+):(\d+)\s+(\S+):(\d+)\s+(\w+)\s+(\d+)\s*$/i);
    if (!m) return;
    out.push({ cmd: "", pid: Number(m[6]) || 0, state: m[5].toUpperCase(), local: m[1] + ":" + m[2], localPort: Number(m[2]) || 0, remote: m[3] + ":" + m[4], remotePort: Number(m[4]) || 0 });
  });
  return out;
}

async function connections() {
  if (IS_MAC) {
    const r = await run("lsof", ["-nP", "-iTCP"], { timeout: 10000 });
    return parseLsof(r.stdout);
  }
  if (IS_WIN) {
    const r = await run("netstat", ["-ano"], { timeout: 10000 });
    const conns = parseNetstat(r.stdout);
    const t = await run("tasklist", ["/FO", "CSV", "/NH"], { timeout: 10000 });
    const map = {};
    t.stdout.split("\n").forEach(function (line) {
      const m = line.match(/^"([^"]+)","(\d+)"/);
      if (m) map[m[2]] = m[1];
    });
    conns.forEach(function (c) { c.cmd = map[c.pid] || ""; });
    return conns;
  }
  const r = await run("ss", ["-tnp"], { timeout: 8000 });
  const out = [];
  String(r.stdout).split("\n").forEach(function (line) {
    const m = line.match(/^\s*\S+\s+\d+\s+\d+\s+(\S+):(\d+)\s+(\S+):(\d+)/);
    if (!m) return;
    out.push({ cmd: "", pid: 0, state: "", local: m[1] + ":" + m[2], localPort: Number(m[2]) || 0, remote: m[3] + ":" + m[4], remotePort: Number(m[4]) || 0 });
  });
  return out;
}

const APP_PRESETS = [
  { key: "lark", name: "飞书", patterns: [/feishu/i, /lark/i] },
  { key: "wechat", name: "微信", patterns: [/wechat/i, /weixin/i] },
  { key: "wxwork", name: "企业微信", patterns: [/wxwork/i, /wework/i] },
  { key: "dingtalk", name: "钉钉", patterns: [/dingtalk/i] },
  { key: "chrome", name: "Chrome", patterns: [/^chrome$/i, /google chrome/i] },
  { key: "edge", name: "Edge", patterns: [/msedge/i] },
  { key: "safari", name: "Safari", patterns: [/^safari$/i] },
  { key: "zoom", name: "Zoom", patterns: [/zoom/i] },
  { key: "teams", name: "Teams", patterns: [/teams/i] },
  { key: "slack", name: "Slack", patterns: [/slack/i] }
];

const SYSTEM_NAMES = /^(kernel_task|launchd|windowserver|loginwindow|dock|finder|systemuiserver|controlcenter|notificationcenter|wallpaper|wallpaperagent|spotlight|mds|mdworker|mds_stores|syslogd|configd|powerd|hidd|cfprefsd|distnoted|usereventagent|corespeechd|sharingd|rapportd|bluetoothd|airportd|nearbyd|securityd|trustd|tccd|runningboardd|watchdogd|spindump|reportcrash|software update|suhelperd|identityservicesd|imagent|wif|menu|accessibility|screentime|viewbridge|mobile|chrome_crashpad|crashpad_handler|coreservices|launchservices|diskarbitrationd|notifyd|opendirectoryd|mDNSResponder|networkd|nesessionmanager|symptomsd|cloudd|bird|nsurlsessiond|akd|apsd|callservicesd|commcenter|dasd|duetexpertd|knowledge|parsecd|proactive|siriknowledged|suggestd|universalaccessd|weather|stocks|news|home|tips|podcasts|tv|music|books|maps|mail|calendar|contacts|reminders|notes|messages|facetime|photos|preview|quicklook|appstore|softwareupdate|systempreferences|system settings)$/i;

function isSystemPath(p) {
  if (!p) return false;
  return /^\/(System|usr\/libexec|usr\/sbin|usr\/bin|Library\/Apple|private\/var)\//.test(p);
}
function isSystemName(n) {
  if (!n) return true;
  const base = String(n).toLowerCase();
  if (SYSTEM_NAMES.test(base)) return true;
  if (/^(com\.apple\.|apple\.)/.test(base)) return true;
  if (/(crashpad|helper|renderer|gpu|plugin|service|daemon|agent)$/i.test(base)) return false;
  return false;
}
function baseName(n) {
  return String(n || "")
    .replace(/\s*\(.*?\)\s*$/, "")
    .replace(/\s+(Helper|Renderer|GPU|Plugin|Service|Agent|Daemon|Extension|Widget|Crashpad)(\s.*)?$/i, "")
    .trim();
}

async function listGuiApps() {
  if (process.platform === "darwin") {
    const r = await run("lsappinfo", ["list"], { timeout: 8000 });
    const out = [];
    r.stdout.split(/\n(?=\s*\d+\)\s+")/).forEach(function (block) {
      const head = block.match(/^\s*\d+\)\s+"([^"]+)"/);
      if (!head) return;
      const pid = (block.match(/pid = (\d+)/) || [])[1];
      const bp = (block.match(/bundle path="([^"]*)"/) || [])[1] || "";
      const lt = (block.match(/launch time =\s*(\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2})/) || [])[1];
      const type = (block.match(/type="(\w+)"/) || [])[1] || "";
      out.push({
        name: baseName(head[1]), pid: Number(pid) || 0, path: bp,
        launchTs: lt ? Date.parse(lt.replace(/\//g, "-")) : null,
        foreground: /Foreground/i.test(type)
      });
    });
    return out;
  }
  if (process.platform === "win32") {
    const r = await run("tasklist", ["/FO", "CSV", "/V", "/NH"], { timeout: 12000 });
    const out = [];
    String(r.stdout).split("\n").forEach(function (line) {
      const m = line.trim().match(/^("([^"]*)","(\d+)","([^"]*)","[^"]*","[^"]*","[^"]*","([^"]*)","([^"]*)","([^"]*)")\s*$/);
      if (!m) return;
      const name = m[2], pid = Number(m[3]), session = m[4], user = m[5], title = m[9];
      const gui = session === "Console" && !!title && !/^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE)$/i.test(user);
      out.push({ name: baseName(name.replace(/\.exe$/i, "")), pid: pid, path: "", launchTs: null, foreground: gui });
    });
    return out;
  }
  const r = await run("ps", ["-eo", "pid=,args="], { timeout: 8000 });
  const out = [];
  String(r.stdout).split("\n").forEach(function (line) {
    const m = line.trim().match(/^(\d+)\s+(.+)$/);
    if (!m) return;
    const args = m[2];
    const name = baseName((args.split(/\s+/)[0] || "").split("/").pop());
    out.push({ name: name, pid: Number(m[1]), path: args.split(/\s+/)[0] || "", launchTs: null, foreground: false, cmdline: args });
  });
  return out;
}

function canonicalName(name) {
  const n = baseName(name);
  for (const p of APP_PRESETS) {
    for (const re of p.patterns) { if (re.test(n)) return p.name; }
  }
  return n;
}
function rankApps(conns, guiApps, settings) {
  const limit = Math.max(5, Math.min(30, Number((settings && settings.appLimit) || 12)));
  const pinned = ((settings && settings.pinned) || []).map(function (x) { return String(x).toLowerCase(); });
  const map = {};
  function ensure(name) {
    const base = canonicalName(name);
    if (!base) return null;
    const key = base.toLowerCase();
    if (isSystemName(base)) return null;
    return map[key] || (map[key] = { name: base, pids: {}, conns: 0, states: {}, ports: {}, gui: false, path: "", launchTs: null, foreground: false, source: {} });
  }
  (guiApps || []).forEach(function (g) {
    if (!g.name || isSystemName(g.name) || isSystemPath(g.path)) return;
    if (/^netagent$/i.test(g.name)) return;
    const a = ensure(g.name); if (!a) return;
    a.gui = true; a.pids[g.pid] = 1; a.path = g.path || a.path; a.launchTs = g.launchTs || a.launchTs;
    a.foreground = a.foreground || !!g.foreground;
    a.source.gui = 1;
  });
  (conns || []).forEach(function (c) {
    if (!c.cmd) return;
    if (/^netagent$/i.test(baseName(c.cmd))) return;
    const a = ensure(c.cmd); if (!a) return;
    a.conns++; if (c.pid) a.pids[c.pid] = 1;
    if (c.state) a.states[c.state] = (a.states[c.state] || 0) + 1;
    if (c.remotePort) a.ports[c.remotePort] = (a.ports[c.remotePort] || 0) + 1;
    a.detail = a.detail || [];
    if (a.detail.length < 60 && c.remote) a.detail.push({ remote: c.remote, remotePort: c.remotePort || 0, state: c.state || "", localPort: c.localPort || 0, pid: c.pid || 0 });
    a.source.net = 1;
  });
  const out = [];
  Object.keys(map).forEach(function (k) {
    const a = map[k];
    let score = 0;
    if (a.gui) score += 100;
    if (a.foreground) score += 30;
    score += Math.min(a.conns, 12) * 6;
    if (a.states.SYN_SENT) score += 15 * a.states.SYN_SENT;
    if (a.launchTs) {
      const age = Date.now() - a.launchTs;
      if (age < 86400000) score += 40; else if (age < 7 * 86400000) score += 12;
    }
    if (pinned.length && pinned.some(function (p) { return k.indexOf(p) >= 0; })) score += 300;
    if (!a.conns && !a.gui) return;
    if (score <= 0) return;
    a.pids = Object.keys(a.pids).map(Number);
    a.total = a.conns;
    a.score = score;
    a.reason = [a.gui ? "GUI" : "", a.conns ? ("连接 " + a.conns) : "", a.foreground ? "前台" : ""].filter(Boolean).join(" · ");
    out.push(a);
  });
  out.sort(function (x, y) { return y.score - x.score; });
  return out.slice(0, limit);
}
const ERR_RULES = [
  ["dns", /dns|getaddrinfo|enotfound|name resolution|解析失败/i],
  ["tls", /ssl|tls|handshake|certificate|err_cert|self.signed/i],
  ["tcp", /econnrefused|econnreset|connection refused|reset by peer|broken pipe|connection reset/i],
  ["timeout", /timed out|timeout|etimedout|超时/i],
  ["http", /\b(401|403|429|502|503|504)\b/],
  ["generic", /error|fail|exception|失败/i]
];

function classifyLine(line) {
  for (const r of ERR_RULES) { if (r[1].test(line)) return r[0]; }
  return null;
}

function logBases() {
  const home = os.homedir();
  if (IS_MAC) return [
    path.join(home, "Library", "Application Support"),
    path.join(home, "Library", "Logs"),
    path.join(home, "Library", "Containers"),
    path.join(home, "Library", "Group Containers")
  ];
  if (IS_WIN) return [process.env.APPDATA || "", process.env.LOCALAPPDATA || "", process.env.TEMP || ""].filter(Boolean);
  return [path.join(home, ".config"), path.join(home, ".local", "share"), "/var/log"];
}

function listDirSafe(dir) {
  try { return fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return []; }
}

function findLogFiles(dir, depth, acc) {
  if (depth < 0 || acc.length > 120) return acc;
  const entries = listDirSafe(dir);
  for (const e of entries) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (/^\./.test(e.name)) continue;
      findLogFiles(p, depth - 1, acc);
    } else if (/\.(log|txt)$/i.test(e.name)) {
      try { const st = fs.statSync(p); acc.push({ path: p, mtime: st.mtimeMs, size: st.size }); } catch (err) {}
    }
    if (acc.length > 120) break;
  }
  return acc;
}

function tailLines(file, maxBytes) {
  try {
    const st = fs.statSync(file);
    const start = Math.max(0, st.size - (maxBytes || 96 * 1024));
    const fd = fs.openSync(file, "r");
    const buf = Buffer.alloc(st.size - start);
    fs.readSync(fd, buf, 0, buf.length, start);
    fs.closeSync(fd);
    return buf.toString("utf8").split(/\r?\n/).slice(-400);
  } catch (e) { return []; }
}

function matchAnyApp(dirName, names) {
  const d = String(dirName || "").toLowerCase();
  if (!d) return null;
  for (const p of APP_PRESETS) {
    for (const re of p.patterns) { if (re.test(dirName)) return p.name; }
  }
  for (const n of names || []) {
    const t = String(n || "").toLowerCase().trim();
    if (t.length >= 3 && d.indexOf(t) >= 0) return n;
  }
  return null;
}

function validMac(m) {
  return !!m && !/^00:00:00:00:00:00$/i.test(m) && !/^02:00:00:00:00:00$/i.test(m) && /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i.test(m);
}
async function ifaceInfoDarwin(iface, gateway, wifi) {
  const info = { name: iface || "", kind: "unknown", mac: "", ipv4: "", ipv6: "", mtu: null, media: "", portName: "", gateway: gateway || "", speed: null };
  if (!iface) return info;
  const osIfaces = os.networkInterfaces();
  (osIfaces[iface] || []).forEach(function (a) {
    if (a.family === "IPv4" && !a.internal) info.ipv4 = a.address;
    else if (a.family === "IPv6" && !a.internal && !info.ipv6) info.ipv6 = a.address;
    if (validMac(a.mac) && !info.mac) info.mac = a.mac;
  });
  const r = await run("ifconfig", [iface], { timeout: 4000 });
  const t = r.stdout;
  const me = t.match(/ether\s+([0-9a-f:]{17})/i);
  if (me && validMac(me[1])) info.mac = me[1].toLowerCase();
  const mt = t.match(/mtu\s+(\d+)/); if (mt) info.mtu = Number(mt[1]);
  const md = t.match(/media:\s*(.+)/); if (md) info.media = md[1].trim();
  const sm = info.media.match(/(\d+(?:g|gb|m)?baseT|\d+G)/i);
  if (sm) info.speed = sm[1];
  const ports = await run("networksetup", ["-listallhardwareports"], { timeout: 4000 });
  ports.stdout.split(/\n\s*\n/).forEach(function (block) {
    const dev = (block.match(/Device:\s*(\S+)/) || [])[1];
    if (dev !== iface) return;
    const name = ((block.match(/Hardware Port:\s*(.+)/) || [])[1] || "").trim();
    info.portName = name;
    if (/wi-?fi|airport|无线/i.test(name)) info.kind = "wifi";
    else if (/ethernet|lan|以太网|thunderbolt/i.test(name)) info.kind = "ethernet";
  });
  const macr = await run("networksetup", ["-getmacaddress", iface], { timeout: 4000 });
  const mmac = macr.stdout.match(/([0-9a-f]{2}(?::[0-9a-f]{2}){5})/i);
  if (mmac && validMac(mmac[1])) info.mac = mmac[1].toLowerCase();
  if (info.kind === "unknown" && wifi) info.kind = "wifi";
  if (info.kind === "unknown" && /baseT|base-t/i.test(info.media)) info.kind = "ethernet";
  return info;
}

async function ifaceInfoWin(iface, gateway) {
  const info = { name: iface || "", kind: "unknown", mac: "", ipv4: "", ipv6: "", mtu: null, media: "", portName: "", gateway: gateway || "", speed: null };
  if (!iface) return info;
  const alias = String(iface).replace(/'/g, "''");
  const ps = "$a = Get-NetAdapter -InterfaceAlias '" + alias + "' -ErrorAction SilentlyContinue | Select-Object -First 1; " +
    "$ip = Get-NetIPAddress -InterfaceAlias '" + alias + "' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1; " +
    "$ip6 = Get-NetIPAddress -InterfaceAlias '" + alias + "' -AddressFamily IPv6 -ErrorAction SilentlyContinue | Select-Object -First 1; " +
    "@{ name=$a.Name; desc=$a.InterfaceDescription; mac=$a.MacAddress; speed=$a.LinkSpeed; media=$a.MediaType; ip=$ip.IPAddress; ip6=$ip6.IPAddress } | ConvertTo-Json -Compress";
  const r = await run("powershell", ["-NoProfile", "-NonInteractive", "-Command", ps], { timeout: 10000 });
  try {
    const j = JSON.parse(r.stdout.trim() || "{}");
    info.portName = j.desc || j.name || ""; info.mac = (j.mac || "").toLowerCase(); info.ipv4 = j.ip || ""; info.ipv6 = j.ip6 || "";
    info.speed = j.speed || null; info.media = j.media || "";
    info.kind = /802\.11|wi-?fi/i.test(String(j.media) + " " + String(j.desc)) ? "wifi" : "ethernet";
  } catch (e) {}
  return info;
}

async function ifaceInfoLinux(iface, gateway) {
  const info = { name: iface || "", kind: "unknown", mac: "", ipv4: "", ipv6: "", mtu: null, media: "", portName: "", gateway: gateway || "", speed: null };
  if (!iface) return info;
  function read(p) { try { return fs.readFileSync(p, "utf8").trim(); } catch (e) { return ""; } }
  info.mac = read("/sys/class/net/" + iface + "/address").toLowerCase();
  info.mtu = Number(read("/sys/class/net/" + iface + "/mtu")) || null;
  const sp = read("/sys/class/net/" + iface + "/speed");
  if (sp && sp !== "-1") info.speed = sp + "Mb/s";
  info.kind = fs.existsSync("/sys/class/net/" + iface + "/wireless") ? "wifi" : "ethernet";
  const osIfaces = os.networkInterfaces();
  (osIfaces[iface] || []).forEach(function (a) {
    if (a.family === "IPv4" && !a.internal) info.ipv4 = a.address;
    else if (a.family === "IPv6" && !a.internal && !info.ipv6) info.ipv6 = a.address;
  });
  return info;
}

async function listProcesses() {
  const out = {};
  if (IS_MAC) {
    const r = await run("pgrep", ["-fl", "."], { timeout: 8000 });
    String(r.stdout).split("\n").forEach(function (line) {
      const m = line.match(/^(\d+)\s+(.+)$/);
      if (!m) return;
      const full = m[2].split(/\s+/)[0];
      const nm = baseName(full.split("/").pop());
      out[m[1]] = { name: nm, path: full };
    });
  } else if (IS_WIN) {
    const r = await run("tasklist", ["/FO", "CSV", "/NH"], { timeout: 10000 });
    String(r.stdout).split("\n").forEach(function (line) {
      const m = line.match(/^"([^"]+)","(\d+)"/);
      if (m) out[m[2]] = { name: baseName(m[1].replace(/\.exe$/i, "")), path: "" };
    });
  } else {
    const r = await run("ps", ["-eo", "pid=,args="], { timeout: 8000 });
    String(r.stdout).split("\n").forEach(function (line) {
      const m = line.match(/^(\d+)\s+(.+)$/);
      if (!m) return;
      const full = m[2].split(/\s+/)[0];
      out[m[1]] = { name: baseName(full.split("/").pop()), path: full };
    });
  }
  return out;
}

async function ifaceInfo(iface, gateway, wifi) {
  if (IS_MAC) return ifaceInfoDarwin(iface, gateway, wifi);
  if (IS_WIN) return ifaceInfoWin(iface, gateway);
  return ifaceInfoLinux(iface, gateway);
}

async function scanAppLogs(cache, appNames) {
  const now = Date.now();
  if (cache && cache.at && now - cache.at < 60000 && cache.names === (appNames || []).join("|")) return cache.result;
  const result = { apps: {}, counts: { dns: 0, tls: 0, tcp: 0, timeout: 0, http: 0, generic: 0 }, samples: [], meta: { bases: logBases(), files: 0, matchedDirs: [] } };
  const bases = result.meta.bases;
  for (const base of bases) {
    const dirs = listDirSafe(base).filter(function (e) { return e.isDirectory(); });
    for (const d of dirs) {
      const appName = matchAnyApp(d.name, appNames);
      if (!appName) continue;
      result.meta.matchedDirs.push(path.join(base, d.name));
      const files = findLogFiles(path.join(base, d.name), 4, []).filter(function (x) { return x.size < 20 * 1024 * 1024; }).sort(function (a, b) { return b.mtime - a.mtime; }).slice(0, 2);
      result.meta.files += files.length;
      for (const f of files) {
        const lines = tailLines(f.path, 96 * 1024);
        const seen = result._seen || (result._seen = {});
        for (const line of lines) {
          const cat = classifyLine(line);
          if (!cat) continue;
          const key = cat + "|" + line.trim().slice(0, 160);
          if (seen[key]) continue;
          seen[key] = 1;
          result.counts[cat]++;
          if (result.samples.length < 30) result.samples.push({ app: appName, cat: cat, line: line.trim().slice(0, 180) });
        }
      }
    }
  }
  if (cache) { cache.at = now; cache.names = (appNames || []).join("|"); cache.result = result; }
  return result;
}

async function collect(settings, cache, onProgress) {
  const t0 = Date.now();
  const step = function (p, t) { if (onProgress) { try { onProgress(p, t); } catch (e) {} } };
  step(18, "读取网络配置");
  const net = IS_WIN ? await discoverWin() : (IS_MAC ? await discoverDarwin() : await discoverLinux());
  step(32, "发现网络接口");
  const gw = net.gateway;
  const probes = {};

  const pings = [];
  if (gw) pings.push(["ping:gw", gw]);
  pings.push(["ping:isp", "223.5.5.5"]);
  pings.push(["ping:app", "open.feishu.cn"]);
  for (const [id, host] of pings) {
    probes[id] = await ping(host, 4, 1500);
  }
  step(46, "ICMP 探测完成");
  if (gw) { probes["tcp:gw:443"] = await tcpConnect(gw, 443, 2500); probes["tcp:gw:80"] = await tcpConnect(gw, 80, 2500); }
  probes["tcp:isp:53"] = await tcpConnect("223.5.5.5", 53, 2500);
  step(58, "端口探测完成");
  probes["dns:baidu"] = await resolveTiming("www.baidu.com");
  probes["dns:feishu"] = await resolveTiming("open.feishu.cn");
  probes["http:feishu"] = await httpTiming("https://open.feishu.cn/", 8000);
  probes["http:baidu"] = await httpTiming("https://www.baidu.com/", 8000);
  step(72, "解析与 HTTPS 探测完成");

  const conns = await connections();
  step(84, "识别应用连接");
  const procMap = await listProcesses().catch(function () { return {}; });
  conns.forEach(function (c) {
    const p = procMap[c.pid];
    if (p && p.name) { c.cmd = p.name; c.path = p.path; }
  });
  const synSent = conns.filter(function (c) { return /SYN_SENT/i.test(c.state || ""); });
  const tunnelRe = /(tailscale|wireguard|clash|surge|sing-?box|openvpn|anyconnect|globalprotect|zscaler|netskope|warp|awesun|sunlogin|todesk|teamviewer|parsec(?!d)|v2ray|xray|shadowsocks|ss-local|trojan|mihomo|hiddify|proxyman|charles)/i;
  const tunnelApps = [];
  const seenTunnel = {};
  Object.keys(procMap).forEach(function (pid) {
    const nm = procMap[pid].name || "";
    if (tunnelRe.test(nm) && !seenTunnel[nm]) { seenTunnel[nm] = 1; tunnelApps.push(nm); }
  });
  const guiApps = await listGuiApps().catch(function () { return []; });
  const apps = rankApps(conns, guiApps, settings || {});
  const logs = await scanAppLogs(cache, apps.map(function (a) { return a.name; }));
  step(94, "扫描应用日志");
  const iface = await ifaceInfo(net.iface, net.gateway, net.wifi).catch(function () { return { name: net.iface || "", kind: "unknown" }; });
  const route = await routeDiag(net.gateway, net.iface).catch(function () { return null; });
  const doEgress = !(settings && settings.egressCheck === false);
  const egress = doEgress ? await probeEgress(cache).catch(function () { return null; }) : null;
  const dnsGeo = doEgress ? await probeDnsGeo(net.dns, cache).catch(function () { return null; }) : null;
  const lo = (function () { try { return Intl.DateTimeFormat().resolvedOptions(); } catch (e) { return {}; } })();

  const ifaces = [];
  const osIfaces = os.networkInterfaces();
  Object.keys(osIfaces).forEach(function (name) {
    (osIfaces[name] || []).forEach(function (a) {
      if (a.family === "IPv4" && !a.internal) ifaces.push({ name: name, address: a.address });
    });
  });

  return {
    t: Date.now(),
    durMs: Date.now() - t0,
    host: { name: os.hostname(), platform: process.platform, release: os.release(), uptime: os.uptime(), ifaces: ifaces },
    net: { gateway: net.gateway, iface: net.iface, dns: net.dns, wifi: net.wifi, ifaceInfo: iface, route: route, tunnelApps: tunnelApps, synSent: synSent.slice(0, 30).map(function (c) { return { app: c.cmd, remote: c.remote, port: c.remotePort }; }), egress: egress, dnsGeo: dnsGeo, egressCheck: doEgress, timezone: lo.timeZone || "", locale: lo.locale || "" },
    probes: probes,
    apps: apps,
    appLogs: logs
  };
}

async function fetchJson(url, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(function () { try { ctrl.abort(); } catch (e) {} }, timeoutMs || 6000);
  try {
    const r = await fetch(url, { signal: ctrl.signal, headers: { "user-agent": "NetAgent/0.1", accept: "application/json" } });
    if (!r.ok) return null;
    return await r.json();
  } catch (e) { return null; } finally { clearTimeout(timer); }
}

async function probeEgress(cache) {
  const now = Date.now();
  if (cache && cache.egressAt && now - cache.egressAt < 15 * 60000) return cache.egress;
  const sources = [
    { url: "https://ipapi.co/json/", pick: function (j) { return j && j.ip ? { ip: j.ip, country: j.country_code || j.country, region: j.region, city: j.city, timezone: j.timezone, org: j.org, source: "ipapi.co" } : null; } },
    { url: "https://ipinfo.io/json", pick: function (j) { return j && j.ip ? { ip: j.ip, country: j.country, region: j.region, city: j.city, timezone: j.timezone, org: j.org, source: "ipinfo.io" } : null; } },
    { url: "https://api.ip.sb/geoip", pick: function (j) { return j && j.ip ? { ip: j.ip, country: j.country_code, region: j.region, city: j.city, timezone: j.timezone, org: j.organization || j.isp, source: "ip.sb" } : null; } }
  ];
  for (const s of sources) {
    const j = await fetchJson(s.url, 6000);
    if (!j) continue;
    const v = s.pick(j);
    if (v) { if (cache) { cache.egressAt = now; cache.egress = v; } return v; }
  }
  return null;
}

async function probeDnsGeo(dnsList, cache) {
  const now = Date.now();
  if (cache && cache.dnsGeoAt && now - cache.dnsGeoAt < 15 * 60000) return cache.dnsGeo;
  const ip = (dnsList || []).filter(function (x) { return /^\d{1,3}(\.\d{1,3}){3}$/.test(x) && !/^127\./.test(x); })[0];
  if (!ip) return null;
  const j = await fetchJson("https://ipapi.co/" + ip + "/json/", 6000);
  const v = { ip: ip, country: j && j.country_code ? j.country_code : null, org: j && j.org ? j.org : null };
  if (cache) { cache.dnsGeoAt = now; cache.dnsGeo = v; }
  return v;
}

async function routeDiag(gateway, iface) {
  const out = { routeIface: null, routeFlags: "", arpMac: null, arpState: null, utuns: [] };
  if (!gateway) return out;
  if (IS_MAC || IS_LINUX) {
    const r = await run("route", ["-n", "get", gateway], { timeout: 3000 });
    const m = r.stdout.match(/interface:\s*(\S+)/); if (m) out.routeIface = m[1];
    const fm = r.stdout.match(/flags:\s*<([^>]*)>/); if (fm) out.routeFlags = fm[1];
    const a = await run("arp", ["-n", gateway], { timeout: 3000 });
    const am = a.stdout.match(/\(([\d.]+)\) at ([0-9a-f:]+|\(incomplete\))/i);
    if (am) { out.arpMac = am[2]; out.arpState = /\(incomplete\)/i.test(am[2]) ? "incomplete" : "ok"; }
    const u = await run("ifconfig", ["-a"], { timeout: 4000 });
    out.utuns = (u.stdout.match(/^(utun\d+):/gm) || []).map(function (x) { return x.replace(":", ""); });
    const ifsc = await run("route", ["get", "-ifscope", iface || "en0", gateway], { timeout: 3000 });
    out.ifscopeOk = ifsc.code === 0 && /interface:/.test(ifsc.stdout);
    out.ifscopeText = out.ifscopeOk ? "" : String((ifsc.stderr || ifsc.stdout)).trim().slice(0, 120);
    const ns = await run("netstat", ["-rn"], { timeout: 4000 });
    if (!out.arpMac) {
      const esc = gateway.replace(/\./g, "\\.");
      const mm = String(ns.stdout).match(new RegExp("^" + esc + "\\s+([0-9a-f:]{11,17})\\s", "im"));
      if (mm) { out.arpMac = mm[1]; out.arpState = "ok"; }
    }
    out.routeTable = String(ns.stdout).split("\n").filter(function (l) {
      return /(^default\s)|(\butun\d*\b)|(\btun\d*\b)|(^172\.)/.test(l);
    }).slice(0, 10).map(function (l) { return l.replace(/\s+/g, " ").trim(); });
    out.utuns4 = [];
    out.utunAddrs = [];
    for (const un of out.utuns.slice(0, 4)) {
      const cfg = await run("ifconfig", [un], { timeout: 2000 });
      const ip = (cfg.stdout.match(/inet (\d{1,3}(?:\.\d{1,3}){3})/) || [])[1];
      const ip6 = (cfg.stdout.match(/inet6 ([0-9a-f:]+)/i) || [])[1] || "";
      if (ip) out.utuns4.push({ name: un, ipv4: ip });
      out.utunAddrs.push({ name: un, ipv4: ip || "", ipv6: ip6 });
    }
    const v4 = await run("netstat", ["-rn", "-f", "inet"], { timeout: 3000 });
    out.defaultV4 = String(v4.stdout).split("\n").filter(function (l) { return /^default\s/.test(l); }).map(function (l) { return l.replace(/\s+/g, " ").trim(); });
    const v6 = await run("netstat", ["-rn", "-f", "inet6"], { timeout: 3000 });
    out.defaultV6 = String(v6.stdout).split("\n").filter(function (l) { return /^default\s/.test(l); }).map(function (l) { return l.replace(/\s+/g, " ").trim(); });
    const ll = await run("launchctl", ["list"], { timeout: 4000 });
    out.launchd = String(ll.stdout).split("\n").filter(function (l) { return /clash|awesun|sunlogin|tailscale|wireguard|sing-box|v2ray/i.test(l); }).slice(0, 8).map(function (l) { return l.trim(); });
    try {
      const dirs = ["/Library/LaunchDaemons", "/Library/LaunchAgents", path.join(os.homedir(), "Library", "LaunchAgents")];
      for (const d of dirs) {
        const files = fs.readdirSync(d).filter(function (x) { return /clash|awesun|sunlogin|tailscale|wireguard|sing-?box|v2ray/i.test(x); });
        files.slice(0, 6).forEach(function (x) { out.launchd.push(d.replace(os.homedir(), "~") + "/" + x); });
      }
    } catch (e) {}
    out.launchd = Array.from(new Set(out.launchd)).slice(0, 8);
    if (IS_MAC) {
      const nc = await run("scutil", ["--nc", "list"], { timeout: 3000 });
      out.vpnServices = String(nc.stdout).split("\n").filter(function (l) { return /^\s*\*/.test(l) && !/=enabled/.test(l); }).slice(0, 5).map(function (l) { return l.trim(); });
    }
  } else if (IS_WIN) {
    const r = await run("powershell", ["-NoProfile", "-NonInteractive", "-Command", "(Get-NetRoute -DestinationPrefix '" + gateway + "/32' -ErrorAction SilentlyContinue | Select-Object -First 1).InterfaceAlias"], { timeout: 6000 });
    out.routeIface = (r.stdout || "").trim() || null;
    const a = await run("arp", ["-a", gateway], { timeout: 3000 });
    const am = a.stdout.match(/([0-9a-f]{2}(-[0-9a-f]{2}){5})/i); if (am) out.arpMac = am[1];
  }
  return out;
}

async function ttlSweep(target, maxHops) {
  const hops = [];
  for (let ttl = 1; ttl <= (maxHops || 20); ttl++) {
    const args = IS_WIN ? ["-n", "1", "-i", String(ttl), "-w", "800", target] : ["-c", "1", "-m", String(ttl), "-W", "800", target];
    const r = await run("ping", args, { timeout: 4000 });
    const text = r.stdout + "\n" + r.stderr;
    const expired = /Time to live exceeded|TTL.*过期|传输中过期|TTL expired/i.test(text);
    const firstLine = text.split("\n")[1] || text.split("\n")[0] || "";
    const m = firstLine.match(/(\d{1,3}(?:\.\d{1,3}){3})/);
    if (m) {
      hops.push({ hop: ttl, ip: m[1], rtt: null });
      if (!expired) break;
    } else if (/bytes from|字节.*时间|ttl=/i.test(text)) {
      hops.push({ hop: ttl, ip: target, rtt: null });
      break;
    } else {
      hops.push({ hop: ttl, ip: "*", rtt: null });
    }
  }
  return hops;
}

async function traceroute(target, maxHops, timeoutMs) {
  const hops = [];
  const t = target || "open.feishu.cn";
  const mh = Math.max(5, Math.min(30, maxHops || 20));
  try {
    let r;
    if (IS_WIN) {
      r = await run("tracert", ["-d", "-h", String(mh), "-w", "500", t], { timeout: timeoutMs || 30000 });
      String(r.stdout).split("\n").forEach(function (line) {
        const m = line.match(/^\s*(\d+)\s+(?:(\d+)\s*ms\s+){1,3}(\S+)\s*$/);
        const ipm = line.match(/(\d{1,3}(?:\.\d{1,3}){3})\s*$/);
        const hopm = line.match(/^\s*(\d+)\s/);
        if (m && ipm) {
          const ms = (line.match(/(\d+)\s*ms/g) || []).map(function (x) { return parseInt(x, 10); });
          hops.push({ hop: Number(m[1]), ip: ipm[1], rtt: ms.length ? Math.min.apply(null, ms) : null });
        } else if (hopm && /\*/.test(line)) {
          hops.push({ hop: Number(hopm[1]), ip: "*", rtt: null });
        }
      });
    } else {
      r = await run("traceroute", ["-n", "-m", String(mh), "-w", "1", "-q", "1", t], { timeout: timeoutMs || 30000 });
      String(r.stdout).split("\n").forEach(function (line) {
        const m = line.match(/^\s*(\d+)\s+(\S+)\s+([\d.]+)\s*ms/);
        if (m) hops.push({ hop: Number(m[1]), ip: m[2], rtt: parseFloat(m[3]) });
        else {
          const star = line.match(/^\s*(\d+)\s+\*\s*$/);
          if (star) hops.push({ hop: Number(star[1]), ip: "*", rtt: null });
        }
      });
    }
    if (!hops.length) {
      const swept = await ttlSweep(t, mh).catch(function () { return []; });
      if (swept.length) return { ok: true, hops: swept, err: "", mode: "ttl-sweep" };
    }
    return { ok: hops.length > 0, hops: hops, err: hops.length ? "" : "无有效跳数（可能被策略拦截）" };
  } catch (e) {
    return { ok: false, hops: [], err: String(e && e.message || e).slice(0, 80) };
  }
}

module.exports = { collect, traceroute, probeEgress, APP_PRESETS, ERR_RULES };
