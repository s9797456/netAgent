"use strict";

const LAYERS = [
  { id: "endpoint", name: "终端", sub: "本机 / 网卡", order: 0 },
  { id: "access", name: "接入·WiFi", sub: "无线 / 有线接入", order: 1 },
  { id: "switch", name: "交换", sub: "二层路径（推断）", order: 2 },
  { id: "gateway", name: "出口网关", sub: "防火墙 / 路由", order: 3 },
  { id: "isp", name: "网络服务商", sub: "运营商链路 / DNS", order: 4 },
  { id: "app", name: "应用服务商", sub: "飞书 / SaaS", order: 5 }
];

const PROBES = {
  "ping:gw": { name: "网关 ICMP", layer: "gateway", unit: "ms" },
  "ping:isp": { name: "运营商 ICMP 223.5.5.5", layer: "isp", unit: "ms" },
  "ping:app": { name: "飞书域名 ICMP", layer: "app", unit: "ms" },
  "tcp:gw:443": { name: "网关 TCP 443", layer: "gateway", unit: "ms" },
  "tcp:gw:80": { name: "网关 TCP 80", layer: "gateway", unit: "ms" },
  "tcp:isp:53": { name: "运营商 DNS TCP 53", layer: "isp", unit: "ms" },
  "dns:baidu": { name: "DNS 解析 baidu", layer: "isp", unit: "ms" },
  "dns:feishu": { name: "DNS 解析飞书", layer: "isp", unit: "ms" },
  "http:feishu": { name: "飞书 HTTPS", layer: "app", unit: "ms" },
  "http:baidu": { name: "公网 HTTPS 百度", layer: "isp", unit: "ms" }
};

const DEFAULTS = {
  interval: 60,
  autoStart: true,
  appLimit: 12,
  pinned: [],
  consecutive: 2,
  dedupeMin: 10,
  redact: true,
  egressCheck: true,
  llm: { mode: "local", baseUrl: "http://127.0.0.1:11434", model: "", redact: true, auto: false },
  baselineWindow: 30,
  thresholds: { gateway: 20, isp: 150, app: 800, dns: 300, loss: 5, jitter: 30, rssiOk: -67, rssiBad: -75 }
};

function median(arr) {
  if (!arr || !arr.length) return null;
  const a = arr.slice().sort(function (x, y) { return x - y; });
  const m = Math.floor(a.length / 2);
  return a.length % 2 ? a[m] : (a[m - 1] + a[m]) / 2;
}
function quantile(arr, q) {
  if (!arr || !arr.length) return null;
  const a = arr.slice().sort(function (x, y) { return x - y; });
  const pos = (a.length - 1) * q, lo = Math.floor(pos), hi = Math.ceil(pos);
  if (lo === hi) return a[lo];
  return a[lo] + (a[hi] - a[lo]) * (pos - lo);
}

function statsFor(history, id) {
  const seq = [];
  for (let i = history.length - 1; i >= 0 && seq.length < 10; i--) {
    const p = history[i].probes && history[i].probes[id];
    if (p) seq.push(p);
  }
  if (!seq.length) return null;
  const ok = seq.filter(function (p) { return p.ok; });
  const ms = ok.map(function (p) { return p.ms; }).filter(function (v) { return v != null; });
  let consec = 0;
  for (const p of seq) { if (p.ok) break; consec++; }
  const loss = ok.length ? Math.max.apply(null, ok.map(function (p) { return p.loss == null ? 0 : p.loss; })) : (seq[0].loss == null ? null : seq[0].loss);
  const jitter = ms.length >= 3 ? Math.max(0, (quantile(ms, 0.95) || 0) - (quantile(ms, 0.5) || 0)) : null;
  const baseVals = [];
  for (let i = history.length - 1; i >= 0 && baseVals.length < (DEFAULTS.baselineWindow); i--) {
    const p = history[i].probes && history[i].probes[id];
    if (p && p.ok && p.ms != null) baseVals.push(p.ms);
  }
  return {
    n: seq.length, okN: ok.length,
    failRate: Math.round((seq.length - ok.length) * 100 / seq.length),
    median: median(ms), jitter: jitter, loss: loss, consec: consec,
    last: seq[0], baseline: baseVals.length >= 5 ? median(baseVals) : null
  };
}

function probeStatus(probe, st, layer, th, allowJitter) {
  if (!st) return "unknown";
  if (!st.last.ok && st.consec >= 3) return "down";
  if (!st.last.ok && st.n >= 5 && st.failRate >= 50) return "down";
  if (st.loss != null && st.loss >= th.loss) return "degraded";
  if (st.median != null && st.median > th[layer]) return "degraded";
  if (allowJitter && st.jitter != null && st.jitter > th.jitter) return "degraded";
  if (st.baseline && st.median && st.median > st.baseline * 3 && st.median > th[layer] * 0.5) return "degraded";
  return "ok";
}

function layerEval(sample, stats, settings) {
  const th = Object.assign({}, DEFAULTS.thresholds, settings.thresholds || {});
  const evals = [];

  // 终端
  const ifaces = (sample.host && sample.host.ifaces) || [];
  evals.push({
    id: "endpoint", status: ifaces.length ? "ok" : "down", median: null, failRate: null,
    reason: ifaces.length ? "" : "没有可用网卡（无 IPv4 地址）",
    evidence: ifaces.length ? ["网卡 " + ifaces[0].name + " " + ifaces[0].address] : [],
    extra: ifaces.map(function (i) { return i.name + ":" + i.address; }).join(" ")
  });

  // 接入
  const wifi = sample.net && sample.net.wifi;
  if (!wifi) {
    const ii0 = (sample.net && sample.net.ifaceInfo) || {};
    evals.push({ id: "access", status: "ok", median: null, failRate: null, reason: "", evidence: ["有线/未知接入：" + (ii0.portName || ii0.name || "—") + " · MAC " + (ii0.mac || "—") + " · " + (ii0.ipv4 || "—")], extra: (ii0.portName || ii0.name || "wired") + " " + (ii0.speed || "") });
  } else if (wifi.rssi == null) {
    evals.push({ id: "access", status: "unknown", median: null, failRate: null, reason: "有 SSID 但未取到信号强度", evidence: ["SSID " + (wifi.ssid || "?")], extra: wifi.ssid || "" });
  } else {
    const r = wifi.rssi;
    const st = r <= th.rssiBad ? "down" : (r <= th.rssiOk ? "degraded" : "ok");
    evals.push({ id: "access", status: st, median: null, failRate: null, reason: st === "ok" ? "" : ("信号 " + r + " dBm（阈值 " + th.rssiOk + "）"), evidence: ["SSID " + (wifi.ssid || "?") + " · " + r + " dBm"], extra: (wifi.ssid || "") + " " + r + "dBm" });
  }

  // 交换（只能由网关路径推断）
  const gwPing = stats["ping:gw"];
  if (!gwPing) {
    evals.push({ id: "switch", status: "unknown", median: null, failRate: null, reason: "未探测到网关，无法推断二层路径", evidence: [] });
  } else if (!gwPing.last.ok) {
    evals.push({
      id: "switch", status: "unknown", median: gwPing.median, failRate: gwPing.failRate,
      reason: "网关不可达，无法推断二层路径（优先怀疑本机路由/策略）",
      evidence: ["网关 ICMP 最新一轮失败" + (gwPing.last.err ? "（" + gwPing.last.err + "）" : "")]
    });
  } else {
    const bad = (gwPing.jitter != null && gwPing.jitter > th.jitter) || (gwPing.loss != null && gwPing.loss >= th.loss);
    evals.push({
      id: "switch", status: bad ? "degraded" : "ok",
      median: gwPing.median, failRate: gwPing.failRate,
      reason: bad ? "网关路径抖动 " + Math.round(gwPing.jitter || 0) + "ms / 丢包 " + (gwPing.loss || 0) + "%（无交换机端口数据）" : "",
      evidence: ["网关 ICMP 中位 " + (gwPing.median == null ? "—" : Math.round(gwPing.median) + "ms") + " · 抖动 " + (gwPing.jitter == null ? "—" : Math.round(gwPing.jitter) + "ms")]
    });
  }

  // 出口网关
  const gwIds = ["ping:gw", "tcp:gw:443", "tcp:gw:80"].filter(function (id) { return stats[id]; });
  if (!gwIds.length) {
    evals.push({ id: "gateway", status: "unknown", median: null, failRate: null, reason: "未自动发现网关（或网关不可达）", evidence: [] });
  } else {
    const okIds = gwIds.filter(function (id) { return stats[id].last.ok; });
    const worst = gwIds.map(function (id) { return probeStatus(null, stats[id], "gateway", th, id.indexOf("ping:") === 0); });
    let st = "ok";
    if (!okIds.length) st = "down";
    else if (worst.indexOf("degraded") >= 0) st = "degraded";
    const meds = okIds.map(function (id) { return stats[id].median; }).filter(function (v) { return v != null; });
    evals.push({
      id: "gateway", status: st, median: median(meds), failRate: Math.max.apply(null, gwIds.map(function (id) { return stats[id].failRate; })),
      reason: st === "down" ? "本机到网关不可达（网关设备未必宕机，优先查本机路由/策略）" : (st === "degraded" ? "网关响应 " + Math.round(median(meds) || 0) + "ms 超阈值" : ""),
      evidence: gwIds.map(function (id) { const s = stats[id]; return PROBES[id].name + " " + (s.last.ok ? "ok " + (s.median == null ? "" : Math.round(s.median) + "ms") : "失败") + (s.loss != null ? " · 丢包 " + s.loss + "%" : ""); })
    });
  }

  // 网络服务商
  const ispIds = ["ping:isp", "tcp:isp:53", "dns:baidu", "http:baidu"].filter(function (id) { return stats[id]; });
  if (!ispIds.length) {
    evals.push({ id: "isp", status: "unknown", median: null, failRate: null, reason: "无运营商探测数据", evidence: [] });
  } else {
    const okIds = ispIds.filter(function (id) { return stats[id].last.ok; });
    let st = "ok";
    if (!okIds.length) st = "down";
    else {
      const degraded = ispIds.some(function (id) {
        const s = stats[id];
        const thKey = id.indexOf("dns:") === 0 ? th.dns : (id.indexOf("http:") === 0 ? th.app : th.isp);
        const jitterBad = id === "ping:isp" && s.jitter != null && s.jitter > th.jitter;
        return s.last.ok && ((s.median != null && s.median > thKey) || (s.loss != null && s.loss >= th.loss) || jitterBad);
      });
      if (degraded) st = "degraded";
    }
    const meds = okIds.map(function (id) { return stats[id].median; }).filter(function (v) { return v != null; });
    evals.push({
      id: "isp", status: st, median: median(meds), failRate: Math.max.apply(null, ispIds.map(function (id) { return stats[id].failRate; })),
      reason: st === "down" ? "运营商侧 ICMP/TCP/DNS/HTTP 全部失败" : (st === "degraded" ? "运营商侧延迟/丢包超阈值" : ""),
      evidence: ispIds.map(function (id) { const s = stats[id]; return PROBES[id].name + " " + (s.last.ok ? "ok " + (s.median == null ? "" : Math.round(s.median) + "ms") : "失败"); })
    });
  }

  // 应用
  const appIds = ["http:feishu", "http:baidu"].filter(function (id) { return stats[id]; });
  const appErr = (sample.appLogs && sample.appLogs.counts) ? sample.appLogs.counts : null;
  const errTotal = appErr ? (appErr.dns + appErr.tls + appErr.tcp + appErr.timeout + appErr.http + appErr.generic) : 0;
  const appsNow = sample.apps || [];
  const feishuApp = appsNow.filter(function (a) { return /feishu|lark/i.test(a.name); })[0];
  const syn = appsNow.reduce(function (n, a) { return n + ((a.states && a.states.SYN_SENT) || 0); }, 0);
  const cw = appsNow.reduce(function (n, a) { return n + ((a.states && a.states.CLOSE_WAIT) || 0); }, 0);
  const synApp = appsNow.filter(function (a) { return (a.states && a.states.SYN_SENT); }).map(function (a) { return a.name; })[0];
  let appSt = "ok", appReason = "";
  const specificErr = appErr ? (appErr.dns + appErr.tcp + appErr.tls + appErr.timeout + appErr.http) : 0;
  if (!appIds.length) { appSt = "unknown"; appReason = "无应用探测数据"; }
  else {
    const feishu = stats["http:feishu"];
    if (feishu && !feishu.last.ok && feishu.consec >= 3) { appSt = "down"; appReason = "飞书 HTTPS 连续 " + feishu.consec + " 轮失败"; }
    else if (feishu && feishu.median != null && feishu.median > th.app) { appSt = "degraded"; appReason = "飞书 HTTPS " + Math.round(feishu.median) + "ms 超阈值 " + th.app + "ms"; }
    else if (specificErr >= 3) { appSt = "degraded"; appReason = "应用日志关键报错 " + specificErr + " 条（dns " + appErr.dns + " / tcp " + appErr.tcp + " / tls " + appErr.tls + " / timeout " + appErr.timeout + "）"; }
    else if (appErr && appErr.generic >= 30) { appSt = "degraded"; appReason = "应用日志异常行 " + appErr.generic + " 条"; }
    else if (syn >= 3) { appSt = "degraded"; appReason = (synApp || "应用") + " 有 " + syn + " 条 SYN_SENT（连不上）"; }
    else if (cw >= 5) { appSt = "degraded"; appReason = "应用连接有 " + cw + " 条 CLOSE_WAIT（未释放）"; }
  }
  const feishuStats = stats["http:feishu"];
  evals.push({
    id: "app", status: appSt, median: feishuStats ? feishuStats.median : null, failRate: feishuStats ? feishuStats.failRate : null, reason: appReason,
    evidence: [
      feishuStats ? ("飞书 HTTPS " + (feishuStats.last.ok ? "ok " + (feishuStats.median == null ? "" : Math.round(feishuStats.median) + "ms") : "失败")) : "",
      appsNow.length ? ("识别应用 " + appsNow.length + " 个 · " + appsNow.slice(0, 3).map(function (a) { return a.name + " " + a.total; }).join(" / ")) : "",
      errTotal ? ("应用日志报错 " + errTotal + " 条（dns " + appErr.dns + " / tcp " + appErr.tcp + " / tls " + appErr.tls + " / timeout " + appErr.timeout + "）") : ""
    ].filter(Boolean)
  });

  return evals;
}

function diagnose(evals, sample) {
  const bad = evals.filter(function (e) { return e.status === "down" || e.status === "degraded"; });
  const unknown = evals.filter(function (e) { return e.status === "unknown"; });
  const evidence = [];
  const notes = [];
  if (!bad.length) {
    const okN = evals.filter(function (e) { return e.status === "ok"; }).length;
    return {
      code: "ok", level: "ok", title: okN === 6 ? "链路正常" : "已覆盖层正常", layer: null,
      confidence: unknown.length ? "medium" : "high",
      detail: okN === 6 ? "六层全部通过，最近一轮无失败。" : ("六层中 " + okN + " 层正常，" + unknown.length + " 层未覆盖。"),
      evidence: evals.map(function (e) { return e.id + "：" + (e.status === "ok" ? "正常" : "未覆盖（" + (e.reason || "无数据") + "）"); }).concat(unknown.length ? ["未覆盖不等于正常。"] : []),
      suggestions: ["保持后台采集；异常会本地通知并自动导出 CSV。"], notes: notes
    };
  }
  bad.sort(function (a, b) { return orderOf(a.id) - orderOf(b.id); });
  const low = bad[0];
  const layer = LAYERS.filter(function (l) { return l.id === low.id; })[0];
  const below = evals.filter(function (e) { return orderOf(e.id) < orderOf(low.id); });
  const belowOk = below.every(function (e) { return e.status === "ok"; });
  const aboveOk = evals.filter(function (e) { return e.status === "ok" && orderOf(e.id) > orderOf(low.id); }).length;

  // 矛盾：网关不可达但更高层正常 → 本机路由/策略问题，不是出口断网
  if (low.id === "gateway" && aboveOk > 0) {
    const net = (sample && sample.net) || {};
    const route = net.route || {};
    const errs = ["ping:gw", "tcp:gw:443", "tcp:gw:80"].map(function (id) { return (sample.probes && sample.probes[id] && sample.probes[id].err) || ""; }).filter(Boolean);
    const unreach = errs.some(function (e) { return /EHOSTUNREACH|ENETUNREACH|unreachable|不可达|100% 丢包/i.test(e); });
    const viaTunnel = route.routeIface && /^(utun|ipsec|tun|tap|ppp)/i.test(route.routeIface);
    const mismatch = route.routeIface && net.iface && route.routeIface !== net.iface;
    const ifscopeBad = route.ifscopeOk === false;
    const title = ifscopeBad ? "物理接口缺少到网关的路由（被旁路）"
      : ((viaTunnel || mismatch) ? "本机路由指向其他接口，网关探测被劫持"
      : (unreach ? "网关不可达，但外网正常" : "网关探针受限，不是出口断网"));
    const evi = ["网关探针：" + (errs.length ? errs.join(" / ") : "全部失败"), "注意：网关设备本身未必宕机，更可能是本机发往网关的流量走错了接口或被策略拒绝"];
    if (route.routeIface) evi.push("到网关的路由接口：" + route.routeIface + (net.iface && route.routeIface !== net.iface ? "（与出口网卡 " + net.iface + " 不一致）" : ""));
    if (route.arpState) evi.push("网关 ARP：" + (route.arpState === "incomplete" ? "incomplete（二层解析失败）" : "已解析 " + (route.arpMac || "")));
    if (route.utuns && route.utuns.length) evi.push("存在虚拟接口：" + route.utuns.join("、") + (route.utuns4 && route.utuns4.length ? "（有 IPv4：" + route.utuns4.map(function (x) { return x.name + " " + x.ipv4; }).join("、") + "）" : ""));
    if (route.ifscopeOk === false) evi.push("物理接口专属路由缺失：" + (route.ifscopeText || "not in table"));
    if (route.routeTable && route.routeTable.length) evi.push("路由表：" + route.routeTable.slice(0, 4).join(" ｜ "));
    if (route.vpnServices && route.vpnServices.length) evi.push("已启用的 VPN 服务：" + route.vpnServices.join("、"));
    if (route.defaultV4 && route.defaultV4.length) evi.push("IPv4 默认路由：" + route.defaultV4.join(" ｜ "));
    if (route.defaultV6 && route.defaultV6.length) evi.push("IPv6 默认路由：" + route.defaultV6.join(" ｜ ") + "（IPv6 路由不影响 IPv4 探测，不能据此归因）");
    if (route.launchd && route.launchd.length) evi.push("launchd 服务：" + route.launchd.join(" ｜ "));
    const syn = (net.synSent || []);
    if (syn.length) {
      const targets = Array.from(new Set(syn.map(function (x) { return String(x.remote || "").split(":")[0]; }).filter(Boolean))).slice(0, 3);
      const sameNet = net.gateway && targets.some(function (t) { return String(net.gateway).split(".").slice(0, 2).join(".") === t.split(".").slice(0, 2).join("."); });
      evi.push("SYN_SENT " + syn.length + " 条，目标 " + targets.join("、") + (sameNet ? "（与网关同网段，可能同源）" : "（公网目标，属独立问题）"));
    }
    return {
      code: "route-limited", level: "degraded", title: title, layer: "gateway",
      confidence: (unreach || viaTunnel || mismatch || ifscopeBad) ? "high" : "medium",
      detail: "网关 ICMP/TCP 全部失败（" + (unreach ? "含主机不可达" : "连接失败") + "），但同轮 " + aboveOk + " 个更高层探针成功——外网是通的，问题在本机到网关这一段的路由/策略，不在出口链路。",
      evidence: evi,
      suggestions: [
        "在本机执行 route -n get " + (net.gateway || "<网关>") + "，看 interface 字段：若是 utun/tun 而不是 " + (net.iface || "en0") + "，说明 VPN/代理路由优先，属于本机路由劫持。",
        "执行 route get -ifscope " + (net.iface || "en0") + " " + (net.gateway || "<网关>") + "，确认出口网卡的专属路由是否存在。",
        "执行 arp -n " + (net.gateway || "<网关>") + "，若为 (incomplete) 说明二层解析失败，先查 Wi-Fi/交换端口。",
        "临时退出 VPN、远控（如向日葵）、代理与安全软件后复测；正常后逐项恢复定位。",
        "若 VPN 客户端有「全局路由 / 接管局域网」开关，关闭它或把网关网段加入例外。"
      ],
      notes: ["规则：更高层探针成功时，网关层失败按「本机路由/策略」处理，不判出口或交换机故障。", "交换机层此时应为「未知」，不能由网关失败反推二层抖动。"]
    };
  }
  low.evidence.forEach(function (x) { evidence.push(layer.name + "：" + x); });
  below.forEach(function (e) { if (e.status === "ok") evidence.push(nameOf(e.id) + "：正常" + (e.median != null ? "（" + Math.round(e.median) + "ms）" : "")); });
  if (aboveOk) evidence.push("更高层 " + aboveOk + " 个探针正常，断点定位在「" + layer.name + "」及其以下");

  let confidence = "medium";
  if (!belowOk) { confidence = "low"; notes.push("下游层证据不足，断点可能更靠近终端。"); }
  if (low.status === "down" && low.evidence.length >= 2) confidence = "high";
  if (low.id === "gateway" && aboveOk) confidence = "low";

  const titleMap = {
    endpoint: "终端 / 网卡异常", access: "接入层（WiFi）异常", switch: "二层路径抖动",
    gateway: "出口网关异常", isp: "运营商链路异常", app: "应用服务商侧异常"
  };
  const sugg = {
    endpoint: ["检查网卡是否被禁用、IP 是否拿到（DHCP）。", "换一台终端对照：单机 → 终端；多机 → 上层。"],
    access: ["看 AP 负载/信道；-75dBm 以下基本不可用，靠近 AP 或换 5G 频段。", "对照有线：有线正常、无线差 → 接入层。"],
    switch: ["看交换机端口 CRC/错包、上联带宽、是否有环路。", "当前无端口数据，结论是「网关路径抖动」的推断。"],
    gateway: ["看出口会话数/NAT/CPU、带宽是否跑满、策略是否误伤。", "放行 ICMP/管理端口后本工具可自动判。"],
    isp: ["记录时间段与目标，带证据联系运营商。", "换一个公共 DNS/目标做对照。"],
    app: ["看飞书状态页/公告；区分「全网慢」与「只有飞书慢」。", "检查应用日志里的 dns/tcp/tls 报错，本工具已归类。"]
  };
  return {
    code: "break", level: low.status, title: titleMap[low.id], layer: low.id, confidence: confidence,
    detail: (layer.name + "：" + (low.reason || "探针异常")) + (belowOk ? "" : "；下游层证据不足"),
    evidence: evidence, suggestions: sugg[low.id] || [], notes: notes
  };
}

function orderOf(id) {
  const l = LAYERS.filter(function (x) { return x.id === id; })[0];
  return l ? l.order : 99;
}
function nameOf(id) {
  const l = LAYERS.filter(function (x) { return x.id === id; })[0];
  return l ? l.name : id;
}

function analyze(sample, history, settings) {
  const stats = {};
  Object.keys(PROBES).forEach(function (id) { stats[id] = statsFor(history, id); });
  // statsFor 用的是历史；把当前轮也算进去
  Object.keys(PROBES).forEach(function (id) {
    const cur = sample.probes && sample.probes[id];
    if (!cur) return;
    stats[id] = mergeStats(stats[id], cur);
  });
  const evals = layerEval(sample, stats, settings || {});
  const verdict = diagnose(evals, sample);
  const consistency = buildConsistency(sample);
  const evidence = verdict.evidence || [];
  if (consistency.mismatch > 0) evidence.push("出口一致性：" + consistency.mismatch + " 项不一致（时区/语言/DNS 出口与出口 IP 归属不符）");
  return { layers: evals, verdict: verdict, stats: stats, at: sample.t, faq: matchFaq({ verdict: verdict, layers: evals }, sample), consistency: consistency };
}

function mergeStats(st, cur) {
  if (!st) return { n: 1, okN: cur.ok ? 1 : 0, failRate: cur.ok ? 0 : 100, median: cur.ok ? cur.ms : null, jitter: null, loss: cur.loss == null ? null : cur.loss, consec: cur.ok ? 0 : 1, last: cur, baseline: null };
  const n = st.n + 1;
  const okN = st.okN + (cur.ok ? 1 : 0);
  const medianNow = st.median == null ? (cur.ok ? cur.ms : null) : (cur.ok ? (st.median * st.okN + cur.ms) / Math.max(1, okN) : st.median);
  return Object.assign({}, st, { n: n, okN: okN, failRate: Math.round((n - okN) * 100 / n), median: medianNow, consec: cur.ok ? 0 : st.consec + 1, last: cur, loss: cur.loss == null ? st.loss : cur.loss });
}

const { matchFaq } = require("./faq");
const { buildConsistency } = require("./consistency");
module.exports = { analyze, LAYERS, PROBES, DEFAULTS };
