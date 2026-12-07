"use strict";
(function () {
  var state = null, tab = "probes", selectedLayer = null, trace = null, traceLoading = false;
  var llm = { mode: "local", hasKey: false, models: [], detected: null, model: "", busy: false, tried: false, userTouched: false };
  var openFaq = {}, faqInit = false, openApps = {}, lastSampleT = 0;
  var LAYER_NAME = { endpoint: "终端", access: "接入", switch: "交换", gateway: "出口网关", isp: "网络服务商", app: "应用服务商" };
  var PROBE_META = {
    "ping:gw": ["网关 ICMP", "gateway"], "ping:isp": ["运营商 ICMP 223.5.5.5", "isp"], "ping:app": ["飞书域名 ICMP", "app"],
    "tcp:gw:443": ["网关 TCP 443", "gateway"], "tcp:gw:80": ["网关 TCP 80", "gateway"], "tcp:isp:53": ["运营商 TCP 53", "isp"],
    "dns:baidu": ["DNS baidu", "isp"], "dns:feishu": ["DNS 飞书", "isp"], "http:feishu": ["飞书 HTTPS", "app"], "http:baidu": ["公网 HTTPS 百度", "isp"]
  };
  function $(id) { return document.getElementById(id); }
  var boot = { pct: 0, done: false, creep: null, fallback: null };
  function bootRender() {
    var f = $("splashFill"), p = $("splashPct");
    if (f) f.style.width = Math.min(100, boot.pct).toFixed(1) + "%";
    if (p) p.textContent = Math.round(Math.min(100, boot.pct)) + "%";
  }
  function bootLabel(t) { var el = $("splashText"); if (el && t) el.textContent = t; }
  function bootStart() {
    boot.pct = 6; bootRender(); bootLabel("正在启动…");
    boot.creep = setInterval(function () {
      if (boot.done) return;
      boot.pct += (92 - boot.pct) * 0.045;
      bootRender();
    }, 320);
    boot.fallback = setTimeout(function () { bootFinish("采集较慢，先进入面板"); }, 25000);
  }
  function bootFinish(label) {
    if (boot.done) return;
    boot.done = true;
    if (boot.creep) clearInterval(boot.creep);
    if (boot.fallback) clearTimeout(boot.fallback);
    boot.pct = 100; bootRender(); bootLabel(label || "准备就绪");
    setTimeout(function () {
      var sp = $("splash");
      if (!sp) return;
      sp.classList.add("done");
      setTimeout(function () { if (sp.parentNode) sp.parentNode.removeChild(sp); }, 600);
    }, 420);
  }
  function esc(s) { return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;"); }
  function ms(v) { return v == null || isNaN(v) ? "—" : Math.round(v) + "ms"; }
  function tstr(t) { var d = new Date(t); function p(n) { return n < 10 ? "0" + n : n; } return p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds()); }
  function toast(msg) { var t = $("toast"); t.textContent = msg; t.classList.add("show"); setTimeout(function () { t.classList.remove("show"); }, 1800); }
  function copy(text) {
    function fb() { var ta = document.createElement("textarea"); ta.value = text; ta.style.position = "fixed"; ta.style.left = "-9999px"; document.body.appendChild(ta); ta.select(); try { document.execCommand("copy"); } catch (e) {} ta.remove(); }
    if (navigator.clipboard && navigator.clipboard.writeText) return navigator.clipboard.writeText(text).then(function () { toast("已复制"); }, fb);
    fb(); toast("已复制");
  }
  function pulseNum(el, to) {
    if (!el) return;
    if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) { el.textContent = to == null ? "—" : Math.round(to) + "ms"; return; }
    var from = parseFloat(el.getAttribute("data-v")) || 0, t0 = performance.now();
    function step(t) { var k = Math.min(1, (t - t0) / 420), v = from + (to - from) * (k * (2 - k)); el.textContent = to == null ? "—" : Math.round(v) + "ms"; if (k < 1) requestAnimationFrame(step); else el.setAttribute("data-v", to == null ? 0 : to); }
    requestAnimationFrame(step);
  }

  function iface(s) {
    var ii = (s.sample.net && s.sample.net.ifaceInfo) || {};
    return { kind: ii.kind === "wifi" ? "WiFi" : (ii.kind === "ethernet" ? "有线" : "接口"), name: ii.name || "—", mac: ii.mac || "—", ip: ii.ipv4 || "—", speed: ii.speed || "" };
  }

  function renderHeader(s) {
    var v = s.analysis.verdict, ii = iface(s);
    $("statusDot").className = "dot " + v.level;
    $("statusText").textContent = v.title;
    var cb = $("confBadge");
    cb.className = "conf";
    cb.textContent = "· 置信度 " + ({ high: "高", medium: "中", low: "低" }[v.confidence] || v.confidence);
    $("hostLine").textContent = s.sample.host.name + " · " + (s.sample.host.platform || "") + " · " + ii.kind + " " + ii.name + " · MAC " + ii.mac + " · IP " + ii.ip + (ii.speed ? " · " + ii.speed : "");
    $("ifacePill").textContent = ii.kind + " " + ii.name + " · " + ii.ip;
    $("btnPause").textContent = s.settings.paused ? "继续" : "暂停";
  }

  function chainNodes(s) {
    var ii = iface(s);
    return [
      { id: "endpoint", ch: "机", name: "本机", layer: "endpoint", val: s.sample.host.name },
      { id: "access", ch: "口", name: ii.kind, layer: "access", val: ii.name + " " + (ii.speed || "") },
      { id: "gateway", ch: "关", name: "网关", layer: "gateway", val: s.sample.net.gateway || "未发现" },
      { id: "isp", ch: "运", name: "运营商", layer: "isp", val: "223.5.5.5" },
      { id: "dns", ch: "D", name: "DNS", layer: "isp", val: (s.sample.net.dns || [])[0] || "—" },
      { id: "app", ch: "云", name: "飞书", layer: "app", val: "open.feishu.cn" }
    ];
  }
  function layerOf(s, id) { return (s.analysis.layers || []).filter(function (x) { return x.id === id; })[0] || null; }
  function probeOf(s, id) { return s.sample.probes && s.sample.probes[id]; }
  function edgeValue(s, i) {
    if (i === 0) { var ii = iface(s); return ii.mac !== "—" ? "MAC " + ii.mac.slice(0, 8) + "…" : "—"; }
    if (i === 1) { var p = probeOf(s, "ping:gw"); return p ? ms(p.ms) : "—"; }
    if (i === 2) { var q = probeOf(s, "ping:isp"); return q ? ms(q.ms) : "—"; }
    if (i === 3) { var d = probeOf(s, "dns:baidu"); return d ? ms(d.ms) : "—"; }
    var h = probeOf(s, "http:feishu"); return h ? ms(h.ms) : "—";
  }

  function renderChain(s) {
    var nodes = chainNodes(s), box = $("chain");
    if (box.getAttribute("data-built") !== "1") {
      var html = "";
      nodes.forEach(function (n, i) {
        html += '<div class="cnode" data-layer="' + n.layer + '" data-node="' + n.id + '">' +
          '<div class="ring">' + n.ch + '</div><div class="cn">' + n.name + '</div><div class="cv">' + esc(n.val) + '</div></div>';
        if (i < nodes.length - 1) html += '<div class="clink" data-edge="' + i + '"><span class="ms">—</span></div>';
      });
      box.innerHTML = html;
      box.setAttribute("data-built", "1");
      box.querySelectorAll(".cnode").forEach(function (el) {
        el.addEventListener("click", function () {
          var id = el.getAttribute("data-layer");
          selectedLayer = (selectedLayer === id) ? null : id;
          renderChain(state); renderDetail(state);
        });
      });
    }
    var lmap = {};
    (s.analysis.layers || []).forEach(function (l) { lmap[l.id] = l; });
    nodes.forEach(function (n, i) {
      var el = box.querySelector('[data-node="' + n.id + '"]');
      if (!el) return;
      var l = lmap[n.layer] || { status: "unknown" };
      el.className = "cnode " + l.status + (selectedLayer === n.layer ? " sel" : "");
      el.querySelector(".cv").textContent = n.val;
    });
    box.querySelectorAll(".clink").forEach(function (el) {
      var i = Number(el.getAttribute("data-edge"));
      el.querySelector(".ms").textContent = edgeValue(s, i);
      var st = "ok";
      if (i === 1 && lmap.gateway && lmap.gateway.status !== "ok") st = lmap.gateway.status;
      if (i === 2 && lmap.isp && lmap.isp.status !== "ok") st = lmap.isp.status;
      if (i === 4 && lmap.app && lmap.app.status !== "ok") st = lmap.app.status;
      el.className = "clink" + (st === "ok" ? "" : " " + st);
    });
  }

  function renderDetail(s) {
    var d = $("chainDetail");
    if (!selectedLayer) { d.className = "chainDetail"; d.innerHTML = ""; return; }
    var l = layerOf(s, selectedLayer);
    var lines = (l && l.evidence) || [];
    d.innerHTML = '<b>' + esc(LAYER_NAME[selectedLayer]) + '</b> · ' + (l ? l.status : "unknown") + (l && l.reason ? ' · ' + esc(l.reason) : "") +
      '<div class="mini" style="margin-top:4px">' + (lines.length ? lines.map(function (x) { return esc(x); }).join(" ｜ ") : "暂无该层证据") + '</div>';
    d.className = "chainDetail show";
  }

  function waterfall(s) {
    var gw = probeOf(s, "ping:gw"), isp = probeOf(s, "ping:isp"), dns = probeOf(s, "dns:baidu"), http = probeOf(s, "http:feishu");
    var g = gw && gw.ok ? gw.ms : null, i = isp && isp.ok ? isp.ms : null, d = dns && dns.ok ? dns.ms : null, h = http && http.ok ? http.ms : null;
    var segs = [
      { n: "本机处理", v: 0.3, est: true },
      { n: "接入", v: g != null ? g * 0.4 : null, est: true },
      { n: "网关", v: g != null ? g * 0.6 : null, est: true },
      { n: "运营商", v: (i != null && g != null) ? Math.max(0, i - g) : i, est: true },
      { n: "DNS", v: d, est: false },
      { n: "应用", v: (h != null && d != null) ? Math.max(0, h - d) : h, est: false }
    ];
    var max = Math.max(100, Math.max.apply(null, segs.map(function (x) { return x.v || 0; })) * 1.2);
    $("waterfall").innerHTML = segs.map(function (x) {
      var w = x.v == null ? 0 : Math.min(100, x.v / max * 100);
      var cls = x.v == null ? "na" : (x.v > 150 ? "bad" : (x.v > 50 ? "warn" : ""));
      return '<div class="wfRow"><span class="wfName">' + x.n + (x.est ? " ≈" : "") + '</span>' +
        '<div class="wfTrack"><div class="wfBar ' + cls + '" style="width:' + w.toFixed(1) + '%"></div></div>' +
        '<span class="wfVal">' + (x.v == null ? "未采集" : ms(x.v)) + '</span></div>';
    }).join("");
  }

  function renderVerdict(s) {
    var v = s.analysis.verdict;
    var lvl = v.level;
    $("verdictBox").innerHTML = '<div class="verdict ' + lvl + '"><i class="vdot"></i><div>' +
      '<div class="vtitle">' + esc(v.title) + '</div>' +
      '<div class="vsub">' + esc(v.detail || "") + '</div></div></div>';
    $("chips").innerHTML = (s.analysis.layers || []).map(function (e) {
      var label = LAYER_NAME[e.id];
      if (e.id === "gateway" && e.status === "down" && v.code === "route-limited") label = "网关不可达·本机";
      return '<span class="chip ' + e.status + '"><i></i>' + esc(label) + '</span>';
    }).join("");
    $("eviList").innerHTML = (v.evidence || []).map(function (x) { return "<li>" + esc(x) + "</li>"; }).join("") || '<li class="mini">暂无</li>';
  }

  function renderFaq(s) {
    var list = s.analysis.faq || [];
    $("faqCount").textContent = list.length ? ("命中 " + list.length + " 条") : "";
    if (!list.length) { $("faqBox").innerHTML = '<div class="empty">当前证据未命中知识库条目；异常时这里会自动给出排查步骤。</div>'; return; }
    $("faqBox").innerHTML = list.map(function (f, i) {
      if (!faqInit && i === 0) openFaq[f.id] = true;
      return '<div class="faqItem' + (openFaq[f.id] ? " open" : "") + '" data-faq="' + esc(f.id) + '">' +
        '<div class="faqHead"><span class="arrow">▶</span><b>' + esc(f.title) + '</b>' +
        '<button class="iconBtn" data-copy-faq="' + i + '" style="margin-left:auto">复制</button></div>' +
        '<div class="faqBody"><p><b>症状：</b>' + esc(f.symptoms) + '</p>' +
        '<p><b>检查：</b>' + f.checks.map(esc).join("；") + '</p>' +
        '<ol>' + f.steps.map(function (x) { return "<li>" + esc(x) + "</li>"; }).join("") + '</ol>' +
        '<p><b>验证：</b>' + esc(f.verify) + '</p></div></div>';
    }).join("");
    faqInit = true;
    $("faqBox").querySelectorAll(".faqItem").forEach(function (el) {
      el.querySelector(".faqHead").addEventListener("click", function (e) {
        if (e.target.getAttribute("data-copy-faq") != null) return;
        var id = el.getAttribute("data-faq");
        openFaq[id] = !openFaq[id];
        el.classList.toggle("open");
      });
    });
    $("faqBox").querySelectorAll("[data-copy-faq]").forEach(function (b) {
      b.addEventListener("click", function () { var f = list[Number(b.getAttribute("data-copy-faq"))]; copy(f.title + "\n症状：" + f.symptoms + "\n检查：" + f.checks.join("；") + "\n步骤：" + f.steps.join("；") + "\n验证：" + f.verify); });
    });
  }

  function applyLlmMode() {
    var api = llm.mode === "api";
    ["llmPreset", "llmKey", "btnLlmSaveKey", "btnLlmClearKey"].forEach(function (id) { var el = $(id); if (el) el.style.display = api ? "" : "none"; });
    $("llmMode").querySelectorAll("button").forEach(function (b) { b.classList.toggle("active", b.getAttribute("data-mode") === llm.mode); });
    renderLlmStatus(); llmHint();
  }
  function renderLlmStatus() {
    var el = $("llmStatus"); if (!el) return;
    if (llm.busy) { el.textContent = "分析中…"; return; }
    if (!llm.detected) { el.textContent = "未检测"; return; }
    if (!llm.detected.ok) { el.textContent = llm.mode === "api" ? "API 未就绪" : "未发现本地模型"; return; }
    el.textContent = (llm.mode === "api" ? "API" : (llm.detected.kind === "ollama" ? "Ollama" : "OpenAI 兼容")) + " · " + ($("llmModelInput").value || llm.models[0] || "—");
  }
  function llmHint() {
    var el = $("llmHint"); if (!el) return;
    if (llm.mode === "api") {
      el.textContent = llm.hasKey
        ? "Key 已保存（" + (llm.keyStorage === "safeStorage" ? "系统钥匙串加密" : "明文 600 权限，钥匙串不可用") + "）；诊断包默认脱敏后发送到该 API，数据会离开本机。"
        : "未保存 Key。优先加密存入系统钥匙串，不写入配置文件，也不会回传到界面。";
    } else {
      el.textContent = "仅请求本机地址；诊断包不会发到云端。";
    }
  }
  function fillLlmModels(models) {
    var list = $("llmModelList"), sel = $("llmModelSelect");
    var ms = models || [];
    if (list) list.innerHTML = ms.map(function (m) { return '<option value="' + esc(m) + '">'; }).join("");
    if (sel) {
      if (ms.length) {
        sel.style.display = "";
        sel.innerHTML = ms.map(function (m) { return '<option value="' + esc(m) + '">' + esc(m) + '</option>'; }).join("");
        var cur = $("llmModelInput").value;
        sel.value = ms.indexOf(cur) >= 0 ? cur : ms[0];
        if (!cur) $("llmModelInput").value = sel.value;
      } else { sel.style.display = "none"; }
    }
  }
  function syncLlmFromState(s) {
    var lm = (s.settings && s.settings.llm) || {};
    if (!llm.userTouched) llm.mode = lm.mode === "api" ? "api" : "local";
    llm.hasKey = !!lm.hasKey;
    llm.keyStorage = lm.keyStorage || "";
    if (!llm.detected) {
      if (!$("llmBase").value) $("llmBase").value = lm.baseUrl || (llm.mode === "api" ? "https://api.deepseek.com/v1" : "http://127.0.0.1:11434");
      if (!$("llmModelInput").value) $("llmModelInput").value = lm.model || "";
      $("llmAuto").checked = !!lm.auto;
      $("llmRedact").checked = lm.redact !== false;
    }
    applyLlmMode();
  }
  function persistLlm(extra) {
    var patch = { mode: llm.mode, baseUrl: ($("llmBase").value || "").trim(), model: ($("llmModelInput").value || "").trim(), auto: $("llmAuto").checked, redact: $("llmRedact").checked };
    Object.assign(patch, extra || {});
    return window.net.setSettings({ llm: patch });
  }
  function detectLlm(shouldPersist) {
    var mode = llm.mode, base = ($("llmBase").value || "").trim();
    var pre = shouldPersist ? persistLlm() : Promise.resolve(null);
    pre.then(function (s) {
      if (s && state) { state.settings = s; llm.hasKey = !!(s.llm && s.llm.hasKey); }
      return window.net.llmDetect({ mode: mode, baseUrl: base });
    }).then(function (r) {
      if (llm.mode !== mode) return;
      llm.detected = r; llm.tried = true; llm.models = (r && r.models) || [];
      if (r && r.ok && !$("llmModelInput").value) $("llmModelInput").value = llm.models[0] || "";
      fillLlmModels(llm.models); renderLlmStatus(); llmHint();
      var st = $("llmStatus"); if (st && r && r.ok) st.textContent = "已拉取 " + llm.models.length + " 个模型";
    }).catch(function () { llm.tried = true; renderLlmStatus(); });
  }
  function showLlm(text) {
    var o = $("llmOut"); if (!o) return;
    o.textContent = text; o.classList.add("show");
  }

  function routeText(s) {
    var NL = String.fromCharCode(10);
    var net = s.sample.net || {}, rt = net.route || {};
    var utuns = (rt.utuns || []).join("、") || "未发现";
    if (rt.utuns4 && rt.utuns4.length) utuns += "（IPv4：" + rt.utuns4.map(function (x) { return x.name + " " + x.ipv4; }).join("、") + "）";
    var syn = net.synSent || [];
    var byApp = {};
    syn.forEach(function (x) { var k = x.app || "未知"; (byApp[k] = byApp[k] || []).push(x.remote || ""); });
    var synTxt = Object.keys(byApp).slice(0, 5).map(function (k) { return k + " " + byApp[k].length + " 条 → " + Array.from(new Set(byApp[k])).slice(0, 3).join("、"); }).join(NL);
    var prefix = String(net.gateway || "").split(".").slice(0, 2).join(".");
    var sameNet = syn.some(function (x) { return String(x.remote || "").indexOf(prefix + ".") === 0; });
    return [
      "到网关路由接口：" + (rt.routeIface || "未采集") + (rt.routeFlags ? " · " + rt.routeFlags : ""),
      "专属路由(ifscope)：" + (rt.ifscopeOk === false ? "缺失（" + (rt.ifscopeText || "not in table") + "）" : (rt.ifscopeOk ? "正常" : "未采集")),
      "网关 ARP：" + (rt.arpState === "incomplete" ? "incomplete" : (rt.arpMac || "未采集")),
      "虚拟接口：" + utuns,
      "VPN 服务：" + ((rt.vpnServices || []).join("、") || "无"),
      "疑似隧道进程：" + ((net.tunnelApps || []).join("、") || "未发现"),
      "路由表：" + ((rt.routeTable || []).slice(0, 4).join(" ｜ ") || "未采集"),
      "IPv4 默认：" + ((rt.defaultV4 || []).join(" ｜ ") || "未采集"),
      "IPv6 默认：" + ((rt.defaultV6 || []).join(" ｜ ") || "未采集"),
      "utun 地址：" + ((rt.utunAddrs || []).map(function (x) { return x.name + (x.ipv4 ? " v4=" + x.ipv4 : " 无IPv4"); }).join("；") || "未采集"),
      "launchd：" + ((rt.launchd || []).join(" ｜ ") || "未采集"),
      "SYN_SENT：" + (syn.length ? (syn.length + " 条" + NL + synTxt + NL + "判断：" + (sameNet ? "含网关同网段目标，可能同源" : "目标为公网地址，与网关问题独立")) : "无")
    ].join(NL);
  }
  function renderRoute(s) {
    var NL = String.fromCharCode(10);
    var t = routeText(s);
    $("routeBox").innerHTML = '<div class="kv">' + t.split(NL).map(function (line) {
      var i = line.indexOf("：");
      if (i < 0) return '<span class="k"></span><span class="v mono">' + esc(line) + '</span>';
      return '<span class="k">' + esc(line.slice(0, i)) + '</span><span class="v">' + esc(line.slice(i + 1)) + '</span>';
    }).join("") + '</div>';
  }

  function renderConsistency(s) {
    var c = s.analysis.consistency || { rows: [], mismatch: 0 };
    var stat = { match: ["ok", "一致"], mismatch: ["down", "不一致"], unknown: ["unknown", "未知"], info: ["unknown", "信息"], hint: ["unknown", "提示"] };
    if (!c.rows.length) { $("egressBox").innerHTML = '<div class="empty">暂无出口数据</div>'; return; }
    $("egressBox").innerHTML = '<table><thead><tr><th>项目</th><th>当前</th><th>对照</th><th>结论</th><th>说明</th></tr></thead><tbody>' +
      c.rows.map(function (r) {
        var st = stat[r.status] || stat.unknown;
        return '<tr><td>' + esc(r.label) + '</td><td class="mono">' + esc(r.value) + '</td><td class="mono">' + esc(r.expect || "—") + '</td>' +
          '<td><span class="badge ' + st[0] + '">' + st[1] + '</span></td><td class="mini">' + esc(r.note) + '</td></tr>';
      }).join("") + '</tbody></table>' +
      (c.mismatch ? '<div class="mini" style="margin-top:6px;color:var(--warn)">⚠ 有 ' + c.mismatch + ' 项不一致：只提示「可能的分流/泄漏」，本工具不会修改时区、语言或请求头。</div>' : '');
  }

  function renderTabs(s) {
    var body = $("tabBody");
    if (tab === "probes") {
      var rows = "";
      Object.keys(PROBE_META).forEach(function (id) {
        var p = probeOf(s, id); if (!p) return;
        var st = (s.analysis.stats || {})[id] || {};
        var txt = PROBE_META[id][0] + "：" + (p.ok ? "通 " + ms(p.ms) : "失败 " + (p.err || ""));
        rows += '<tr><td>' + esc(LAYER_NAME[PROBE_META[id][1]]) + '</td><td>' + esc(PROBE_META[id][0]) + '</td>' +
          '<td><span class="badge ' + (p.ok ? "ok" : "down") + '">' + (p.ok ? "通" : "失败") + '</span></td>' +
          '<td class="num">' + ms(p.ms) + '</td><td class="num">' + (st.baseline == null ? "—" : ms(st.baseline)) + '</td>' +
          '<td class="mono">' + esc(p.ok ? "" : (p.err || "")) + '</td>' +
          '<td><button class="iconBtn" data-copy="' + esc(txt) + '">复制</button></td></tr>';
      });
      body.innerHTML = '<table><thead><tr><th>层级</th><th>探针</th><th>结果</th><th class="num">当前</th><th class="num">基线</th><th>说明</th><th></th></tr></thead><tbody>' + rows + '</tbody></table>';
    } else if (tab === "apps") {
      var apps = s.sample.apps || [];
      if (!apps.length) body.innerHTML = '<div class="empty">未识别到活跃应用。</div>';
      else {
        var html = '<table><thead><tr><th>应用</th><th class="num">连接</th><th>状态</th><th>远端端口</th><th class="num">进程</th></tr></thead><tbody>';
        apps.forEach(function (a, i) {
          var states = Object.keys(a.states).map(function (k) { return '<span class="badge ' + (/ESTABLISHED|LISTEN/.test(k) ? "ok" : "degraded") + '">' + esc(k) + ' ' + a.states[k] + '</span>'; }).join(" ");
          var ports = Object.keys(a.ports).map(function (k) { return ":" + k + "×" + a.ports[k]; }).join(" ");
          html += '<tr class="appRow" data-app="' + i + '"><td>' + esc(a.name) + (a.gui ? ' <span class="badge ok">GUI</span>' : "") + '</td><td class="num">' + a.total + '</td><td>' + states + '</td><td class="mono">' + esc(ports) + '</td><td class="num">' + ((a.pids && a.pids.length) || 1) + '</td></tr>';
          html += '<tr class="appDetail" data-detail="' + i + '" style="display:' + (openApps[i] ? "table-row" : "none") + '"><td colspan="5"><div class="inner">';
          if (!a.detail || !a.detail.length) html += '<div class="mini">无活动连接明细</div>';
          else html += a.detail.slice(0, 30).map(function (c) {
            return '<div class="conn"><span class="mono">' + esc(c.remote) + '</span><span class="mono">:' + c.remotePort + '</span><span class="st">' + esc(c.state || "—") + '</span><span class="mini">pid ' + c.pid + '</span><button class="iconBtn" data-copy="' + esc(a.name + " " + c.remote + ":" + c.remotePort + " " + c.state) + '">复制</button></div>';
          }).join("");
          html += '</div></td></tr>';
        });
        body.innerHTML = html + '</tbody></table>';
        body.querySelectorAll(".appRow").forEach(function (el) {
          el.addEventListener("click", function () {
            var i = Number(el.getAttribute("data-app"));
            var d = body.querySelector('[data-detail="' + i + '"]');
            openApps[i] = d && d.style.display === "none";
            if (d) d.style.display = openApps[i] ? "table-row" : "none";
          });
        });
      }
    } else if (tab === "logs") {
      var lg = s.sample.appLogs || { counts: {}, samples: [], meta: {} };
      var c = lg.counts || {}, total = (c.dns || 0) + (c.tcp || 0) + (c.tls || 0) + (c.timeout || 0) + (c.http || 0) + (c.generic || 0);
      var head = '<div class="mini" style="margin-bottom:8px">扫描 ' + ((lg.meta && lg.meta.files) || 0) + " 个文件 · 命中 " + total + " 条（dns " + (c.dns || 0) + " / tcp " + (c.tcp || 0) + " / tls " + (c.tls || 0) + " / timeout " + (c.timeout || 0) + "）</div>";
      var items = (lg.samples || []).slice(0, 12).map(function (x) {
        return '<div class="logitem"><span class="badge unknown">' + esc(x.cat) + '</span><span class="lt mono">' + esc(x.app + "：" + x.line) + '</span><button class="iconBtn" data-copy="' + esc(x.app + " [" + x.cat + "] " + x.line) + '">复制</button></div>';
      }).join("");
      body.innerHTML = head + (items || '<div class="empty">未发现日志报错（或本机没有可读的应用日志）。</div>');
    } else {
      var evs = s.incidents || [];
      body.innerHTML = (evs.length ? evs.map(function (x) {
        return '<div class="logitem"><span class="badge ' + (x.confidence === "high" ? "down" : "degraded") + '">' + esc(x.confidence) + '</span><span class="lt">' + tstr(x.t) + " · " + esc(x.title) + " · " + esc(x.detail) + '</span></div>';
      }).join("") : '<div class="empty">暂无异常事件。连续异常达到阈值会系统通知并自动导出 CSV。</div>');
    }
    body.querySelectorAll("[data-copy]").forEach(function (b) { b.addEventListener("click", function () { copy(b.getAttribute("data-copy")); }); });
  }

  function renderTrace() {
    var box = $("hops");
    if (!trace) { box.className = "hops"; box.innerHTML = ""; return; }
    if (traceLoading) { box.className = "hops show"; box.innerHTML = '<div class="mini">正在逐跳探测（最多 20 跳，约 10–30 秒）…</div>'; return; }
    if (!trace.ok) { box.className = "hops show"; box.innerHTML = '<div class="mini">逐跳失败：' + esc(trace.err || "无有效跳数") + '</div>'; return; }
    box.className = "hops show";
    box.innerHTML = '<div class="mini" style="margin-bottom:4px">逐跳结果（' + trace.hops.length + ' 跳，缓存 10 分钟）</div>' +
      trace.hops.map(function (h) { return '<div class="hop"><span>#' + h.hop + '</span><span class="ip">' + esc(h.ip) + '</span><span class="num ' + (h.rtt == null ? "bad" : "") + '">' + (h.rtt == null ? "超时" : h.rtt + "ms") + '</span></div>'; }).join("");
  }

  function render(s) {
    if (!s || s.booting) {
      document.body.dataset.level = "booting";
      $("statusText").textContent = "正在读取本机网络…";
      return;
    }
    bootFinish("准备就绪");
    document.body.dataset.level = s.analysis.verdict.level;
    document.body.dataset.collecting = "0";
    var sameSample = !!(state && state.sample && s.sample && state.sample.t === s.sample.t);
    state = s;
    var sy = window.scrollY;
    var ae = document.activeElement && document.activeElement.id;
    renderHeader(s);
    if (!sameSample) {
      renderChain(s); renderDetail(s); waterfall(s); renderVerdict(s); renderFaq(s); renderRoute(s); renderConsistency(s); renderTabs(s);
    }
    if (sy) window.scrollTo(0, sy);
    if (ae && document.activeElement && document.activeElement.id !== ae) { var el = document.getElementById(ae); if (el) { try { el.focus(); } catch (e) {} } }
    syncLlmFromState(s);
    if (!llm.tried) setTimeout(function () { llm.tried = true; detectLlm(); }, 1500);
    if (s.llmAuto && s.llmAuto.text) { showLlm(s.llmAuto.text); }
    $("nextText").textContent = s.settings.paused ? "已暂停" : (s.nextAt ? Math.max(0, Math.round((s.nextAt - Date.now()) / 1000)) + "s" : "—");
    $("exportLine").textContent = "导出目录：" + (s.exported ? s.exported.substring(0, s.exported.lastIndexOf("/")) : "userData/exports/当天日期");
  }

  function tick() {
    if (!state || !state.nextAt || state.settings.paused) return;
    $("nextText").textContent = Math.max(0, Math.round((state.nextAt - Date.now()) / 1000)) + "s";
  }
  setInterval(tick, 1000);

  $("tabs").addEventListener("click", function (e) {
    var b = e.target.closest ? e.target.closest("button[data-tab]") : null;
    if (!b) return;
    tab = b.getAttribute("data-tab");
    $("tabs").querySelectorAll("button").forEach(function (x) { x.classList.toggle("active", x === b); });
    if (state) renderTabs(state);
  });
  $("btnCollect").addEventListener("click", function () {
    document.body.dataset.collecting = "1";
    $("statusText").textContent = "采集中…";
    window.net.collectNow().then(render);
  });
  $("btnPause").addEventListener("click", function () {
    window.net.setSettings({ paused: !state.settings.paused }).then(function (s) { state.settings = s; render(state); });
  });
  $("btnCopy").addEventListener("click", function () {
    var redact = state && state.settings.redact !== false;
    window.net.copyDiagnosis(redact).then(function (ok) { toast(ok ? (redact ? "诊断包已复制（脱敏）" : "诊断包已复制（含原始数据）") : "暂无可复制数据"); });
  });
  $("btnExport").addEventListener("click", function () {
    var m = document.createElement("div");
    m.className = "modal show";
    m.innerHTML = '<div class="sheet" style="width:min(420px,100%)"><h3>导出</h3>' +
      '<p class="mini">统一导出到 userData/exports/当天日期/</p>' +
      '<div style="display:flex;flex-direction:column;gap:8px;margin-top:10px">' +
      '<button class="primary" data-x="diag">诊断包 Markdown（' + (state && state.settings.redact !== false ? "脱敏" : "原始") + '）</button>' +
      '<button data-x="md">报告 Markdown</button><button data-x="csv">探针 CSV</button>' +
      '<button class="ghost" data-x="cancel">取消</button></div></div>';
    m.addEventListener("click", function (e) {
      var x = e.target && e.target.getAttribute ? e.target.getAttribute("data-x") : null;
      if (!x) return;
      m.remove();
      if (x === "cancel") return;
      var p = x === "diag" ? window.net.exportDiagnosis(state && state.settings.redact !== false) : (x === "md" ? window.net.exportMd() : window.net.exportCsv());
      p.then(function (path) { toast(path ? ("已导出 " + path) : "暂无可导出数据"); });
    });
    document.body.appendChild(m);
  });
  $("btnSettings").addEventListener("click", function () {
    var s = state ? state.settings : {}, th = s.thresholds || {};
    $("cfgInterval").value = s.interval || 60;
    $("cfgConsec").value = s.consecutive || 2;
    $("cfgDedupe").value = s.dedupeMin || 10;
    $("cfgGw").value = th.gateway || 20; $("cfgIsp").value = th.isp || 150; $("cfgApp").value = th.app || 800;
    $("cfgDns").value = th.dns || 300; $("cfgLoss").value = th.loss || 5; $("cfgJitter").value = th.jitter || 30;
    $("cfgAppLimit").value = s.appLimit || 12;
    $("cfgPinned").value = (s.pinned || []).join(", ");
    $("cfgAutoStart").checked = !!s.autoStart;
    $("cfgRedact").checked = s.redact !== false;
    $("cfgEgress").checked = s.egressCheck !== false;

    $("modal").classList.add("show");
  });
  $("btnCancel").addEventListener("click", function () { $("modal").classList.remove("show"); });
  $("btnSave").addEventListener("click", function () {
    var patch = {
      interval: Number($("cfgInterval").value) || 60,
      consecutive: Number($("cfgConsec").value) || 2,
      dedupeMin: Number($("cfgDedupe").value) || 10,
      appLimit: Math.max(5, Math.min(30, Number($("cfgAppLimit").value) || 12)),
      pinned: ($("cfgPinned").value || "").split(/[,，\s]+/).filter(Boolean),
      autoStart: $("cfgAutoStart").checked,
      redact: $("cfgRedact").checked,
      egressCheck: $("cfgEgress").checked,
      thresholds: { gateway: Number($("cfgGw").value) || 20, isp: Number($("cfgIsp").value) || 150, app: Number($("cfgApp").value) || 800, dns: Number($("cfgDns").value) || 300, loss: Number($("cfgLoss").value) || 5, jitter: Number($("cfgJitter").value) || 30 }
    };
    window.net.setSettings(patch).then(function (s) { $("modal").classList.remove("show"); toast("已保存"); if (state) { state.settings = s; render(state); } });
  });
  $("btnOpenExports").addEventListener("click", function () { window.net.openExports(); });
  $("llmMode").addEventListener("click", function (e) {
    var b = e.target.closest ? e.target.closest("button[data-mode]") : null;
    if (!b) return;
    llm.mode = b.getAttribute("data-mode");
    llm.userTouched = true;
    llm.detected = null;
    if (llm.mode === "api" && !$("llmBase").value) $("llmBase").value = "https://api.deepseek.com/v1";
    if (llm.mode === "local" && !$("llmBase").value) $("llmBase").value = "http://127.0.0.1:11434";
    applyLlmMode();
  });
  $("llmModelSelect").addEventListener("change", function () { $("llmModelInput").value = $("llmModelSelect").value; renderLlmStatus(); });
  $("llmPreset").addEventListener("change", function () {
    var v = $("llmPreset").value; if (!v) return;
    var parts = v.split("|");
    $("llmBase").value = parts[0]; $("llmModelInput").value = parts[1] || ""; $("llmPreset").value = "";
  });
  $("btnLlmDetect").addEventListener("click", function () { llm.tried = false; detectLlm(true); });
  $("btnLlmSaveKey").addEventListener("click", function () {
    var v = ($("llmKey").value || "").trim();
    if (!v) { showLlm("请输入 API Key"); return; }
    persistLlm({ apiKey: v }).then(function (s) {
      llm.hasKey = !!(s && s.llm && s.llm.hasKey); $("llmKey").value = "";
      if (state) state.settings = s; llmHint(); showLlm("Key 已保存"); llm.detected = null; detectLlm(false);
    });
  });
  $("btnLlmClearKey").addEventListener("click", function () {
    persistLlm({ clearKey: true }).then(function (s) { llm.hasKey = false; if (state) state.settings = s; llmHint(); showLlm("Key 已清除"); });
  });
  $("btnLlmRun").addEventListener("click", function () {
    if (llm.busy) return;
    llm.userTouched = true;
    llm.busy = true; renderLlmStatus(); showLlm("分析中…");
    persistLlm().then(function (s) {
      if (state) state.settings = s;
      return window.net.llmAnalyze({ mode: llm.mode, baseUrl: ($("llmBase").value || "").trim(), model: ($("llmModelInput").value || "").trim(), redact: $("llmRedact").checked, question: ($("llmQuestion").value || "").trim() });
    }).then(function (r) {
      llm.busy = false; renderLlmStatus();
      if (r && r.ok) showLlm(r.text); else showLlm("分析失败：" + ((r && r.err) || "未知错误"));
    }).catch(function (e) { llm.busy = false; renderLlmStatus(); showLlm("分析失败：" + e.message); });
  });
  $("btnOpenExports").addEventListener("click", function () { window.net.openExports(); });
  $("btnCopyRoute").addEventListener("click", function () { if (state) copy(routeText(state)); });
  $("btnCopyEgress").addEventListener("click", function () {
    if (!state || !state.analysis.consistency) return;
    var c = state.analysis.consistency;
    copy("出口一致性检测\n" + c.rows.map(function (r) { return r.label + "：" + r.value + " / 对照 " + (r.expect || "—") + " / " + ({ match: "一致", mismatch: "不一致", unknown: "未知", info: "信息" }[r.status] || r.status) + "（" + r.note + "）"; }).join("\n"));
  });
  $("btnTrace").addEventListener("click", function () {
    traceLoading = true; trace = null; renderTrace();
    window.net.runTrace("open.feishu.cn").then(function (r) { trace = r; traceLoading = false; renderTrace(); });
  });
  window.addEventListener("resize", function () { if (state) waterfall(state); });

  bootStart();
  if (window.net.onBoot) {
    window.net.onBoot(function (d) {
      if (!d || boot.done) return;
      if (typeof d.pct === "number" && d.pct > boot.pct) boot.pct = d.pct;
      bootLabel(d.label || "正在读取本机网络…");
      bootRender();
    });
  }
  window.net.getState().then(render);
  window.net.onState(render);
})();
