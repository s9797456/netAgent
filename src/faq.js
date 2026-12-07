"use strict";
// 内置排障知识库：按「层级 + 错误类别」匹配，页面展示症状/判断依据/步骤/验证
const FAQ = [
  {
    id: "gw-unreachable-route", layer: ["gateway"], tags: ["gateway", "timeout", "probe-limited"],
    title: "网关不可达但外网正常（本机路由/虚拟网卡）",
    symptoms: "ping 网关失败、TCP 返回 EHOSTUNREACH，但公网与应用正常。",
    checks: ["route -n get 网关的 interface 字段", "是否有 utun/tun 接口", "arp 是否 incomplete", "VPN/远控/代理是否在运行"],
    steps: ["执行 route -n get <网关>，确认走的是物理网卡而不是 utun。", "临时退出 VPN、代理、远控（向日葵等）后复测。", "关闭 VPN 的「全局路由/接管局域网」，或给网关网段加例外。", "arp -n <网关> 检查二层解析是否正常。"],
    verify: "ping 网关恢复，且 route 的 interface 为物理网卡。"
  },
  {
    id: "gw-icmp-blocked", layer: ["gateway"], tags: ["gateway", "probe-limited"],
    title: "网关 ICMP/端口探测失败，但能上网",
    symptoms: "网关层显示「探针受限」，运营商与应用层正常。",
    checks: ["网关是否禁 ping", "管理端口 443/80 是否被策略拦截"],
    steps: ["在防火墙/网关放行 ICMP 或对网关 443 的探测。", "无法放行时，把运营商与应用层作为出口可用性判据。"],
    verify: "网关层从「探针受限」变为正常，或明确接受该层不可探测。"
  },
  {
    id: "gw-latency", layer: ["gateway"], tags: ["gateway", "slow"],
    title: "网关延迟高 / 抖动大",
    symptoms: "ping 网关中位 > 20ms 或抖动 > 30ms，内网应用跟着卡。",
    checks: ["网关 CPU/会话数", "上联带宽是否跑满", "是否有环路或广播风暴"],
    steps: ["登录网关看 CPU、NAT 会话数、接口利用率。", "暂停大流量任务（备份/下载/同步）复测。", "查交换机端口错包与环路。"],
    verify: "网关 ping 中位回到 5ms 内、抖动 < 10ms。"
  },
  {
    id: "wifi-weak", layer: ["access"], tags: ["access", "slow"],
    title: "WiFi 信号弱 / 信道拥塞",
    symptoms: "RSSI 低于 -67dBm，或延迟抖动明显高于有线。",
    checks: ["信号强度与信道", "同频 AP 数量", "2.4G/5G 分流"],
    steps: ["靠近 AP 或换 5G 频段，复测 RSSI 与延迟。", "调整 AP 信道/功率，减少同频干扰。", "对照有线：有线正常、无线差即为接入层。"],
    verify: "RSSI ≥ -67dBm，且延迟与有线差距 < 20ms。"
  },
  {
    id: "dns-slow", layer: ["isp"], tags: ["isp", "dns"],
    title: "DNS 解析慢",
    symptoms: "解析耗时 > 300ms，网页打开先卡一下。",
    checks: ["当前 DNS 服务器", "不同 DNS 对照", "是否走了 VPN/代理 DNS"],
    steps: ["换成 223.5.5.5 / 119.29.29.29 对照。", "清缓存（macOS: sudo dscacheutil -flushcache）。", "检查 VPN/代理是否接管 DNS。"],
    verify: "解析耗时 < 50ms 且稳定。"
  },
  {
    id: "dns-fail", layer: ["isp", "app"], tags: ["dns", "app"],
    title: "DNS 解析失败",
    symptoms: "日志出现 getaddrinfo/ENOTFOUND/解析失败，域名打不开但 IP 能通。",
    checks: ["nslookup 是否超时", "内网 DNS 是否可达", "域名是否被策略拦截"],
    steps: ["nslookup 目标域名指定 DNS 复测。", "确认 DNS 服务器可达（TCP/UDP 53）。", "临时用公共 DNS 验证是否本地 DNS 故障。"],
    verify: "nslookup 返回 A 记录且耗时正常。"
  },
  {
    id: "isp-loss", layer: ["isp"], tags: ["isp", "timeout"],
    title: "运营商链路丢包/抖动",
    symptoms: "ping 223.5.5.5 丢包 > 5%，语音/视频卡顿，网页时快时慢。",
    checks: ["丢包发生的时间段", "是否单目标还是全部", "光猫/专线告警灯"],
    steps: ["记录时间段、目标、丢包率，联系运营商报障。", "换一个公共目标对照，排除单点故障。", "检查光猫/专线状态与备份链路切换记录。"],
    verify: "连续 30 分钟丢包 < 1%，抖动 < 20ms。"
  },
  {
    id: "app-slow", layer: ["app"], tags: ["app", "slow"],
    title: "只有某个应用慢",
    symptoms: "其他站点/应用正常，仅目标应用 HTTPS 慢或超时。",
    checks: ["应用服务商状态页", "是否只有该域名慢", "鉴权/限流返回码"],
    steps: ["看服务商状态页与公告。", "用其他应用对照，确认不是全局。", "抓一次请求头，检查 401/429/5xx。"],
    verify: "目标应用首字节时间回到基线，或服务商确认故障。"
  },
  {
    id: "tls-error", layer: ["app", "isp"], tags: ["tls"],
    title: "TLS / 证书错误",
    symptoms: "日志出现 SSL handshake failed、certificate expired、ERR_CERT。",
    checks: ["证书有效期", "系统时间", "是否有中间人代理"],
    steps: ["浏览器打开目标看证书详情。", "校准系统时间。", "检查企业代理/杀软的 HTTPS 拦截证书。"],
    verify: "握手成功，证书链完整且未过期。"
  },
  {
    id: "http-5xx", layer: ["app"], tags: ["http"],
    title: "应用返回 5xx / 429",
    symptoms: "日志出现 502/503/504，或 429 限流。",
    checks: ["服务端状态", "是否触发限流", "网关到应用的回源"],
    steps: ["确认是应用自身还是网关回源失败。", "429 时降频重试，联系服务商提额度。", "留存请求 ID 与时间点给服务商。"],
    verify: "错误率回落，请求恢复正常。"
  },
  {
    id: "close-wait", layer: ["app"], tags: ["tcp"],
    title: "CLOSE_WAIT 堆积",
    symptoms: "某应用 CLOSE_WAIT 连接持续增长，最终连不上。",
    checks: ["哪个进程占用", "连接是否长期不释放"],
    steps: ["定位进程，重启该应用释放连接。", "反馈应用方修复连接未关闭问题。", "临时调低系统 keepalive 观察。"],
    verify: "CLOSE_WAIT 数量回落并保持稳定。"
  },
  {
    id: "syn-sent", layer: ["app"], tags: ["tcp", "timeout"],
    title: "大量 SYN_SENT（连不上）",
    symptoms: "应用有 3 条以上 SYN_SENT，目标端口不可达或防火墙丢包。",
    checks: ["目标端口是否开放", "出口策略是否拦截", "目标 IP 是否变更"],
    steps: ["Test-NetConnection / nc 测目标端口。", "检查出口防火墙策略与 ACL。", "确认 DNS 解析出的 IP 是否正确。"],
    verify: "SYN_SENT 清零，连接转为 ESTABLISHED。"
  },
  {
    id: "proxy-vpn", layer: ["endpoint", "access"], tags: ["endpoint"],
    title: "本机代理 / VPN 干扰",
    symptoms: "只有本机异常，其他机器正常；部分域名走代理失败。",
    checks: ["系统代理设置", "VPN 路由表", "代理软件规则"],
    steps: ["临时关闭代理/VPN 复测。", "检查 PAC/规则是否把内网域名也代理了。", "确认 VPN 分流配置。"],
    verify: "关闭代理后内网与公网均正常。"
  },
  {
    id: "mtu-blackhole", layer: ["isp", "gateway"], tags: ["timeout", "isp"],
    title: "MTU 黑洞（小包通、大包断）",
    symptoms: "ping 小包正常，网页/大文件卡住或超时。",
    checks: ["MTU 是否 1500", "是否 PPPoE/VPN 封装"],
    steps: ["ping -s 1472 -M do 目标逐级试出可用 MTU。", "把接口 MTU 调到 1400–1492 复测。", "检查隧道封装开销。"],
    verify: "大包可通，网页加载不再卡住。"
  },
  {
    id: "bandwidth", layer: ["gateway", "isp"], tags: ["slow"],
    title: "出口带宽被打满",
    symptoms: "多人同时卡，延迟升高但丢包不明显。",
    checks: ["出口实时流量", "是否有备份/下载/同步任务", "QoS 是否生效"],
    steps: ["限速或错峰大流量任务。", "配置 QoS 保障办公与视频会议。", "扩容前先确认峰值利用率与时段。"],
    verify: "峰值利用率 < 80%，延迟回落。"
  }
];

function matchFaq(analysis, sample) {
  const tags = {};
  if (analysis && analysis.verdict && analysis.verdict.layer) tags[analysis.verdict.layer] = 3;
  if (analysis && analysis.verdict && analysis.verdict.code) tags[analysis.verdict.code] = 2;
  const evals = (analysis && analysis.layers) || [];
  evals.forEach(function (e) {
    if (e.status === "degraded" || e.status === "down") tags[e.id] = (tags[e.id] || 0) + 2;
  });
  const counts = (sample && sample.appLogs && sample.appLogs.counts) || {};
  Object.keys(counts).forEach(function (k) { if (counts[k] > 0) tags[k] = (tags[k] || 0) + Math.min(3, Math.ceil(counts[k] / 3)); });
  const probes = (sample && sample.probes) || {};
  Object.keys(probes).forEach(function (id) {
    if (!probes[id].ok) {
      if (id.indexOf("dns:") === 0) tags.dns = (tags.dns || 0) + 3;
      if (id.indexOf("http:") === 0) tags.app = (tags.app || 0) + 2;
      if (id.indexOf("ping:") === 0) tags.timeout = (tags.timeout || 0) + 1;
    }
  });
  const scored = FAQ.map(function (f) {
    let s = 0;
    f.tags.forEach(function (t) { if (tags[t]) s += tags[t]; });
    return { f: f, s: s };
  }).filter(function (x) { return x.s > 0; }).sort(function (a, b) { return b.s - a.s; });
  return scored.slice(0, 3).map(function (x) { return Object.assign({ score: x.s }, x.f); });
}

module.exports = { FAQ, matchFaq };
