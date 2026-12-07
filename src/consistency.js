"use strict";
// 出口一致性检测：只做「报告」，不修改时区/语言/请求头，不代理、不伪装
function offsetOf(tz, at) {
  if (!tz) return null;
  try {
    const parts = new Intl.DateTimeFormat("en-US", { timeZone: tz, timeZoneName: "longOffset" }).formatToParts(at || new Date());
    const name = (parts.find(function (p) { return p.type === "timeZoneName"; }) || {}).value || "";
    const m = name.match(/GMT([+-])(\d{2}):(\d{2})/);
    if (!m) return name === "GMT" ? 0 : null;
    const n = (Number(m[2]) * 60 + Number(m[3])) * (m[1] === "-" ? -1 : 1);
    return n;
  } catch (e) { return null; }
}
function regionOf(locale) {
  if (!locale) return null;
  const m = String(locale).match(/[-_]([A-Z]{2})\b/);
  return m ? m[1] : null;
}
function countryName(code) {
  const map = { CN: "中国", HK: "中国香港", TW: "中国台湾", JP: "日本", SG: "新加坡", US: "美国", GB: "英国", DE: "德国", CA: "加拿大", AU: "澳大利亚", KR: "韩国" };
  return map[code] || code || "未知";
}

function buildConsistency(sample) {
  const net = (sample && sample.net) || {};
  const eg = net.egress || null;
  const dnsGeo = net.dnsGeo || null;
  const rows = [];
  let mismatch = 0;

  const localTz = net.timezone || "";
  const localOff = offsetOf(localTz);
  const egoOff = eg && eg.timezone ? offsetOf(eg.timezone) : null;
  if (!eg && sample && sample.net && sample.net.egressCheck === false) {
    rows.push({ key: "tz", label: "系统时区", value: (sample.net.timezone || "未知"), expect: "出口时区", status: "unknown", note: "出口检测已在设置中关闭" });
  } else if (!eg) {
    rows.push({ key: "tz", label: "系统时区", value: localTz || "未知", expect: "出口时区", status: "unknown", note: "未取得出口 IP 归属地（网络或接口不可达）" });
  } else if (egoOff == null) {
    rows.push({ key: "tz", label: "系统时区", value: localTz || "未知", expect: eg.timezone || "未知", status: "unknown", note: "出口时区未返回" });
  } else {
    const same = localOff != null && localOff === egoOff;
    if (!same) mismatch++;
    rows.push({ key: "tz", label: "系统时区", value: localTz + "（UTC" + (localOff >= 0 ? "+" : "") + (localOff / 60) + "）", expect: eg.timezone + "（UTC" + (egoOff >= 0 ? "+" : "") + (egoOff / 60) + "）", status: same ? "match" : "mismatch", note: same ? "时区与出口一致" : "时区与出口归属地不一致，常见于代理只接管部分流量或系统时区未跟随" });
  }

  const reg = regionOf(net.locale);
  if (!eg || !eg.country) {
    rows.push({ key: "lang", label: "系统语言", value: net.locale || "未知", expect: "出口国家", status: "unknown", note: "缺少出口国家信息" });
  } else {
    const same = reg && reg.toUpperCase() === String(eg.country).toUpperCase();
    rows.push({ key: "lang", label: "系统语言", value: net.locale || "未知", expect: countryName(eg.country), status: same ? "match" : "hint", note: same ? "语言地区与出口国家一致" : "语言地区与出口国家不同（英文系统/外派属正常，仅提示，不计入不一致）" });
  }

  if (eg) {
    rows.push({ key: "ip", label: "出口 IP", value: eg.ip + " · " + countryName(eg.country) + (eg.city ? " " + eg.city : ""), expect: eg.org || "", status: "info", note: "来源 " + (eg.source || "geo API") });
  } else {
    rows.push({ key: "ip", label: "出口 IP", value: "未取得", expect: "", status: "unknown", note: "多个查询源均不可达" });
  }

  if (dnsGeo) {
    const same = eg && dnsGeo.country && eg.country && String(dnsGeo.country).toUpperCase() === String(eg.country).toUpperCase();
    if (eg && dnsGeo.country && eg.country && !same) mismatch++;
    rows.push({ key: "dns", label: "DNS 出口", value: dnsGeo.ip + " · " + (countryName(dnsGeo.country)) + (dnsGeo.org ? " " + dnsGeo.org : ""), expect: eg ? countryName(eg.country) : "—", status: eg && dnsGeo.country ? (same ? "match" : "mismatch") : "unknown", note: eg && dnsGeo.country && !same ? "DNS 与出口不在同一国家：可能 DNS 泄漏或分流不一致" : "DNS 与出口归属一致或未知" });
  } else {
    rows.push({ key: "dns", label: "DNS 出口", value: (net.dns || []).slice(0, 2).join(", ") || "未知", expect: "", status: "unknown", note: "未取得 DNS 服务器归属地" });
  }

  return { rows: rows, mismatch: mismatch, at: Date.now() };
}

module.exports = { buildConsistency, offsetOf };
