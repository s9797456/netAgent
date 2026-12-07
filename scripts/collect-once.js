const { collect } = require('../src/collector');
collect({}, {}).then(function (s) {
  console.log(JSON.stringify(s, null, 2).slice(0, 4000));
  console.log('--- summary ---');
  console.log('gw', s.net.gateway, 'iface', s.net.iface, 'dns', s.net.dns.slice(0,3).join(','));
  console.log('dur', s.durMs + 'ms');
  Object.keys(s.probes).forEach(function (k) { const p = s.probes[k]; console.log(k, p.ok ? 'ok' : 'FAIL', p.ms != null ? p.ms + 'ms' : '', p.loss != null ? 'loss ' + p.loss + '%' : '', p.status || p.err || ''); });
  console.log('apps', s.apps.map(function (a) { return a.name + ':' + a.total + ' ' + JSON.stringify(a.states); }).join(' | '));
  console.log('appLogs counts', JSON.stringify(s.appLogs.counts));
  console.log('samples', s.appLogs.samples.slice(0, 3).map(function (x) { return x.app + '/' + x.cat + ': ' + x.line.slice(0, 80); }));
}).catch(function (e) { console.error('COLLECT FAIL', e); process.exit(1); });
