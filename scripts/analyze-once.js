const { collect } = require('../src/collector');
const { analyze, LAYERS } = require('../src/analyzer');
(async function () {
  const s = await collect({}, {});
  const history = [];
  const a = analyze(s, history, {});
  console.log('verdict:', a.verdict.title, '|', a.verdict.confidence, '|', a.verdict.detail);
  a.layers.forEach(function (l) { console.log(' ', l.id.padEnd(9), l.status.padEnd(9), l.reason || ''); });
  console.log('evidence:'); (a.verdict.evidence || []).forEach(function (x) { console.log('  -', x); });
  console.log('apps:', s.apps.map(function (x) { return x.name + ':' + x.total; }).join(' '));
  console.log('log meta files:', s.appLogs.meta.files, 'dirs:', s.appLogs.meta.matchedDirs.length);
})().catch(function (e) { console.error(e); process.exit(1); });
