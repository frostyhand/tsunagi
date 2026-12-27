// Harness around terms-frozen-4.cjs (unchanged), for cross.py and selftest.py. Node.js, no packages, no network. MIT.
//   node mine.cjs <reader.cjs> dump             our cases as JSON
//   node mine.cjs <reader.cjs> assess <in.json> our assess() on the mapped cases of another fixture
//   node mine.cjs - jcs <in.jsonl>              sorted keys, no spaces (RFC 8785 for strings and integers), and its SHA-256.
//                                               Written member by member, so "10" comes before "2" as RFC 8785 asks.
const fs = require('fs'), path = require('path'), Module = require('module');
const { createHash } = require('node:crypto');
const [reader, mode, input] = process.argv.slice(2);
const log = console.log;
if (mode === 'jcs') {
  const canon = v => Array.isArray(v) ? '[' + v.map(canon).join(',') + ']' : v && typeof v === 'object' ? '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}' : JSON.stringify(v);
  log(JSON.stringify(fs.readFileSync(input, 'utf8').split('\n').filter(Boolean).map(l => {
    const s = canon(JSON.parse(l));
    return { d: createHash('sha256').update(s, 'utf8').digest('hex'), s: Buffer.from(s, 'utf8').toString('hex') };
  })));
  return;
}
const printed = [];
console.log = (...a) => printed.push(a.join(' '));
const file = path.join(__dirname, reader);
const m = new Module(file); m.filename = file; m.paths = [];
m._compile(fs.readFileSync(file, 'utf8') + "\nmodule.exports = { cases, assess, digest, T, M: typeof M === 'undefined' ? undefined : M };\n", file);
console.log = log;
const { cases, assess, digest, T, M } = m.exports;
const nul = v => (v === undefined ? null : v);
if (mode === 'dump') {
  log(JSON.stringify({ own_run: printed, cases: cases.map(([name, r, e, live, want]) => {
    const cands = [r.terms, T, M, { ...T, token: 'X' }].filter(Boolean);
    const st = r.sent === undefined ? null : (cands.find(c => digest(c) === r.sent) || 'NO_PREIMAGE');
    return { name, record: { attempt: r.attempt, terms: r.terms, sent: nul(r.sent) }, sent_terms: st, evidence: nul(e), want, ours: assess(r, e, live) };
  }) }));
} else if (mode === 'assess') {
  log(JSON.stringify(JSON.parse(fs.readFileSync(input, 'utf8')).map(c => ({ name: c.name, ours: assess(
    { attempt: 'A', terms: c.observed_terms, sent: c.approved_terms === null ? undefined : digest(c.approved_terms) },
    c.evidence === null ? undefined : c.evidence, undefined) }))));
} else { log('mode?'); process.exit(2); }
