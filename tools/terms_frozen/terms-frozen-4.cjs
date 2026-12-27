// Terms changed after dispatch, fourth version. Node.js, no packages, no network. MIT.
// "sent" is the digest that left with the request, so the other side holds it too.
// The digest covers the whole terms object, written as RFC 8785 (sorted keys, no spaces).
// An amount of zero or less never settles, and terms that hold an unpaired surrogate are refused before any digest is made,
// because RFC 8785 section 3.2.2.2 makes them an error and writers do not agree on their bytes.
// New in this version: the digest text is written member by member. A JavaScript object puts names like "2" and "10" first and
// in number order whatever order they were added in, so sorting the keys into a new object is not RFC 8785 section 3.2.3.
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const canon = v => Array.isArray(v) ? '[' + v.map(canon).join(',') + ']' : v && typeof v === 'object' ? '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}' : JSON.stringify(v);
const digest = t => createHash('sha256').update(canon(t), 'utf8').digest('hex');
const PAID = ['chain', 'destination', 'payer', 'token']; // what the payment must match, besides the amount
const LONE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const wellFormed = v => typeof v === 'string' ? !LONE.test(v) : Array.isArray(v) ? v.every(wellFormed) : v && typeof v === 'object' ? Object.entries(v).every(([k, x]) => !LONE.test(k) && wellFormed(x)) : true;

function assess(record, evidence, live) { // live: the terms as they are now. Never read.
  if (!record || !record.terms || !evidence) return 'unknown';
  if (evidence.attempt !== record.attempt || evidence.finality !== 'finalized') return 'unknown';
  if (!wellFormed(record.terms)) return 'unknown';
  if (digest(record.terms) !== record.sent) return 'unknown';
  const t = record.terms;
  if (!PAID.every(k => evidence[k] === t[k])) return 'unknown';
  if (!Number.isSafeInteger(t.amount) || !Number.isSafeInteger(evidence.amount)) return 'unknown';
  if (t.amount <= 0 || evidence.amount <= 0) return 'unknown';
  if (t.mode === 'exact') return evidence.amount === t.amount ? 'settled' : 'unknown';
  if (t.mode === 'minimum') return evidence.amount >= t.amount ? 'settled' : 'unknown';
  return 'unknown'; // the mode is declared in the terms, never assumed by the reader
}

const T = { payer: 'P', destination: 'D', token: 'T', chain: 'C', amount: 12, mode: 'exact', revision: 1 };
const M = { ...T, mode: 'minimum' };
const R = { attempt: 'A', terms: T, sent: digest(T) };
const RM = { attempt: 'A', terms: M, sent: digest(M) };
const rec = t => ({ attempt: 'A', terms: t, sent: digest(t) });
const E = { payer: 'P', destination: 'D', token: 'T', chain: 'C', amount: 12, attempt: 'A', finality: 'finalized' };
const cases = [
  ['nothing changed', R, E, T, 'settled'],
  ['price raised after dispatch', R, E, { ...T, amount: 13 }, 'settled'],
  ['price lowered after dispatch', R, E, { ...T, amount: 11 }, 'settled'],
  ['new destination after dispatch', R, E, { ...T, destination: 'X' }, 'settled'],
  ['offer withdrawn after dispatch', R, E, undefined, 'settled'],
  ['same terms, other key order', { ...R, terms: { revision: 1, mode: 'exact', amount: 12, token: 'T', chain: 'C', payer: 'P', destination: 'D' } }, E, T, 'settled'],
  ['payment fits only the new price', R, { ...E, amount: 13 }, { ...T, amount: 13 }, 'unknown'],
  ['payment fits only the new destination', R, { ...E, destination: 'X' }, { ...T, destination: 'X' }, 'unknown'],
  ['own copy edited to fit the payment', { ...R, terms: { ...T, amount: 13 } }, { ...E, amount: 13 }, { ...T, amount: 13 }, 'unknown'],
  ['no digest went out', { ...R, sent: undefined }, E, T, 'unknown'],
  ['digest of other terms went out', { ...R, sent: digest({ ...T, token: 'X' }) }, E, T, 'unknown'],
  ['record of another attempt', { ...R, attempt: 'B' }, E, T, 'unknown'],
  ['paid on another chain', R, { ...E, chain: 'X' }, T, 'unknown'],
  ['paid by somebody else', R, { ...E, payer: 'X' }, T, 'unknown'],
  ['not final yet', R, { ...E, finality: 'confirmed' }, T, 'unknown'],
  // new in this version
  ['paid in another token', R, { ...E, token: 'X' }, T, 'unknown'],
  ['own copy at another revision, same payment fields', { ...R, terms: { ...T, revision: 2 } }, E, T, 'unknown'],
  ['minimum, paid more', RM, { ...E, amount: 13 }, M, 'settled'],
  ['minimum, paid less', RM, { ...E, amount: 11 }, M, 'unknown'],
  ['own copy switched to minimum to fit an overpayment', { ...R, terms: M }, { ...E, amount: 13 }, M, 'unknown'],
  ['no mode declared', (t => ({ attempt: 'A', terms: t, sent: digest(t) }))({ payer: 'P', destination: 'D', token: 'T', chain: 'C', amount: 12, revision: 1 }), E, T, 'unknown'],
  ['minimum, amount written as text', RM, { ...E, amount: '13' }, M, 'unknown'],
  // new in the third version
  ['exact, amount zero on both sides', rec({ ...T, amount: 0 }), { ...E, amount: 0 }, { ...T, amount: 0 }, 'unknown'],
  ['exact, amount below zero on both sides', rec({ ...T, amount: -1 }), { ...E, amount: -1 }, { ...T, amount: -1 }, 'unknown'],
  ['minimum of zero, nothing paid', rec({ ...M, amount: 0 }), { ...E, amount: 0 }, { ...M, amount: 0 }, 'unknown'],
  ['minimum below zero, a real payment', rec({ ...M, amount: -1 }), { ...E, amount: 12 }, { ...M, amount: -1 }, 'unknown'],
  ['minimum, payment below zero', RM, { ...E, amount: -12 }, M, 'unknown'],
  ['unpaired surrogate in a value of the terms', rec({ ...T, note: 'a\uD800b' }), E, T, 'unknown'],
  ['unpaired surrogate in a key of the terms', rec({ ...T, ['k\uDC00']: 1 }), E, T, 'unknown'],
  ['a full pair above U+FFFF is fine', rec({ ...T, note: 'a\uD83D\uDE00b' }), E, T, 'settled'],
  // new in the fourth version: here "sent" was written by another program (Python, keys by UTF-16 code units), not by this one
  ['names that look like numbers', { attempt: 'A', terms: { ...T, 2: 'two', 10: 'ten' }, sent: '692ba3b5fecfdd4d1199b28401abf17bbcbe6fc5e4640449612d5496803e2120' }, E, T, 'settled'],
  ['the same, one level down', { attempt: 'A', terms: { ...T, lines: { 3: 3, 20: 2, 100: 1 } }, sent: 'be4304026608e642bb8c39b375517dca2b45968390fea975d241b37c0cbda575' }, E, T, 'settled'],
  ['one name above U+FFFF, one just below it', { attempt: 'A', terms: { ...T, '\uE000': 1, '\uD83D\uDE00': 2 }, sent: '19cd8584376b1a45ca985009b9976143b1fd49f4cad2a53cbd5ea84ab979b983' }, E, T, 'settled'],
];
for (const [name, r, e, live, want] of cases) assert.equal(assess(r, e, live), want, name);
console.log(cases.length + '/' + cases.length + ' passed');
