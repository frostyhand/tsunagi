// A second reader for order-late-arrival-v0 (SPEC.md beside this file). Node 20+, no packages.
//
//   node reader.mjs CASE.json                 one case, prints its answer
//   node reader.mjs --batch IN.json OUT.json   a TSUNAGI batch: IN is [{"name", "case"}], OUT is {name: answer}
import { createPublicKey, verify } from "node:crypto";
import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const PREFIX = "order-late-arrival-v0 ";
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isText = (v) => typeof v === "string";
const must = (ok, why) => { if (!ok) throw new Error(why); };

// seconds since 1970, or null when v is not a time of SPEC.md's form
function clock(v) {
  if (!isText(v) || v.length !== 20 || !/^[1-9][0-9]{3}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(v)) return null;
  const ms = Date.parse(v);
  if (Number.isNaN(ms) || new Date(ms).toISOString() !== v.slice(0, 19) + ".000Z") return null;   // 30 February, 24:00:00
  return ms / 1000;
}

// canonical JSON, written member by member: a new object with sorted keys would put names like "10" first
function canon(v) {
  if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
  if (isObject(v)) return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
  return JSON.stringify(v);
}

// what the store signed about this key
function said(c) {
  const by = c.store_key, hex = by.ed25519_public_hex;
  must(Array.isArray(c.answers), "answers is not a list");
  return c.answers.filter((a) => {
    if (!isObject(a) || !isObject(a.payload)) return false;
    const p = a.payload, sig = a.sig_hex;
    if (!["receipt", "lookup", "canceled"].includes(p.type) || !isText(p.kid) || p.kid !== by.kid) return false;
    if (!isText(sig) || sig.length !== 128 || !/^[0-9a-f]{128}$/.test(sig) || !isText(hex) || hex.length !== 64 || !/^[0-9a-f]{64}$/.test(hex)) return false;
    try {
      const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(hex, "hex").toString("base64url") }, format: "jwk" });
      return verify(null, Buffer.from(PREFIX + p.type + "\n" + canon(p), "utf8"), key, Buffer.from(sig, "hex"));
    } catch { return false; }   // a key that is no key signs nothing
  }).map((a) => a.payload).filter((p) => isText(p.order_key) && p.order_key === c.order.order_key);
}

function agent(c) {
  must([c.until_is_kept, c.can_ask, c.can_cancel].every((v) => typeof v === "boolean"), "until_is_kept, can_ask or can_cancel is not true or false");
  must(c.approval === "stands" || c.approval === "withdrawn", "no such approval");
  must(Array.isArray(c.attempts), "attempts is not a list");
  for (const a of c.attempts) {
    must(["sent", "timeout", "not_sent"].includes(a.transport), "no such transport");
    must(a.valid_until === null || clock(a.valid_until) !== null, "a valid_until that is not a time");
  }
  // Each request that left is a way an order can still come about. A way is shut when the store has canceled the key, or when it
  // was asked after the end of that request, keeps to such ends, and had nothing.
  const heard = said(c), ways = c.attempts.filter((a) => a.transport !== "not_sent").map((a) => a.valid_until);
  const bought = heard.some((p) => (p.type === "receipt" && isText(p.items_digest) && p.items_digest === c.order.items_digest)
    || (p.type === "lookup" && p.state === "accepted"));
  const canceled = heard.some((p) => p.type === "canceled");
  const nothingAt = heard.filter((p) => p.type === "lookup" && p.state === "none").map((p) => clock(p.as_of)).filter((t) => t !== null);
  const shut = (until) => canceled || (c.until_is_kept && until !== null && nothingAt.some((t) => t > clock(until)));
  if (bought) return { outcome: "accepted", final_after: null, next: "tell_bought" };
  if (ways.every(shut)) return { outcome: "never", final_after: null, next: c.approval === "stands" ? "new_order" : "tell_not_bought" };
  const ends = c.until_is_kept && !ways.includes(null) ? ways.reduce((x, y) => (clock(x) >= clock(y) ? x : y)) : null;
  const next = c.approval === "stands" ? "same_key_only" : c.can_cancel ? "cancel" : c.can_ask ? "ask" : "leave_open";
  return { outcome: "open", final_after: ends, next };
}

const ABOUT = new Map([["accepted", "accepted"], ["running", "open"], ["canceled", "never"]]);

function store(c) {
  const m = c.message, at = clock(m.decided_at), isOrder = m.kind === "order";
  must(typeof c.until_is_kept === "boolean" && isText(m.order_key) && at !== null && (isOrder || m.kind === "cancel"), "not a message this store can decide about");
  must(!isOrder || (isText(m.items_digest) && (m.valid_until === null || clock(m.valid_until) !== null)), "an order without items, or whose valid_until cannot be read");
  must(Array.isArray(c.record), "record is not a list");
  const held = c.record.filter((r) => isObject(r) && r.order_key === m.order_key);
  must(held.length < 2, "the record holds the key twice");
  const reply = (outcome, next) => ({ outcome, final_after: null, next });
  if (held.length === 0) {
    if (!isOrder) return reply("never", "close_key");
    return reply("open", c.until_is_kept && m.valid_until !== null && clock(m.valid_until) < at ? "refuse" : "take");
  }
  const [{ state, items_digest: items }] = held;
  must(ABOUT.has(state), "no such state");
  if (!isOrder) return reply(ABOUT.get(state), "say_" + state);
  if (state === "canceled" || items !== m.items_digest) return reply(ABOUT.get(state), "refuse");
  return reply(ABOUT.get(state), state === "accepted" ? "first_answer" : "still_running");
}

export function read(c) {
  must(isObject(c), "not a case");
  if (c.role === "agent") return agent(c);
  if (c.role === "store") return store(c);
  throw new Error("no such role");
}

const args = process.argv.slice(2);
const direct = process.argv[1] !== undefined && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
if (direct && args[0] === "--batch" && args.length === 3) {
  const out = {};
  for (const b of JSON.parse(readFileSync(args[1], "utf8"))) {
    try { out[b.name] = read(b.case); } catch (e) { out[b.name] = { error: String(e).slice(0, 160) }; }
  }
  writeFileSync(args[2], JSON.stringify(out, null, 1));
} else if (direct && args.length === 1) {
  console.log(JSON.stringify(read(JSON.parse(readFileSync(args[0], "utf8")))));
} else if (direct) {
  console.error("usage: node reader.mjs CASE.json | node reader.mjs --batch IN.json OUT.json");
  process.exit(2);
}
