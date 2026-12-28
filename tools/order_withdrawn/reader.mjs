// A second reader for order-withdrawn-v0 (SPEC.md beside this file). Node 20+, no packages.
//
//   node reader.mjs CASE.json                 one case, prints its answer
//   node reader.mjs --batch IN.json OUT.json   a TSUNAGI batch: IN is [{"name", "case"}], OUT is {name: answer}
import { createPublicKey, verify } from "node:crypto";
import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const PREFIX = "order-withdrawn-v0 ";
const LONGEST = 100 * 366 * 86400;
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isText = (v) => typeof v === "string";

// seconds since 1970, or null when v is not a time of SPEC.md's form
function clock(v) {
  if (!isText(v) || !/^[1-9][0-9]{3}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(v) || v.length !== 20) return null;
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

// what `signer` signed as one of `types`, in the order of the list
function* from(list, signer, types) {
  if (!Array.isArray(list) || !isObject(signer)) throw new Error("not a case");
  for (const item of list) {
    if (!isObject(item) || !isObject(item.payload)) continue;
    const p = item.payload, hex = signer.ed25519_public_hex;
    if (!isText(p.type) || !types.includes(p.type) || !isText(p.kid) || p.kid !== signer.kid) continue;
    if (!isText(item.sig_hex) || !/^[0-9a-f]{128}$/.test(item.sig_hex) || item.sig_hex.length !== 128) continue;
    if (!isText(hex) || !/^[0-9a-f]{64}$/.test(hex) || hex.length !== 64) continue;
    let good = false;
    try {
      const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(hex, "hex").toString("base64url") }, format: "jwk" });
      good = verify(null, Buffer.from(PREFIX + p.type + "\n" + canon(p), "utf8"), key, Buffer.from(item.sig_hex, "hex"));
    } catch { /* a key that is no key signs nothing */ }
    if (good) yield p;
  }
}

function approvalAt(c, at) {
  const n = c.bound_seconds, age = c.max_age_seconds;
  for (const v of [n, age]) if (v !== null && !(typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= LONGEST)) throw new Error("no such number of seconds");
  const about = [...from(c.withdrawals, c.customer_key, ["withdrawal"])]
    .filter((p) => isText(p.approval_id) && p.approval_id === c.approval.approval_id).map((p) => clock(p.withdrawn_at));
  if (about.some((t) => t !== null && t + (n ?? 0) <= at)) return "withdrawn";
  if (about.length) return about.includes(null) ? "unclear" : "withdrawing";
  // An empty list is worth what its source said, and only for the time the source said it for. A withdrawal made right after
  // that time, which nobody has told this reader of, is in effect one bound later.
  const until = clearUntil(c);
  return until !== null && until + Math.min(n ?? 0, age ?? LONGEST) >= at ? "stands" : "unchecked";
}

// the time up to which it is established that there is no withdrawal this reader does not hold, null when nothing is
function clearUntil(c) {
  const source = c.withdrawal_source, seen = c.withdrawals_seen;
  if (source === undefined || seen === undefined) throw new Error("not a case");
  if (source === "self") return Infinity;
  if (!isObject(source) || !isObject(seen)) return null;
  const [p] = from([seen.answer], source, ["withdrawal_list"]);
  if (!p || p.approval_id !== c.approval.approval_id || !isText(p.approval_id) || p.count !== 0) return null;
  const asOf = clock(p.as_of), asked = clock(seen.asked_at);
  return asOf !== null && asked !== null && asOf <= asked ? asOf : null;
}

// what the customer has last been told about this order: that it is open (true), how it ended (false), or nothing yet
const TOLD = new Map([["open", true], ["settled", false], ["nothing", undefined]]);

function agent(c) {
  const now = clock(c.now), { order_key: key, items_digest: items } = c.approval;
  if (now === null || typeof c.can_ask !== "boolean" || !TOLD.has(c.told) || !Array.isArray(c.attempts)) throw new Error("not a case for an agent");
  const went = c.attempts.filter((a) => a.transport === "sent" || a.transport === "timeout").map((a) => clock(a.sent_at));
  if (went.includes(null)) throw new Error("an attempt that left the agent has no time");
  const seen = { accepted: false, none: went.length === 0, refused: false };
  for (const p of from(c.answers, c.store_key, ["receipt", "refusal", "lookup"])) {
    if (!isText(p.order_key) || p.order_key !== key) continue;
    if (p.type === "lookup") {
      const asOf = clock(p.as_of);
      if (p.found === true) seen.accepted = true;
      if (p.found === false && asOf !== null && went.every((t) => t < asOf)) seen.none = true;
      continue;
    }
    if (!isText(p.items_digest) || p.items_digest !== items) continue;
    if (p.type === "receipt") seen.accepted = true;
    const at = clock(p.refused_at);
    if (p.type === "refusal" && at !== null && went.every((t) => t <= at)) seen.refused = true;
  }
  const outcome = seen.accepted ? "accepted" : seen.none ? "not_accepted" : seen.refused ? "refused" : "unknown";
  const approval = approvalAt(c, now), open = outcome === "unknown", said = TOLD.get(c.told);
  if (approval === "stands") {
    const buys = open || outcome === "not_accepted";
    return { approval, outcome, next: !buys ? "nothing" : open && c.can_ask ? "ask_first" : "send_same_key" };
  }
  if (approval === "unchecked") return { approval, outcome, next: outcome === "accepted" || outcome === "refused" ? "nothing" : "check_approval" };
  // The customer has said no: nothing is sent. What is left is to ask, and to say what the customer has not been told yet.
  const say = open !== said, ask = open && c.can_ask;
  return { approval, outcome, next: say ? (ask ? "tell_and_ask" : open ? "tell_customer" : "tell_result") : ask ? "ask" : "nothing" };
}

function store(c) {
  const { order_key: key, items_digest: items, received_at: at } = c.request;
  if (clock(at) === null || !isText(key) || !isText(items) || !Array.isArray(c.record)) throw new Error("not a request");
  const held = c.record.filter((r) => isObject(r) && r.order_key === key);
  if (held.length > 1) throw new Error("the record holds the key twice");
  const approval = approvalAt(c, clock(at));
  if (!held.length) return { approval, outcome: "not_accepted", next: { stands: "take", unchecked: "check_approval" }[approval] ?? "refuse" };
  const outcome = new Map([["accepted", "accepted"], ["refused", "refused"], ["running", "unknown"]]).get(held[0].result);
  if (!outcome) throw new Error("no such result");
  if (held[0].items_digest !== items) return { approval, outcome, next: "refuse" };
  return { approval, outcome, next: outcome === "unknown" ? "still_running" : "first_answer" };
}

export function read(c) {
  if (!isObject(c) || !isObject(c.approval)) throw new Error("not a case");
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
