// A second reader for order-record-holder-v0 (SPEC.md beside this file). Node 20+, no packages.
//
//   node reader.mjs CASE.json                 one case, prints its answer
//   node reader.mjs --batch IN.json OUT.json   a TSUNAGI batch: IN is [{"name", "case"}], OUT is {name: answer}
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const hexed = (v, digits) => typeof v === "string" && v.length === digits && /^[0-9a-f]+$/.test(v);

// what one returned copy is worth, and the digest of its bytes
function weigh(reply, key, named) {
  const text = reply.bytes_base64;
  const raw = typeof text === "string" ? Buffer.from(text, "base64") : null;
  if (raw === null || raw.toString("base64") !== text || !hexed(reply.sig_hex, 128)) return ["invalid", null];
  let good = false;
  try {
    const k = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(key, "hex").toString("base64url") }, format: "jwk" });
    good = verify(null, raw, k, Buffer.from(reply.sig_hex, "hex"));
  } catch { /* a key that is no key signs nothing */ }
  if (!good) return ["invalid", null];
  const digest = createHash("sha256").update(raw).digest("hex");
  return [named === null || digest === named ? "valid" : "other", digest];
}

export function read(c) {
  const key = c.signer.ed25519_public_hex, named = c.named_sha256;
  if (!hexed(key, 64) || !(named === null || hexed(named, 64)) || !Array.isArray(c.replies)) throw new Error("not a case");
  let holder = 0, copy = 0;
  const valid = new Set();
  for (const r of c.replies) {
    const said = isObject(r) ? ["no_answer", "not_found", "returned"].indexOf(r.reply) : -1;
    if (said < 0) throw new Error("no such reply");
    holder = Math.max(holder, said);
    if (said !== 2) continue;
    const [worth, digest] = weigh(r, key, named);
    copy = Math.max(copy, ["none", "invalid", "other", "valid"].indexOf(worth));
    if (worth === "valid") valid.add(digest);
  }
  if (valid.size > 1) copy = 2;   // two signed records, and nobody wrote down which one counts
  return {
    holder: ["no_answer", "not_found", "returned"][holder],
    copy: ["none", "invalid", "other", "valid"][copy],
    record: copy === 3 ? "shown" : "unknown",
    next: copy === 3 ? "use_it" : "ask_again",
  };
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
