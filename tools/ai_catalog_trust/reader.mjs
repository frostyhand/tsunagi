// A second reader of ai-catalog-trust-v0, written from the AI Catalog specification at 579333f (SPEC.md), without reader.py.
//
//     node tools/ai_catalog_trust/reader.mjs --batch IN OUT
//
// IN holds [{"name", "case"}] without the expected answers. OUT gets {"<name>": answer}. When a member stands twice it keeps
// the last one, which the specification allows; reader.py refuses such a document, which it allows as well.
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const JWS_TYPE = { manifest: "ai-catalog-trust-manifest+jws", catalog: "ai-catalog+jws" };
const HEX = { sha256: 64, sha384: 96, sha512: 128 };

class Refused extends Error {}
const refuse = (why) => { throw new Refused(why); };
const has = (o, k) => Object.hasOwn(o, k);
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const get = (o, k) => (isObject(o) && has(o, k) ? o[k] : undefined);

function text(o, k) {
  const v = get(o, k);
  if (typeof v !== "string" || v === "") refuse(`${k} is not a text`);
  return v;
}

function json(s) {
  try {
    return JSON.parse(s);
  } catch {
    return refuse("not JSON");
  }
}

// RFC 8785. JSON.stringify already prints numbers and strings the way it asks; what it hides are values that have no such form.
function jcs(v) {
  if (typeof v === "number" && !Number.isFinite(v)) refuse("a number that is not a finite double");
  if (typeof v === "string" && !v.isWellFormed()) refuse("half a surrogate pair");
  if (Array.isArray(v)) return `[${v.map(jcs).join(",")}]`;
  if (isObject(v)) return `{${Object.keys(v).sort().map((k) => `${jcs(k)}:${jcs(v[k])}`).join(",")}}`;
  return JSON.stringify(v);
}

function without(o, ...names) {
  const copy = Object.create(null);
  for (const k of Object.keys(o)) if (!names.includes(k)) copy[k] = o[k];
  return copy;
}

// The bytes of an unpadded base64url text, or a refusal: Buffer alone would skip what does not belong there.
function bytes(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]+$/.test(s) || s.endsWith("\n") || s.length % 4 === 1) refuse("not base64url");
  return Buffer.from(s, "base64url");
}

// An RFC 3339 time in nanoseconds since 1970, with every digit of its fraction that a nanosecond can hold.
function when(s) {
  const m = /^(\d{4})-(\d\d)-(\d\d)[Tt](\d\d):(\d\d):(\d\d)(?:\.(\d+))?(?:[Zz]|([+-])(\d\d):(\d\d))$/.exec(s);
  if (!m || s.endsWith("\n")) refuse("not an RFC 3339 time");
  const [y, mo, d, h, mi, se] = m.slice(1, 7).map(Number);
  const at = new Date(0);
  at.setUTCFullYear(y, mo - 1, d);
  at.setUTCHours(h, mi, se);
  if (at.getUTCMonth() !== mo - 1 || at.getUTCDate() !== d || h > 23 || mi > 59 || se > 59) refuse("no such time");
  const [oh, om] = [Number(m[9] ?? 0), Number(m[10] ?? 0)];
  if (oh > 23 || om > 59) refuse("no such offset");
  const shift = (oh * 60 + om) * 60000 * (m[8] === "-" ? -1 : 1);
  return BigInt(at.getTime() - shift) * 1000000n + BigInt((m[7] ?? "").slice(0, 9).padEnd(9, "0"));
}

function matches(digest, content) {
  const [name, hex, ...rest] = typeof digest === "string" ? digest.split(":") : [];
  if (rest.length || !has(HEX, name) || !/^[0-9a-f]+$/.test(hex ?? "") || hex.length !== HEX[name]) refuse("not a digest this reader accepts");
  return createHash(name).update(content).digest("hex") === hex;
}

function rootDomain(domain) {
  const labels = domain.split(".");
  if (domain.length > 253 || !labels.every((l) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l) && !l.endsWith("\n"))) return false;
  try {
    return new URL(`https://${domain}/`).hostname === domain && !/^\d+$/.test(labels.at(-1));   // a URL turns every way to write an IPv4 address into digits
  } catch {
    return false;
  }
}

function publisherDid(identifier) {
  const m = /^urn:air:([^:]+):([^:]+)(?::([^:]+))?$/.exec(identifier);
  return m && rootDomain(m[1]) ? `did:web:${m[1]}` : undefined;
}

function keyFor(served, signer, kid) {
  const url = `https://${signer.slice("did:web:".length)}/.well-known/did.json`;
  if (get(served, url) === undefined) refuse("the DID document cannot be fetched");
  const doc = json(served[url]);
  if (get(doc, "id") !== signer) refuse("a DID document about somebody else");
  const full = (id) => (typeof id === "string" && id[0] === "#" ? signer + id : id);
  const list = (k) => (Array.isArray(get(doc, k)) ? doc[k] : []);
  const methods = list("verificationMethod").filter((m) => full(get(m, "id")) === kid);
  let may = false;
  for (const a of list("assertionMethod")) {
    if (full(isObject(a) ? get(a, "id") : a) !== kid) continue;
    may = true;
    if (isObject(a)) methods.push(a);
  }
  if (!may) refuse("the key may not assert");
  if (methods.length !== 1) refuse("not exactly one method with this id");
  if (get(methods[0], "controller") !== signer) refuse("somebody else controls the key");
  const k = get(methods[0], "publicKeyJwk");
  if (get(k, "kty") !== "EC" || get(k, "crv") !== "P-256" || has(k, "d")) refuse("not a public P-256 key");
  if ((has(k, "alg") && k.alg !== "ES256") || (has(k, "use") && k.use !== "sig")) refuse("a key for something else");
  if (has(k, "key_ops") && !(Array.isArray(k.key_ops) && k.key_ops.includes("verify"))) refuse("a key that may not verify");
  if (bytes(k.x).length !== 32 || bytes(k.y).length !== 32) refuse("coordinates of another length");
  try {
    return createPublicKey({ key: { kty: "EC", crv: "P-256", x: k.x, y: k.y }, format: "jwk" });
  } catch {
    return refuse("not a point on the curve");
  }
}

function authenticate(kind, object, served, now) {
  const sig = get(object, "signature");
  if (!isObject(sig)) refuse("no signature");
  if (sig.profile !== "did-web-v1") refuse("another profile");
  const signer = text(sig, "signer");
  if (!signer.startsWith("did:web:") || !rootDomain(signer.slice(8))) refuse("not a root did:web DID");
  if (when(text(sig, "issuedAt")) > now) refuse("not yet issued");
  if (has(sig, "expiresAt") && when(text(sig, "expiresAt")) <= now) refuse("ended");
  const [head, middle, tail, ...more] = text(sig, "jws").split(".");
  if (middle !== "" || tail === undefined || more.length) refuse("not a detached compact JWS");
  const header = json(new TextDecoder("utf-8").decode(bytes(head)));
  if (get(header, "alg") !== "ES256") refuse("another algorithm");
  if (get(header, "typ") !== JWS_TYPE[kind]) refuse("another typ");
  // "crit" is here because this reader understands no critical parameter
  for (const name of ["jku", "jwk", "x5u", "x5c", "b64", "crit"]) if (has(header, name)) refuse(`${name} in the header`);
  const kid = get(header, "kid");
  if (typeof kid !== "string" || !kid.startsWith(`${signer}#`) || !/^[^#]+$/.test(kid.slice(signer.length + 1))) refuse("a kid that is not the signer and a fragment");
  const payload = without(object, "additionalSignatures");
  payload.signature = without(sig, "jws");
  const input = `${head}.${Buffer.from(jcs(payload), "utf8").toString("base64url")}`;
  const raw = bytes(tail);
  const key = { key: keyFor(served, signer, kid), dsaEncoding: "ieee-p1363" };
  if (raw.length !== 64 || !verify("sha256", Buffer.from(input), key, raw)) refuse("the signature does not verify");
  return signer;
}

function endorses(entry, manifest, served, now) {
  const signer = authenticate("manifest", manifest, served, now);
  if (manifest.contributor !== signer) refuse("signed by somebody else than the contributor");
  const { subject } = manifest;
  if (!isObject(subject)) refuse("no subject");
  if (text(subject, "identifier") !== entry.identifier || text(subject, "type") !== entry.type) refuse("another artifact");
  for (const k of ["version", "digest"]) if (has(subject, k) !== has(entry, k) || subject[k] !== entry[k]) refuse(`another ${k}`);
  if (has(subject, "url")) {
    if (subject.url !== entry.url || !/^https:\/\/./.test(subject.url)) refuse("another url");
  } else if (!has(subject, "digest")) refuse("bound to nothing");
  if (has(subject, "digest")) {
    const content = has(entry, "data") ? jcs(entry.data) : get(served, entry.url);
    if (content === undefined) refuse("the artifact cannot be fetched");
    if (!matches(entry.digest, content)) refuse("another artifact");
  }
  return publisherDid(entry.identifier) === signer ? "publisher" : "contributor";
}

const attempt = (f, otherwise) => {
  try {
    return f();
  } catch (e) {
    if (e instanceof Refused) return otherwise;
    throw e;
  }
};

export function read(c) {
  const now = when(c.now);
  const catalog = attempt(() => json(c.catalog), null);
  if (c.group === "catalog") {
    const operator = () => authenticate("catalog", catalog, c.served, now) === get(get(catalog, "host"), "identifier");
    return { catalog: attempt(operator, false) ? "operator" : "none" };
  }
  if (catalog === null) return { manifests: "refused" };
  const entry = catalog.entries[0];
  const words = entry.trustManifests.map((m) => attempt(() => endorses(entry, m, c.served, now), "none"));
  if (c.group === "endorsement") return { manifests: words };
  const map = (v) => (isObject(v) ? v : {});
  const chosen = map(get(entry.trustManifests[0].subject, "extensionDigests"));
  const extensions = {};
  for (const k of c.ask) {
    if (!has(chosen, k)) extensions[k] = "not_selected";
    else {
      const there = words[0] !== "none" && has(map(entry.extensions), k);
      extensions[k] = there && attempt(() => matches(chosen[k], jcs(entry.extensions[k])), false) ? "match" : "failed";
    }
  }
  return { manifests: words, extensions };
}

if (process.argv[2] === "--batch" && process.argv.length === 5) {
  const batch = JSON.parse(readFileSync(process.argv[3], "utf8"));
  writeFileSync(process.argv[4], JSON.stringify(Object.fromEntries(batch.map((b) => [b.name, read(b.case)]))));
} else if (process.argv[1]?.endsWith("reader.mjs")) {
  console.error("usage: reader.mjs --batch IN OUT");
  process.exit(2);
}
