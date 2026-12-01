// Vendored copy of packages/verify/verify.mjs so the monitor
// runs with no sibling packages. Do not edit: run `node scripts/build-action.mjs`
// in the aisourceoftruth repo.

// aisot-verify: check an aisourceoftruth.com export bundle offline.
//
//   node verify.mjs bundle.json [--tokens <dir>] [--policy <file|url>] [--sigstore-root <file>] [--json]
//
// No dependencies, and no network unless --policy names a URL. Node 20 or
// later. For every record in the bundle it checks:
//   1. the body's SHA-256 equals the record digest,
//   2. the ES256 or Ed25519 signature over those exact bytes against the
//      bundled key (the key's type picks the algorithm),
//   3. the RFC 6962 inclusion proof against the bundled daily Merkle root,
//   4. the root's checkpoint text, and that every RFC 3161 token signed the
//      SHA-256 of that checkpoint (its message imprint),
//   5. each token signer's revocation status, from the OCSP response or CRL
//      the registry stored and bundled (timestamps[].revocation_evidence):
//      signed by the signer's issuer, naming the signer, its window reaching
//      genTime. A token labeled qualified must come back good.
//   6. each root's OpenTimestamps proof (.ots): its file digest is the
//      SHA-256 of the checkpoint, and its operations evaluate to the Bitcoin
//      block attestation it claims. It prints the block height and merkle root
//      to compare with that block's header on any Bitcoin node.
//   7. for a SCITT signed statement (profile "statement"), the COSE_Sign1
//      issuer signature (RFC 9052), and its COSE receipt (RFC 9942,
//      RFC9162_SHA256) against the bundled COSE Key Set (scitt_keys).
//   8. for a provenance record with a Sigstore attachment, the bundle's
//      signature, transparency log entries (SET, inclusion proof, checkpoint,
//      entry body) and Fulcio chain against the Sigstore trusted root the
//      export carries (sigstore_trusted_root) or --sigstore-root <file>.
//
//   node verify.mjs --receipt receipt.cose --statement statement.cose --keys scitt-keys.cbor
//
// checks one receipt on its own; the keys file is GET /.well-known/scitt-keys.
//
// With --policy <file|url> (a C2SP tlog-policy file, such as the registry's
// own at /log/policy) it also checks, for every root the bundle relies on,
// that the bundled signed checkpoint is signed by a policy log and co-signed
// by witnesses that meet the policy's quorum. A checkpoint that misses the
// quorum fails, and the report names it. When the policy lists the log's
// ML-DSA-44 key (type 0x06), that signature is checked too where the runtime
// has ML-DSA-44 (Node 24); on older runtimes the report says "not checked" and
// the Ed25519 log signature alone decides.
// With --order mandate-proof.json settlement-proof.json (two answers of
// GET /v1/proofs/inclusion/{digest} at the same ?tree_size=) it checks that a
// mandate record was in the log before the settlement that names it: both
// proofs verify against the one head and the mandate's leaf comes first.
// --early adds the mandate's proof at its first checkpoint, --record the
// settlement's signed bytes, and --policy checks each checkpoint's signatures.
// Exit code 0 when every check passes, 1 otherwise.
//
// What it does not check, and how to: the timestamp authority's own signature
// and certificate chain (pass --tokens <dir> to write each token as a .tsr file
// and run the printed `openssl ts -verify` command against the TSA's CA
// certificate), and that each root matches the public witness repo (open the
// witness_commit_url and compare merkle_root).
//
// This file is the reference verifier for the bundle format "aisot-export-v1"
// and is served by the registry at /v1/export/verify.mjs. Apache-2.0.

import { createHash, createPublicKey, generateKeyPairSync, verify as cryptoVerify, constants as cryptoConstants, webcrypto, X509Certificate } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const sha256 = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
};
const hex = (b) => Buffer.from(b).toString("hex");
const fromHex = (s) => new Uint8Array(Buffer.from(s, "hex"));
const b64url = (s) => new Uint8Array(Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64"));
const nodeHash = (l, r) => sha256(Uint8Array.of(1), l, r);
const leafOf = (digestHex) => sha256(Uint8Array.of(0), fromHex(digestHex));
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/** RFC 9162 2.1.3.2 */
export function verifyInclusion(leaf, index, size, path, root) {
  if (!Number.isInteger(index) || !Number.isInteger(size) || index < 0 || index >= size) return false;
  let fn = index;
  let sn = size - 1;
  let r = leaf;
  for (const p of path) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHash(p, r);
      if (fn % 2 === 0) while (fn % 2 === 0 && fn !== 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); }
    } else {
      r = nodeHash(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && eq(r, root);
}

// Minimal DER walk to the TSTInfo inside a TimeStampToken.
function node(buf, at) {
  let p = at + 1;
  let n = buf[p++];
  if (n & 0x80) {
    const k = n & 0x7f;
    n = 0;
    for (let i = 0; i < k; i++) n = n * 256 + buf[p++];
  }
  return { tag: buf[at], start: at, vs: p, end: p + n };
}
function kids(buf, nd) {
  const out = [];
  for (let p = nd.vs; p < nd.end; ) { const c = node(buf, p); out.push(c); p = c.end; }
  return out;
}
export function tstInfo(token) {
  const ci = node(token, 0);
  const sd = kids(token, kids(token, kids(token, ci)[1])[0]);
  const octets = kids(token, kids(token, sd[2])[1])[0];
  const tst = token.slice(octets.vs, octets.end);
  const t = kids(tst, node(tst, 0));
  const imprint = kids(tst, t[2]);
  const gt = new TextDecoder().decode(tst.slice(t[4].vs, t[4].end));
  return { hashed_message: hex(tst.slice(imprint[1].vs, imprint[1].end)), gen_time: gt };
}

// --- revocation of a timestamp signer, from the bundled OCSP response or CRL ---
// The same rules as the registry (src/lib/tsa-verify.ts): the evidence must be
// signed by the certificate that issued the signer (or, for OCSP, a responder
// it delegated), name the signer's serial, and its window must reach genTime.

const OIDS = {
  ecdsa: "1.2.840.10045",
  rsaPss: "1.2.840.113549.1.1.10",
  eku: "2.5.29.37",
  ski: "2.5.29.14",
  ocspSigning: "1.3.6.1.5.5.7.3.9",
  ocspBasic: "1.3.6.1.5.5.7.48.1.1",
  crlReason: "2.5.29.21",
};
const HASHES = {
  "1.3.14.3.2.26": "sha1",
  "2.16.840.1.101.3.4.2.1": "sha256",
  "2.16.840.1.101.3.4.2.2": "sha384",
  "2.16.840.1.101.3.4.2.3": "sha512",
};
const SIG_HASH = {
  "1.2.840.113549.1.1.11": "sha256",
  "1.2.840.113549.1.1.12": "sha384",
  "1.2.840.113549.1.1.13": "sha512",
  "1.2.840.10045.4.3.2": "sha256",
  "1.2.840.10045.4.3.3": "sha384",
  "1.2.840.10045.4.3.4": "sha512",
};
// keyCompromise, cACompromise, aACompromise: every token from the key is in doubt.
const COMPROMISE = new Set([1, 2, 10]);
const MAX_AGE_MS = 7 * 86400 * 1000; // TSA_REVOCATION_MAX_AGE_SECONDS
const SKEW_MS = 300 * 1000; // TSA_CLOCK_SKEW_SECONDS

const val = (buf, n) => buf.slice(n.vs, n.end);
const enc = (buf, n) => buf.slice(n.start, n.end);
const int = (buf, n) => val(buf, n).reduce((v, b) => v * 256 + b, 0);
function oidStr(bytes) {
  const out = [Math.floor(bytes[0] / 40), bytes[0] % 40];
  let v = 0;
  for (const b of bytes.slice(1)) {
    v = v * 128 + (b & 0x7f);
    if (!(b & 0x80)) { out.push(v); v = 0; }
  }
  return out.join(".");
}
function derTime(buf, n) {
  const s = new TextDecoder().decode(val(buf, n));
  const m = /^(\d{2,4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z$/.exec(s);
  if (!m) throw new Error(`bad time ${s}`);
  const y = n.tag === 0x17 ? (Number(m[1]) < 50 ? 2000 : 1900) + Number(m[1]) : Number(m[1]);
  return Date.UTC(y, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
}
function algOf(buf, n) {
  const [o, p] = kids(buf, n);
  return { oid: oidStr(val(buf, o)), buf, params: p && p.tag !== 0x05 ? p : null };
}
function sigOk(spki, alg, data, sig) {
  try {
    const key = createPublicKey({ key: Buffer.from(spki), format: "der", type: "spki" });
    if (alg.oid === OIDS.rsaPss) {
      let hash = "sha1";
      let saltLength = 20;
      for (const p of alg.params ? kids(alg.buf, alg.params) : []) {
        const [inner] = kids(alg.buf, p);
        if (p.tag === 0xa0) hash = HASHES[oidStr(val(alg.buf, kids(alg.buf, inner)[0]))] ?? "sha1";
        else if (p.tag === 0xa2) saltLength = int(alg.buf, inner);
      }
      if (hash === "sha1") return false;
      return cryptoVerify(hash, data, { key, padding: cryptoConstants.RSA_PKCS1_PSS_PADDING, saltLength }, sig);
    }
    const hash = SIG_HASH[alg.oid];
    if (!hash) return false;
    return cryptoVerify(hash, data, alg.oid.startsWith(OIDS.ecdsa) ? { key, dsaEncoding: "der" } : key, sig);
  } catch {
    return false;
  }
}
/** The parts of an X.509 certificate the revocation check needs. */
export function parseCert(der) {
  const [tbsN, algN, sigN] = kids(der, node(der, 0));
  const f = kids(der, tbsN);
  let i = f[0].tag === 0xa0 ? 1 : 0;
  const serial = val(der, f[i]);
  i += 2;
  const issuer = enc(der, f[i++]);
  const validity = kids(der, f[i++]);
  const subject = enc(der, f[i++]);
  const spkiN = f[i++];
  let ekus = [];
  let ski = null;
  for (const n of f.slice(i)) {
    if (n.tag !== 0xa3) continue;
    for (const ext of kids(der, kids(der, n)[0])) {
      const parts = kids(der, ext);
      const id = oidStr(val(der, parts[0]));
      const octets = val(der, parts[parts.length - 1]);
      if (id === OIDS.eku) ekus = kids(octets, node(octets, 0)).map((p) => oidStr(val(octets, p)));
      else if (id === OIDS.ski) ski = val(octets, node(octets, 0));
    }
  }
  return {
    der,
    tbs: enc(der, tbsN),
    alg: algOf(der, algN),
    sig: val(der, sigN).slice(1),
    serial,
    issuer,
    subject,
    notBefore: derTime(der, validity[0]),
    notAfter: derTime(der, validity[1]),
    spki: enc(der, spkiN),
    keyBits: val(der, kids(der, spkiN)[1]).slice(1),
    ekus,
    ski,
  };
}
const issuedBy = (child, issuer) => eq(child.issuer, issuer.subject) && sigOk(issuer.spki, child.alg, child.tbs, child.sig);

/** The signer certificate of a TimeStampToken and the certificates it carries. */
export function tokenSigner(token) {
  const sd = kids(token, kids(token, kids(token, node(token, 0))[1])[0]);
  const certs = [];
  for (const n of sd.slice(3)) if (n.tag === 0xa0) for (const c of kids(token, n)) if (c.tag === 0x30) certs.push(parseCert(enc(token, c)));
  const si = kids(token, kids(token, sd[sd.length - 1])[0]);
  const sid = si[1];
  let signer = null;
  if (sid.tag === 0x30) {
    const [iss, ser] = kids(token, sid);
    signer = certs.find((c) => eq(c.issuer, enc(token, iss)) && eq(c.serial, val(token, ser))) ?? null;
  } else if (sid.tag === 0x80) {
    const ski = val(token, sid);
    signer = certs.find((c) => c.ski !== null && eq(c.ski, ski)) ?? null;
  }
  return { signer, certs };
}

function ocspStatus(der, cert, issuer) {
  const [st, rb] = kids(der, node(der, 0));
  if (int(der, st) !== 0) throw new Error("the OCSP responder refused");
  const [type, octets] = kids(der, kids(der, rb)[0]);
  if (oidStr(val(der, type)) !== OIDS.ocspBasic) throw new Error("not a basic OCSP response");
  const b = val(der, octets);
  const basic = kids(b, node(b, 0));
  const alg = algOf(b, basic[1]);
  const sig = val(b, basic[2]).slice(1);
  const data = enc(b, basic[0]);
  const tbs = kids(b, basic[0]);
  let k = tbs[0].tag === 0xa0 ? 2 : 1;
  const producedAt = derTime(b, tbs[k++]);
  let signed = sigOk(issuer.spki, alg, data, sig);
  if (!signed && basic[3]?.tag === 0xa0) {
    for (const c of kids(b, kids(b, basic[3])[0])) {
      const r = parseCert(enc(b, c));
      if (r.ekus.includes(OIDS.ocspSigning) && r.notBefore <= producedAt && producedAt <= r.notAfter && issuedBy(r, issuer) && sigOk(r.spki, alg, data, sig)) {
        signed = true;
        break;
      }
    }
  }
  if (!signed) throw new Error("OCSP response is not signed by the issuer or its delegated responder");
  for (const one of kids(b, tbs[k])) {
    const f = kids(b, one);
    const id = kids(b, f[0]);
    const hash = HASHES[algOf(b, id[0]).oid];
    if (!hash) continue;
    const h = (x) => new Uint8Array(createHash(hash).update(x).digest());
    if (!eq(val(b, id[3]), cert.serial) || !eq(val(b, id[1]), h(issuer.subject)) || !eq(val(b, id[2]), h(issuer.keyBits))) continue;
    const thisUpdate = derTime(b, f[2]);
    const nu = f.slice(3).find((x) => x.tag === 0xa0);
    const nextUpdate = nu ? derTime(b, kids(b, nu)[0]) : null;
    const cs = f[1];
    if (cs.tag === 0x80) return { status: "good", thisUpdate, nextUpdate };
    if (cs.tag === 0x82) return { status: "unknown", thisUpdate, nextUpdate };
    const ri = kids(b, cs);
    const rn = ri.find((x) => x.tag === 0xa0);
    return { status: "revoked", thisUpdate, nextUpdate, revokedAt: derTime(b, ri[0]), reason: rn ? int(b, kids(b, rn)[0]) : null };
  }
  throw new Error("OCSP response does not cover the signer certificate");
}

function crlStatus(der, cert, issuer) {
  const [tbsN, algN, sigN] = kids(der, node(der, 0));
  const tbs = kids(der, tbsN);
  let i = tbs[0].tag === 0x02 ? 2 : 1;
  if (!eq(enc(der, tbs[i++]), issuer.subject)) throw new Error("CRL is not from the signer's issuer");
  if (!sigOk(issuer.spki, algOf(der, algN), enc(der, tbsN), val(der, sigN).slice(1))) throw new Error("CRL signature does not verify");
  const thisUpdate = derTime(der, tbs[i++]);
  const nextUpdate = tbs[i] && (tbs[i].tag === 0x17 || tbs[i].tag === 0x18) ? derTime(der, tbs[i++]) : null;
  for (const n of tbs.slice(i)) {
    if (n.tag !== 0x30) continue;
    for (const entry of kids(der, n)) {
      const e = kids(der, entry);
      if (!eq(val(der, e[0]), cert.serial)) continue;
      let reason = null;
      for (const ext of e[2] ? kids(der, e[2]) : []) {
        const parts = kids(der, ext);
        if (oidStr(val(der, parts[0])) !== OIDS.crlReason) continue;
        const o = val(der, parts[parts.length - 1]);
        reason = int(o, node(o, 0));
      }
      return { status: "revoked", thisUpdate, nextUpdate, revokedAt: derTime(der, e[1]), reason };
    }
  }
  return { status: "good", thisUpdate, nextUpdate };
}

/** Repeat the registry's revocation check for one bundled timestamp, offline.
 *  Returns { status: "good" | "revoked" | "unknown", reason, invalidates }. */
export function checkTimestampRevocation(t) {
  const ev = t.revocation_evidence;
  if (!ev) return { status: "unknown", reason: "no revocation evidence in the bundle", invalidates: false };
  try {
    const token = new Uint8Array(Buffer.from(t.token, "base64"));
    const { signer, certs } = tokenSigner(token);
    if (!signer) throw new Error("the token does not carry its signer certificate");
    const candidates = [...(ev.issuer ? [parseCert(new Uint8Array(Buffer.from(ev.issuer, "base64")))] : []), ...certs];
    const issuer = candidates.find((c) => c !== signer && issuedBy(signer, c));
    if (!issuer) throw new Error("no certificate in the bundle issued the signer certificate");
    const der = new Uint8Array(Buffer.from(ev.evidence, "base64"));
    const s = ev.method === "ocsp" ? ocspStatus(der, signer, issuer) : crlStatus(der, signer, issuer);
    const gen = Date.parse(tstInfo(token).gen_time.replace(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2}).*$/, "$1-$2-$3T$4:$5:$6Z"));
    if (s.thisUpdate < gen - MAX_AGE_MS) throw new Error("revocation data is older than the timestamp allows");
    if (s.nextUpdate !== null && s.nextUpdate + SKEW_MS < gen) throw new Error("revocation data expired before genTime");
    if (s.status !== "revoked") return { status: s.status, reason: s.status === "good" ? "ok" : "the responder does not know the certificate", invalidates: false };
    const at = new Date(s.revokedAt).toISOString();
    return { status: "revoked", reason: `revoked at ${at}${s.reason === null ? "" : ` (reason code ${s.reason})`}`, invalidates: s.revokedAt <= gen || COMPROMISE.has(s.reason) };
  } catch (err) {
    return { status: "unknown", reason: err instanceof Error ? err.message : String(err), invalidates: false };
  }
}

/** The signature algorithm of a publisher JWK: "ES256", "Ed25519", or null. */
export function keyAlg(jwk) {
  if (jwk && jwk.kty === "EC" && jwk.crv === "P-256") return "ES256";
  if (jwk && jwk.kty === "OKP" && jwk.crv === "Ed25519") return "Ed25519";
  return null;
}

/** Verify a publisher signature over the exact bytes with a public JWK from
 *  GET /v1/keys/{publisher}: ES256 or Ed25519, picked by the key's own type.
 *  Returns false for an unknown key type or any malformed input. */
export async function verifySignature(jwk, data, sig) {
  try {
    const alg = keyAlg(jwk);
    if (alg === "Ed25519") {
      const key = await webcrypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: jwk.x }, { name: "Ed25519" }, false, ["verify"]);
      return await webcrypto.subtle.verify({ name: "Ed25519" }, key, sig, data);
    }
    if (alg !== "ES256") return false;
    const key = await webcrypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await webcrypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, data);
  } catch {
    return false;
  }
}

// --- SCITT: COSE_Sign1 and COSE receipts (RFC 9052, RFC 9942) ---------------
// A minimal CBOR reader (definite lengths, integers, byte and text strings,
// arrays, maps, tags, simple values): enough for COSE. It refuses floats,
// indefinite lengths, duplicate map keys and trailing bytes.

export function cborDecode(buf) {
  let at = 0;
  const need = (n) => {
    if (n > buf.length - at) throw new Error("cbor: truncated");
  };
  const arg = (ai) => {
    if (ai < 24) return ai;
    const n = { 24: 1, 25: 2, 26: 4, 27: 8 }[ai];
    if (!n) throw new Error(`cbor: additional information ${ai} not supported`);
    need(n);
    let v = 0n;
    for (let i = 0; i < n; i++) v = (v << 8n) | BigInt(buf[at++]);
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("cbor: integer too large");
    return Number(v);
  };
  const item = (depth) => {
    if (depth > 16) throw new Error("cbor: nested too deep");
    need(1);
    const ib = buf[at++];
    const major = ib >> 5;
    const ai = ib & 31;
    if (major === 0) return arg(ai);
    if (major === 1) return -1 - arg(ai);
    if (major === 2 || major === 3) {
      const n = arg(ai);
      need(n);
      const b = buf.slice(at, at + n);
      at += n;
      return major === 2 ? b : new TextDecoder("utf-8", { fatal: true }).decode(b);
    }
    if (major === 4) {
      const n = arg(ai);
      const out = [];
      for (let i = 0; i < n; i++) out.push(item(depth + 1));
      return out;
    }
    if (major === 5) {
      const n = arg(ai);
      const out = new Map();
      for (let i = 0; i < n; i++) {
        const k = item(depth + 1);
        if (out.has(k)) throw new Error("cbor: duplicate map key");
        out.set(k, item(depth + 1));
      }
      return out;
    }
    if (major === 6) return { tag: arg(ai), value: item(depth + 1) };
    if (ai === 20) return false;
    if (ai === 21) return true;
    if (ai === 22) return null;
    if (ai === 23) return undefined;
    throw new Error("cbor: floats and other simple values are not supported");
  };
  const v = item(0);
  if (at !== buf.length) throw new Error("cbor: trailing bytes");
  return v;
}

function cborHead(major, n) {
  const m = major << 5;
  if (n < 24) return [m | n];
  if (n < 0x100) return [m | 24, n];
  if (n < 0x10000) return [m | 25, n >> 8, n & 255];
  return [m | 26, (n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
}

/** CBOR of ["Signature1", protected, h'', payload] (RFC 9052 section 4.4). */
function sigStructure(protectedBytes, payload) {
  const ctx = new TextEncoder().encode("Signature1");
  const parts = [[0x84], [0x60 | ctx.length], ctx, cborHead(2, protectedBytes.length), protectedBytes, [0x40], cborHead(2, payload.length), payload];
  return Uint8Array.from(parts.flatMap((p) => [...p]));
}

/** Decode a tagged COSE_Sign1 into its parts. */
export function coseSign1(bytes) {
  const t = cborDecode(bytes);
  if (!t || t.tag !== 18 || !Array.isArray(t.value) || t.value.length !== 4) throw new Error("not a tagged COSE_Sign1");
  const [p, u, payload, signature] = t.value;
  if (!(p instanceof Uint8Array) || !(u instanceof Map) || !(signature instanceof Uint8Array)) throw new Error("malformed COSE_Sign1");
  return { protectedBytes: p, protected: p.length ? cborDecode(p) : new Map(), unprotected: u, payload, signature };
}

/** Check a COSE signature: ES256 or ESP256 (-7, -9) with a P-256 JWK, EdDSA
 *  or Ed25519 (-8, -19) with an Ed25519 JWK. */
async function coseVerify(alg, jwk, tbs, sig) {
  const kind = alg === -7 || alg === -9 ? "ES256" : alg === -8 || alg === -19 ? "Ed25519" : null;
  if (!kind || keyAlg(jwk) !== kind) return false;
  return verifySignature(jwk, tbs, sig);
}

/** Verify a SCITT signed statement's issuer signature with a public JWK. */
export async function verifyStatement(jwk, statementBytes) {
  try {
    const m = coseSign1(statementBytes);
    if (!(m.payload instanceof Uint8Array)) return false;
    return await coseVerify(m.protected.get(1), jwk, sigStructure(m.protectedBytes, m.payload), m.signature);
  } catch {
    return false;
  }
}

function coseKeyJwk(k) {
  const x = k.get(-2);
  if (!(x instanceof Uint8Array)) return null;
  if (k.get(1) === 1 && k.get(-1) === 6) return { kty: "OKP", crv: "Ed25519", x: Buffer.from(x).toString("base64url") };
  const y = k.get(-3);
  if (k.get(1) === 2 && k.get(-1) === 1 && y instanceof Uint8Array) return { kty: "EC", crv: "P-256", x: Buffer.from(x).toString("base64url"), y: Buffer.from(y).toString("base64url") };
  return null;
}

/** Verify a COSE receipt (RFC 9942 5.2.1, RFC9162_SHA256) offline. `entry`
 *  is the record digest bytes (sha256 of the statement); `keySet` the CBOR
 *  COSE Key Set from /.well-known/scitt-keys. Returns { ok, detail,
 *  tree_size, root } where root is the recomputed Merkle root (hex). */
export async function verifyReceipt(receiptBytes, entry, keySet) {
  try {
    const r = coseSign1(receiptBytes);
    if (r.protected.get(395) !== 1) return { ok: false, detail: "receipt vds is not RFC9162_SHA256" };
    // The root is the detached payload (RFC 9942 section 5): nil here, never
    // another value a reader might take for it.
    if (r.payload !== null) return { ok: false, detail: "receipt payload is not detached (nil)" };
    const kid = r.protected.get(4);
    const keys = cborDecode(keySet);
    const key = Array.isArray(keys) ? keys.find((k) => k instanceof Map && k.get(2) instanceof Uint8Array && kid instanceof Uint8Array && eq(k.get(2), kid)) : null;
    const jwk = key ? coseKeyJwk(key) : null;
    if (!jwk) return { ok: false, detail: "no key in the key set has the receipt's kid" };
    const vdp = r.unprotected.get(396);
    const proofs = vdp instanceof Map ? vdp.get(-1) : undefined;
    if (!Array.isArray(proofs) || !proofs.length) return { ok: false, detail: "receipt has no inclusion proof" };
    let root = null;
    let size = 0;
    for (const pb of proofs) {
      // Each proof is bstr .cbor [tree_size, leaf_index, [+ bstr]] (RFC 9942 5.2).
      if (!(pb instanceof Uint8Array)) return { ok: false, detail: "inclusion proof is not a byte string" };
      const proof = cborDecode(pb);
      if (!Array.isArray(proof) || proof.length !== 3) return { ok: false, detail: "inclusion proof has the wrong shape" };
      const [treeSize, index, path] = proof;
      if (!(Number.isInteger(index) && Number.isInteger(treeSize) && index >= 0 && index < treeSize) || !Array.isArray(path) || !path.every((p) => p instanceof Uint8Array && p.length === 32)) return { ok: false, detail: "inclusion proof has the wrong shape" };
      let fn = index;
      let sn = treeSize - 1;
      let h = sha256(Uint8Array.of(0), entry);
      for (const p of path) {
        if (sn === 0) return { ok: false, detail: "inclusion path too long" };
        if (fn % 2 === 1 || fn === sn) {
          h = nodeHash(p, h);
          if (fn % 2 === 0) while (fn % 2 === 0 && fn !== 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); }
        } else {
          h = nodeHash(h, p);
        }
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
      if (sn !== 0) return { ok: false, detail: "inclusion path too short" };
      if (root && !eq(root, h)) return { ok: false, detail: "inclusion proofs disagree" };
      root = h;
      size = treeSize;
    }
    const ok = await coseVerify(r.protected.get(1), jwk, sigStructure(r.protectedBytes, root), r.signature);
    return { ok, detail: ok ? `receipt verifies: leaf in a tree of ${size}, signed by the log key` : "receipt signature does not verify over the recomputed root", tree_size: size, root: hex(root) };
  } catch (err) {
    return { ok: false, detail: `receipt does not decode: ${err instanceof Error ? err.message : String(err)}` };
  }
}

// OpenTimestamps (.ots) proofs, from python-opentimestamps core/timestamp.py,
// op.py and notary.py: header magic, version 1, file hash op, digest, then a
// tree of ops (append 0xf0, prepend 0xf1, sha256 0x08, ...) whose leaves are
// attestations (0x00, 8-byte tag, varbytes payload). Items but the last are
// prefixed with 0xff.
const OTS_MAGIC = Buffer.from("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294", "hex");
const OTS_BITCOIN = "0588960d73d71901";
const OTS_PENDING = "83dfe30d2ef90c8e";
export function otsAttestations(bytes) {
  let p = 0;
  const byte = () => { if (p >= bytes.length) throw new Error("truncated"); return bytes[p++]; };
  const take = (n) => { if (p + n > bytes.length) throw new Error("truncated"); const o = bytes.slice(p, p + n); p += n; return o; };
  const varuint = () => { let v = 0, s = 0, b; do { b = byte(); v += (b & 0x7f) * 2 ** s; s += 7; if (s > 56) throw new Error("varuint too large"); } while (b & 0x80); return v; };
  const varbytes = (max) => { const n = varuint(); if (n > max) throw new Error("field too long"); return take(n); };
  if (!eq(take(OTS_MAGIC.length), OTS_MAGIC)) throw new Error("not an OpenTimestamps proof");
  if (varuint() !== 1) throw new Error("unsupported .ots version");
  if (byte() !== 0x08) throw new Error("file hash op is not sha256");
  const digest = take(32);
  const out = [];
  const hashes = { 0x02: "sha1", 0x03: "ripemd160", 0x08: "sha256" };
  const walk = (msg, depth) => {
    if (depth > 256) throw new Error("proof nested too deep");
    const item = (tag) => {
      if (tag === 0x00) {
        const t = hex(take(8));
        const payload = varbytes(8192);
        let q = 0;
        const pv = () => { let v = 0, s = 0, b; do { b = payload[q++]; v += (b & 0x7f) * 2 ** s; s += 7; } while (b & 0x80); return v; };
        if (t === OTS_BITCOIN) out.push({ kind: "bitcoin", height: pv(), msg });
        else if (t === OTS_PENDING) { const n = pv(); out.push({ kind: "pending", uri: new TextDecoder().decode(payload.slice(q, q + n)), msg }); }
        else out.push({ kind: "unknown", tag: t, msg });
        return;
      }
      let next;
      if (tag === 0xf0) next = Buffer.concat([msg, varbytes(4096)]);
      else if (tag === 0xf1) next = Buffer.concat([varbytes(4096), msg]);
      else if (tag === 0xf2) next = Buffer.from(msg).reverse();
      else if (tag === 0xf3) next = Buffer.from(hex(msg));
      else if (hashes[tag]) next = createHash(hashes[tag]).update(msg).digest();
      else throw new Error(`unsupported op 0x${tag.toString(16)}`);
      if (next.length > 4096) throw new Error("message too long");
      walk(new Uint8Array(next), depth + 1);
    };
    let tag = byte();
    while (tag === 0xff) { item(byte()); tag = byte(); }
    item(tag);
  };
  walk(digest, 0);
  if (p !== bytes.length) throw new Error("trailing bytes");
  return { digest, attestations: out };
}

/** Check a parsed bundle. Returns { ok, records: [...], roots: [...] }. */

// --- C2SP signed notes and tlog-policy (https://c2sp.org/tlog-policy) -------
//
// A signature line starts with U+2014 (em dash) and a space: a wire-format
// sentinel, built from its code point so no prose lint rewrites it.
const SIG_PREFIX = String.fromCharCode(0x2014) + " ";
const KEY_BYTES = { 1: 32, 4: 32, 6: 1312 };
const utf8 = new TextEncoder();
const keyIdOf = (name, type, pub) => sha256(utf8.encode(name), Uint8Array.of(0x0a, type), pub).slice(0, 4);

/** Parse a vkey (name+keyid+base64(type || public key)) and check its key ID. */
export function parseVkey(v) {
  const a = v.indexOf("+");
  const b = a < 0 ? -1 : v.indexOf("+", a + 1);
  if (a <= 0 || b < 0) throw new Error(`bad vkey ${v}`);
  const name = v.slice(0, a);
  const raw = new Uint8Array(Buffer.from(v.slice(b + 1), "base64"));
  const type = raw[0];
  const pub = raw.slice(1);
  if (KEY_BYTES[type] === undefined || pub.length !== KEY_BYTES[type]) throw new Error(`unsupported vkey ${v}`);
  const id = keyIdOf(name, type, pub);
  if (hex(id) !== v.slice(a + 1, b).toLowerCase()) throw new Error(`vkey key ID does not match the key: ${v}`);
  return { name, type, pub, id };
}

/** Parse a C2SP tlog-policy file. Throws on any syntax error the spec names:
 *  an unknown line, a duplicate key or name, a group or quorum naming
 *  something not defined on an earlier line, a bad threshold, or not exactly
 *  one quorum line. */
export function parsePolicy(text) {
  const logs = [];
  const witnesses = new Map();
  const groups = new Map();
  const keys = new Set();
  let quorum = null;
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(/^[ \t]+|[ \t]+$/g, "");
    if (!line || line.startsWith("#")) continue;
    const f = line.split(/[ \t]+/);
    const fail = (m) => {
      throw new Error(`policy line ${i + 1}: ${m}`);
    };
    const key = (v) => {
      const k = parseVkey(v);
      if (keys.has(hex(k.pub))) fail("duplicate public key");
      keys.add(hex(k.pub));
      return k;
    };
    const defined = (n) => witnesses.has(n) || groups.has(n);
    if (f[0] === "log") {
      if (f.length < 2 || f.length > 3) fail("want: log <vkey> [<url>]");
      const k = key(f[1]);
      // tlog-checkpoint: a log signs with Ed25519 (0x01) or authenticates
      // itself with an ML-DSA-44 checkpoint cosignature (0x06) named for its
      // origin.
      if (k.type !== 1 && k.type !== 6) fail("a log key must be Ed25519 (type 0x01) or ML-DSA-44 (type 0x06)");
      logs.push({ ...k, url: f[2] ?? null });
    } else if (f[0] === "witness") {
      if (f.length < 3 || f.length > 4) fail("want: witness <name> <vkey> [<url>]");
      if (f[1] === "none" || defined(f[1])) fail(`name ${f[1]} is reserved or already defined`);
      const k = key(f[2]);
      if (k.type !== 4 && k.type !== 6) fail("a witness key must be a cosignature key (type 0x04 or 0x06)");
      witnesses.set(f[1], { ...k, url: f[3] ?? null });
    } else if (f[0] === "group") {
      if (f.length < 4) fail("want: group <name> <all|any|k> <name>...");
      if (f[1] === "none" || defined(f[1])) fail(`name ${f[1]} is reserved or already defined`);
      const members = f.slice(3);
      if (new Set(members).size !== members.length) fail("a member is listed twice");
      for (const m of members) if (!defined(m)) fail(`${m} is not defined on an earlier line`);
      const k = f[2] === "all" ? members.length : f[2] === "any" ? 1 : /^[0-9]+$/.test(f[2]) ? Number(f[2]) : NaN;
      if (!(k >= 1 && k <= members.length)) fail(`threshold ${f[2]} must be all, any, or 1 to ${members.length}`);
      groups.set(f[1], { k, members });
    } else if (f[0] === "quorum") {
      if (f.length !== 2) fail("want: quorum <name>");
      if (quorum !== null) fail("more than one quorum line");
      if (f[1] !== "none" && !defined(f[1])) fail(`${f[1]} is not defined on an earlier line`);
      quorum = f[1];
    } else {
      fail(`unknown line type ${f[0]}`);
    }
  }
  if (quorum === null) throw new Error("policy: no quorum line");
  return { logs, witnesses, groups, quorum };
}

async function ed25519Verify(pub, msg, sig) {
  try {
    const k = await webcrypto.subtle.importKey("raw", pub, { name: "Ed25519" }, false, ["verify"]);
    return await webcrypto.subtle.verify({ name: "Ed25519" }, k, sig, msg);
  } catch {
    return false;
  }
}

function u64(n) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
}

/** Does this cosignature line verify for witness key w over checkpoint text?
 *  Ed25519 (0x04) signs "cosignature/v1\ntime T\n" + text; ML-DSA-44 (0x06)
 *  signs the CosignedSubtree structure (tlog-cosignature v1.1.0). */
async function cosignatureOk(w, blob, text) {
  const sigLen = w.type === 4 ? 64 : 2420;
  if (blob.length !== 4 + 8 + sigLen || !eq(blob.slice(0, 4), w.id)) return false;
  const time = new DataView(blob.buffer, blob.byteOffset + 4, 8).getBigUint64(0);
  const sig = blob.slice(12);
  if (w.type === 4) return ed25519Verify(w.pub, utf8.encode(`cosignature/v1\ntime ${time}\n${text}`), sig);
  const [origin, size, root] = text.split("\n");
  const name = utf8.encode(w.name);
  const org = utf8.encode(origin);
  const msg = Uint8Array.from([...utf8.encode("subtree/v1\n\0"), name.length, ...name, ...u64(time), org.length, ...org, ...u64(0), ...u64(Number(size)), ...Buffer.from(root, "base64")]);
  try {
    const key = createPublicKey({ key: { kty: "AKP", alg: "ML-DSA-44", pub: Buffer.from(w.pub).toString("base64url") }, format: "jwk" });
    return cryptoVerify(null, msg, key, sig);
  } catch {
    return false;
  }
}

let mlDsaSupport;
/** Does this runtime have ML-DSA-44 (Node built against OpenSSL 3.5, Node 24)? */
export function mlDsa44Available() {
  if (mlDsaSupport === undefined) {
    try {
      generateKeyPairSync("ml-dsa-44");
      mlDsaSupport = true;
    } catch {
      mlDsaSupport = false;
    }
  }
  return mlDsaSupport;
}

/** Check one signed checkpoint note against a parsed policy. Returns
 *  { ok, log_signed, ml_dsa_44, cosigners: [policy names that verified],
 *  detail }. A checkpoint counts as log-signed when any policy log key's
 *  signature verifies (tlog-policy). ml_dsa_44 reports the log's ML-DSA-44
 *  signature when the policy lists that key: "ok", "failed" (a line with the
 *  key's ID that does not verify fails the check), "absent" (checkpoints made
 *  before the key was set have none), or "not checked" (no ML-DSA-44 in this
 *  runtime); null when the policy lists no ML-DSA-44 log key. opts.mldsa
 *  overrides the runtime probe (tests). */
export async function checkCheckpointPolicy(policy, note, wantText, opts = {}) {
  const cut = typeof note === "string" ? note.lastIndexOf("\n\n") : -1;
  if (cut < 0) return { ok: false, log_signed: false, cosigners: [], detail: "no signed checkpoint in the bundle" };
  const text = note.slice(0, cut + 1);
  if (wantText !== undefined && text !== wantText) return { ok: false, log_signed: false, cosigners: [], detail: "signed checkpoint text differs from the root's checkpoint" };
  const sigs = [];
  for (const line of note.slice(cut + 2).split("\n")) {
    if (!line.startsWith(SIG_PREFIX)) continue;
    const [name, b64] = line.slice(SIG_PREFIX.length).split(" ");
    sigs.push({ name, blob: new Uint8Array(Buffer.from(b64 ?? "", "base64")) });
  }
  const origin = text.split("\n")[0];
  let logSigned = policy.logs.length === 0;
  let mlDsa = null;
  const canMlDsa = opts.mldsa ?? mlDsa44Available();
  for (const l of policy.logs) {
    if (l.name !== origin) continue;
    if (l.type === 6) {
      const mine = sigs.filter((s) => s.name === l.name && s.blob.length >= 4 && eq(s.blob.slice(0, 4), l.id));
      if (!mine.length) mlDsa ??= "absent";
      else if (!canMlDsa) mlDsa = "not checked";
      else {
        let good = true;
        for (const s of mine) if (!(await cosignatureOk(l, s.blob, text))) good = false;
        mlDsa = good ? "ok" : "failed";
        if (good) logSigned = true;
      }
      continue;
    }
    for (const s of sigs) if (s.name === l.name && s.blob.length === 68 && eq(s.blob.slice(0, 4), l.id) && (await ed25519Verify(l.pub, utf8.encode(text), s.blob.slice(4)))) logSigned = true;
  }
  const cosigned = new Set();
  for (const [pname, w] of policy.witnesses) {
    for (const s of sigs) if (s.name === w.name && (await cosignatureOk(w, s.blob, text))) cosigned.add(pname);
  }
  const met = (n) => {
    if (n === "none") return true;
    if (policy.witnesses.has(n)) return cosigned.has(n);
    const g = policy.groups.get(n);
    return g.members.filter(met).length >= g.k;
  };
  const quorum = met(policy.quorum);
  const mlWords = { ok: "ML-DSA-44 log signature ok", failed: "ML-DSA-44 log signature FAILED", absent: "no ML-DSA-44 log signature on this checkpoint", "not checked": "ML-DSA-44 log signature not checked (this runtime has no ML-DSA-44; use Node 24)" };
  const detail = `${logSigned ? "log signature ok" : "no valid signature from a policy log"}${mlDsa ? `; ${mlWords[mlDsa]}` : ""}; cosigned by ${[...cosigned].join(", ") || "no policy witness"}; quorum ${policy.quorum} ${quorum ? "met" : "NOT met"}`;
  return { ok: logSigned && quorum && mlDsa !== "failed", log_signed: logSigned, ml_dsa_44: mlDsa, cosigners: [...cosigned], detail };
}

/** Check a parsed bundle. Returns { ok, records: [...], roots: [...] }.
 *  opts.policy is a parsed tlog-policy (parsePolicy) or a policy's text. */
// --- Sigstore attachments (add-sigstore-interop) ---
//
// A provenance record may carry { sigstore: { bundle, public_key? } }. The
// registry verified it at ingest against the pinned Sigstore trusted root,
// which the export bundle carries as sigstore_trusted_root. This repeats the
// signature, transparency log (SET, inclusion proof, checkpoint, entry body)
// and Fulcio chain checks offline. Not repeated here: embedded SCTs and the
// bundle's RFC 3161 timestamps (reported as notes).

const EC = {
  "P-256": {
    p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
    a: 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffcn,
    n: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
    gx: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
    gy: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
  },
  "P-384": {
    p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn,
    a: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffcn,
    n: 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
    gx: 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7n,
    gy: 0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5fn,
  },
};
const md = (v, m) => ((v % m) + m) % m;
function minv(v, m) {
  let [a, b, x0, x1] = [md(v, m), m, 1n, 0n];
  while (b) {
    const q = a / b;
    [a, b] = [b, a - q * b];
    [x0, x1] = [x1, x0 - q * x1];
  }
  return md(x0, m);
}
function padd(c, P, Q) {
  if (!P) return Q;
  if (!Q) return P;
  let l;
  if (P.x === Q.x) {
    if (md(P.y + Q.y, c.p) === 0n) return null;
    l = md((3n * P.x * P.x + c.a) * minv(2n * P.y, c.p), c.p);
  } else l = md((Q.y - P.y) * minv(Q.x - P.x, c.p), c.p);
  const x = md(l * l - P.x - Q.x, c.p);
  return { x, y: md(l * (P.x - x) - P.y, c.p) };
}
function pmul(c, k, P) {
  let R = null;
  for (let A = P; k > 0n; k >>= 1n, A = padd(c, A, A)) if (k & 1n) R = padd(c, R, A);
  return R;
}
const bn = (b) => (b.length ? BigInt(`0x${hex(b)}`) : 0n);

/** ECDSA over a digest the caller has (FIPS 186-5 6.4.2): a Sigstore message
 *  signature bundle carries the artifact's digest, not the artifact. */
function ecdsaPrehashed(jwk, digest, der) {
  const c = EC[jwk.crv];
  if (!c) return false;
  let r, s;
  try {
    const [rn, sn] = kids(der, node(der, 0));
    [r, s] = [bn(val(der, rn)), bn(val(der, sn))];
  } catch {
    return false;
  }
  if (r < 1n || r >= c.n || s < 1n || s >= c.n) return false;
  let e = bn(digest);
  const bits = c.n.toString(2).length;
  if (digest.length * 8 > bits) e >>= BigInt(digest.length * 8 - bits);
  const w = minv(s, c.n);
  const X = padd(c, pmul(c, md(e * w, c.n), { x: c.gx, y: c.gy }), pmul(c, md(r * w, c.n), { x: bn(b64url(jwk.x)), y: bn(b64url(jwk.y)) }));
  return !!X && md(X.x, c.n) === r;
}

const b64std = (s) => new Uint8Array(Buffer.from(String(s ?? ""), "base64"));
const pemBody = (text, label) => {
  const m = new RegExp(`-----BEGIN ${label}-----([\\s\\S]*?)-----END ${label}-----`).exec(text);
  return m ? new Uint8Array(Buffer.from(m[1].replace(/\s+/g, ""), "base64")) : null;
};
const keyOf = (spkiDer) => createPublicKey({ key: Buffer.from(spkiDer), format: "der", type: "spki" });
const hashFor = (k) => (k.asymmetricKeyType === "ed25519" ? null : k.asymmetricKeyDetails?.namedCurve === "secp384r1" ? "sha384" : "sha256");
const verifyWhole = (k, data, sig) => {
  try {
    return cryptoVerify(hashFor(k), data, k, sig);
  } catch {
    return false;
  }
};
const dssePae = (type, payload) => Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(type)} ${type} ${payload.length} `), payload]);

/** Does the log entry body name this signature, digest and signer? */
function entryNamesBundle(t, kind, sig, signedHash, payload, signerDer) {
  if (kind === "aisot-record 0.0.1") return eq(b64std(t.canonicalizedBody), signedHash);
  let e;
  try {
    e = JSON.parse(Buffer.from(t.canonicalizedBody ?? "", "base64").toString());
  } catch {
    return false;
  }
  const pemIs = (v) => {
    const text = Buffer.from(String(v ?? ""), "base64").toString();
    const d = pemBody(text, "CERTIFICATE") ?? pemBody(text, "PUBLIC KEY");
    return !!d && eq(d, signerDer);
  };
  const rawIs = (v) => !!v && eq(b64std(v.x509Certificate?.rawBytes ?? v.publicKey?.rawBytes), signerDer);
  const s = e.spec ?? {};
  if (kind === "hashedrekord 0.0.1") return s.data?.hash?.value === hex(signedHash) && eq(b64std(s.signature?.content), sig) && pemIs(s.signature?.publicKey?.content);
  if (kind === "dsse 0.0.1") return !!payload && s.payloadHash?.value === hex(sha256(payload)) && (s.signatures ?? []).some((x) => eq(b64std(x.signature), sig) && pemIs(x.verifier));
  if (kind === "hashedrekord 0.0.2") return eq(b64std(s.hashedRekordV002?.data?.digest), signedHash) && eq(b64std(s.hashedRekordV002?.signature?.content), sig) && rawIs(s.hashedRekordV002?.signature?.verifier);
  if (kind === "dsse 0.0.2") return !!payload && eq(b64std(s.dsseV002?.payloadHash?.digest), sha256(payload)) && (s.dsseV002?.signatures ?? []).some((x) => eq(b64std(x.content), sig) && rawIs(x.verifier));
  return false;
}

/** Check one Sigstore attachment offline against a trusted root (the
 *  trusted_root.json object). Returns { ok, checks: [{ check, ok }] }. */
export function verifySigstoreAttachment(att, assetHash, root) {
  const checks = [];
  const add = (check, ok) => (checks.push({ check, ok }), ok);
  const b = att?.bundle ?? {};
  const vm = b.verificationMaterial ?? {};
  const certDer = vm.certificate?.rawBytes ?? vm.x509CertificateChain?.certificates?.[0]?.rawBytes;
  let leaf = null;
  let signerDer;
  let key;
  try {
    if (certDer) {
      leaf = new X509Certificate(Buffer.from(certDer, "base64"));
      signerDer = new Uint8Array(leaf.raw);
      key = leaf.publicKey;
    } else {
      const supplied = att.public_key ? pemBody(att.public_key, "PUBLIC KEY") : null;
      const carried = vm.publicKey?.rawBytes ? pemBody(Buffer.from(vm.publicKey.rawBytes, "base64").toString(), "PUBLIC KEY") : null;
      signerDer = supplied ?? carried;
      key = keyOf(signerDer);
    }
  } catch (err) {
    add(`sigstore signer: ${err.message}`, false);
    return { ok: false, checks };
  }
  // 1. the signature
  let sig;
  let signedHash;
  let payload = null;
  let signedDigests = [];
  if (b.dsseEnvelope) {
    const env = b.dsseEnvelope;
    payload = Buffer.from(env.payload ?? "", "base64");
    sig = b64std(env.signatures?.[0]?.sig);
    const p = dssePae(env.payloadType ?? "", payload);
    signedHash = sha256(p);
    add(`sigstore DSSE signature (${env.payloadType})`, (env.signatures ?? []).length === 1 && verifyWhole(key, p, sig));
    try {
      signedDigests = (JSON.parse(payload.toString()).subject ?? []).map((s) => s?.digest?.sha256).filter(Boolean);
    } catch {
      signedDigests = [];
    }
  } else {
    const ms = b.messageSignature ?? {};
    sig = b64std(ms.signature);
    signedHash = b64std(ms.messageDigest?.digest);
    const jwk = key.export({ format: "jwk" });
    add("sigstore message signature over the bundle's digest", ms.messageDigest?.algorithm === "SHA2_256" && ecdsaPrehashed(jwk, signedHash, sig));
    signedDigests = [hex(signedHash)];
  }
  add(`sigstore bundle signs the record's artifact ${assetHash.slice(0, 16)}...`, signedDigests.includes(assetHash));
  // 2. transparency log entries
  const times = [];
  for (const [i, t] of (vm.tlogEntries ?? []).entries()) {
    const log = (root.tlogs ?? []).find((l) => l.logId?.keyId && eq(b64std(l.logId.keyId), b64std(t.logId?.keyId)));
    if (!add(`sigstore tlog entry ${i}: log is in the trusted root`, !!log)) continue;
    const lk = keyOf(b64std(log.publicKey.rawBytes));
    const kind = `${t.kindVersion?.kind} ${t.kindVersion?.version}`;
    add(`sigstore tlog entry ${i} (${kind}) names this signature and signer`, entryNamesBundle(t, kind, sig, signedHash, payload, signerDer));
    if (t.inclusionPromise) {
      const set = `{"body":"${t.canonicalizedBody}","integratedTime":${Number(t.integratedTime)},"logID":"${hex(b64std(t.logId.keyId))}","logIndex":${Number(t.logIndex)}}`;
      if (add(`sigstore tlog entry ${i} inclusion promise (SET)`, verifyWhole(lk, Buffer.from(set), b64std(t.inclusionPromise.signedEntryTimestamp)))) times.push(Number(t.integratedTime) * 1000);
    }
    const p = t.inclusionProof;
    if (p) {
      const leafHash = sha256(Uint8Array.of(0), b64std(t.canonicalizedBody));
      add(`sigstore tlog entry ${i} inclusion proof, leaf ${p.logIndex} of ${p.treeSize}`, verifyInclusion(leafHash, Number(p.logIndex), Number(p.treeSize), (p.hashes ?? []).map(b64std), b64std(p.rootHash)));
      const note = p.checkpoint?.envelope;
      if (note) {
        const cut = note.lastIndexOf("\n\n");
        const text = note.slice(0, cut + 1);
        const [, size, rootLine] = text.split("\n");
        const hint = b64std(log.logId.keyId).slice(0, 4);
        const signed = note
          .slice(cut + 2)
          .split("\n")
          .filter((l) => l.startsWith(SIG_PREFIX))
          .map((l) => b64std(l.slice(SIG_PREFIX.length).split(" ")[1]))
          .some((blob) => eq(blob.slice(0, 4), hint) && verifyWhole(lk, Buffer.from(text), blob.slice(4)));
        add(`sigstore tlog entry ${i} checkpoint signed by ${log.baseUrl}`, cut > 0 && size === String(p.treeSize) && eq(b64std(rootLine), b64std(p.rootHash)) && signed);
      }
    }
  }
  for (const [i] of (vm.timestampVerificationData?.rfc3161Timestamps ?? []).entries()) checks.push({ check: `sigstore RFC 3161 timestamp ${i}: not checked offline (the registry checked it at ingest)`, ok: null });
  // 3. the certificate chain to a Fulcio CA, at every verified time
  if (leaf) {
    const at = (c, t) => Date.parse(c.validFrom) <= t && t <= Date.parse(c.validTo);
    const chained = times.length > 0 && (leaf.keyUsage ?? []).includes("1.3.6.1.5.5.7.3.3") && times.every((t) => at(leaf, t)) &&
      (root.certificateAuthorities ?? []).some((ca) => {
        const w = { start: Date.parse(ca.validFor?.start ?? 0), end: ca.validFor?.end ? Date.parse(ca.validFor.end) : Infinity };
        if (!times.every((t) => w.start <= t && t <= w.end)) return false;
        const chain = ca.certChain.certificates.map((c) => new X509Certificate(Buffer.from(c.rawBytes, "base64")));
        let cur = leaf;
        for (const next of chain) {
          if (!cur.checkIssued(next) || !cur.verify(next.publicKey) || !times.every((t) => at(next, t))) return false;
          cur = next;
        }
        return cur.verify(cur.publicKey);
      });
    add(`sigstore certificate chains to a Fulcio CA in the trusted root at ${times.map((t) => new Date(t).toISOString()).join(", ") || "no verified time"}`, chained);
    checks.push({ check: `sigstore signer ${leaf.subjectAltName ?? "(no SAN)"}; embedded SCT not checked`, ok: null });
  } else {
    checks.push({ check: "sigstore signer is a bare public key; no certificate authority vouches for it", ok: null });
  }
  return { ok: checks.every((c) => c.ok !== false), checks };
}

export async function verifyBundle(bundle, opts = {}) {
  if (bundle.format !== "aisot-export-v1") throw new Error(`unknown bundle format ${bundle.format}`);
  const policy = typeof opts.policy === "string" ? parsePolicy(opts.policy) : opts.policy;
  const roots = [];
  for (const [day, r] of Object.entries(bundle.roots ?? {})) {
    const checks = [];
    const want = `${bundle.log_origin}\n${r.tree_size}\n${Buffer.from(fromHex(r.merkle_root)).toString("base64")}\n`;
    checks.push({ check: "checkpoint text", ok: r.checkpoint === want });
    const imprint = hex(sha256(new TextEncoder().encode(r.checkpoint ?? "")));
    for (const [i, t] of (r.timestamps ?? []).entries()) {
      const token = new Uint8Array(Buffer.from(t.token, "base64"));
      let ok = false;
      let gen = "";
      try {
        const info = tstInfo(token);
        ok = info.hashed_message === imprint;
        gen = info.gen_time;
      } catch {
        ok = false;
      }
      checks.push({ check: `timestamp ${new URL(t.tsa_url).host} ${gen}${t.qualified ? " (qualified)" : ""}`, ok });
      // Revocation, repeated from the bundled OCSP response or CRL. A token
      // the bundle calls qualified must come back good; a signer revoked
      // before genTime (or for a key compromise) fails any token.
      if (t.revocation_evidence || t.qualified) {
        const rev = checkTimestampRevocation(t);
        const method = t.revocation_evidence?.method ?? "none";
        checks.push({
          check: `revocation ${new URL(t.tsa_url).host}: ${rev.status} (${method}, checked offline)${rev.status === "good" ? "" : `: ${rev.reason}`}`,
          ok: rev.invalidates || (t.qualified && rev.status !== "good") ? false : rev.status === "good" ? true : null,
        });
      }
      if (opts.tokens) {
        mkdirSync(opts.tokens, { recursive: true });
        const base = join(opts.tokens, `${day}-${i}`);
        writeFileSync(`${base}.tsr`, token);
        writeFileSync(`${base}.checkpoint.txt`, r.checkpoint);
        checks.push({ check: `openssl ts -verify -data ${base}.checkpoint.txt -in ${base}.tsr -token_in -CAfile <${new URL(t.tsa_url).host} CA certificate>`, ok: null });
      }
    }
    // OpenTimestamps: the proof must cover this checkpoint, and the Bitcoin
    // block it reaches is printed for the reader to check against a node.
    if (r.ots?.proof) {
      const bytes = new Uint8Array(Buffer.from(r.ots.proof, "base64"));
      let parsed = null;
      let why = "";
      try {
        parsed = otsAttestations(bytes);
      } catch (err) {
        why = err.message;
      }
      const covers = !!parsed && hex(parsed.digest) === imprint;
      checks.push({ check: `OpenTimestamps proof covers the checkpoint${parsed ? "" : `: ${why}`}`, ok: covers });
      const blocks = covers ? parsed.attestations.filter((a) => a.kind === "bitcoin" && a.msg.length === 32) : [];
      if (covers && r.ots.status === "anchored" && !blocks.length) checks.push({ check: "OpenTimestamps proof labeled anchored has no Bitcoin attestation", ok: false });
      const reached = blocks.map((b) => ({ height: b.height, merkle: hex(Uint8Array.from(b.msg).reverse()) }));
      if (r.ots.status === "anchored" && reached.length)
        checks.push({ check: `bundle's block ${r.ots.block_height} is one the proof reaches`, ok: reached.some((b) => b.height === r.ots.block_height && b.merkle === r.ots.block_merkle_root) });
      for (const b of reached) {
        checks.push({ check: `OpenTimestamps hash path reaches Bitcoin block ${b.height}, merkle root ${b.merkle}`, ok: true });
        checks.push({ check: `confirm on any Bitcoin node: bitcoin-cli getblockheader $(bitcoin-cli getblockhash ${b.height}) must show merkleroot ${b.merkle}`, ok: null });
      }
      if (covers && !blocks.length) checks.push({ check: `OpenTimestamps proof pending at ${[...new Set(parsed.attestations.filter((a) => a.kind === "pending").map((a) => a.uri))].join(", ") || "no calendar"}; not yet in Bitcoin`, ok: null });
      if (opts.tokens) {
        mkdirSync(opts.tokens, { recursive: true });
        const base = join(opts.tokens, `${day}`);
        writeFileSync(`${base}.ots`, bytes);
        writeFileSync(`${base}.checkpoint.txt`, r.checkpoint);
        checks.push({ check: `ots verify -f ${base}.checkpoint.txt ${base}.ots   # the reference client, with a Bitcoin node`, ok: null });
      }
    }
    if (policy) {
      const q = await checkCheckpointPolicy(policy, r.signed_checkpoint, r.checkpoint);
      checks.push({ check: `policy quorum for checkpoint ${day} (tree size ${r.tree_size}): ${q.detail}`, ok: q.ok });
    }
    roots.push({ day, merkle_root: r.merkle_root, tree_size: r.tree_size, witness_commit_url: r.witness_commit_url ?? null, checks });
  }

  // Signed checkpoints (add-fast-proofs): the heads the records' proofs use
  // when they are newer than the last daily root. Older bundles have none.
  for (const [size, r] of Object.entries(bundle.checkpoints ?? {})) {
    const checks = [];
    const want = `${bundle.log_origin}\n${r.tree_size}\n${Buffer.from(fromHex(r.merkle_root)).toString("base64")}\n`;
    checks.push({ check: "checkpoint text", ok: r.checkpoint === want && String(r.tree_size) === size });
    if (r.signed_checkpoint) checks.push({ check: "signed note carries this checkpoint", ok: r.signed_checkpoint.startsWith(`${want}\n`) });
    if (policy) {
      const q = await checkCheckpointPolicy(policy, r.signed_checkpoint, r.checkpoint);
      checks.push({ check: `policy quorum for checkpoint at tree size ${r.tree_size}: ${q.detail}`, ok: q.ok });
    }
    roots.push({ day: `checkpoint ${size}`, merkle_root: r.merkle_root, tree_size: r.tree_size, witness_commit_url: null, checks });
  }

  const records = [];
  for (const rec of bundle.records ?? []) {
    const checks = [];
    if (rec.body === null) {
      checks.push({ check: "body withheld (sealed); digest and log position only", ok: null });
    } else {
      const body = new Uint8Array(Buffer.from(rec.body, "base64"));
      checks.push({ check: "sha256(body) == digest", ok: hex(sha256(body)) === rec.digest });
      const jwk = bundle.keys?.[rec.key_id];
      if (rec.profile === "statement") checks.push({ check: `COSE_Sign1 ${keyAlg(jwk) ?? "unknown key type"} signature by ${rec.key_id}`, ok: !!jwk && (await verifyStatement(jwk, body)) });
      else checks.push({ check: `${keyAlg(jwk) ?? "unknown key type"} signature by ${rec.key_id}`, ok: !!jwk && (await verifySignature(jwk, body, b64url(rec.signature ?? ""))) });
      if (rec.profile === "provenance") {
        let parsed = null;
        try {
          parsed = JSON.parse(Buffer.from(body).toString("utf8"));
        } catch {
          parsed = null;
        }
        if (parsed?.sigstore) {
          const st = bundle.sigstore_trusted_root;
          const root = opts.sigstoreRoot ?? st?.root;
          if (root) {
            checks.push(...verifySigstoreAttachment(parsed.sigstore, String(parsed.artifact?.digest ?? ""), root).checks);
            if (!opts.sigstoreRoot) checks.push({ check: `sigstore trusted root from the bundle (sha256 ${st.sha256}); compare with ${st.source} or pass --sigstore-root`, ok: null });
          } else {
            checks.push({ check: "sigstore attachment: no trusted root in the bundle; pass --sigstore-root <trusted_root.json>", ok: null });
          }
        }
      }
    }
    if (rec.profile === "statement") {
      if (rec.receipt && bundle.scitt_keys) {
        const v = await verifyReceipt(new Uint8Array(Buffer.from(rec.receipt, "base64")), fromHex(rec.digest), new Uint8Array(Buffer.from(bundle.scitt_keys, "base64")));
        const cp = v.ok ? bundle.checkpoints?.[String(v.tree_size)] : null;
        checks.push({ check: `SCITT receipt: ${v.detail}${cp ? `; root matches the checkpoint at tree size ${v.tree_size}` : ""}`, ok: v.ok && (!cp || cp.merkle_root === v.root) });
      } else {
        checks.push({ check: "SCITT receipt: pending (no checkpoint covered the statement when the bundle was made)", ok: null });
      }
    }
    const p = rec.inclusion;
    if (p) {
      // A proof names the daily root it verifies against, or (newer than the
      // last daily root) the signed checkpoint with its tree size.
      const root = p.root_day ? bundle.roots?.[p.root_day] : bundle.checkpoints?.[String(p.tree_size)];
      const ok = !!root && root.merkle_root === p.root_hash && root.tree_size === p.tree_size &&
        verifyInclusion(leafOf(rec.digest), p.leaf_index, p.tree_size, p.audit_path.map(fromHex), fromHex(p.root_hash));
      checks.push({ check: `inclusion: leaf ${p.leaf_index} of ${p.tree_size} in the ${p.root_day ? `${p.root_day} root` : `checkpoint at tree size ${p.tree_size}`}`, ok });
    } else {
      checks.push({ check: `inclusion: pending (${rec.inclusion_pending ?? "no root yet"})`, ok: null });
    }
    const dp = rec.daily_inclusion;
    if (dp && dp.root_day && !(p && p.root_day === dp.root_day && p.tree_size === dp.tree_size)) {
      const root = bundle.roots?.[dp.root_day];
      const ok = !!root && root.merkle_root === dp.root_hash && root.tree_size === dp.tree_size &&
        verifyInclusion(leafOf(rec.digest), dp.leaf_index, dp.tree_size, dp.audit_path.map(fromHex), fromHex(dp.root_hash));
      checks.push({ check: `inclusion: leaf ${dp.leaf_index} of ${dp.tree_size} in the ${dp.root_day} daily root (the one its timestamps cover)`, ok });
    }
    records.push({ digest: rec.digest, profile: rec.profile, appended_at: rec.appended_at, checks });
  }
  const all = [...roots, ...records].flatMap((x) => x.checks);
  return { ok: all.every((c) => c.ok !== false), records, roots };
}

/** Mandate before settlement (add-payment-mandate-witnessing). `mandate` and
 *  `settlement` are answers of GET /v1/proofs/inclusion/{digest}, fetched at
 *  the same ?tree_size=. Both proofs must verify against that one head and
 *  the mandate's leaf must come first. opts.early: the mandate's proof at the
 *  first checkpoint that held it (its tree no larger than the settlement's
 *  leaf index means it was signed before the settlement existed).
 *  opts.settlementRecord: the settlement's exact signed bytes, checked
 *  against its digest and its `settles` field. opts.policy: a parsed
 *  tlog-policy (or its text); every checkpoint note must then meet it.
 *  Returns { ok, checks }. */
export async function verifyMandateOrder(mandate, settlement, opts = {}) {
  const policy = typeof opts.policy === "string" ? parsePolicy(opts.policy) : opts.policy;
  const checks = [];
  const add = (check, ok) => checks.push({ check, ok });
  const isHex = (s) => typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
  const proofOk = (p) =>
    isHex(p?.digest) && isHex(p?.root_hash) && Array.isArray(p?.audit_path) && p.audit_path.every(isHex) &&
    verifyInclusion(leafOf(p.digest), p.leaf_index, p.tree_size, p.audit_path.map(fromHex), fromHex(p.root_hash));
  const noteText = (p) => `${String(p.checkpoint ?? "").split("\n").slice(0, 3).join("\n")}\n`;
  const noteOk = (p) => {
    const lines = String(p.checkpoint ?? "").split("\n");
    return lines[1] === String(p.tree_size) && isHex(p.root_hash) && lines[2] === Buffer.from(fromHex(p.root_hash)).toString("base64");
  };
  const heads = [["mandate", mandate], ["settlement", settlement], ...(opts.early ? [["mandate (first checkpoint)", opts.early]] : [])];
  for (const [name, p] of heads) {
    add(`${name} ${p?.digest ?? "?"}: inclusion, leaf ${p?.leaf_index} of ${p?.tree_size}`, !!proofOk(p));
    if (p?.checkpoint) {
      add(`${name}: checkpoint note carries tree size ${p.tree_size} and its root`, noteOk(p));
      if (policy) {
        const q = await checkCheckpointPolicy(policy, p.checkpoint, noteText(p));
        add(`${name}: policy quorum for checkpoint at tree size ${p.tree_size}: ${q.detail}`, q.ok);
      }
    } else if (policy) {
      add(`${name}: no signed checkpoint note in the proof to check against the policy`, false);
    }
  }
  add("both proofs use the same signed head (fetch both with the same ?tree_size=)", mandate?.tree_size === settlement?.tree_size && mandate?.root_hash === settlement?.root_hash);
  add(`mandate leaf ${mandate?.leaf_index} comes before settlement leaf ${settlement?.leaf_index}`, Number.isInteger(mandate?.leaf_index) && Number.isInteger(settlement?.leaf_index) && mandate.leaf_index < settlement.leaf_index);
  if (opts.early) {
    const e = opts.early;
    add("the first-checkpoint proof is for the same mandate leaf", e.digest === mandate?.digest && e.leaf_index === mandate?.leaf_index);
    // When one checkpoint batch held both, log order alone shows the order: a
    // note, not a failure.
    const before = Number.isInteger(e.tree_size) && Number.isInteger(settlement?.leaf_index) && e.tree_size <= settlement.leaf_index;
    const when = `${e.tree_size} leaves${e.checkpoint_at ? `, signed ${e.checkpoint_at}` : ""}`;
    add(before ? `that checkpoint (${when}) was signed before the settlement (leaf ${settlement.leaf_index}) was appended` : `that checkpoint (${when}) also holds the settlement; log order alone shows the mandate came first`, before ? true : null);
  }
  if (opts.settlementRecord) {
    const bytes = opts.settlementRecord;
    add("sha256(settlement record) == settlement digest", hex(sha256(bytes)) === settlement?.digest);
    let names = false;
    try {
      const body = JSON.parse(Buffer.from(bytes).toString("utf8"));
      names = body.profile === "settlement" && body.settlement?.settles === mandate?.digest;
    } catch {
      names = false;
    }
    add("the settlement record settles this mandate record", names);
  }
  if (!policy) add("log signatures on the checkpoints not checked (pass --policy, such as the registry's /log/policy)", null);
  return { ok: checks.every((c) => c.ok !== false), checks };
}

function report(res) {
  const mark = (ok) => (ok === true ? "PASS" : ok === false ? "FAIL" : "NOTE");
  const lines = [];
  for (const r of res.roots) {
    lines.push(`root ${r.day}: tree_size ${r.tree_size}, merkle ${r.merkle_root}`);
    if (r.witness_commit_url) lines.push(`  NOTE compare with the witness commit: ${r.witness_commit_url}`);
    for (const c of r.checks) lines.push(`  ${mark(c.ok)} ${c.check}`);
  }
  for (const r of res.records) {
    lines.push(`record ${r.digest} (${r.profile}, appended ${r.appended_at})`);
    for (const c of r.checks) lines.push(`  ${mark(c.ok)} ${c.check}`);
  }
  lines.push(res.ok ? "RESULT: every check passed" : "RESULT: at least one check FAILED");
  return lines.join("\n");
}

// --- Agent records (add-aisot-agent-registry) -------------------------------
// agentStatus() and authorityStatus() read GET /v1/agent-status and
// GET /v1/authority-status, then fetch every record digest the answer names
// and check it: the body's SHA-256 equals the digest, and the publisher's
// signature over those bytes verifies against GET /v1/keys/{publisher}.
// These are network helpers; the CLI above stays offline.

async function checkRecordDigests(origin, publisher, digests, fetchImpl) {
  const keysRes = await fetchImpl(`${origin}/v1/keys/${encodeURIComponent(publisher)}`, { headers: { accept: "application/json" } });
  const keys = keysRes.ok ? (await keysRes.json()).keys ?? [] : [];
  const out = [];
  for (const digest of digests) {
    try {
      const meta = await (await fetchImpl(`${origin}/r/${digest}`, { headers: { accept: "application/json" } })).json();
      const bytes = new Uint8Array(await (await fetchImpl(`${origin}/r/${digest}?format=record`)).arrayBuffer());
      const hash = Buffer.from(await webcrypto.subtle.digest("SHA-256", bytes)).toString("hex");
      if (hash !== digest) {
        out.push({ digest, ok: false, detail: "body sha256 does not equal the digest" });
        continue;
      }
      const reg = meta.registry ?? {};
      if (reg.publisher !== publisher) {
        out.push({ digest, ok: false, detail: `record is from ${reg.publisher}, not ${publisher}` });
        continue;
      }
      const key = keys.find((k) => k.key_id === reg.key_id);
      if (!key) {
        out.push({ digest, ok: false, detail: `signing key ${reg.key_id} is not in the publisher's key directory` });
        continue;
      }
      const ok = await verifySignature(key.public_jwk, bytes, new Uint8Array(Buffer.from(String(reg.signature ?? ""), "base64url")));
      out.push({ digest, ok, detail: ok ? `signature verifies with ${reg.key_id}` : "signature does not verify" });
    } catch (err) {
      out.push({ digest, ok: false, detail: err instanceof Error ? err.message : String(err) });
    }
  }
  return out;
}

async function statusCall(path, params, opts) {
  const origin = String(opts.origin || "https://aisourceoftruth.com").replace(/\/$/, "");
  const fetchImpl = opts.fetch || globalThis.fetch;
  const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== undefined && v !== ""));
  const res = await fetchImpl(`${origin}${path}?${qs}`, { headers: { accept: "application/json" } });
  if (!res.ok) throw new Error(`${path} answered ${res.status}`);
  const body = await res.json();
  if (opts.check === false) return body;
  const checks = await checkRecordDigests(origin, params.publisher, body.records ?? [], fetchImpl);
  return { ...body, checks, signatures_ok: checks.every((c) => c.ok) };
}

/** An agent version's public status (GET /v1/agent-status) by versionId,
 *  digest or thumbprint, with every record behind it checked. Same-operator
 *  publishers come back with same_operator true: their records are not
 *  independent proof. */
export async function agentStatus({ publisher, versionId, digest, thumbprint, origin, fetch, check } = {}) {
  if (!publisher) throw new Error("agentStatus needs publisher");
  return statusCall("/v1/agent-status", { publisher, version_id: versionId, digest, thumbprint }, { origin, fetch, check });
}

/** A grant's (by jtiSha256) or mandate's (by mandateId) public status
 *  (GET /v1/authority-status), with the records behind it checked. */
export async function authorityStatus({ publisher, jtiSha256, mandateId, origin, fetch, check } = {}) {
  if (!publisher) throw new Error("authorityStatus needs publisher");
  return statusCall("/v1/authority-status", { publisher, jti_sha256: jtiSha256, mandate_id: mandateId }, { origin, fetch, check });
}

const isMain = !!process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
if (isMain) {
  const args = process.argv.slice(2);
  if (args.includes("--receipt")) {
    const opt = (name) => args[args.indexOf(name) + 1] ?? "";
    const statement = new Uint8Array(readFileSync(opt("--statement")));
    const v = await verifyReceipt(new Uint8Array(readFileSync(opt("--receipt"))), sha256(statement), new Uint8Array(readFileSync(opt("--keys"))));
    console.log(args.includes("--json") ? JSON.stringify(v, null, 2) : `${v.ok ? "PASS" : "FAIL"} ${v.detail}`);
    process.exit(v.ok ? 0 : 1);
  }
  const valued = ["--tokens", "--policy", "--early", "--record", "--sigstore-root"];
  const files = args.filter((a, i) => !a.startsWith("--") && !valued.includes(args[i - 1] ?? ""));
  const order = args.includes("--order");
  const file = files[0];
  if (!file || (order && files.length < 2)) {
    console.log("usage: node verify.mjs bundle.json [--tokens <dir>] [--policy <file|url>] [--sigstore-root <trusted_root.json>] [--json]");
    console.log("       node verify.mjs --order mandate-proof.json settlement-proof.json [--early <mandate first-checkpoint proof.json>] [--record <settlement record file>] [--policy <file|url>] [--json]");
    process.exit(2);
  }
  const ti = args.indexOf("--tokens");
  const pi = args.indexOf("--policy");
  let policy;
  if (pi >= 0) {
    const src = args[pi + 1] ?? "";
    try {
      policy = parsePolicy(/^https?:\/\//.test(src) ? await (await fetch(src)).text() : readFileSync(src, "utf8"));
    } catch (err) {
      console.log(`cannot use policy ${src}: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(2);
    }
  }
  if (order) {
    const ei = args.indexOf("--early");
    const ri = args.indexOf("--record");
    const read = (f) => JSON.parse(readFileSync(f, "utf8"));
    const res = await verifyMandateOrder(read(files[0]), read(files[1]), {
      early: ei >= 0 ? read(args[ei + 1]) : undefined,
      settlementRecord: ri >= 0 ? new Uint8Array(readFileSync(args[ri + 1])) : undefined,
      policy,
    });
    const mark = (ok) => (ok === true ? "PASS" : ok === false ? "FAIL" : "NOTE");
    console.log(args.includes("--json") ? JSON.stringify(res, null, 2) : [...res.checks.map((c) => `  ${mark(c.ok)} ${c.check}`), res.ok ? "RESULT: the mandate was in the log before the settlement" : "RESULT: at least one check FAILED"].join("\n"));
    process.exit(res.ok ? 0 : 1);
  }
  const si = args.indexOf("--sigstore-root");
  const sigstoreRoot = si >= 0 ? JSON.parse(readFileSync(args[si + 1] ?? "", "utf8")) : undefined;
  const res = await verifyBundle(JSON.parse(readFileSync(file, "utf8")), { tokens: ti >= 0 ? args[ti + 1] : undefined, policy, sigstoreRoot });
  console.log(args.includes("--json") ? JSON.stringify(res, null, 2) : report(res));
  process.exit(res.ok ? 0 : 1);
}
