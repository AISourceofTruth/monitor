// Vendored copy of packages/sdk/index.js so the monitor
// runs with no sibling packages. Do not edit: run `node scripts/build-action.mjs`
// in the aisourceoftruth repo.

// @aisourceoftruth/sdk - the publisher SDK for aisourceoftruth.com.
//
// Dependency-free ESM. Uses the platform WebCrypto (crypto.subtle) and fetch, so
// it runs unchanged in Node 20+, modern browsers, Deno, Bun, and edge runtimes. The
// private key never leaves the caller's process.
//
// Every publisher publishes through this public front door. There is no private
// ingest path anywhere.

const enc = new TextEncoder();

function bytesToHex(buf) {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}
function b64urlEncode(data) {
  let s = "";
  for (const b of data) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlToBytes(s) {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  return Uint8Array.from(b, (ch) => ch.charCodeAt(0));
}

export async function sha256Hex(data) {
  const bytes = typeof data === "string" ? enc.encode(data) : data;
  return bytesToHex(await crypto.subtle.digest("SHA-256", bytes));
}

/** Generate a publisher keypair as JWKs: ES256 (ECDSA P-256) by default, or
 *  Ed25519 with { alg: "Ed25519" }. The private JWK stays with the caller and is
 *  never sent to the registry. */
export async function generateKey({ alg = "ES256" } = {}) {
  if (alg === "Ed25519") {
    const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const publicJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
    const privateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
    return { publicJwk: { kty: "OKP", crv: "Ed25519", x: publicJwk.x }, privateJwk };
  }
  if (alg !== "ES256") throw new TypeError(`generateKey: alg must be "ES256" or "Ed25519", got ${alg}`);
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const publicJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const privateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  return { publicJwk: { kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x, y: publicJwk.y }, privateJwk };
}

/** The signature algorithm of a publisher JWK: "ES256", "Ed25519", or null. */
export function keyAlg(jwk) {
  if (jwk && jwk.kty === "EC" && jwk.crv === "P-256") return "ES256";
  if (jwk && jwk.kty === "OKP" && jwk.crv === "Ed25519") return "Ed25519";
  return null;
}

/** Sign bytes with a private JWK (ES256 or Ed25519, by the key's type). */
async function signWithJwk(privateJwk, bytes) {
  const alg = keyAlg(privateJwk);
  if (alg === "Ed25519") {
    const key = await crypto.subtle.importKey("jwk", privateJwk, { name: "Ed25519" }, false, ["sign"]);
    return b64urlEncode(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, bytes)));
  }
  if (alg !== "ES256") throw new TypeError("signing key must be an EC P-256 or OKP Ed25519 private JWK");
  const key = await crypto.subtle.importKey("jwk", privateJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, bytes);
  return b64urlEncode(new Uint8Array(sig));
}

/** Verify a signature over bytes with a public JWK, by the key's own type.
 *  Returns false for an unknown key type or any malformed input. */
export async function verifySignature(publicJwk, bytes, sigBytes) {
  try {
    const alg = keyAlg(publicJwk);
    if (alg === "Ed25519") {
      const key = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: publicJwk.x }, { name: "Ed25519" }, false, ["verify"]);
      return await crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, bytes);
    }
    if (alg !== "ES256") return false;
    const key = await crypto.subtle.importKey("jwk", { kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x, y: publicJwk.y }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sigBytes, bytes);
  } catch {
    return false;
  }
}

function b64urlDecode(s) {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ---- Record builders for incident, evidence and checkpoint records --------
//
// These three profiles attest "this item, this hash, this time". The item
// itself (an incident bundle, a piece of evidence, an access log) stays with
// the publisher; only hashes, short handles and times reach the public record.
// Each builder takes named fields only and throws on any other field, so a
// caller cannot pass file content, a note or a transcript by mistake. The
// bodies match src/records/schema.ts (spec/record-schema.md).

const HEX64 = /^[0-9a-f]{64}$/;
const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;
/** Longest handle (case id, item id, log id, incident id, label) a builder
 *  accepts. Matches the registry's checkpoint.log_id cap. Handles are names
 *  for things, never the things. */
export const MAX_HANDLE_LENGTH = 200;
/** Longest uploader signature (base64 or base64url) a builder accepts. These
 *  limits mirror the registry's own (src/constants.ts HASHES_ONLY_*_MAX_CHARS,
 *  enforced in src/records/schema.ts): an RSA-4096 signature is 683. */
export const MAX_SIGNATURE_LENGTH = 1024;
// Any C0 control character (tab included), DEL, or a line or paragraph
// separator, the same set src/records/schema.ts refuses: handles never hold one.
const CONTROL = /[\x00-\x1f\x7f\u2028\u2029]/;
const SIGNATURE_CHARS = /^[A-Za-z0-9+/_=-]+$/;
export const CHECKPOINT_ALGORITHMS = ["rfc6962-sha256", "sha256-chain"];

function onlyFields(kind, args, allowed) {
  if (!args || typeof args !== "object" || Array.isArray(args)) throw new TypeError(`${kind}: expected an object of named fields`);
  const extra = Object.keys(args).filter((k) => !allowed.includes(k));
  if (extra.length) {
    throw new TypeError(`${kind}: unknown field(s) ${extra.join(", ")}. Records carry hashes and handles only; hash any content and pass the digest.`);
  }
}
function needDigest(kind, name, v) {
  if (typeof v !== "string" || !HEX64.test(v)) throw new TypeError(`${kind}: ${name} must be a lowercase sha256 hex digest (64 chars)`);
  return v;
}
function needHandle(kind, name, v) {
  if (typeof v !== "string" || v.trim() === "" || v.length > MAX_HANDLE_LENGTH || CONTROL.test(v)) {
    throw new TypeError(`${kind}: ${name} must be a one-line handle of 1 to ${MAX_HANDLE_LENGTH} characters (a name for the item, never its content)`);
  }
  return v;
}
function needSignature(kind, name, v) {
  if (typeof v !== "string" || v.length > MAX_SIGNATURE_LENGTH || !SIGNATURE_CHARS.test(v)) {
    throw new TypeError(`${kind}: ${name} must be a base64 or base64url signature of 1 to ${MAX_SIGNATURE_LENGTH} characters`);
  }
  return v;
}
function optHandle(kind, name, v) {
  return v === undefined ? undefined : needHandle(kind, name, v);
}
function isoTime(kind, name, v) {
  const s = v instanceof Date ? v.toISOString() : v;
  if (typeof s !== "string" || !ISO_UTC.test(s)) throw new TypeError(`${kind}: ${name} must be ISO-8601 UTC (ending in Z)`);
  return s.replace(/\.\d+Z$/, "Z");
}
function createdAt(kind, v) {
  return v === undefined ? new Date().toISOString().replace(/\.\d{3}Z$/, "Z") : isoTime(kind, "createdAt", v);
}

/** An incident record: a production incident attested by the hash of its
 *  bundle. `attribution` holds handles or hashes, never a person's name. */
export function buildIncident(args) {
  const K = "buildIncident";
  onlyFields(K, args, ["bundleDigest", "incidentId", "occurredAt", "title", "severity", "attribution", "mediaType", "version", "lineage", "createdAt"]);
  const incident = { id: needHandle(K, "incidentId", args.incidentId), occurred_at: isoTime(K, "occurredAt", args.occurredAt) };
  const title = optHandle(K, "title", args.title);
  const severity = optHandle(K, "severity", args.severity);
  if (title !== undefined) incident.title = title;
  if (severity !== undefined) incident.severity = severity;
  const record = {
    profile: "incident",
    artifact: { digest: needDigest(K, "bundleDigest", args.bundleDigest), type: optHandle(K, "mediaType", args.mediaType) ?? "application/octet-stream", version: optHandle(K, "version", args.version) ?? "1" },
    incident,
  };
  if (args.attribution !== undefined) {
    const map = { commit: "commit", prRef: "pr_ref", sessionId: "session_id", promptHash: "prompt_hash", model: "model", developer: "developer" };
    onlyFields(`${K} attribution`, args.attribution, Object.keys(map));
    /** @type {Record<string, string>} */
    const a = {};
    for (const [from, to] of Object.entries(map)) {
      const v = optHandle(K, `attribution.${from}`, args.attribution[from]);
      if (v !== undefined) a[to] = v;
    }
    record.attribution = a;
  }
  if (args.lineage !== undefined) {
    if (!Array.isArray(args.lineage)) throw new TypeError(`${K}: lineage must be an array of sha256 hex digests`);
    record.lineage = args.lineage.map((d, i) => needDigest(K, `lineage[${i}]`, d));
  }
  record.created_at = createdAt(K, args.createdAt);
  return record;
}

/** An evidence record: one item of one case, by the hash of its bytes. An
 *  amendment is a new record whose `amends` is the digest of the earlier
 *  evidence record (the same publisher's); the original never changes.
 *  `uploader` carries a signature the uploader already made over the item on
 *  their own device; the builder checks its shape and passes it through.
 *  `signatureSha256` is the SHA-256 hex of the raw signature bytes, for a
 *  publisher that keeps the signature itself out of the record. */
export function buildEvidence(args) {
  const K = "buildEvidence";
  onlyFields(K, args, ["itemDigest", "caseId", "itemId", "kind", "capturedAt", "mediaType", "version", "amends", "uploader", "createdAt"]);
  const evidence = { case_id: needHandle(K, "caseId", args.caseId), item_id: needHandle(K, "itemId", args.itemId) };
  const kind = optHandle(K, "kind", args.kind);
  if (kind !== undefined) evidence.kind = kind;
  if (args.capturedAt !== undefined) evidence.captured_at = isoTime(K, "capturedAt", args.capturedAt);
  const record = {
    profile: "evidence",
    artifact: { digest: needDigest(K, "itemDigest", args.itemDigest), type: optHandle(K, "mediaType", args.mediaType) ?? "application/octet-stream", version: optHandle(K, "version", args.version) ?? "1" },
    evidence,
  };
  if (args.amends !== undefined) record.amends = needDigest(K, "amends", args.amends);
  if (args.uploader !== undefined) {
    const u = args.uploader;
    onlyFields(`${K} uploader`, u, ["keyThumbprint", "signature", "signatureSha256", "statement"]);
    record.uploader = { key_thumbprint: needHandle(K, "uploader.keyThumbprint", u.keyThumbprint) };
    if (u.signature !== undefined) record.uploader.signature = needSignature(K, "uploader.signature", u.signature);
    if (u.signatureSha256 !== undefined) record.uploader.signature_sha256 = needDigest(K, "uploader.signatureSha256", u.signatureSha256);
    record.uploader.statement = needHandle(K, "uploader.statement", u.statement);
  }
  record.created_at = createdAt(K, args.createdAt);
  return record;
}

/** A checkpoint record: the head of another append-only log (an access log),
 *  by root hash. `logId` is a handle for the log, never a person. Pass the
 *  last checkpoint you published for this log as `previous` and the builder
 *  refuses what the registry would refuse: a smaller tree (a rollback) or the
 *  same size with another root (a fork). */
export function buildCheckpoint(args) {
  const K = "buildCheckpoint";
  onlyFields(K, args, ["logId", "treeSize", "rootHash", "algorithm", "periodEnd", "previous", "createdAt"]);
  const logId = needHandle(K, "logId", args.logId);
  const treeSize = args.treeSize;
  if (!Number.isSafeInteger(treeSize) || treeSize < 0) throw new TypeError(`${K}: treeSize must be a whole number of 0 or more`);
  const rootHash = needDigest(K, "rootHash", args.rootHash);
  const algorithm = args.algorithm ?? "rfc6962-sha256";
  if (!CHECKPOINT_ALGORITHMS.includes(algorithm)) throw new TypeError(`${K}: algorithm must be one of ${CHECKPOINT_ALGORITHMS.join(", ")}`);
  if (args.previous !== undefined) {
    onlyFields(`${K} previous`, args.previous, ["treeSize", "rootHash"]);
    const prevSize = args.previous.treeSize;
    const prevRoot = needDigest(K, "previous.rootHash", args.previous.rootHash);
    if (!Number.isSafeInteger(prevSize) || prevSize < 0) throw new TypeError(`${K}: previous.treeSize must be a whole number of 0 or more`);
    if (treeSize < prevSize) throw new RangeError(`${K}: treeSize ${treeSize} is smaller than the previous checkpoint (${prevSize}); a log never shrinks`);
    if (treeSize === prevSize && rootHash !== prevRoot) throw new RangeError(`${K}: treeSize ${treeSize} was already checkpointed with a different root; that is a fork`);
  }
  const checkpoint = { log_id: logId, tree_size: treeSize, root_hash: rootHash, algorithm };
  if (args.periodEnd !== undefined) checkpoint.period_end = isoTime(K, "periodEnd", args.periodEnd);
  return {
    profile: "checkpoint",
    artifact: { digest: rootHash },
    checkpoint,
    created_at: createdAt(K, args.createdAt),
  };
}

/** The identity kinds the registry binds (src/constants.ts IDENTITY_KINDS).
 *  wimse is recorded as a claim only: no public proof exists yet. */
export const IDENTITY_KINDS = ["web-bot-auth", "mcp-namespace", "a2a-agent-card", "wimse"];

/** An identity record: binds an outside agent identity (a Web Bot Auth key
 *  directory URL, an MCP registry server name, an A2A Agent Card URL, or a
 *  WIMSE id) to the publisher that signs it. artifact.digest is the sha256 of
 *  the subject, as the registry requires. Pass `revokes` (the digest of an
 *  earlier binding with the same kind and subject) to end that binding.
 *  `keyId` names the publisher key the check must match. Async: it hashes. */
export async function buildIdentity(args) {
  const K = "buildIdentity";
  onlyFields(K, args, ["kind", "subject", "keyId", "revokes", "createdAt"]);
  if (!IDENTITY_KINDS.includes(args.kind)) throw new TypeError(`${K}: kind must be one of ${IDENTITY_KINDS.join(", ")}`);
  if (typeof args.subject !== "string" || !args.subject || /\s/.test(args.subject)) throw new TypeError(`${K}: subject must be a non-empty string with no spaces`);
  const identity = { kind: args.kind, subject: args.subject };
  if (args.keyId !== undefined) {
    if (typeof args.keyId !== "string" || !/^[a-z0-9][a-z0-9-]{1,63}#\d+$/.test(args.keyId)) throw new TypeError(`${K}: keyId must be a publisher key id (<publisher>#<version>)`);
    identity.key_id = args.keyId;
  }
  if (args.revokes !== undefined) identity.revokes = needDigest(K, "revokes", args.revokes);
  return {
    profile: "identity",
    artifact: { digest: await sha256Hex(enc.encode(args.subject)), type: "identity" },
    identity,
    created_at: createdAt(K, args.createdAt),
  };
}

// ---- SCITT signed statements (RFC 9943, RFC 9995, RFC 9052) -----------------
//
// A hash-envelope signed statement: a COSE_Sign1 whose payload is the
// artifact's SHA-256 (RFC 9995 payload_hash_alg -16), never the artifact. The
// registry registers it at SCRAPI POST /entries (registerStatement below). A
// tiny deterministic CBOR encoder covers what the envelope needs.

function cborHead(major, n) {
  const m = major << 5;
  if (n < 24) return [m | n];
  if (n < 0x100) return [m | 24, n];
  if (n < 0x10000) return [m | 25, n >> 8, n & 0xff];
  if (n < 0x100000000) return [m | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
  throw new RangeError("cbor: value too large");
}
function cborEncode(v) {
  if (typeof v === "number") {
    if (!Number.isInteger(v)) throw new TypeError("cbor: integers only");
    return Uint8Array.from(v >= 0 ? cborHead(0, v) : cborHead(1, -1 - v));
  }
  if (typeof v === "string") {
    const b = enc.encode(v);
    return concatBytes([Uint8Array.from(cborHead(3, b.length)), b]);
  }
  if (v instanceof Uint8Array) return concatBytes([Uint8Array.from(cborHead(2, v.length)), v]);
  if (v === null) return Uint8Array.of(0xf6);
  if (Array.isArray(v)) return concatBytes([Uint8Array.from(cborHead(4, v.length)), ...v.map(cborEncode)]);
  if (v instanceof Map) {
    const entries = [...v].map(([k, x]) => [cborEncode(k), cborEncode(x)]);
    entries.sort((a, b) => {
      for (let i = 0; i < Math.min(a[0].length, b[0].length); i++) if (a[0][i] !== b[0][i]) return a[0][i] - b[0][i];
      return a[0].length - b[0].length;
    });
    return concatBytes([Uint8Array.from(cborHead(5, entries.length)), ...entries.flat()]);
  }
  throw new TypeError(`cbor: cannot encode ${typeof v}`);
}
function concatBytes(parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** Build a SCITT hash-envelope signed statement (tagged COSE_Sign1) over an
 *  artifact's SHA-256. kid is your registry key id ("<publisher>#<n>"); iss
 *  must name your publisher (its id, its /p/ page URL, its verified domain or
 *  a verified identity binding subject); sub names the artifact. The private
 *  JWK (ES256 or Ed25519) never leaves this process. Returns the COSE bytes. */
export async function buildHashEnvelopeStatement(args) {
  const K = "buildHashEnvelopeStatement";
  onlyFields(K, args, ["artifactDigest", "keyId", "privateJwk", "iss", "sub", "preimageContentType", "location"]);
  const digest = needDigest(K, "artifactDigest", args.artifactDigest);
  if (typeof args.keyId !== "string" || !args.keyId) throw new TypeError(`${K}: keyId is required`);
  if (typeof args.iss !== "string" || !args.iss || typeof args.sub !== "string" || !args.sub) throw new TypeError(`${K}: iss and sub are required strings`);
  const alg = keyAlg(args.privateJwk);
  if (!alg) throw new TypeError(`${K}: privateJwk must be an EC P-256 or OKP Ed25519 private JWK`);
  const prot = new Map([
    [1, alg === "Ed25519" ? -8 : -7],
    [4, enc.encode(args.keyId)],
    [15, new Map([[1, args.iss], [2, args.sub]])],
    [258, -16],
  ]);
  if (args.preimageContentType !== undefined) prot.set(259, String(args.preimageContentType));
  if (args.location !== undefined) prot.set(260, String(args.location));
  const protectedBytes = cborEncode(prot);
  const payload = new Uint8Array(digest.match(/../g).map((h) => parseInt(h, 16)));
  const toBeSigned = cborEncode(["Signature1", protectedBytes, new Uint8Array(), payload]);
  const signature = b64urlDecode(await signWithJwk(args.privateJwk, toBeSigned));
  // tag 18 (0xd2) + [protected, {}, payload, signature]
  return concatBytes([Uint8Array.of(0xd2), cborEncode([protectedBytes, new Map(), payload, signature])]);
}

// ---- Payment mandates and settlements ---------------------------------------
//
// Witness an agent payment by digest: a mandate record when the mandate is
// signed (AP2 intent, cart, checkout or payment mandate, an x402
// PaymentPayload, an ACK-Pay payment request), then a settlement record for
// the receipt (AP2 receipt, x402 SettlementResponse, ACK-Pay receipt) that
// names the mandate record. The registry refuses a settlement whose mandate
// record is not already in the log, so log order shows the mandate came
// first. Only digests, pseudonymous party handles and times leave the
// machine: the builders hash the mandate or receipt locally and never put it
// in the record. The registry never holds, moves or settles money.

/** Payment protocols and mandate types the registry accepts (src/constants.ts). */
export const PAYMENT_PROTOCOLS = ["ap2", "acp", "x402", "ack-pay", "other"];
export const MANDATE_TYPES = ["intent", "cart", "checkout", "payment", "open-checkout", "open-payment"];
export const PAYMENT_DIGEST_METHODS = ["exact-bytes", "jcs"];

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/** The RFC 8785 (JCS) canonical form of a parsed JSON value, the same as the
 *  registry's src/lib/jcs.ts. */
export function canonicalJson(value) {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isFinite(value)) throw new TypeError("canonicalJson: number is not finite");
      return JSON.stringify(value);
    case "string":
      if (LONE_SURROGATE.test(value)) throw new TypeError("canonicalJson: string has a lone surrogate");
      return JSON.stringify(value);
    case "object": {
      if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v)).join(",")}]`;
      const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
      return `{${keys.map((k) => `${canonicalJson(k)}:${canonicalJson(value[k])}`).join(",")}}`;
    }
    default:
      throw new TypeError(`canonicalJson: cannot canonicalize a ${typeof value}`);
  }
}

/** The digest of a mandate or receipt, the way its protocol signs it:
 *  - a string (an AP2 SD-JWT or ACK-Pay JWT in compact form) or bytes:
 *    SHA-256 of the exact bytes ("exact-bytes"). For an AP2 mandate pass the
 *    SD-JWT up to and including its last "~" (no key binding JWT): that is
 *    the input of sd_hash, so the digest matches a receipt's `reference`.
 *  - a JSON object (an x402 PaymentPayload or SettlementResponse, decoded
 *    from its base64 header): SHA-256 of its RFC 8785 form ("jcs"), so either
 *    party can recompute it from the object.
 *  Returns { digest, method }. */
export async function paymentDigest(value) {
  if (typeof value === "string") return { digest: await sha256Hex(enc.encode(value)), method: "exact-bytes" };
  if (value instanceof Uint8Array) return { digest: await sha256Hex(value), method: "exact-bytes" };
  if (value && typeof value === "object" && !Array.isArray(value)) return { digest: await sha256Hex(enc.encode(canonicalJson(value))), method: "jcs" };
  throw new TypeError("paymentDigest: pass the signed string (compact JWT or SD-JWT), its bytes, or the JSON object");
}

/** The digest of one investor update figure (spec/trust-packet.md section 7):
 *  sha256 hex of the RFC 8785 form of { period: { from, to }, unit, value },
 *  period being the figure's own or else the update's. A product that wants
 *  its number checked registers a record whose artifact.digest is this and
 *  names that record as one of the figure's sources. */
export async function figureDigest({ value, unit, period } = {}) {
  if (typeof value !== "number" || !Number.isFinite(value)) throw new TypeError("figureDigest: value must be a finite number");
  if (typeof unit !== "string" || !unit) throw new TypeError("figureDigest: unit must be a non-empty string, for example USD, count, percent or ratio");
  if (!period || typeof period.from !== "string" || typeof period.to !== "string") throw new TypeError("figureDigest: period must be { from, to }, ISO 8601 times in UTC");
  return sha256Hex(enc.encode(canonicalJson({ period: { from: period.from, to: period.to }, unit, value })));
}

/** An AP2 receipt's `reference` (base64url SHA-256 of the closed mandate) as
 *  the hex digest a mandate record carries. */
export function ap2ReferenceHex(reference) {
  if (typeof reference !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(reference)) throw new TypeError("ap2ReferenceHex: reference must be a base64url SHA-256 (43 characters)");
  return bytesToHex(b64urlDecode(reference));
}

function oneOf(kind, name, v, list) {
  if (!list.includes(v)) throw new TypeError(`${kind}: ${name} must be one of ${list.join(", ")}`);
  return v;
}

/** The digest and method from either the item itself (hashed here, never
 *  sent) or a digest the caller already computed. */
async function digestOf(kind, item, given, name, method) {
  if ((item === undefined) === (given === undefined)) throw new TypeError(`${kind}: pass exactly one of ${name} (hashed locally, never sent) or ${name}Digest`);
  if (item !== undefined) return paymentDigest(item);
  return { digest: needDigest(kind, `${name}Digest`, given), method: method === undefined ? undefined : oneOf(kind, "digestMethod", method, PAYMENT_DIGEST_METHODS) };
}

/** A mandate record. Pass `mandate` (the signed SD-JWT or JWT string, its
 *  bytes, or the JSON object; it is hashed here and never leaves the
 *  machine) or `mandateDigest`. payer, payee and agent are pseudonymous
 *  handles, never a name, email, card or wallet. Async: it hashes. */
export async function buildMandate(args) {
  const K = "buildMandate";
  onlyFields(K, args, ["mandate", "mandateDigest", "digestMethod", "protocol", "mandateType", "payer", "payee", "agent", "issuedAt", "expiresAt", "createdAt"]);
  const { digest, method } = await digestOf(K, args.mandate, args.mandateDigest, "mandate", args.digestMethod);
  const mandate = { mandate_digest: digest, protocol: oneOf(K, "protocol", args.protocol, PAYMENT_PROTOCOLS), mandate_type: oneOf(K, "mandateType", args.mandateType, MANDATE_TYPES) };
  if (method) mandate.digest_method = method;
  for (const k of ["payer", "payee", "agent"]) {
    const v = optHandle(K, k, args[k]);
    if (v !== undefined) mandate[k] = v;
  }
  mandate.issued_at = isoTime(K, "issuedAt", args.issuedAt);
  if (args.expiresAt !== undefined) {
    mandate.expires_at = isoTime(K, "expiresAt", args.expiresAt);
    if (Date.parse(mandate.expires_at) <= Date.parse(mandate.issued_at)) throw new RangeError(`${K}: expiresAt must be later than issuedAt`);
  }
  return { profile: "mandate", artifact: { digest, type: "payment-mandate" }, mandate, created_at: createdAt(K, args.createdAt) };
}

/** A settlement record. Pass `receipt` (hashed here, never sent) or
 *  `receiptDigest`, and `settles`: the digest of the mandate RECORD (what
 *  publishing the mandate returned), not of the mandate itself. Async. */
export async function buildSettlement(args) {
  const K = "buildSettlement";
  onlyFields(K, args, ["receipt", "receiptDigest", "digestMethod", "protocol", "settles", "settledAt", "status", "createdAt"]);
  const { digest, method } = await digestOf(K, args.receipt, args.receiptDigest, "receipt", args.digestMethod);
  const settlement = { receipt_digest: digest, protocol: oneOf(K, "protocol", args.protocol, PAYMENT_PROTOCOLS), settles: needDigest(K, "settles", args.settles), settled_at: isoTime(K, "settledAt", args.settledAt) };
  if (method) settlement.digest_method = method;
  const status = optHandle(K, "status", args.status);
  if (status !== undefined) settlement.status = status;
  return { profile: "settlement", artifact: { digest, type: "payment-receipt" }, settlement, created_at: createdAt(K, args.createdAt) };
}

async function sha256Bytes(...parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const all = new Uint8Array(n);
  let at = 0;
  for (const p of parts) {
    all.set(p, at);
    at += p.length;
  }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", all));
}
function hexBytes(h) {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** RFC 9162 2.1.3.2: does `path` lead leaf `index` of a tree of `size` leaves
 *  to `rootHex`? The leaf is SHA-256(0x00 || the record digest's bytes). */
export async function verifyInclusionProof(digestHex, index, size, path, rootHex) {
  if (!HEX64.test(digestHex) || !HEX64.test(rootHex) || !Number.isInteger(index) || !Number.isInteger(size) || index < 0 || index >= size || !Array.isArray(path)) return false;
  let fn = index;
  let sn = size - 1;
  let r = await sha256Bytes(Uint8Array.of(0), hexBytes(digestHex));
  for (const p of path) {
    if (sn === 0 || typeof p !== "string" || !HEX64.test(p)) return false;
    const pb = hexBytes(p);
    if (fn % 2 === 1 || fn === sn) {
      r = await sha256Bytes(Uint8Array.of(1), pb, r);
      if (fn % 2 === 0) while (fn % 2 === 0 && fn !== 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); }
    } else {
      r = await sha256Bytes(Uint8Array.of(1), r, pb);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && bytesToHex(r) === rootHex;
}

/** Does a C2SP checkpoint note carry this tree size and root (its second and
 *  third lines)? null when there is no note. The log's signature on it is
 *  checked elsewhere. */
function noteCarries(note, size, rootHex) {
  if (typeof note !== "string") return null;
  if (!HEX64.test(rootHex)) return false;
  const lines = note.split("\n");
  let b = "";
  for (const x of hexBytes(rootHex)) b += String.fromCharCode(x);
  return lines[1] === String(size) && lines[2] === btoa(b);
}

/** Check, offline, that a mandate record was in the log before the
 *  settlement that names it. Pass the answers of GET
 *  /v1/proofs/inclusion/{digest} for both records, fetched at the SAME
 *  tree_size (the settlement page names one). Optional:
 *  - mandateEarlyProof: the mandate's proof against the first checkpoint
 *    that held it; when that tree is no larger than the settlement's leaf
 *    index, a checkpoint signed at its checkpoint_at held the mandate before
 *    the settlement existed (otherwise that check is a note, not a failure).
 *  - settlementRecord: the settlement's exact signed bytes (string or
 *    Uint8Array): checks its digest and that it names this mandate.
 *  Returns { ok, checks: [{ check, ok }] }; ok is false if any check fails.
 *  The log's signature on each checkpoint is not checked here: use
 *  verify.mjs --order with --policy, or the log key at /log/policy. */
export async function verifyMandateOrder({ mandateProof, settlementProof, mandateEarlyProof, settlementRecord } = {}) {
  const checks = [];
  const add = (check, ok) => checks.push({ check, ok });
  const m = mandateProof;
  const s = settlementProof;
  if (!m || !s || !HEX64.test(m.digest ?? "") || !HEX64.test(s.digest ?? "")) throw new TypeError("verifyMandateOrder: mandateProof and settlementProof must be /v1/proofs/inclusion answers (with digest)");
  for (const [name, p] of [["mandate", m], ["settlement", s]]) {
    add(`${name} inclusion: leaf ${p.leaf_index} of ${p.tree_size}`, await verifyInclusionProof(p.digest, p.leaf_index, p.tree_size, p.audit_path, p.root_hash ?? ""));
    const carries = noteCarries(p.checkpoint, p.tree_size, p.root_hash ?? "");
    if (carries !== null) add(`${name} checkpoint note carries tree size ${p.tree_size} and its root`, carries);
  }
  add("both proofs use the same signed head (fetch both with the same ?tree_size=)", m.tree_size === s.tree_size && m.root_hash === s.root_hash);
  add(`mandate leaf ${m.leaf_index} comes before settlement leaf ${s.leaf_index}`, Number.isInteger(m.leaf_index) && Number.isInteger(s.leaf_index) && m.leaf_index < s.leaf_index);
  if (mandateEarlyProof) {
    const e = mandateEarlyProof;
    const ok = e.digest === m.digest && e.leaf_index === m.leaf_index && (await verifyInclusionProof(e.digest, e.leaf_index, e.tree_size, e.audit_path, e.root_hash ?? "")) && noteCarries(e.checkpoint, e.tree_size, e.root_hash ?? "") !== false;
    add(`a checkpoint of ${e.tree_size} leaves${e.checkpoint_at ? `, signed ${e.checkpoint_at},` : ""} held the mandate`, ok);
    // A checkpoint no larger than the settlement's leaf index was signed before
    // the settlement existed. When one batch held both, log order alone shows
    // the order (a note, not a failure).
    const before = Number.isInteger(e.tree_size) && Number.isInteger(s.leaf_index) && e.tree_size <= s.leaf_index;
    add(before ? `that checkpoint (${e.tree_size} leaves) was signed before the settlement (leaf ${s.leaf_index}) was appended` : `that checkpoint (${e.tree_size} leaves) also holds the settlement (leaf ${s.leaf_index}); log order alone shows the mandate came first`, before ? true : null);
  }
  if (settlementRecord !== undefined) {
    const bytes = typeof settlementRecord === "string" ? enc.encode(settlementRecord) : settlementRecord;
    add("sha256(settlement record) == settlement digest", (await sha256Hex(bytes)) === s.digest);
    let names = false;
    try {
      const body = JSON.parse(new TextDecoder().decode(bytes));
      names = body.profile === "settlement" && body.settlement?.settles === m.digest;
    } catch {
      names = false;
    }
    add("the settlement record settles this mandate record", names);
  }
  return { ok: checks.every((c) => c.ok !== false), checks };
}

/** The sha256 digests a Sigstore bundle signs: the message digest of a
 *  message signature, or the subjects of a DSSE in-toto statement (for an
 *  OpenSSF Model Signing file, the model manifest digest). */
export function sigstoreSignedDigests(bundle) {
  if (bundle?.dsseEnvelope) {
    let st;
    try {
      st = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(bundle.dsseEnvelope.payload ?? ""), (ch) => ch.charCodeAt(0))));
    } catch {
      return [];
    }
    return (Array.isArray(st?.subject) ? st.subject : []).map((s) => s?.digest?.sha256).filter((d) => typeof d === "string" && HEX64.test(d));
  }
  const md = bundle?.messageSignature?.messageDigest;
  if (md?.algorithm !== "SHA2_256" || typeof md.digest !== "string") return [];
  return [bytesToHex(Uint8Array.from(atob(md.digest), (ch) => ch.charCodeAt(0)))];
}

/** A provenance record carrying a Sigstore bundle or an OMS model.sig as its
 *  `sigstore` attachment ("paste a model signature, get a permanent page").
 *  You still sign and publish the record with your registry key; the bundle's
 *  signer is shown on the page as the Sigstore signer, apart from you. The
 *  registry verifies the bundle at ingest and refuses the record if it fails.
 *  artifactDigest defaults to the first digest the bundle signs. Pass
 *  publicKeyPem only for a bundle signed by a bare key. */
export function buildSigstoreProvenance(args) {
  const K = "buildSigstoreProvenance";
  onlyFields(K, args, ["bundle", "creator", "model", "artifactDigest", "artifactType", "version", "title", "publicKeyPem", "lineage", "createdAt"]);
  const bundle = typeof args.bundle === "string" ? JSON.parse(args.bundle) : args.bundle;
  if (!bundle || typeof bundle !== "object" || typeof bundle.mediaType !== "string") throw new TypeError(`${K}: bundle must be a Sigstore bundle (JSON object or text)`);
  const signed = sigstoreSignedDigests(bundle);
  const digest = args.artifactDigest === undefined ? signed[0] : needDigest(K, "artifactDigest", args.artifactDigest);
  if (!digest || !signed.includes(digest)) throw new TypeError(`${K}: artifactDigest must be a sha256 the bundle signs (${signed.join(", ") || "none found"})`);
  if (typeof args.creator !== "string" || !args.creator || typeof args.model !== "string" || !args.model) throw new TypeError(`${K}: creator and model are required strings`);
  const oms = !!bundle.dsseEnvelope;
  const sigstore = { bundle };
  if (args.publicKeyPem !== undefined) sigstore.public_key = String(args.publicKeyPem);
  const rec = {
    profile: "provenance",
    artifact: { digest, type: args.artifactType ?? (oms ? "application/vnd.in-toto+json" : "application/octet-stream"), ...(args.version !== undefined ? { version: String(args.version) } : {}) },
    creator: args.creator,
    model: args.model,
    created_at: createdAt(K, args.createdAt),
    sigstore,
  };
  if (args.title !== undefined) rec.title = needHandle(K, "title", args.title);
  if (args.lineage !== undefined) rec.lineage = args.lineage.map((d) => needDigest(K, "lineage[]", d));
  return rec;
}

/** "?a=1&b=2" from the set values, or "". */
function _qs(params) {
  const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== "").map(([k, v]) => [k, String(v)]));
  const t = qs.toString();
  return t ? `?${t}` : "";
}

export class AisotClient {
  /** @param {{ origin?: string, token?: string, keyId?: string, privateJwk?: object, fetch?: typeof fetch }} opts */
  constructor(opts = {}) {
    this.origin = (opts.origin || "https://aisourceoftruth.com").replace(/\/$/, "");
    this.token = opts.token || null;
    this.keyId = opts.keyId || null;
    this.privateJwk = opts.privateJwk || null;
    /** The key from a pending rotation: { keyId, privateJwk, activeFrom } or null. */
    this.pendingKey = null;
    this._fetch = opts.fetch || globalThis.fetch;
  }

  async _json(path, init) {
    const res = await this._fetch(`${this.origin}${path}`, init);
    const text = await res.text();
    let body;
    try {
      body = JSON.parse(text);
    } catch {
      body = { raw: text };
    }
    if (!res.ok) {
      const err = new Error(body.message || `HTTP ${res.status}`);
      err.status = res.status;
      err.body = body;
      // Seconds to wait before a retry (429 and some 5xx), or null.
      const ra = res.headers && typeof res.headers.get === "function" ? res.headers.get("retry-after") : null;
      err.retryAfter = ra !== null && ra !== "" && Number.isFinite(Number(ra)) ? Number(ra) : null;
      throw err;
    }
    return body;
  }

  /** Register a publisher identity + public key (Tier-2). Returns client creds.
   *  The registry requires proof-of-possession: the body is signed with the
   *  private half of the key being registered (pass privateJwk here or set it
   *  on the client). Idempotency-Key is automatic; a retried registration
   *  replays the same credentials. */
  async registerPublisher({ id, name, publicJwk, privateJwk, klass, domain, idempotencyKey }) {
    const signingJwk = privateJwk || this.privateJwk;
    if (!signingJwk) throw new Error("registerPublisher needs privateJwk (proof-of-possession of the key being registered)");
    const bytes = enc.encode(JSON.stringify({ id, name, public_jwk: publicJwk, ...(klass ? { class: klass } : {}), ...(domain ? { domain } : {}) }));
    const signature = await signWithJwk(signingJwk, bytes);
    return this._json("/v1/publishers", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-aisot-signature": signature,
        "idempotency-key": idempotencyKey || `sdk-reg-${await sha256Hex(bytes)}`,
      },
      body: bytes,
    });
  }

  /** Verify the domain on file via DNS TXT (_aisot.<domain> TXT
   *  "aisot-verify=<publisher_id>"). Requires an authenticated Tier-2 token. */
  async verifyDomain({ idempotencyKey } = {}) {
    if (!this.token) throw new Error("no token: call authenticate() first");
    return this._json("/v1/publishers/verify-domain", {
      method: "POST",
      headers: {
        authorization: `Bearer ${this.token}`,
        "content-type": "application/json",
        "idempotency-key": idempotencyKey || `sdk-vd-${Date.now()}-${Math.random().toString(36).slice(2)}`,
      },
      body: "{}",
    });
  }

  /** Set or change the publisher domain (POST /v1/publishers/domain, Tier-2
   *  token). The body { action: "publisher.set_domain", publisher_id, domain,
   *  issued_at } is signed by the client key (keyId + privateJwk), which must be
   *  active for this publisher. A change resets domain_verified to false; then
   *  publish _aisot.<domain> TXT "aisot-verify=<publisher_id>" and call
   *  verifyDomain(). publisherId defaults to the part of keyId before "#". */
  async setDomain(domain, { publisherId, issuedAt, idempotencyKey } = {}) {
    if (!this.token) throw new Error("no token: call authenticate() first");
    if (!this.privateJwk || !this.keyId) throw new Error("setDomain needs a signing key that is active for this publisher (keyId + privateJwk)");
    const pid = publisherId || String(this.keyId).split("#")[0];
    const bytes = enc.encode(JSON.stringify({ action: "publisher.set_domain", publisher_id: pid, domain, issued_at: issuedAt || new Date().toISOString() }));
    return this._json("/v1/publishers/domain", {
      method: "POST",
      headers: {
        authorization: `Bearer ${this.token}`,
        "content-type": "application/json",
        "x-aisot-key-id": this.keyId,
        "x-aisot-signature": await signWithJwk(this.privateJwk, bytes),
        "idempotency-key": idempotencyKey || `sdk-dom-${await sha256Hex(bytes)}`,
      },
      body: bytes,
    });
  }

  /** Rotate to a new signing key (POST /v1/keys, Tier-2 token). The body is
   *  signed twice: by privateJwk, the NEW key (proof-of-possession), and by a
   *  key that is active for this publisher now (currentKeyId +
   *  currentPrivateJwk, defaulting to the client's keyId and privateJwk).
   *
   *  The registry holds the new key as "pending" until active_from (the
   *  publisher's rotation waiting period, 24 hours by default). While it is
   *  pending the client keeps signing with the current key and holds the new
   *  one in pendingKey; call usePendingKey() once active_from has passed. When
   *  the key is active at once (a publisher delay of zero) the client switches
   *  to it now. A publisher that lost every active key uses startKeyRecovery()
   *  and recoverKey() instead, which are never delayed. */
  async rotateKey({ publicJwk, privateJwk, currentKeyId, currentPrivateJwk, idempotencyKey }) {
    if (!this.token) throw new Error("no token: call authenticate() first");
    if (!privateJwk) throw new Error("rotateKey needs privateJwk (proof-of-possession of the new key)");
    const curId = currentKeyId || this.keyId;
    const curJwk = currentPrivateJwk || this.privateJwk;
    if (!curId || !curJwk) throw new Error("rotateKey needs the current key (currentKeyId + currentPrivateJwk, or keyId + privateJwk on the client); without one, recover by DNS");
    // issued_at binds the signed body to now: the registry refuses a stale,
    // future or already used one, so a captured rotation cannot be replayed.
    const bytes = enc.encode(JSON.stringify({ public_jwk: publicJwk, issued_at: new Date().toISOString() }));
    const out = await this._json("/v1/keys", {
      method: "POST",
      headers: {
        authorization: `Bearer ${this.token}`,
        "content-type": "application/json",
        "x-aisot-signature": await signWithJwk(privateJwk, bytes),
        "x-aisot-current-key-id": curId,
        "x-aisot-current-signature": await signWithJwk(curJwk, bytes),
        "idempotency-key": idempotencyKey || `sdk-rot-${await sha256Hex(bytes)}`,
      },
      body: bytes,
    });
    if (out.status === "pending") {
      this.pendingKey = { keyId: out.key_id, privateJwk, activeFrom: out.active_from };
    } else {
      this.keyId = out.key_id;
      this.privateJwk = privateJwk;
      this.pendingKey = null;
    }
    return out;
  }

  /** Switch the client to the key held in pendingKey once its active_from has
   *  passed (by the local clock; the registry decides). Returns true when it
   *  switched, false when there is no pending key or it is not yet active. */
  usePendingKey(now = Date.now()) {
    const p = this.pendingKey;
    if (!p || Date.parse(p.activeFrom) > now) return false;
    this.keyId = p.keyId;
    this.privateJwk = p.privateJwk;
    this.pendingKey = null;
    return true;
  }

  /** Revoke a key (POST /v1/keys/{version}/revoke), active or pending. The
   *  body { key_id } is signed by ANOTHER key that is active now (currentKeyId
   *  + currentPrivateJwk, defaulting to the client's keyId and privateJwk); a
   *  token alone revokes nothing, and a key cannot revoke itself. Revoking a
   *  pending key cancels its rotation. Forward-only: past records still
   *  verify. With no other active key, recover by DNS instead. */
  async revokeKey({ keyId, currentKeyId, currentPrivateJwk, idempotencyKey } = {}) {
    return this._revoke("revokeKey", keyId, { currentKeyId, currentPrivateJwk, idempotencyKey });
  }

  /** Cancel a pending rotation: revokeKey() for the pending key (keyId
   *  defaults to the one held in pendingKey). The pending key never becomes
   *  active. */
  async cancelRotation({ keyId, currentKeyId, currentPrivateJwk, idempotencyKey } = {}) {
    return this._revoke("cancelRotation", keyId || this.pendingKey?.keyId, { currentKeyId, currentPrivateJwk, idempotencyKey });
  }

  async _revoke(name, target, { currentKeyId, currentPrivateJwk, idempotencyKey }) {
    if (!this.token) throw new Error("no token: call authenticate() first");
    if (!target) throw new Error(`${name} needs keyId (the key to revoke)`);
    const curId = currentKeyId || this.keyId;
    const curJwk = currentPrivateJwk || this.privateJwk;
    if (!curId || !curJwk) throw new Error(`${name} needs another active key (currentKeyId + currentPrivateJwk, or keyId + privateJwk on the client)`);
    if (curId === target) throw new Error(`${name}: a key cannot authorize its own revocation; sign with another active key, or recover by DNS`);
    const version = String(target).split("#")[1];
    const bytes = enc.encode(JSON.stringify({ key_id: target }));
    const out = await this._json(`/v1/keys/${encodeURIComponent(version)}/revoke`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${this.token}`,
        "content-type": "application/json",
        "x-aisot-current-key-id": curId,
        "x-aisot-current-signature": await signWithJwk(curJwk, bytes),
        "idempotency-key": idempotencyKey || `sdk-cancel-${await sha256Hex(bytes)}`,
      },
      body: bytes,
    });
    if (this.pendingKey?.keyId === target) this.pendingKey = null;
    return out;
  }

  /** Set the publisher's own rotation waiting period (POST /v1/keys/delay),
   *  0 up to the registry default, signed by the client key. The new delay
   *  applies only after the delay in force now has passed (effective_at). */
  async setKeyDelay(delaySeconds, { publisherId, issuedAt, idempotencyKey } = {}) {
    if (!this.token) throw new Error("no token: call authenticate() first");
    if (!this.privateJwk || !this.keyId) throw new Error("setKeyDelay needs a signing key that is active for this publisher (keyId + privateJwk)");
    const pid = publisherId || String(this.keyId).split("#")[0];
    const bytes = enc.encode(JSON.stringify({ action: "publisher.set_key_delay", publisher_id: pid, delay_seconds: delaySeconds, issued_at: issuedAt || new Date().toISOString() }));
    return this._json("/v1/keys/delay", {
      method: "POST",
      headers: {
        authorization: `Bearer ${this.token}`,
        "content-type": "application/json",
        "x-aisot-key-id": this.keyId,
        "x-aisot-signature": await signWithJwk(this.privateJwk, bytes),
        "idempotency-key": idempotencyKey || `sdk-delay-${await sha256Hex(bytes)}`,
      },
      body: bytes,
    });
  }

  /** The public key directory for a publisher (GET /v1/keys/{publisher}):
   *  each key with status active, pending or revoked, and active_from. */
  async keys(publisherId) {
    const pid = publisherId || (this.keyId ? String(this.keyId).split("#")[0] : "");
    if (!pid) throw new Error("keys needs a publisher id");
    return this._json(`/v1/keys/${encodeURIComponent(pid)}`, { headers: { accept: "application/json" } });
  }

  /** An agent version's public status (GET /v1/agent-status, no token) by
   *  versionId, digest or thumbprint. Every record digest behind the answer
   *  is fetched and checked: SHA-256 of the body, and the publisher's
   *  signature against GET /v1/keys/{publisher}. Pass check: false to skip.
   *  Records from a same-operator publisher come back with same_operator
   *  true and are not independent proof. */
  async agentStatus({ publisher, versionId, digest, thumbprint, check } = {}) {
    if (!publisher) throw new Error("agentStatus needs publisher");
    return this._statusCall("/v1/agent-status", { publisher, version_id: versionId, digest, thumbprint }, check);
  }

  /** A grant's (by jtiSha256, the sha256 of its id) or mandate's (by
   *  mandateId) public status (GET /v1/authority-status, no token), with
   *  the records behind it checked like agentStatus. */
  async authorityStatus({ publisher, jtiSha256, mandateId, check } = {}) {
    if (!publisher) throw new Error("authorityStatus needs publisher");
    return this._statusCall("/v1/authority-status", { publisher, jti_sha256: jtiSha256, mandate_id: mandateId }, check);
  }

  async _statusCall(path, params, check) {
    const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== undefined && v !== ""));
    const body = await this._json(`${path}?${qs}`, { headers: { accept: "application/json" } });
    if (check === false) return body;
    const { keys = [] } = await this.keys(params.publisher);
    const checks = [];
    for (const digest of body.records || []) {
      try {
        const meta = await this._json(`/r/${digest}`, { headers: { accept: "application/json" } });
        const res = await this._fetch(`${this.origin}/r/${digest}?format=record`);
        const bytes = new Uint8Array(await res.arrayBuffer());
        const reg = meta.registry || {};
        const key = keys.find((k) => k.key_id === reg.key_id);
        let ok = (await sha256Hex(bytes)) === digest && reg.publisher === params.publisher && !!key;
        if (ok) ok = await verifySignature(key.public_jwk, bytes, b64urlToBytes(String(reg.signature || "")));
        checks.push({ digest, ok });
      } catch {
        checks.push({ digest, ok: false });
      }
    }
    return { ...body, checks, signatures_ok: checks.every((c) => c.ok) };
  }

  /** The world model state receipt of one entity ("<type>:<key>") as of a
   *  signed checkpoint (GET /v1/model/state/{type}/{key}, no token). asOf is
   *  a checkpoint tree size N or an exact "N@T" pin; the default is the latest. */
  async getState(entity, { asOf } = {}) {
    const s = String(entity || "");
    const i = s.indexOf(":");
    if (i < 1) throw new Error('getState needs an entity "<type>:<key>"');
    return this._json(`/v1/model/state/${encodeURIComponent(s.slice(0, i))}/${encodeURIComponent(s.slice(i + 1))}${_qs({ as_of: asOf })}`, { headers: { accept: "application/json" } });
  }

  /** Before acting on a record: rely, check or do_not_rely, with reasons,
   *  terms owed and proof (GET /v1/model/assess, no token). Give digest, or
   *  asset for the asset's latest record. `explain` lists each rule's result
   *  and inputs, and the checkpoint's witness cosignatures; it sits beside
   *  the hashed fields, so leave it out when you check receipt_sha256. */
  async assess({ digest, asset, asOf } = {}) {
    if (digest && !asset) return this._json(`/v1/model/assess/${encodeURIComponent(digest)}${_qs({ as_of: asOf })}`, { headers: { accept: "application/json" } });
    return this._json(`/v1/model/assess${_qs({ digest, asset, as_of: asOf })}`, { headers: { accept: "application/json" } });
  }

  /** What depends on a key (since a time), an agent version or an erratum
   *  (GET /v1/model/impact, no token). Give exactly one of key,
   *  agentVersion ("<publisher>/<version_id>"), erratum. */
  async getImpact({ key, since, agentVersion, erratum, asOf } = {}) {
    return this._json(`/v1/model/impact${_qs({ key, since, agent_version: agentVersion, erratum, as_of: asOf })}`, { headers: { accept: "application/json" } });
  }

  /** One page of the world model state change feed (GET /v1/model/changes,
   *  no token). Pass the page's next_cursor as cursor to read on. */
  async modelChanges({ cursor, entity, type } = {}) {
    return this._json(`/v1/model/changes${_qs({ cursor, entity, type })}`, { headers: { accept: "application/json" } });
  }

  /** One entity's diff between two as_of points (GET /v1/model/diff, no
   *  token): its state at each, the links added and closed, the events
   *  between and the consistency proof between the two tree sizes. from and
   *  to are a tree size N or an exact "N@T" pin; to defaults to the latest. */
  async modelDiff(entity, { from, to } = {}) {
    if (!String(entity || "").includes(":")) throw new Error('modelDiff needs an entity "<type>:<key>"');
    if (from === undefined || from === null || from === "") throw new Error("modelDiff needs from (a tree size N or N@T)");
    return this._json(`/v1/model/diff${_qs({ entity, from, to })}`, { headers: { accept: "application/json" } });
  }

  /** Key recovery, step one (POST /v1/keys/recover/challenge, Tier-2 token,
   *  verified domain only). Returns { nonce, txt_name, txt_value, expires_at }:
   *  publish txt_value as a TXT record at txt_name before expires_at. */
  async startKeyRecovery({ idempotencyKey } = {}) {
    if (!this.token) throw new Error("no token: call authenticate() first");
    return this._json("/v1/keys/recover/challenge", {
      method: "POST",
      headers: {
        authorization: `Bearer ${this.token}`,
        "content-type": "application/json",
        "idempotency-key": idempotencyKey || `sdk-recch-${Date.now()}-${Math.random().toString(36).slice(2)}`,
      },
      body: "{}",
    });
  }

  /** Key recovery, step two (POST /v1/keys/recover). Once the TXT record from
   *  startKeyRecovery() is live, adds the new key (the body is signed by
   *  privateJwk, the NEW key). The registry revokes every other active key and
   *  appends a public key.recovered event. The client then signs with the new key. */
  async recoverKey({ publicJwk, privateJwk, nonce, idempotencyKey }) {
    if (!this.token) throw new Error("no token: call authenticate() first");
    if (!privateJwk) throw new Error("recoverKey needs privateJwk (proof-of-possession of the new key)");
    if (!nonce) throw new Error("recoverKey needs the nonce from startKeyRecovery()");
    const bytes = enc.encode(JSON.stringify({ public_jwk: publicJwk, nonce }));
    const out = await this._json("/v1/keys/recover", {
      method: "POST",
      headers: {
        authorization: `Bearer ${this.token}`,
        "content-type": "application/json",
        "x-aisot-signature": await signWithJwk(privateJwk, bytes),
        "idempotency-key": idempotencyKey || `sdk-rec-${await sha256Hex(bytes)}`,
      },
      body: bytes,
    });
    this.keyId = out.key_id;
    this.privateJwk = privateJwk;
    // Recovery revokes every other key, a pending one included.
    this.pendingKey = null;
    return out;
  }

  /** Mint a client_credentials token and store it on the client. */
  async authenticate(clientId, clientSecret, scope) {
    const out = await this._json("/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ grant_type: "client_credentials", client_id: clientId, client_secret: clientSecret, ...(scope ? { scope } : {}) }),
    });
    this.token = out.access_token;
    return out;
  }

  /** Build, sign, and POST a record. The digest, signature, and body are all over
   *  the SAME bytes (content-addressed). Idempotency-Key is automatic. */
  async publish(record, { idempotencyKey } = {}) {
    if (!this.token) throw new Error("no token: call authenticate() first");
    if (!this.privateJwk || !this.keyId) throw new Error("no signing key: set privateJwk + keyId");
    const bytes = enc.encode(JSON.stringify(record));
    const digest = await sha256Hex(bytes);
    const signature = await signWithJwk(this.privateJwk, bytes);
    return this._json("/v1/records", {
      method: "POST",
      headers: {
        authorization: `Bearer ${this.token}`,
        "content-type": "application/vnd.aisot.record+json",
        "idempotency-key": idempotencyKey || `sdk-${digest}`,
        "x-aisot-key-id": this.keyId,
        "x-aisot-signature": signature,
        "x-aisot-digest": digest,
      },
      body: bytes,
    });
  }

  /** Build a provenance record for a file's content hash. */
  provenanceRecord({ artifactDigest, artifactType, version, creator, model, inputs, lineage }) {
    return {
      profile: "provenance",
      artifact: { digest: artifactDigest, type: artifactType, version: version || "1" },
      creator,
      model,
      ...(inputs ? { inputs } : {}),
      ...(lineage ? { lineage } : {}),
      created_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    };
  }

  /** Build (see buildIncident) and publish an incident record. */
  async publishIncident(args, opts) {
    return this.publish(buildIncident(args), opts);
  }
  /** Build (see buildEvidence) and publish an evidence record. */
  async publishEvidence(args, opts) {
    return this.publish(buildEvidence(args), opts);
  }
  /** Build (see buildCheckpoint) and publish a checkpoint record. */
  async publishCheckpoint(args, opts) {
    return this.publish(buildCheckpoint(args), opts);
  }
  /** Build (see buildMandate) and publish a mandate record. Keep the returned
   *  digest: a settlement names it in `settles`. */
  async publishMandate(args, opts) {
    return this.publish(await buildMandate(args), opts);
  }
  /** Build (see buildSettlement) and publish a settlement record. */
  async publishSettlement(args, opts) {
    return this.publish(await buildSettlement(args), opts);
  }

  /** Fetch what verifyMandateOrder needs for a settlement record (its exact
   *  bytes, both inclusion proofs at the settlement's first checkpoint, and
   *  the mandate's proof at its own first checkpoint) and run it. Throws
   *  while the settlement's checkpoint is still pending (seconds). */
  async checkMandateOrder(settlementDigest) {
    const page = await this._json(`/r/${settlementDigest}`, { headers: { accept: "application/json" } });
    const view = page.payment;
    if (!view || view.role !== "settlement" || !view.mandate) throw new Error("checkMandateOrder: not a settlement record with a mandate");
    const size = view.self.checkpoint?.tree_size;
    if (!size) throw new Error("checkMandateOrder: the settlement's checkpoint is pending; try again in a few seconds");
    const proof = (d, n) => this._json(`/v1/proofs/inclusion/${d}?tree_size=${n}`, { headers: { accept: "application/json" } });
    const res = await this._fetch(`${this.origin}/r/${settlementDigest}`, { headers: { accept: "application/vnd.aisot.record+json" } });
    const early = view.mandate.checkpoint?.tree_size;
    return verifyMandateOrder({
      mandateProof: await proof(view.mandate.digest, size),
      settlementProof: await proof(settlementDigest, size),
      ...(early ? { mandateEarlyProof: await proof(view.mandate.digest, early) } : {}),
      settlementRecord: new Uint8Array(await res.arrayBuffer()),
    });
  }


  /** Resolve a record and locally re-verify its signature against the published
   *  key directory. Returns { record, registry, signature_verifies }. */
  async verify(digest) {
    const data = await this._json(`/r/${digest}`, { headers: { accept: "application/json" } });
    const keys = await this._json(`/keys?publisher=${encodeURIComponent(data.registry.publisher)}`, { headers: { accept: "application/json" } });
    const key = (keys.keys || []).find((k) => k.key_id === data.registry.key_id);
    let ok = false;
    if (key) {
      // Re-fetch the exact signed bytes and verify locally.
      const res = await this._fetch(`${this.origin}/r/${digest}`, { headers: { accept: "application/vnd.aisot.record+json" } });
      const bytes = new Uint8Array(await res.arrayBuffer());
      ok = await verifySignature(key.public_jwk, bytes, b64urlDecode(data.registry.signature));
    }
    return { ...data, signature_verifies: ok };
  }

  /** Verify up to 1000 digests in one call (verify-before-transact). */
  async verifyBatch(digests) {
    return this._json("/v1/verify-batch", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ digests }),
    });
  }

  /** Build (see buildIdentity) and publish an identity binding record. */
  async publishIdentity(args, opts) {
    return this.publish(await buildIdentity(args), opts);
  }

  /** Run the check for an identity binding (POST
   *  /v1/identity-bindings/verify, signed by the client key). On success the
   *  registry appends identity.verified and answers verified_at. Each call
   *  runs the check again (a fresh date), unless you pass the same
   *  idempotencyKey to retry one call. */
  async verifyBinding(digest, { idempotencyKey } = {}) {
    if (!this.token || !this.privateJwk || !this.keyId) throw new Error("token + signing key required");
    const bytes = enc.encode(JSON.stringify({ digest }));
    return this._json("/v1/identity-bindings/verify", {
      method: "POST",
      headers: {
        authorization: `Bearer ${this.token}`,
        "content-type": "application/json",
        "idempotency-key": idempotencyKey || `sdk-idv-${digest}-${Date.now()}-${Math.random().toString(36).slice(2)}`,
        "x-aisot-key-id": this.keyId,
        "x-aisot-signature": await signWithJwk(this.privateJwk, bytes),
      },
      body: bytes,
    });
  }

  async publishSourceClaim({ sourceId, method, proof }) {
    return this._signedPost("/v1/source-claims", { source_id: sourceId, method, proof });
  }
  async publishTerms({ sourceId, licenseId }) {
    return this._signedPost("/v1/terms", { source_id: sourceId, license_id: licenseId });
  }
  /** Register a SCITT signed statement (COSE bytes, e.g. from
   *  buildHashEnvelopeStatement) at SCRAPI POST /entries. Returns
   *  { status, entryId, location, receipt } where receipt is the COSE receipt
   *  bytes (201) or null while it is pending (202; poll receipt()). */
  async registerStatement(statement, { respondAsync = false } = {}) {
    if (!this.token) throw new Error("no token: call authenticate() first");
    const res = await this._fetch(`${this.origin}/entries`, {
      method: "POST",
      headers: { authorization: `Bearer ${this.token}`, "content-type": "application/cose", accept: "application/cose", ...(respondAsync ? { prefer: "respond-async" } : {}) },
      body: statement,
    });
    const bytes = new Uint8Array(await res.arrayBuffer());
    if (res.status !== 201 && res.status !== 202) {
      const err = new Error(`registerStatement: HTTP ${res.status}`);
      err.status = res.status;
      err.body = bytes;
      throw err;
    }
    const location = res.headers.get("location");
    return { status: res.status, location, entryId: location ? location.split("/").pop() : null, receipt: res.status === 201 ? bytes : null };
  }

  /** The COSE receipt for a registered statement (SCRAPI GET /entries/{id}),
   *  or null while registration is still running (204). */
  async receipt(entryId) {
    const res = await this._fetch(`${this.origin}/entries/${entryId}`, { headers: { accept: "application/cose" } });
    if (res.status === 204) return null;
    if (res.status !== 200) {
      const err = new Error(`receipt: HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return new Uint8Array(await res.arrayBuffer());
  }

  async publishErratum({ recordDigest, correction, claimId }) {
    return this._signedPost("/v1/errata", { record_digest: recordDigest, correction, ...(claimId ? { claim_id: claimId } : {}) });
  }

  async _signedPost(path, body) {
    if (!this.token || !this.privateJwk || !this.keyId) throw new Error("token + signing key required");
    const bytes = enc.encode(JSON.stringify(body));
    const digest = await sha256Hex(bytes);
    const signature = await signWithJwk(this.privateJwk, bytes);
    return this._json(path, {
      method: "POST",
      headers: {
        authorization: `Bearer ${this.token}`,
        "content-type": "application/json",
        "idempotency-key": `sdk-${digest}`,
        "x-aisot-key-id": this.keyId,
        "x-aisot-signature": signature,
        "x-aisot-digest": digest,
      },
      body: bytes,
    });
  }
}

// ---- Chain anchoring --------------------------------------------------------
//
// Agent audit libraries (halo-record, agentproofs and other hash-chain
// loggers) keep their chain on the operator's own disk, so the operator can
// rewrite it. anchorChain posts the chain's head to the registry on a timer as
// a checkpoint record: ingest refuses a smaller size (a rollback) or the same
// size with another head (a fork) from the same publisher, so a rewrite after
// an anchor shows. Checkpoint records are free and never count against quota.
// Only the log id, the size and the head hash leave the machine.

/** Client-side pacing for anchorChain (the registry's own limits live in its
 *  src/constants.ts). intervalMs: time between ticks. timeoutMs: one POST.
 *  maxAttempts: POSTs per tick on a timeout, 429 or 5xx. backoffBaseMs and
 *  backoffMaxMs: the doubling wait between them when no Retry-After came. */
export const ANCHOR_DEFAULTS = Object.freeze({
  intervalMs: 5 * 60 * 1000,
  timeoutMs: 30 * 1000,
  maxAttempts: 5,
  backoffBaseMs: 1000,
  backoffMaxMs: 5 * 60 * 1000,
});

/** The Idempotency-Key anchorChain sends for one head: derived from the log
 *  id and tree size, plus the head hash. A retry of the same head replays the
 *  first answer. A different head at the same size gets its own key, so it
 *  reaches ingest and is refused there as a fork instead of being masked as a
 *  key conflict. */
export async function anchorIdempotencyKey(logId, treeSize, headHash) {
  return `aisot-anchor-${await sha256Hex(`${logId}\n${treeSize}\n${headHash}`)}`;
}

/** Which refusal a registry error is: "rollback", "fork", or null. */
function anchorRefusal(err) {
  if (!err || !err.body || err.body.code !== "invalid_record") return null;
  const msg = String(err.body.message || "");
  if (/never shrinks/.test(msg)) return "rollback";
  if (/fork/.test(msg)) return "fork";
  return null;
}

function retryableError(err) {
  if (!err || typeof err.status !== "number") return true; // network error or timeout
  return err.status === 429 || err.status >= 500;
}

/** Anchor an outside hash chain's head on a timer. Returns a controller:
 *  tick() runs one round now (the timer calls it too), stop() ends the timer,
 *  `state` is "running", "stopped" or "alarmed", `last` is the last anchored
 *  head. Each tick reads getHead() ({ size, headHash }, optionally logId; null
 *  when the chain is empty), posts nothing when the head has not moved, and
 *  otherwise builds a checkpoint record with buildCheckpoint, signs it and
 *  POSTs it with anchorIdempotencyKey(). A timeout, 429 or 5xx is retried with
 *  the same bytes and key (Retry-After honored, else a doubling backoff). A
 *  rollback or fork refusal calls onAlarm once and stops the helper for good:
 *  it is never retried. intervalMs 0 starts no timer (call tick() yourself). */
export function anchorChain(opts) {
  if (!opts || typeof opts.getHead !== "function") throw new TypeError("anchorChain: getHead() is required");
  const signer = opts.signer || {};
  if (!signer.keyId || !signer.privateJwk) throw new TypeError("anchorChain: signer { keyId, privateJwk } is required");
  if (!opts.token && !(opts.clientId && opts.clientSecret)) throw new TypeError("anchorChain: token, or clientId + clientSecret, is required");
  const algorithm = opts.algorithm ?? "sha256-chain";
  if (!CHECKPOINT_ALGORITHMS.includes(algorithm)) throw new TypeError(`anchorChain: algorithm must be one of ${CHECKPOINT_ALGORITHMS.join(", ")}`);
  const intervalMs = opts.intervalMs ?? ANCHOR_DEFAULTS.intervalMs;
  const timeoutMs = opts.timeoutMs ?? ANCHOR_DEFAULTS.timeoutMs;
  const maxAttempts = opts.maxAttempts ?? ANCHOR_DEFAULTS.maxAttempts;
  const backoffBaseMs = opts.backoffBaseMs ?? ANCHOR_DEFAULTS.backoffBaseMs;
  const backoffMaxMs = opts.backoffMaxMs ?? ANCHOR_DEFAULTS.backoffMaxMs;
  const sleep = opts.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  const now = opts.now || (() => Date.now());
  const onAlarm = opts.onAlarm || ((a) => console.error(`[aisot] anchor alarm: ${a.kind} on ${a.logId}: ${a.message}`));
  const onError = opts.onError || (() => {});
  const onAnchor = opts.onAnchor || (() => {});

  const baseFetch = opts.fetch || globalThis.fetch;
  const timedFetch = async (url, init = {}) => {
    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), timeoutMs);
    try {
      return await baseFetch(url, { ...init, signal: ac.signal });
    } finally {
      clearTimeout(t);
    }
  };
  const client = new AisotClient({ origin: opts.origin, token: opts.token, keyId: signer.keyId, privateJwk: signer.privateJwk, fetch: timedFetch });

  let last = opts.previous ? { size: opts.previous.size, headHash: opts.previous.headHash } : null;
  let pending = null; // { logId, size, headHash, record, key }: the head being posted, same bytes on every retry
  let state = "running";
  let notBefore = 0;
  let inFlight = null;
  let timer = null;

  const stop = () => {
    if (timer) clearInterval(timer);
    timer = null;
    if (state === "running") state = "stopped";
  };
  const alarm = (kind, source, logId, head, message) => {
    state = "alarmed";
    stop();
    const a = { kind, source, logId, size: head.size, headHash: head.headHash, last, message };
    onAlarm(a);
    return { status: "alarm", ...a };
  };

  async function post(p) {
    for (let attempt = 1; ; attempt++) {
      try {
        if (!client.token) await client.authenticate(opts.clientId, opts.clientSecret);
        return { ok: true, out: await client.publish(p.record, { idempotencyKey: p.key }) };
      } catch (err) {
        if (err && err.status === 401 && opts.clientId && opts.clientSecret && attempt < maxAttempts) {
          client.token = null; // expired token: mint a new one and resend
          continue;
        }
        if (!retryableError(err) || attempt >= maxAttempts) return { ok: false, err };
        const waitMs = err && err.retryAfter !== null && err.retryAfter !== undefined ? err.retryAfter * 1000 : Math.min(backoffBaseMs * 2 ** (attempt - 1), backoffMaxMs);
        if (waitMs > backoffMaxMs) {
          notBefore = now() + waitMs;
          return { ok: false, err, deferred: true };
        }
        await sleep(waitMs);
      }
    }
  }

  async function runTick() {
    if (state !== "running") return { status: state };
    if (now() < notBefore) return { status: "deferred", until: new Date(notBefore).toISOString() };
    let head;
    try {
      head = await opts.getHead();
    } catch (err) {
      onError(err);
      return { status: "error", error: err };
    }
    if (head === null || head === undefined) return { status: "empty" };
    const logId = head.logId ?? opts.logId;
    if (!Number.isSafeInteger(head.size) || head.size < 0 || typeof head.headHash !== "string" || !HEX64.test(head.headHash)) {
      const err = new TypeError("anchorChain: getHead() must return { size: whole number, headHash: lowercase sha256 hex }");
      onError(err);
      return { status: "error", error: err };
    }
    if (last && last.size === head.size && last.headHash === head.headHash) return { status: "unchanged", size: head.size };
    // The local chain already went backwards from what this helper anchored:
    // alarm without posting (ingest would refuse it the same way).
    if (last && head.size < last.size) return alarm("rollback", "local", logId, head, `size ${head.size} is smaller than the anchored ${last.size}`);
    if (last && head.size === last.size) return alarm("fork", "local", logId, head, `size ${head.size} was anchored with another head`);

    if (!pending || pending.logId !== logId || pending.size !== head.size || pending.headHash !== head.headHash) {
      const record = buildCheckpoint({ logId, treeSize: head.size, rootHash: head.headHash, algorithm });
      pending = { logId, size: head.size, headHash: head.headHash, record, key: await anchorIdempotencyKey(logId, head.size, head.headHash) };
    }
    const p = pending;
    const r = await post(p);
    if (r.ok || (r.err && r.err.body && r.err.body.code === "idempotency_conflict")) {
      // A key conflict means an earlier run posted this exact (log, size,
      // head) with another created_at: the head is anchored already.
      pending = null;
      last = { size: p.size, headHash: p.headHash };
      const result = r.ok ? { status: "anchored", logId, size: p.size, headHash: p.headHash, digest: r.out.digest, duplicate: !!r.out.duplicate } : { status: "already-anchored", logId, size: p.size, headHash: p.headHash };
      onAnchor(result);
      return result;
    }
    const refusal = anchorRefusal(r.err);
    if (refusal) {
      pending = null;
      return alarm(refusal, "registry", logId, p, r.err.body.message);
    }
    onError(r.err);
    return { status: r.deferred || retryableError(r.err) ? "deferred" : "error", error: r.err };
  }

  const tick = () => {
    if (!inFlight) inFlight = runTick().finally(() => (inFlight = null));
    return inFlight;
  };

  if (intervalMs > 0) {
    timer = setInterval(() => tick().catch(onError), intervalMs);
    if (typeof timer === "object" && timer && typeof timer.unref === "function" && opts.unref !== false) timer.unref();
    tick().catch(onError);
  }

  return {
    tick,
    stop,
    get state() {
      return state;
    },
    get last() {
      return last;
    },
  };
}

export default AisotClient;
