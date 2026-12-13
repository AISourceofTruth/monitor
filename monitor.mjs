#!/usr/bin/env node
// aisot-monitor: watch the aisourceoftruth.com log from the outside.
//
//   node monitor.mjs [--origin <url>] [--policy <url|file>] [--vkey <vkey>]
//                    [--publishers a,b] [--state <file>] [--same-operator] [--json]
//
// Modeled on sigstore/rekor-monitor. Each run reads public routes only (no
// registry token) and checks:
//   1. the latest checkpoint (GET /log/checkpoint) is signed by a log key in
//      the published policy (GET /log/policy, C2SP tlog-policy) or by the
//      pinned --vkey, including the ML-DSA-44 log line where the policy lists
//      one and the runtime has ML-DSA-44 (Node 24);
//   2. the policy quorum of independent cosigners signed it, or signed a
//      checkpoint the monitor saw within MONITOR_QUORUM_GRACE_SECONDS
//      (witnesses co-sign on their own interval);
//   3. it is consistent with the last checkpoint this monitor stored: the
//      RFC 6962 consistency proof is computed from the C2SP tlog-tiles under
//      /log/ and checked against both signed roots; when tiles are not served
//      it uses GET /v1/proofs/consistency. The newest entry bundle must match
//      its level-0 hash tile;
//   4. new key.*, domain.set and identity.verified events on /v1/events for
//      the publishers it watches (the first run only records where to start);
//   5. the registry witness's own cosignature log (GET /witness/cosignatures)
//      for two cosignatures at one size with different roots, once the
//      registry serves it.
// State (the last good checkpoint, event cursors, cosignatures seen) lives in
// one JSON file between runs. Exit code 0 when nothing is wrong, 1 on an
// alert, 2 when a check could not run. A JSON summary goes to stdout with
// --json, and to the GitHub outputs when run as the action, which also opens
// or comments on one issue labeled MONITOR_ISSUE_LABEL.
//
//   node monitor.mjs --assess <list file> [--fail-on check] [--assess-output <file>]
//
// With --assess (the action's `assess` input) the run is a dependency gate
// instead (openspec add-wm-action-assess): it reads digests and asset:<hash>
// lines from the list file, asks the public GET /v1/model/assess for each
// (no token), writes a job summary table and one JSON file of the receipts,
// and exits 1 when a verdict fails the gate (do_not_rely, or check with
// --fail-on check), 2 when the list or the registry could not be read. The
// log checks, the state file and the issue are skipped in this mode.
//
// No dependencies. Node 24 (Node 20 works without the ML-DSA-44 check).
// This directory is mirrored unchanged to aisourceoftruth/monitor; imports stay
// inside it (vendor/ is written by scripts/build-action.mjs). Apache-2.0.

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, existsSync, realpathSync, appendFileSync } from "node:fs";
import { dirname } from "node:path";
import { pathToFileURL } from "node:url";
import { parsePolicy, parseVkey, checkCheckpointPolicy } from "./vendor/verify.mjs";
import { tilePath, perfectRoot, TILE_WIDTH } from "./vendor/tiles.mjs";
import { checkRows } from "./vendor/check-cosignatures.mjs";
import { AisotClient } from "./vendor/sdk.mjs";

// Copies of src/constants.ts MONITOR_* (test/monitor-action.test.ts keeps them equal).
export const MONITOR_EVENT_TYPES = ["key.rotated", "key.recovered", "key.revoked", "key.delay_set", "domain.set", "identity.verified"];
export const MONITOR_QUORUM_GRACE_SECONDS = 172_800;
export const MONITOR_FETCH_TIMEOUT_MS = 20_000;
export const MONITOR_COSIG_REMEMBER_PER_ORIGIN = 1000;
export const MONITOR_MAX_EVENT_PAGES = 50;
export const MONITOR_ISSUE_LABEL = "aisot-monitor";
/** The registry's largest page (src/constants.ts PAGE.max). */
export const EVENT_PAGE_LIMIT = 200;
export const STATE_VERSION = 1;
export const DEFAULT_ORIGIN = "https://aisourceoftruth.com";
/** The assess gate (openspec add-wm-action-assess): the conventional list
 *  file name, the default receipts file, and the verdicts --fail-on takes. */
export const ASSESS_LIST_FILE = "aisot.depends";
export const ASSESS_OUTPUT_FILE = "aisot-assess.json";
export const ASSESS_FAIL_ON = ["do_not_rely", "check"];

const sha256 = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
};
const hex = (b) => Buffer.from(b).toString("hex");
const b64 = (b) => Buffer.from(b).toString("base64");
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const nodeHash = (l, r) => sha256(Uint8Array.of(1), l, r);
const isPow2 = (n) => n > 0 && Number.isInteger(Math.log2(n));
const largestPow2Below = (n) => {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
};
const errText = (err) => (err instanceof Error ? err.message : String(err));

/** Parse a signed checkpoint note (C2SP tlog-checkpoint). */
export function parseCheckpoint(note) {
  const cut = note.lastIndexOf("\n\n");
  if (cut < 0) throw new Error("not a signed note: no blank line before the signatures");
  const text = note.slice(0, cut + 1);
  const [origin, sizeLine, rootLine] = text.split("\n");
  if (!origin || !/^\d+$/.test(sizeLine ?? "")) throw new Error("not a checkpoint: want origin, tree size and root hash lines");
  const root = new Uint8Array(Buffer.from(rootLine ?? "", "base64"));
  if (root.length !== 32) throw new Error("not a checkpoint: the root hash is not 32 bytes");
  return { origin, size: Number(sizeLine), root, text };
}

// --- tiles (C2SP tlog-tiles) -------------------------------------------------

export class TilesUnavailable extends Error {}

/** Reads node hashes of the tree of `size` leaves from hash tiles under the
 *  monitoring prefix. Each tile is fetched once per run. */
export class TileReader {
  constructor(prefix, size, get) {
    this.prefix = prefix;
    this.size = size;
    this.get = get;
    this.cache = new Map();
  }

  async tile(level, index, width) {
    const path = tilePath(level, index, width);
    if (this.cache.has(path)) return this.cache.get(path);
    const res = await this.get(this.prefix + path);
    if (res.status === 404) throw new TilesUnavailable(`${path} is not served`);
    if (!res.ok) throw new Error(`${path}: HTTP ${res.status}`);
    const bytes = new Uint8Array(await res.arrayBuffer());
    if (level !== "entries" && bytes.length !== width * 32) throw new Error(`${path} has ${bytes.length} bytes, want ${width * 32}`);
    this.cache.set(path, bytes);
    return bytes;
  }

  /** The tile at `level` holding hash `first` of that level, at its width in this tree. */
  async hashesAt(level, first, count) {
    const t = Math.floor(first / TILE_WIDTH);
    const have = Math.floor(this.size / TILE_WIDTH ** level);
    if (first + count > have) throw new Error(`level ${level} hash ${first + count - 1} is past tree size ${this.size}`);
    const bytes = await this.tile(level, t, Math.min(TILE_WIDTH, have - t * TILE_WIDTH));
    const out = [];
    for (let k = first - t * TILE_WIDTH; out.length < count; k++) out.push(bytes.slice(k * 32, (k + 1) * 32));
    return out;
  }

  /** Hash of the perfect subtree of height h at index i. Level L of the tiles
   *  holds subtrees of height 8L, so the node is the root of 2^(h mod 8)
   *  consecutive hashes at level floor(h / 8), all inside one tile. */
  async node(h, i) {
    const level = Math.floor(h / 8);
    const count = 2 ** (h % 8);
    return perfectRoot(await this.hashesAt(level, i * count, count));
  }

  /** MTH(D[start:start+len]) (RFC 6962 section 2.1). */
  async mth(start, len) {
    if (isPow2(len) && start % len === 0) return this.node(Math.log2(len), start / len);
    const k = largestPow2Below(len);
    return nodeHash(await this.mth(start, k), await this.mth(start + k, len - k));
  }
}

async function subproof(m, start, n, whole, tr) {
  if (m === n) return whole ? [] : [await tr.mth(start, n)];
  const k = largestPow2Below(n);
  if (m <= k) return [...(await subproof(m, start, k, whole, tr)), await tr.mth(start + k, n - k)];
  return [...(await subproof(m - k, start + k, n - k, false, tr)), await tr.mth(start, k)];
}

/** PROOF(m, D[n]) (RFC 6962 section 2.1.2) from tiles of the size-n tree.
 *  RFC 6962 defines it for 0 < m <= n; every tree extends the empty one, so
 *  its proof is empty. subproof() never ends outside that range, or on a size
 *  that is not a whole number. */
export async function consistencyProofFromTiles(tr, m, n) {
  if (!(Number.isSafeInteger(m) && Number.isSafeInteger(n) && m >= 0 && m <= n)) {
    throw new RangeError(`no consistency proof from tree size ${m} to ${n}`);
  }
  if (m === 0) return [];
  return subproof(m, 0, n, true, tr);
}

/** Verify a consistency proof (RFC 9162 section 2.1.4.2). */
export function verifyConsistency(first, second, firstHash, secondHash, proof) {
  if (!(Number.isSafeInteger(first) && Number.isSafeInteger(second) && first >= 0)) return false;
  if (first > second) return false;
  if (first === second) return proof.length === 0 && eq(firstHash, secondHash);
  if (first === 0) return proof.length === 0 && eq(firstHash, sha256()); // the empty tree's root is SHA-256 of nothing
  if (proof.length === 0) return false;
  const path = isPow2(first) ? [firstHash, ...proof] : proof;
  let fn = first - 1;
  let sn = second - 1;
  while (fn % 2 === 1) {
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  let fr = path[0];
  let sr = path[0];
  for (const c of path.slice(1)) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      fr = nodeHash(c, fr);
      sr = nodeHash(c, sr);
      while (fn % 2 === 0 && fn !== 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else {
      sr = nodeHash(sr, c);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return eq(fr, firstHash) && eq(sr, secondHash) && sn === 0;
}

/** The newest entry bundle must hold the entries whose leaf hashes are in its
 *  level-0 tile: entry = uint16 big-endian length || bytes, leaf =
 *  SHA-256(0x00 || entry). Returns null when they match, else the problem. */
export async function checkNewestEntries(tr) {
  if (tr.size === 0) return null;
  const t = Math.floor((tr.size - 1) / TILE_WIDTH);
  const width = tr.size - t * TILE_WIDTH;
  const bundle = await tr.tile("entries", t, width);
  const leaves = await tr.hashesAt(0, t * TILE_WIDTH, width);
  let at = 0;
  for (let k = 0; k < width; k++) {
    if (at + 2 > bundle.length) return `entry bundle ${t} ends after ${k} of ${width} entries`;
    const len = bundle[at] * 256 + bundle[at + 1];
    const entry = bundle.slice(at + 2, at + 2 + len);
    at += 2 + len;
    if (entry.length !== len) return `entry bundle ${t} is cut short in entry ${t * TILE_WIDTH + k}`;
    if (!eq(sha256(Uint8Array.of(0), entry), leaves[k])) return `entry ${t * TILE_WIDTH + k} does not hash to its leaf in hash tile 0/${t}`;
  }
  if (at !== bundle.length) return `entry bundle ${t} has bytes after its ${width} entries`;
  return null;
}

// --- one run -----------------------------------------------------------------

const cursorOf = (seq) => Buffer.from(String(seq)).toString("base64").replace(/=+$/, "");

function makeGet(fetchImpl, timeoutMs) {
  return (url, accept = "*/*") => fetchImpl(url, { headers: { accept, "user-agent": "aisot-monitor" }, signal: AbortSignal.timeout(timeoutMs) });
}

async function getText(get, url) {
  const res = await get(url, "text/plain");
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return res.text();
}

async function getJson(get, url) {
  const res = await get(url, "application/json");
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return res.json();
}

const describeCp = (c) => `tree size ${c.size}, root ${c.root}`;

/**
 * Run every check once. Returns { summary, state } (the state to store).
 * config: { origin, policy (URL, file path or policy text with policyText),
 *   vkey, publishers: string[], sameOperator }.
 * Injectable fetch and clock for tests.
 */
export async function runMonitor({ config, state: prior, fetchImpl = fetch, now = () => new Date(), timeoutMs = MONITOR_FETCH_TIMEOUT_MS }) {
  const origin = (config.origin || DEFAULT_ORIGIN).replace(/\/+$/, "");
  const prefix = `${origin}/log/`;
  const get = makeGet(fetchImpl, timeoutMs);
  const at = now();
  const alerts = [];
  const notices = [];
  const errors = [];
  const fresh = !prior || prior.version !== STATE_VERSION || prior.origin !== origin;
  if (prior && fresh) notices.push({ kind: "state_reset", message: `the stored state is for ${prior.origin ?? "another version"}; starting again for ${origin}` });
  const state = fresh ? { version: STATE_VERSION, origin, checkpoint: null, quorum: null, policy_sha256: null, events: {}, cosig: { cursor: null, seen: {} } } : structuredClone(prior);
  state.events ??= {};
  state.cosig ??= { cursor: null, seen: {} };
  const summary = {
    origin,
    checked_at: at.toISOString(),
    independent: !config.sameOperator,
    checkpoint: null,
    previous: state.checkpoint ? { size: state.checkpoint.size, root: state.checkpoint.root } : null,
    signature: null,
    quorum: null,
    consistency: null,
    events: { watched: config.publishers ?? [], new: 0 },
    cosignature_log: null,
    alerts,
    notices,
    errors,
  };

  // 1 and 2: the policy and the latest checkpoint's signatures.
  let policy = null;
  try {
    const text = config.policyText ?? (await loadPolicy(get, config.policy || `${origin}/log/policy`));
    policy = parsePolicy(text);
    const digest = hex(sha256(new TextEncoder().encode(text)));
    if (state.policy_sha256 && state.policy_sha256 !== digest) notices.push({ kind: "policy_changed", message: "the published log policy changed since the last run (keys, witnesses or quorum)" });
    state.policy_sha256 = digest;
    if (config.vkey) {
      const pinned = parseVkey(config.vkey);
      if (!policy.logs.some((l) => eq(l.pub, pinned.pub))) alerts.push({ kind: "log_key_not_in_policy", message: `the published policy does not list the pinned log key ${config.vkey}` });
      policy = { ...policy, logs: [{ ...pinned, url: null }] };
    }
  } catch (err) {
    errors.push({ check: "policy", message: errText(err) });
  }

  let cp = null;
  let note = null;
  if (policy) {
    try {
      note = await getText(get, `${prefix}checkpoint`);
      cp = parseCheckpoint(note);
      summary.checkpoint = { size: cp.size, root: b64(cp.root) };
      const sig = await checkCheckpointPolicy(policy, note);
      summary.signature = { log_signed: sig.log_signed, ml_dsa_44: sig.ml_dsa_44 ?? null, cosigners: sig.cosigners, detail: sig.detail };
      if (!sig.log_signed || sig.ml_dsa_44 === "failed") {
        alerts.push({ kind: "bad_signature", message: `the latest checkpoint (${describeCp(summary.checkpoint)}) is not validly signed by the log: ${sig.detail}`, checkpoint: note });
        cp = null; // never compare or store a checkpoint the log did not sign
      } else {
        await checkQuorum({ get, prefix, origin, policy, sig, cp, state, at, alerts, notices, summary });
      }
    } catch (err) {
      errors.push({ check: "checkpoint", message: errText(err) });
      cp = null;
    }
  }

  // 3: consistency with the stored checkpoint.
  if (cp) {
    try {
      const ok = await checkConsistency({ get, prefix, origin, cp, note, state, alerts, summary });
      if (ok) state.checkpoint = { size: cp.size, root: b64(cp.root), note, seen_at: at.toISOString() };
    } catch (err) {
      errors.push({ check: "consistency", message: errText(err) });
    }
  }

  // 4: publisher events.
  const watched = new Set(config.publishers ?? []);
  if (watched.size) {
    try {
      await checkEvents({ get, origin, watched, state, alerts, notices, summary });
    } catch (err) {
      errors.push({ check: "events", message: errText(err) });
    }
  }

  // 5: the witness cosignature log.
  try {
    await checkCosignatureLog({ get, origin, state, alerts, notices, summary });
  } catch (err) {
    errors.push({ check: "cosignature_log", message: errText(err) });
  }

  summary.ok = alerts.length === 0 && errors.length === 0;
  return { summary, state };
}

async function loadPolicy(get, src) {
  if (/^https?:\/\//.test(src)) return getText(get, src);
  return readFileSync(src, "utf8");
}

async function checkQuorum({ get, prefix, origin, policy, sig, cp, state, at, alerts, notices, summary }) {
  const met = sig.ok;
  summary.quorum = { policy_quorum: policy.quorum, met_at_latest: met, cosigners: sig.cosigners };
  if (met) {
    state.quorum = { size: cp.size, seen_at: at.toISOString() };
    return;
  }
  // The latest checkpoint is often newer than the witnesses' last round: look
  // at the newest checkpoint the registry says independent witnesses co-signed.
  let q = null;
  try {
    const w = await getJson(get, `${origin}/witness`);
    q = w?.log?.latest_cosigned_checkpoint?.tree_size ?? null;
  } catch {
    /* no /witness JSON: judge by the latest checkpoint alone */
  }
  if (typeof q === "number" && q > (state.quorum?.size ?? -1)) {
    const older = await getText(get, `${prefix}checkpoint?tree_size=${q}`);
    const r = await checkCheckpointPolicy(policy, older);
    if (r.ok && parseCheckpoint(older).size === q) state.quorum = { size: q, seen_at: at.toISOString() };
  }
  summary.quorum.last_met = state.quorum;
  const age = state.quorum ? (at.getTime() - Date.parse(state.quorum.seen_at)) / 1000 : Infinity;
  if (age > MONITOR_QUORUM_GRACE_SECONDS) {
    alerts.push({
      kind: "below_quorum",
      message: `the latest checkpoint (tree size ${cp.size}) lacks the policy's independent cosignatures (${sig.detail}), and ${state.quorum ? `the last checkpoint that met the quorum (tree size ${state.quorum.size}) was seen at ${state.quorum.seen_at}` : "this monitor has never seen a checkpoint that met the quorum"}`,
    });
  } else {
    notices.push({ kind: "quorum_pending", message: `tree size ${cp.size} is not co-signed by the quorum yet; tree size ${state.quorum.size} was, at ${state.quorum.seen_at}` });
  }
}

async function checkConsistency({ get, prefix, origin, cp, note, state, alerts, summary }) {
  const prev = state.checkpoint;
  if (!prev) {
    summary.consistency = { status: "first run", detail: `stored tree size ${cp.size} to check the next checkpoint against` };
    return true;
  }
  const prevRoot = new Uint8Array(Buffer.from(prev.root, "base64"));
  const both = { stored: { size: prev.size, root: prev.root, note: prev.note }, served: { size: cp.size, root: b64(cp.root), note } };
  if (cp.size < prev.size) {
    summary.consistency = { status: "rollback" };
    alerts.push({ kind: "rollback", message: `the log served tree size ${cp.size} after this monitor stored ${describeCp(prev)}: a log never shrinks`, ...both });
    return false;
  }
  if (cp.size === prev.size) {
    const same = eq(cp.root, prevRoot);
    summary.consistency = { status: same ? "unchanged" : "split view", method: "same size" };
    if (!same) alerts.push({ kind: "split_view", message: `two signed checkpoints of tree size ${cp.size} with different roots: stored ${prev.root}, served ${b64(cp.root)}`, ...both });
    return same;
  }
  let method = "tiles";
  let ok;
  let entries = null;
  try {
    const tr = new TileReader(prefix, cp.size, get);
    const proof = await consistencyProofFromTiles(tr, prev.size, cp.size);
    ok = verifyConsistency(prev.size, cp.size, prevRoot, cp.root, proof);
    if (ok) entries = await checkNewestEntries(tr);
  } catch (err) {
    if (!(err instanceof TilesUnavailable)) throw err;
    method = "consistency proof API";
    // From the empty tree there is no proof to ask for.
    const body = prev.size === 0 ? {} : await getJson(get, `${origin}/v1/proofs/consistency?from=${prev.size}&to=${cp.size}`);
    const proof = (body.proof ?? []).map((h) => new Uint8Array(Buffer.from(h, "hex")));
    ok = verifyConsistency(prev.size, cp.size, prevRoot, cp.root, proof);
  }
  summary.consistency = { status: ok ? "consistent" : "split view", method, from: prev.size, to: cp.size };
  if (!ok) {
    alerts.push({ kind: "split_view", message: `the checkpoint of ${describeCp({ size: cp.size, root: b64(cp.root) })} is not consistent with the stored checkpoint of ${describeCp(prev)} (checked by ${method})`, ...both });
    return false;
  }
  if (entries) {
    alerts.push({ kind: "entries_mismatch", message: `the entry bundles disagree with the hash tiles: ${entries}` });
    return false;
  }
  return true;
}

function eventAlert(e) {
  const p = e.payload && typeof e.payload === "object" ? e.payload : {};
  const pending = e.type === "key.rotated" && p.status === "pending";
  const by = p.authorized_by ?? null;
  const what = pending ? `key.rotated (pending until ${p.active_from})` : e.type;
  return {
    kind: "publisher_event",
    type: e.type,
    pending,
    publisher: e.publisher,
    subject: e.subject,
    seq: e.seq,
    at: e.at,
    authorized_by: by,
    message: `${e.publisher}: ${what} ${e.subject} at ${e.at}${by ? `, authorized by ${by}` : ""}`,
  };
}

async function checkEvents({ get, origin, watched, state, alerts, notices, summary }) {
  for (const type of MONITOR_EVENT_TYPES) {
    const baseline = state.events[type] === undefined;
    let seq = state.events[type] ?? 0;
    for (let page = 0; ; page++) {
      if (page >= MONITOR_MAX_EVENT_PAGES) {
        notices.push({ kind: "events_behind", message: `more ${type} events than one run reads; the next run continues` });
        break;
      }
      const q = new URLSearchParams({ type, limit: String(EVENT_PAGE_LIMIT) });
      if (seq > 0) q.set("cursor", cursorOf(seq));
      const body = await getJson(get, `${origin}/v1/events?${q}`);
      for (const e of body.events ?? []) {
        if (typeof e.seq === "number" && e.seq > seq) seq = e.seq;
        if (!baseline && e.type === type && watched.has(e.publisher)) {
          alerts.push(eventAlert(e));
          summary.events.new++;
        }
      }
      if (!body.next_cursor || !(body.events ?? []).length) break;
    }
    state.events[type] = seq;
    if (baseline) notices.push({ kind: "events_baseline", message: `first run for ${type}: watching from event ${seq} on` });
  }
}

/** The registry witness's cosignature log (GET /witness/cosignatures, openspec
 *  add-witness-cosignature-log). Each new row is checked on its own by the
 *  registry's checker (leaf hash, entry, and the witness's Ed25519 line from
 *  /witness), then compared with every row this monitor remembers for the same
 *  kind, origin, start and size: a second root is a split view the witness
 *  signed. A registry that does not serve the route yet is a note, not an
 *  alert. */
async function checkCosignatureLog({ get, origin, state, alerts, notices, summary }) {
  const base = `${origin}/witness/cosignatures`;
  let vkey;
  try {
    vkey = (await getJson(get, `${origin}/witness`))?.our_witness?.vkeys?.ed25519 ?? undefined;
  } catch {
    vkey = undefined; // rows are still checked for leaf hash and entry
  }
  let pages = 0;
  let rows = 0;
  for (;;) {
    const q = new URLSearchParams({ limit: String(EVENT_PAGE_LIMIT) });
    if (state.cosig.cursor !== null && state.cosig.cursor !== undefined) q.set("cursor", String(state.cosig.cursor));
    const res = await get(`${base}?${q}`, "application/json");
    if (res.status === 404 && pages === 0) {
      summary.cosignature_log = { status: "not available yet", detail: `${base} is not served; this registry has no witness cosignature log yet` };
      notices.push({ kind: "cosignature_log_unavailable", message: summary.cosignature_log.detail });
      return;
    }
    if (!res.ok) throw new Error(`${base}: HTTP ${res.status}`);
    const body = await res.json();
    for (const r of body.cosignatures ?? []) {
      rows++;
      const one = await checkRows([r], { vkey });
      if (one.problems.length) {
        alerts.push({ kind: "cosignature_log_problem", message: `the witness cosignature log serves a bad row: ${one.problems.join("; ")}` });
      } else {
        const seen = (state.cosig.seen[r.origin] ??= {});
        const key = `${r.kind}|${r.start}|${r.size}`;
        const before = seen[key];
        if (before !== undefined && before !== r.root_hash) {
          alerts.push({
            kind: "witness_equivocation",
            message: `the registry witness co-signed ${r.origin} (${r.kind}, entries ${r.start} to ${r.size}) with two different roots: ${before} and ${r.root_hash} (leaf ${r.leaf_index})`,
            origin: r.origin,
            size: r.size,
            roots: [before, r.root_hash],
          });
        }
        if (before === undefined) seen[key] = r.root_hash;
        const keys = Object.keys(seen);
        for (const k of keys.slice(0, Math.max(0, keys.length - MONITOR_COSIG_REMEMBER_PER_ORIGIN))) delete seen[k];
      }
      if (typeof r.leaf_index === "number") state.cosig.cursor = r.leaf_index;
    }
    pages++;
    if (body.next_cursor === null || body.next_cursor === undefined || pages >= MONITOR_MAX_EVENT_PAGES) break;
  }
  summary.cosignature_log = { status: "checked", rows, signatures: vkey ? "checked against our_witness.vkeys.ed25519" : "not checked (no witness vkey on /witness)" };
}

// --- assess gate (openspec add-wm-action-assess) -----------------------------

const HASH_RE = /^[0-9a-fA-F]{64}$/;

/** Parse a list file: one digest or `asset:<hash>` per line, `#` starts a
 *  comment (a whole line or after the hash), blank lines are skipped.
 *  Returns { items: [{ line, kind, hash, note }], problems: [{ line, message }] }. */
export function parseDependsList(text) {
  const items = [];
  const problems = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = i + 1;
    const hashAt = raw.indexOf("#");
    const body = (hashAt < 0 ? raw : raw.slice(0, hashAt)).trim();
    const note = hashAt < 0 ? "" : raw.slice(hashAt + 1).trim();
    if (!body) return;
    const asset = /^asset:\s*(.*)$/i.exec(body);
    const hash = asset ? asset[1] : body;
    if (HASH_RE.test(hash)) items.push({ line, kind: asset ? "asset" : "digest", hash: hash.toLowerCase(), note });
    else problems.push({ line, message: `line ${line} is not a record digest, an asset:<hash> line or a # comment: ${JSON.stringify(body)}` });
  });
  return { items, problems };
}

const label = (it) => (it.kind === "asset" ? `asset:${it.hash}` : it.hash);
const pinOf = (asOf) => (asOf ? `${asOf.tree_size}@${asOf.checkpoint_at}` : null);

/** Whether a verdict passes, warns or fails under failOn. */
export function gateOf(verdict, failOn = "do_not_rely") {
  if (verdict === "do_not_rely") return "fail";
  if (verdict === "check") return failOn === "check" ? "fail" : "warn";
  return "pass";
}

/** A registry error in plain words. A 422 with no nearest checkpoint means
 *  the registry has signed nothing yet. */
function assessError(err, origin) {
  const status = typeof err?.status === "number" ? err.status : null;
  const msg = err?.body?.message || errText(err);
  if (status === 422 && Array.isArray(err.body?.nearest) && err.body.nearest.length === 0) return { stop: true, message: `${origin} has no signed checkpoint yet, so it cannot assess any dependency (HTTP 422: ${msg})` };
  if (status !== null) return { stop: status === 404, message: `${origin} answered HTTP ${status}: ${msg}` };
  return { stop: false, message: `${origin} did not answer: ${msg}` };
}

/**
 * Run the assess gate once. Returns the summary: one result per list line
 * (with its full receipt), the gate counts, and the errors.
 * config: { origin, assess (list file path) or assessText, failOn }.
 */
export async function runAssess({ config, fetchImpl = fetch, now = () => new Date(), timeoutMs = MONITOR_FETCH_TIMEOUT_MS }) {
  const origin = (config.origin || DEFAULT_ORIGIN).replace(/\/+$/, "");
  const failOn = config.failOn || "do_not_rely";
  const summary = { mode: "assess", origin, checked_at: now().toISOString(), list: config.assess ?? null, fail_on: failOn, results: [], failed: 0, warned: 0, errors: [] };
  if (!ASSESS_FAIL_ON.includes(failOn)) {
    summary.errors.push({ check: "fail-on", message: `fail-on must be ${ASSESS_FAIL_ON.join(" or ")}, not ${JSON.stringify(failOn)}` });
    return summary;
  }
  let text;
  try {
    text = config.assessText ?? readFileSync(config.assess, "utf8");
  } catch (err) {
    summary.errors.push({ check: "list", message: `cannot read the list file ${config.assess}: ${errText(err)}` });
    return summary;
  }
  const { items, problems } = parseDependsList(text);
  for (const p of problems) summary.errors.push({ check: "list", line: p.line, message: p.message });
  if (problems.length) return summary;
  if (!items.length) {
    summary.errors.push({ check: "list", message: `the list file ${config.assess ?? ""} names no digest or asset` });
    return summary;
  }
  const client = new AisotClient({
    origin,
    fetch: (url, init = {}) => fetchImpl(url, { ...init, headers: { ...(init.headers ?? {}), "user-agent": "aisot-monitor" }, signal: AbortSignal.timeout(timeoutMs) }),
  });
  for (const it of items) {
    let receipt;
    try {
      receipt = await client.assess(it.kind === "asset" ? { asset: it.hash } : { digest: it.hash });
    } catch (err) {
      const e = assessError(err, origin);
      summary.errors.push({ check: "assess", line: it.line, message: `line ${it.line} (${label(it)}): ${e.message}` });
      if (e.stop) break;
      continue;
    }
    const gate = gateOf(receipt.verdict, failOn);
    if (gate === "fail") summary.failed++;
    if (gate === "warn") summary.warned++;
    summary.results.push({
      line: it.line,
      dependency: label(it),
      note: it.note,
      record: receipt.record ?? null,
      verdict: receipt.verdict,
      gate,
      reasons: (receipt.reasons ?? []).map((r) => ({ code: r.code, effect: r.effect, message: r.message })),
      receipt_sha256: receipt.receipt_sha256 ?? null,
      as_of: pinOf(receipt.as_of),
      receipt,
    });
  }
  summary.ok = summary.failed === 0 && summary.errors.length === 0;
  return summary;
}

const cell = (s) => String(s ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");

/** Markdown for the job summary of an assess run. */
export function assessReport(summary) {
  const lines = [`## AI Source of Truth dependency check: ${summary.origin}`, "", `Checked at ${summary.checked_at}. The run fails on ${summary.fail_on === "check" ? "check or do_not_rely" : "do_not_rely"}.`, ""];
  if (summary.results.length) {
    lines.push("| Line | Dependency | Verdict | Reasons | Receipt | As of |", "| --- | --- | --- | --- | --- | --- |");
    for (const r of summary.results) {
      const reasons = r.reasons.length ? r.reasons.map((x) => `${x.code}: ${x.message}`).join("<br>") : "none";
      const dep = `\`${r.dependency}\`${r.note ? ` (${r.note})` : ""}${r.record && r.record !== r.dependency ? `<br>record \`${r.record}\`` : ""}`;
      lines.push(`| ${r.line} | ${cell(dep)} | ${r.gate === "pass" ? r.verdict : `**${r.verdict}**`} | ${cell(reasons)} | \`${r.receipt_sha256 ?? ""}\` | ${r.as_of ?? ""} |`);
    }
    lines.push("");
  }
  if (summary.errors.length) lines.push("### Could not check", "", ...summary.errors.map((e) => `- ${e.message}`), "");
  lines.push(`${summary.failed} failed, ${summary.warned} to check, ${summary.results.length - summary.failed - summary.warned} rely.`, "");
  return lines.join("\n");
}

/** The assess run as the CLI and action. Returns the exit code. */
async function mainAssess({ config, env, fetchImpl, log, now }) {
  const summary = await runAssess({ config, fetchImpl, ...(now ? { now } : {}) });
  const out = config.assessOutput || ASSESS_OUTPUT_FILE;
  const { results, ...rest } = summary;
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, `${JSON.stringify({ type: "aisot-assess-gate-v1", ...rest, results }, null, 2)}\n`);
  const brief = { ...rest, output: out, results: results.map(({ receipt, ...r }) => r) };
  if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, `summary=${JSON.stringify(brief)}\nalerts=${summary.failed}\nassess-output=${out}\n`);
  if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, `${assessReport(summary)}\n`);
  const gh = env.GITHUB_ACTIONS === "true";
  if (config.json) log(JSON.stringify(brief, null, 2));
  else {
    for (const r of results) {
      if (r.gate === "pass") continue;
      const why = r.reasons.map((x) => `${x.code}: ${x.message}`).join("; ");
      const text = `${r.dependency} (line ${r.line}) is ${r.verdict}${why ? `: ${why}` : ""}`;
      log(gh ? `::${r.gate === "fail" ? "error" : "warning"}::aisot assess: ${text}` : `[aisot-monitor] ${r.gate === "fail" ? "FAIL" : "WARN"} ${text}`);
    }
    for (const e of summary.errors) log(gh ? `::error::aisot assess: ${e.message}` : `[aisot-monitor] ERROR ${e.message}`);
    log(`[aisot-monitor] assess: ${summary.failed} failed, ${summary.warned} to check, ${results.length} checked; receipts in ${out}`);
  }
  return summary.errors.length ? 2 : summary.failed ? 1 : 0;
}

// --- issue, outputs, CLI -----------------------------------------------------

/** Markdown for the issue body and the job summary. */
export function report(summary) {
  const lines = [`## AI Source of Truth log monitor: ${summary.origin}`, "", `Checked at ${summary.checked_at}${summary.independent ? "" : " by a monitor the registry's own operator runs (same operator: not an independent check)"}.`, ""];
  if (summary.checkpoint) lines.push(`Latest checkpoint: tree size ${summary.checkpoint.size}, root \`${summary.checkpoint.root}\`.`);
  if (summary.previous) lines.push(`Stored checkpoint: tree size ${summary.previous.size}, root \`${summary.previous.root}\`.`);
  if (summary.consistency) lines.push(`Consistency: ${summary.consistency.status}${summary.consistency.method ? ` (${summary.consistency.method})` : ""}.`);
  if (summary.signature) lines.push(`Signatures: ${summary.signature.detail}.`);
  if (summary.cosignature_log) lines.push(`Witness cosignature log: ${summary.cosignature_log.status}.`);
  lines.push("");
  if (summary.alerts.length) lines.push("### Alerts", "", ...summary.alerts.map((a) => `- **${a.kind}**: ${a.message}`), "");
  if (summary.errors.length) lines.push("### Checks that could not run", "", ...summary.errors.map((e) => `- ${e.check}: ${e.message}`), "");
  if (summary.notices.length) lines.push("### Notes", "", ...summary.notices.map((n) => `- ${n.message}`), "");
  const notes = summary.alerts.filter((a) => a.stored || a.served);
  for (const a of notes) {
    lines.push(`<details><summary>Both checkpoints (${a.kind})</summary>`, "", "Stored:", "", "```", a.stored?.note ?? "", "```", "", "Served:", "", "```", a.served?.note ?? "", "```", "", "</details>", "");
  }
  return lines.join("\n");
}

/** Open one issue labeled MONITOR_ISSUE_LABEL, or comment on the open one. */
export async function fileIssue({ repo, token, summary, fetchImpl = fetch, apiUrl = "https://api.github.com" }) {
  const headers = { authorization: `Bearer ${token}`, accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28", "content-type": "application/json", "user-agent": "aisot-monitor" };
  const api = (path, init = {}) => fetchImpl(`${apiUrl}/repos/${repo}${path}`, { ...init, headers });
  // Create the label once; 422 means it already exists.
  await api("/labels", { method: "POST", body: JSON.stringify({ name: MONITOR_ISSUE_LABEL, color: "B60205", description: "AI Source of Truth log monitor alert" }) });
  const list = await api(`/issues?labels=${encodeURIComponent(MONITOR_ISSUE_LABEL)}&state=open&per_page=1`, { method: "GET" });
  if (!list.ok) throw new Error(`GitHub issues list: HTTP ${list.status}`);
  const open = (await list.json())[0];
  const body = report(summary);
  if (open) {
    const res = await api(`/issues/${open.number}/comments`, { method: "POST", body: JSON.stringify({ body }) });
    if (!res.ok) throw new Error(`GitHub issue comment: HTTP ${res.status}`);
    return { action: "commented", number: open.number, url: open.html_url };
  }
  const title = `${summary.independent ? "" : "[same operator] "}Log monitor alert: ${summary.alerts[0]?.kind ?? "check failed"} on ${summary.origin}`;
  const res = await api("/issues", { method: "POST", body: JSON.stringify({ title, body, labels: [MONITOR_ISSUE_LABEL] }) });
  if (!res.ok) throw new Error(`GitHub issue create: HTTP ${res.status}`);
  const made = await res.json();
  return { action: "opened", number: made.number, url: made.html_url };
}

export function readState(path) {
  if (!existsSync(path)) return null;
  return JSON.parse(readFileSync(path, "utf8"));
}

export function writeState(path, state) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, `${JSON.stringify(state, null, 2)}\n`);
}

const list = (s) =>
  (s ?? "")
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean);

/** Config from the action's environment, then command-line flags over it. */
export function configFrom(env, argv) {
  const flag = (name) => {
    const i = argv.indexOf(`--${name}`);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  return {
    origin: flag("origin") ?? (env.AISOT_MONITOR_ORIGIN || DEFAULT_ORIGIN),
    policy: flag("policy") ?? (env.AISOT_MONITOR_POLICY || undefined),
    vkey: flag("vkey") ?? (env.AISOT_MONITOR_VKEY || undefined),
    publishers: list(flag("publishers") ?? env.AISOT_MONITOR_PUBLISHERS),
    statePath: flag("state") ?? (env.AISOT_MONITOR_STATE || ".aisot-monitor/state.json"),
    sameOperator: argv.includes("--same-operator") || env.AISOT_MONITOR_SAME_OPERATOR === "true",
    fileIssue: env.AISOT_MONITOR_FILE_ISSUE === "true",
    json: argv.includes("--json"),
    assess: flag("assess") ?? (env.AISOT_MONITOR_ASSESS || undefined),
    failOn: flag("fail-on") ?? (env.AISOT_MONITOR_FAIL_ON || "do_not_rely"),
    assessOutput: flag("assess-output") ?? (env.AISOT_MONITOR_ASSESS_OUTPUT || ASSESS_OUTPUT_FILE),
  };
}

/** The whole CLI and action run. Returns the exit code. */
export async function main({ env = process.env, argv = process.argv.slice(2), fetchImpl = fetch, log = (s) => process.stdout.write(`${s}\n`), now } = {}) {
  const config = configFrom(env, argv);
  if (config.assess) return mainAssess({ config, env, fetchImpl, log, now });
  const { summary, state } = await runMonitor({ config, state: readState(config.statePath), fetchImpl, ...(now ? { now } : {}) });
  writeState(config.statePath, state);
  const bad = summary.alerts.length > 0 || summary.errors.length > 0;
  if (bad && config.fileIssue && env.GITHUB_TOKEN && env.GITHUB_REPOSITORY) {
    try {
      summary.issue = await fileIssue({ repo: env.GITHUB_REPOSITORY, token: env.GITHUB_TOKEN, summary, fetchImpl, apiUrl: env.GITHUB_API_URL || "https://api.github.com" });
    } catch (err) {
      summary.errors.push({ check: "issue", message: errText(err) });
    }
  }
  if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, `summary=${JSON.stringify(summary)}\nalerts=${summary.alerts.length}\n`);
  if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, `${report(summary)}\n`);
  if (config.json) log(JSON.stringify(summary, null, 2));
  else {
    for (const a of summary.alerts) log(`[aisot-monitor] ALERT ${a.kind}: ${a.message}`);
    for (const e of summary.errors) log(`[aisot-monitor] ERROR ${e.check}: ${e.message}`);
    for (const n of summary.notices) log(`[aisot-monitor] note: ${n.message}`);
    log(`[aisot-monitor] ${summary.ok ? "every check passed" : "at least one check FAILED"} (${summary.origin}${summary.checkpoint ? `, tree size ${summary.checkpoint.size}` : ""})`);
  }
  return summary.alerts.length ? 1 : summary.errors.length ? 2 : 0;
}

const isMain = !!process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
// exitCode, not process.exit(): exiting while fetch sockets still close trips a
// libuv assertion on Windows (exit 3221226505). See errors.md E-026.
if (isMain) process.exitCode = await main();
