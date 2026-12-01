// Vendored copy of scripts/check-cosignatures.mjs so the monitor
// runs with no sibling packages. Do not edit: run `node scripts/build-action.mjs`
// in the aisourceoftruth repo.

// The witness equivocation checker (openspec add-witness-cosignature-log).
//
// Reads the witness cosignature log, from the live registry or from a CC0
// dump file, and flags every pair of cosignatures by our witness for one log
// (same kind, origin, start and size) with different roots. One such pair is
// public proof that the witness signed a split view.
//
//   node scripts/check-cosignatures.mjs --from https://aisourceoftruth.com
//   node scripts/check-cosignatures.mjs --dump witness-cosignatures.jsonl --vkey '<witness vkey>'
//
// Each row is also checked on its own: the leaf hash must be SHA-256(0x00 ||
// entry), the entry must match the row, and, with the witness's Ed25519 vkey
// (type 0x04; fetched from /witness with --from), every checkpoint
// cosignature line from that witness must verify. A row that fails a check is
// reported as a problem and not counted toward equivocation, so a forged row
// cannot frame the witness. Exit code 1 when anything is found.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

// The C2SP signed-note signature line prefix: U+2014 and a space (wire format).
const SIG_PREFIX = "— ";
const TYPE_COSIGNATURE_V1 = 0x04;
const enc = new TextEncoder();

export function leafHashHex(entry) {
  return createHash("sha256").update(Uint8Array.of(0)).update(enc.encode(entry)).digest("hex");
}

/** Parse a C2SP vkey (name+keyid+base64(type || key)). Returns null when bad. */
export function parseVkey(v) {
  const a = v.indexOf("+");
  const b = a < 0 ? -1 : v.indexOf("+", a + 1);
  if (a <= 0 || b < 0) return null;
  const name = v.slice(0, a);
  const raw = new Uint8Array(Buffer.from(v.slice(b + 1), "base64"));
  const type = raw[0];
  const pub = raw.slice(1);
  const id = createHash("sha256").update(enc.encode(name)).update(Uint8Array.of(0x0a, type)).update(pub).digest().subarray(0, 4);
  if (id.toString("hex") !== v.slice(a + 1, b).toLowerCase()) return null;
  return { name, type, pub, id };
}

/** Verify one Ed25519 cosignature/v1 line over the checkpoint text. */
async function verifyLine(line, text, k) {
  const [name, b64] = line.slice(SIG_PREFIX.length).split(" ");
  const blob = new Uint8Array(Buffer.from(b64 ?? "", "base64"));
  if (name !== k.name || blob.length !== 4 + 8 + 64 || Buffer.compare(Buffer.from(blob.subarray(0, 4)), Buffer.from(k.id)) !== 0) return false;
  const time = new DataView(blob.buffer, blob.byteOffset + 4, 8).getBigUint64(0);
  const key = await crypto.subtle.importKey("raw", k.pub, { name: "Ed25519" }, false, ["verify"]);
  return crypto.subtle.verify({ name: "Ed25519" }, key, blob.subarray(12), enc.encode(`cosignature/v1\ntime ${time}\n${text}`));
}

/** The root a checkpoint text carries (third line, base64), as hex. */
function checkpointRoot(text) {
  const lines = text.split("\n");
  return lines.length >= 3 ? Buffer.from(lines[2], "base64").toString("hex") : null;
}

/** Check rows ({ leaf_index, kind, origin, start, size, root_hash, entry,
 *  leaf_hash }) and return { equivocations, problems, checked }. */
export async function checkRows(rows, opts = {}) {
  const k = opts.vkey ? parseVkey(opts.vkey) : null;
  if (opts.vkey && (!k || k.type !== TYPE_COSIGNATURE_V1)) throw new Error("--vkey must be the witness's Ed25519 cosigner vkey (type 0x04)");
  const problems = [];
  const groups = new Map();
  for (const r of rows) {
    const at = `leaf ${r.leaf_index}`;
    if (leafHashHex(r.entry) !== r.leaf_hash) {
      problems.push(`${at}: leaf_hash is not SHA-256(0x00 || entry)`);
      continue;
    }
    let e;
    try {
      e = JSON.parse(r.entry);
    } catch {
      problems.push(`${at}: entry is not JSON`);
      continue;
    }
    if (e.kind !== r.kind || e.origin !== r.origin || e.start !== r.start || e.size !== r.size || e.root_hash !== r.root_hash) {
      problems.push(`${at}: the entry does not match the row`);
      continue;
    }
    if (e.kind === "checkpoint") {
      if (typeof e.checkpoint !== "string" || checkpointRoot(e.checkpoint) !== e.root_hash) {
        problems.push(`${at}: the checkpoint text does not carry root_hash`);
        continue;
      }
      if (k) {
        const ours = (e.cosignatures ?? []).filter((l) => typeof l === "string" && l.startsWith(`${SIG_PREFIX}${k.name} `));
        let ok = ours.length > 0;
        for (const l of ours) {
          // Only the Ed25519 line can be checked against an Ed25519 vkey;
          // an ML-DSA-44 line from the same name has a longer blob.
          const len = Buffer.from(l.slice(SIG_PREFIX.length).split(" ")[1] ?? "", "base64").length;
          if (len === 4 + 8 + 64 && !(await verifyLine(l, e.checkpoint, k))) ok = false;
        }
        if (!ok) {
          problems.push(`${at}: no valid cosignature from ${k.name} (forged or corrupt row)`);
          continue;
        }
      }
    }
    const key = JSON.stringify([e.kind, e.origin, e.start, e.size]);
    const g = groups.get(key) ?? { kind: e.kind, origin: e.origin, start: e.start, size: e.size, roots: new Map() };
    g.roots.set(e.root_hash, [...(g.roots.get(e.root_hash) ?? []), r.leaf_index]);
    groups.set(key, g);
  }
  const equivocations = [...groups.values()]
    .filter((g) => g.roots.size > 1)
    .map((g) => ({ kind: g.kind, origin: g.origin, start: g.start, size: g.size, roots: [...g.roots].map(([root_hash, leaves]) => ({ root_hash, leaf_indexes: leaves })) }));
  return { equivocations, problems, checked: rows.length };
}

function arg(name) {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

async function rowsFrom(origin) {
  const rows = [];
  let cursor = null;
  for (;;) {
    const res = await fetch(`${origin}/witness/cosignatures?limit=200${cursor === null ? "" : `&cursor=${cursor}`}`, { headers: { accept: "application/json" } });
    if (!res.ok) throw new Error(`GET /witness/cosignatures answered ${res.status}`);
    const page = await res.json();
    rows.push(...page.cosignatures);
    if (page.next_cursor === null) return rows;
    cursor = page.next_cursor;
  }
}

async function main() {
  const from = arg("from")?.replace(/\/$/, "");
  const dump = arg("dump");
  let vkey = arg("vkey");
  if (!from && !dump) {
    console.error("[check-cosignatures] usage: --from <registry origin> | --dump <witness-cosignatures.jsonl> [--vkey <witness Ed25519 vkey>]");
    process.exit(2);
  }
  const rows = dump
    ? readFileSync(dump, "utf8")
        .split("\n")
        .filter(Boolean)
        .map((l) => JSON.parse(l))
    : await rowsFrom(from);
  if (!vkey && from) vkey = (await (await fetch(`${from}/witness`, { headers: { accept: "application/json" } })).json()).our_witness?.vkeys?.ed25519 ?? undefined;
  const out = await checkRows(rows, { vkey });
  for (const p of out.problems) console.error(`[check-cosignatures] problem: ${p}`);
  for (const e of out.equivocations) console.error(`[check-cosignatures] EQUIVOCATION: ${e.kind} ${e.origin} [${e.start}, ${e.size}) signed with ${e.roots.length} roots: ${e.roots.map((r) => `${r.root_hash} (leaves ${r.leaf_indexes.join(",")})`).join("; ")}`);
  console.log(`[check-cosignatures] ${out.checked} rows checked${vkey ? " with signatures" : " (no vkey: signatures not checked)"}: ${out.equivocations.length} equivocations, ${out.problems.length} problems`);
  process.exit(out.equivocations.length || out.problems.length ? 1 : 0);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) await main();
