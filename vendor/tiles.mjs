// Vendored copy of scripts/lib/tiles.mjs so the monitor
// runs with no sibling packages. Do not edit: run `node scripts/build-action.mjs`
// in the aisourceoftruth repo.

// C2SP tlog-tiles from a list of record digests, for scripts/mirror.mjs.
//
// Standalone on purpose (node:crypto only, no registry code): a mirror rebuilt
// from the CC0 dump computes its tiles here, and the tests check them byte for
// byte against the tiles the registry serves. Entry i is the 32-byte record
// digest i in log order; its leaf hash is SHA-256(0x00 || digest), as in
// RFC 6962 and the registry's JSON proofs.
import { createHash } from "node:crypto";

export const TILE_WIDTH = 256;

function sha256(...parts) {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

function fromHex(hex) {
  return new Uint8Array(Buffer.from(hex, "hex"));
}

/** MTH over a power-of-two count of hashes. */
export function perfectRoot(hashes) {
  let level = hashes;
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(sha256(Uint8Array.of(1), level[i], level[i + 1]));
    level = next;
  }
  return level[0];
}

/** MTH(D[0:n]) over leaf hashes (RFC 6962 section 2.1). */
export function rootOf(leaves) {
  if (leaves.length === 0) return sha256();
  if (leaves.length === 1) return leaves[0];
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return sha256(Uint8Array.of(1), rootOf(leaves.slice(0, k)), rootOf(leaves.slice(k)));
}

function indexPath(n) {
  let s = String(n % 1000).padStart(3, "0");
  for (let rest = Math.floor(n / 1000); rest > 0; rest = Math.floor(rest / 1000)) s = `x${String(rest % 1000).padStart(3, "0")}/${s}`;
  return s;
}

/** The tile path under the monitoring prefix (C2SP tlog-tiles): tile/<L>/<N>
 *  or tile/entries/<N>, with .p/<W> for a partial tile. */
export function tilePath(level, index, width) {
  return `tile/${level}/${indexPath(index)}${width === TILE_WIDTH ? "" : `.p/${width}`}`;
}

function concat(chunks) {
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

/** Every tile of the tree over these digests (hex, log order): full hash tiles
 *  at every level, the partial tile at each level, and the entry bundles.
 *  Returns Map<path under the monitoring prefix, bytes>, plus the leaf hashes. */
export function buildTiles(digests) {
  const tiles = new Map();
  const entries = digests.map(fromHex);
  const leaves = entries.map((e) => sha256(Uint8Array.of(0), e));
  // Level 0 tiles hold leaf hashes; level l + 1 holds the root of each full level-l tile.
  let hashes = leaves;
  for (let level = 0; hashes.length > 0; level++) {
    const up = [];
    for (let n = 0; n * TILE_WIDTH < hashes.length; n++) {
      const group = hashes.slice(n * TILE_WIDTH, (n + 1) * TILE_WIDTH);
      tiles.set(tilePath(level, n, group.length), concat(group));
      if (group.length === TILE_WIDTH) up.push(perfectRoot(group));
    }
    hashes = up;
  }
  for (let n = 0; n * TILE_WIDTH < entries.length; n++) {
    const group = entries.slice(n * TILE_WIDTH, (n + 1) * TILE_WIDTH);
    const bundle = concat(group.map((e) => concat([Uint8Array.of(Math.floor(e.length / 256), e.length % 256), e])));
    tiles.set(tilePath("entries", n, group.length), bundle);
  }
  return { tiles, leaves };
}
