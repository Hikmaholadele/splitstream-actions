import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  addressScVal,
  buildMerkleRoot,
  leafHash,
  leafPayload,
  MerkleError,
  scvI128,
} from '../src/merkle.js';
import { Keypair, nativeToScVal, StrKey } from '@stellar/stellar-sdk';

interface GoldenFixture {
  leaf: { stellar: string; amount: string; leafPayloadHex: string; leafHex: string };
  tree3: { leaves: Array<{ stellar: string; amount: string }>; rootHex: string };
  tree4: { leaves: Array<{ stellar: string; amount: string }>; rootHex: string };
}

const GOLDEN = JSON.parse(
  readFileSync(join(import.meta.dirname, 'fixtures', 'merkle.golden.json'), 'utf8'),
) as GoldenFixture;

describe('leaf hashing (cross-language golden)', () => {
  it('produces the exact pre-image bytes pinned in the golden fixture', () => {
    const payload = leafPayload(GOLDEN.leaf.stellar, BigInt(GOLDEN.leaf.amount));
    expect(payload.toString('hex')).toBe(GOLDEN.leaf.leafPayloadHex);
  });

  it('matches the golden leaf hash for the pinned (address, amount) pair', () => {
    const hash = leafHash(GOLDEN.leaf.stellar, BigInt(GOLDEN.leaf.amount));
    expect(hash.toString('hex')).toBe(GOLDEN.leaf.leafHex);
  });

  it('matches soroban-sdk nativeToScVal byte-for-byte for i128 (incl. negatives)', () => {
    for (const amount of [0n, 1n, 1052631578n, 2n ** 63n, 2n ** 127n - 1n, -1n, -(2n ** 127n)]) {
      expect(Buffer.from(scvI128(amount).toXDR()).equals(Buffer.from(nativeToScVal(amount, { type: 'i128' }).toXDR()))).toBe(true);
    }
  });

  it('encodes an address as the full ScVal XDR (44 bytes, ed25519 arm)', () => {
    const xdrBytes = Buffer.from(addressScVal(GOLDEN.leaf.stellar).toXDR());
    expect(xdrBytes.length).toBe(44);
    expect(xdrBytes.subarray(0, 8).toString('hex')).toBe('0000001200000000'); // SCV_ADDRESS | SC_ADDRESS_TYPE_ACCOUNT
  });

  it('rejects an invalid stellar pubkey', () => {
    expect(() => leafHash('not-a-key', 1n)).toThrow(MerkleError);
  });

  it('rejects amounts outside the i128 range', () => {
    expect(() => scvI128(2n ** 127n)).toThrow(MerkleError);
    expect(() => scvI128(-(2n ** 127n) - 1n)).toThrow(MerkleError);
  });
});

describe('sorted-pair tree', () => {
  it('matches the golden root for the 3-leaf fixture (odd node promoted)', () => {
    const tree = buildMerkleRoot(
      GOLDEN.tree3.leaves.map((l) => ({ stellar: l.stellar, amount: BigInt(l.amount) })),
    );
    expect(tree.root.toString('hex')).toBe(GOLDEN.tree3.rootHex);
  });

  it('matches the golden root for the 4-leaf fixture', () => {
    const tree = buildMerkleRoot(
      GOLDEN.tree4.leaves.map((l) => ({ stellar: l.stellar, amount: BigInt(l.amount) })),
    );
    expect(tree.root.toString('hex')).toBe(GOLDEN.tree4.rootHex);
  });

  it('is deterministic regardless of input order (leaf order pinned by pubkey bytes)', () => {
    const leaves = GOLDEN.tree4.leaves.map((l) => ({ stellar: l.stellar, amount: BigInt(l.amount) }));
    const a = buildMerkleRoot(leaves).root;
    const b = buildMerkleRoot([...leaves].reverse()).root;
    const c = buildMerkleRoot([leaves[2]!, leaves[0]!, leaves[3]!, leaves[1]!]).root;
    expect(a.equals(b)).toBe(true);
    expect(a.equals(c)).toBe(true);
  });

  it('pairs children in ascending byte order at every level', () => {
    // Two leaves: the root must be sha256(sorted(leafA, leafB)), which differs
    // from sha256(unsorted(leafA, leafB)) — proving we sort, not concat in order.
    const leafA = leafHash(GOLDEN.tree4.leaves[0]!.stellar, BigInt(GOLDEN.tree4.leaves[0]!.amount));
    const leafB = leafHash(GOLDEN.tree4.leaves[1]!.stellar, BigInt(GOLDEN.tree4.leaves[1]!.amount));
    const { root } = buildMerkleRoot([
      { stellar: GOLDEN.tree4.leaves[0]!.stellar, amount: BigInt(GOLDEN.tree4.leaves[0]!.amount) },
      { stellar: GOLDEN.tree4.leaves[1]!.stellar, amount: BigInt(GOLDEN.tree4.leaves[1]!.amount) },
    ]);
    const sorted = Buffer.compare(leafA, leafB) <= 0 ? [leafA, leafB] : [leafB, leafA];
    const unsorted = Buffer.compare(leafA, leafB) <= 0 ? [leafB, leafA] : [leafA, leafB];
    const expectedSorted = createHash('sha256').update(Buffer.concat(sorted)).digest();
    const expectedUnsorted = createHash('sha256').update(Buffer.concat(unsorted)).digest();
    expect(root.equals(expectedSorted)).toBe(true);
    expect(root.equals(expectedUnsorted)).toBe(false);
  });

  it('handles a single leaf (root == leaf)', () => {
    const { root, leaves } = buildMerkleRoot([
      { stellar: GOLDEN.leaf.stellar, amount: BigInt(GOLDEN.leaf.amount) },
    ]);
    expect(root.equals(leaves[0]!)).toBe(true);
    expect(root.toString('hex')).toBe(GOLDEN.leaf.leafHex);
  });

  it('rejects an empty leaf set', () => {
    expect(() => buildMerkleRoot([])).toThrow(MerkleError);
  });
});

function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const PROPERTY_KEYS = Array.from({ length: 100 }, (_, i) =>
  Keypair.fromRawEd25519Seed(createHash('sha256').update(`merkle-property-key-${i}`).digest()).publicKey(),
);

function randomAmount(rng: () => number): bigint {
  const hi = BigInt(Math.floor(rng() * 0xffffffff));
  const lo = BigInt(Math.floor(rng() * 0xffffffff));
  return (hi << 64n) | lo | 1n;
}

function shuffle<T>(items: T[], rng: () => number): T[] {
  for (let i = items.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [items[i], items[j]] = [items[j]!, items[i]!];
  }
  return items;
}

/** Independent recursive reference for the sorted-pair tree specification. */
function referenceRoot(entries: Array<{ stellar: string; amount: bigint }>): Buffer {
  const sorted = [...entries].sort((a, b) =>
    Buffer.compare(
      Buffer.from(StrKey.decodeEd25519PublicKey(a.stellar)),
      Buffer.from(StrKey.decodeEd25519PublicKey(b.stellar)),
    ),
  );
  const hashes = sorted.map((entry) => leafHash(entry.stellar, entry.amount));

  const reduce = (level: Buffer[]): Buffer => {
    if (level.length === 1) return level[0]!;
    const next: Buffer[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1];
      if (right === undefined) {
        next.push(left);
      } else {
        const [lo, hi] = Buffer.compare(left, right) <= 0 ? [left, right] : [right, left];
        next.push(createHash('sha256').update(Buffer.concat([lo, hi])).digest());
      }
    }
    return reduce(next);
  };

  return reduce(hashes);
}

describe('sorted-pair tree properties (sizes 1..100)', () => {
  it('derives the correct root and level structure for every size from 1 through 100', () => {
    const rng = mulberry32(0x5eed105);
    for (let size = 1; size <= 100; size++) {
      for (let repetition = 0; repetition < 3; repetition++) {
        const entries = shuffle(
          PROPERTY_KEYS.slice(0, size).map((stellar) => ({ stellar, amount: randomAmount(rng) })),
          rng,
        );
        const tree = buildMerkleRoot(entries);

        expect(tree.root.equals(referenceRoot(entries))).toBe(true);
        expect(tree.levels[0]!.length).toBe(size);
        expect(tree.leaves.length).toBe(size);
        expect(tree.root.equals(tree.levels[tree.levels.length - 1]![0]!)).toBe(true);

        for (let depth = 0; depth < tree.levels.length - 1; depth++) {
          const current = tree.levels[depth]!;
          const next = tree.levels[depth + 1]!;
          expect(next.length).toBe(Math.ceil(current.length / 2));

          for (let i = 0; i < next.length; i++) {
            const left = current[i * 2]!;
            const right = current[i * 2 + 1];
            if (right === undefined) {
              // Odd node is promoted unchanged, including across consecutive odd levels.
              expect(next[i]!.equals(left)).toBe(true);
            } else {
              const [lo, hi] =
                Buffer.compare(left, right) <= 0 ? [left, right] : [right, left];
              const expectedPair = createHash('sha256').update(Buffer.concat([lo, hi])).digest();
              expect(next[i]!.equals(expectedPair)).toBe(true);
            }
          }
        }
      }
    }
  });

  it('handles a single leaf as an edge case', () => {
    const rng = mulberry32(1);
    const entries = [{ stellar: PROPERTY_KEYS[0]!, amount: randomAmount(rng) }];
    const tree = buildMerkleRoot(entries);
    expect(tree.levels).toHaveLength(1);
    expect(tree.root.equals(leafHash(entries[0]!.stellar, entries[0]!.amount))).toBe(true);
    expect(tree.root.equals(referenceRoot(entries))).toBe(true);
  });

  it('promotes odd nodes unchanged across multiple consecutive odd-sized levels', () => {
    const rng = mulberry32(0x0dd1e7e1);
    for (const size of [3, 5, 7, 9, 13, 25, 49]) {
      const entries = PROPERTY_KEYS.slice(0, size).map((stellar) => ({
        stellar,
        amount: randomAmount(rng),
      }));
      const tree = buildMerkleRoot(entries);

      let consecutiveOdd = 0;
      let maxConsecutiveOdd = 0;
      for (let depth = 0; depth < tree.levels.length - 1; depth++) {
        const current = tree.levels[depth]!;
        if (current.length % 2 === 1) {
          consecutiveOdd++;
          maxConsecutiveOdd = Math.max(maxConsecutiveOdd, consecutiveOdd);
          expect(tree.levels[depth + 1]!.at(-1)!.equals(current.at(-1)!)).toBe(true);
        } else {
          consecutiveOdd = 0;
        }
      }

      if (size === 9 || size === 13 || size === 49) {
        expect(maxConsecutiveOdd).toBeGreaterThanOrEqual(2);
      }
      expect(tree.root.equals(referenceRoot(entries))).toBe(true);
    }
  });
});