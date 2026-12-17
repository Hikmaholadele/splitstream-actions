import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { Keypair } from '@stellar/stellar-sdk';
import {
  buildManifest,
  computePayouts,
  MANIFEST_FORMAT_VERSION,
  ManifestError,
  readLastManifestWindow,
  validateManifest,
} from '../src/manifest.js';
import { loadRegistry } from '../src/registry.js';

const REGISTRY = loadRegistry(join(import.meta.dirname, 'fixtures', 'splitstream.valid.yml'));

function countsMap(entries: Array<[string, number]>): Map<string, number> {
  return new Map(entries);
}

describe('computePayouts (frozen formula)', () => {
  it('computes floor(pool * issues_closed / total) per contributor', () => {
    // Pool 5_000_000_000, octocat closes 3 of 4 issues -> floor(5e9*3/4)
    const result = computePayouts(
      countsMap([
        ['octocat', 3],
        ['some-dev', 1],
      ]),
      REGISTRY,
      5_000_000_000n,
    );
    expect(result.totalIssuesClosed).toBe(4);
    const octocat = result.entries.find((e) => e.github === 'octocat')!;
    expect(octocat.amount).toBe('3750000000'); // 5_000_000_000 * 3 / 4 floored
    expect(octocat.stellar).toBe(REGISTRY.contributors[0]!.stellar);
  });

  it('keeps every amount as a decimal string, never a JS number', () => {
    const result = computePayouts(countsMap([['octocat', 1]]), REGISTRY, 1_000_000_000_000_000_000n);
    for (const entry of result.entries) {
      expect(typeof entry.amount).toBe('string');
      expect(entry.amount).toMatch(/^\d+$/);
    }
    expect(result.dustRemainder).toBe('0');
  });

  it('records the integer-division dust remainder explicitly', () => {
    const result = computePayouts(
      countsMap([
        ['octocat', 3],
        ['some-dev', 1],
      ]),
      REGISTRY,
      10n,
    );
    const amounts = result.entries.map((e) => BigInt(e.amount));
    const sum = amounts.reduce((a, b) => a + b, 0n);
    expect(sum).toBe(9n);
    expect(result.dustRemainder).toBe('1'); // 10 - 9, never silently dropped
  });

  it('distributes exactly the pool when it divides evenly', () => {
    const result = computePayouts(
      countsMap([
        ['octocat', 1],
        ['some-dev', 1],
      ]),
      REGISTRY,
      100n,
    );
    expect(result.entries.map((e) => e.amount).sort()).toEqual(['50', '50']);
    expect(result.dustRemainder).toBe('0');
  });

  it('sorts entries deterministically (issues closed desc, then handle)', () => {
    const result = computePayouts(
      countsMap([
        ['some-dev', 1],
        ['octocat', 3],
      ]),
      REGISTRY,
      400n,
    );
    expect(result.entries.map((e) => e.github)).toEqual(['octocat', 'some-dev']);
  });

  it('rejects a zero pool', () => {
    expect(() => computePayouts(countsMap([['octocat', 1]]), REGISTRY, 0n)).toThrow(ManifestError);
    expect(() => computePayouts(countsMap([['octocat', 1]]), REGISTRY, -5n)).toThrow(ManifestError);
  });

  it('rejects a zero-issue cycle', () => {
    expect(() => computePayouts(new Map(), REGISTRY, 100n)).toThrow(ManifestError);
  });

  it('rejects a counts map referencing an unknown contributor (internal invariant)', () => {
    expect(() => computePayouts(countsMap([['ghost', 5]]), REGISTRY, 100n)).toThrow(ManifestError);
  });
});

describe('readLastManifestWindow (cycle-window detection)', () => {
  function fixtureDir(files: Record<string, string>): string {
    const dir = mkdtempSync(join(tmpdir(), 'splitstream-manifest-'));
    for (const [name, content] of Object.entries(files)) {
      writeFileSync(join(dir, name), content);
    }
    return dir;
  }

  function manifest(cycleId: number, generatedAt: string): string {
    return JSON.stringify({ cycleId, generatedAt, poolAmount: '1', totalIssuesClosed: 0, entries: [], dustRemainder: '0', merkleRoot: '00'.repeat(32) });
  }

  it('returns null when the directory does not exist (cycle 0)', () => {
    expect(readLastManifestWindow(join(tmpdir(), 'no-such-dir-xyz'))).toBeNull();
  });

  it('returns null when no cycle manifests exist (cycle 0)', () => {
    const dir = fixtureDir({ 'unrelated.txt': 'hi' });
    expect(readLastManifestWindow(dir)).toBeNull();
    rmSync(dir, { recursive: true, force: true });
  });

  it('takes the highest cycle id and its generatedAt as the window boundary', () => {
    const dir = fixtureDir({
      'cycle-0.json': manifest(0, '2026-08-25T00:00:00.000Z'),
      'cycle-1.json': manifest(1, '2026-09-01T00:00:00.000Z'),
      'cycle-2.json': manifest(2, '2026-09-08T00:00:00.000Z'),
    });
    expect(readLastManifestWindow(dir)).toEqual({
      cycleId: 2,
      generatedAt: '2026-09-08T00:00:00.000Z',
    });
    rmSync(dir, { recursive: true, force: true });
  });

  it('ignores dry-run artifacts (cycle-<id>.dry-run.json)', () => {
    const dir = fixtureDir({
      'cycle-1.dry-run.json': manifest(1, '2026-09-01T00:00:00.000Z'),
      'cycle-2.json': manifest(2, '2026-09-08T00:00:00.000Z'),
    });
    expect(readLastManifestWindow(dir)).toEqual({
      cycleId: 2,
      generatedAt: '2026-09-08T00:00:00.000Z',
    });
    rmSync(dir, { recursive: true, force: true });
  });

  it('throws when a manifest filename id disagrees with its content', () => {
    const dir = fixtureDir({ 'cycle-2.json': manifest(3, '2026-09-08T00:00:00.000Z') });
    expect(() => readLastManifestWindow(dir)).toThrow(ManifestError);
    rmSync(dir, { recursive: true, force: true });
  });

  it('throws on malformed JSON in the highest manifest', () => {
    const dir = fixtureDir({
      'cycle-1.json': manifest(1, '2026-09-01T00:00:00.000Z'),
      'cycle-2.json': '{not json',
    });
    expect(() => readLastManifestWindow(dir)).toThrow(ManifestError);
    rmSync(dir, { recursive: true, force: true });
  });

  it('throws when the highest manifest lacks a valid generatedAt', () => {
    const dir = fixtureDir({
      'cycle-2.json': JSON.stringify({ cycleId: 2 }),
    });
    expect(() => readLastManifestWindow(dir)).toThrow(ManifestError);
    rmSync(dir, { recursive: true, force: true });
  });
});

describe('buildManifest', () => {
  it('produces the shared manifest contract shape with format version 1', () => {
    const manifest = buildManifest({
      cycleId: 4,
      poolAmount: '5000000000',
      totalIssuesClosed: 4,
      entries: [
        { github: 'octocat', stellar: 'GAAAA', issuesClosed: 3, amount: '3750000000' },
      ],
      dustRemainder: '3',
      merkleRoot: '00'.repeat(32),
      generatedAt: '2026-09-08T00:00:00.000Z',
    });
    expect(manifest).toEqual({
      version: MANIFEST_FORMAT_VERSION,
      cycleId: 4,
      generatedAt: '2026-09-08T00:00:00.000Z',
      poolAmount: '5000000000',
      totalIssuesClosed: 4,
      entries: [{ github: 'octocat', stellar: 'GAAAA', issuesClosed: 3, amount: '3750000000' }],
      dustRemainder: '3',
      merkleRoot: '00'.repeat(32),
    });
    expect(manifest.version).toBe(1);
    expect(typeof manifest.merkleRoot).toBe('string');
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

function makeRegistry(recipientCount: number) {
  const contributors = Array.from({ length: recipientCount }, (_, i) => ({
    github: `user-${i}`,
    stellar: Keypair.fromRawEd25519Seed(
      createHash('sha256').update(`dust-property-key-${i}`).digest(),
    ).publicKey(),
  }));
  return { ...REGISTRY, contributors };
}

function randomPoolAmount(rng: () => number): bigint {
  const mode = Math.floor(rng() * 3);
  if (mode === 0) {
    return BigInt(1 + Math.floor(rng() * 1000));
  }
  if (mode === 1) {
    return BigInt(1 + Math.floor(rng() * 1_000_000)) * 1_000_000_000n;
  }
  const hi = BigInt(Math.floor(rng() * 0xffffffff)) << 64n;
  const mid = BigInt(Math.floor(rng() * 0xffffffff)) << 32n;
  const lo = BigInt(Math.floor(rng() * 0xffffffff));
  return (hi | mid | lo) + 1n;
}

describe('dust remainder invariant', () => {
  it('always satisfies poolAmount === sum(payouts) + dustRemainder for randomized valid inputs', () => {
    const rng = mulberry32(0xd057);
    for (let iteration = 0; iteration < 250; iteration++) {
      const recipientCount = 1 + Math.floor(rng() * 20);
      const registry = makeRegistry(recipientCount);
      const participating = registry.contributors.slice(
        0,
        1 + Math.floor(rng() * recipientCount),
      );
      const counts = new Map(
        participating.map((contributor) => [contributor.github, 1 + Math.floor(rng() * 25)]),
      );
      const poolAmount = randomPoolAmount(rng);
      const result = computePayouts(counts, registry, poolAmount);

      const sumPayouts = result.entries.reduce((sum, entry) => sum + BigInt(entry.amount), 0n);
      const dust = BigInt(result.dustRemainder);

      expect(sumPayouts + dust).toBe(poolAmount);
      expect(result.totalDistributed).toBe(sumPayouts.toString());
      expect(result.entries.length).toBe(participating.length);
      expect(dust).toBeGreaterThanOrEqual(0n);
      expect(dust).toBeLessThan(BigInt(result.entries.length));
      for (const entry of result.entries) {
        expect(entry.amount).toMatch(/^\d+$/);
        expect(BigInt(entry.amount)).toBeLessThanOrEqual(poolAmount);
      }
    }
  });

  it('covers rounding, tiny pools, large pools, and one to many recipients', () => {
    const seven = makeRegistry(7);
    const equalCounts = new Map(seven.contributors.map((c) => [c.github, 1]));

    // 10 stroops across 7 equal contributors: 7 x 1 paid, 3 left as dust.
    const rounded = computePayouts(equalCounts, seven, 10n);
    const roundedSum = rounded.entries.reduce((sum, e) => sum + BigInt(e.amount), 0n);
    expect(roundedSum).toBe(7n);
    expect(rounded.dustRemainder).toBe('3');
    expect(roundedSum + BigInt(rounded.dustRemainder)).toBe(10n);

    // Tiny pool: every floor payout is 0, so all stroops remain as dust.
    const tiny = computePayouts(equalCounts, seven, 3n);
    expect(tiny.entries.every((e) => e.amount === '0')).toBe(true);
    expect(tiny.dustRemainder).toBe('3');

    // Large pool beyond Number.MAX_SAFE_INTEGER: exact BigInt arithmetic only.
    const largePool = (1n << 120n) + 123456789n;
    const large = computePayouts(equalCounts, seven, largePool);
    const largeSum = large.entries.reduce((sum, e) => sum + BigInt(e.amount), 0n);
    expect(largeSum + BigInt(large.dustRemainder)).toBe(largePool);
    expect(largeSum).toBe(largePool / 7n * 7n);

    // One recipient always distributes the whole positive pool.
    const one = computePayouts(new Map([['user-0', 5]]), makeRegistry(1), 999n);
    expect(one.dustRemainder).toBe('0');
    expect(BigInt(one.entries[0]!.amount)).toBe(999n);
  });
});

describe('manifest format version validation', () => {
  const valid = {
    version: 1,
    cycleId: 4,
    generatedAt: '2026-09-08T00:00:00.000Z',
    poolAmount: '5000000000',
    totalIssuesClosed: 4,
    entries: [
      {
        github: 'octocat',
        stellar: REGISTRY.contributors[0]!.stellar,
        issuesClosed: 3,
        amount: '3750000000',
      },
    ],
    dustRemainder: '0',
    merkleRoot: '00'.repeat(32),
  };

  it('accepts version 1 and rejects missing or unsupported versions strictly', () => {
    expect(validateManifest(valid).version).toBe(MANIFEST_FORMAT_VERSION);
    expect(() => validateManifest({ ...valid, version: 2 })).toThrow(/unsupported version/);
    expect(() => validateManifest({ ...valid, version: 0 })).toThrow(/unsupported version/);
    expect(() => validateManifest({ ...valid, version: '1' })).toThrow(/unsupported version/);

    const { version: _dropped, ...legacy } = valid;
    expect(() => validateManifest(legacy)).toThrow(/missing required version/);
    expect(validateManifest(legacy, { allowLegacyUnversioned: true }).version).toBe(1);
  });

  it('rejects malformed manifest fields', () => {
    expect(() => validateManifest({ ...valid, entries: [] })).toThrow(ManifestError);
    expect(() => validateManifest({ ...valid, merkleRoot: 'not-hex' })).toThrow(ManifestError);
    expect(() => validateManifest({ ...valid, poolAmount: 5000000000 })).toThrow(ManifestError);
    expect(() =>
      validateManifest({ ...valid, entries: [{ ...valid.entries[0], amount: '-1' }] }),
    ).toThrow(ManifestError);
  });

  it('reads versioned and legacy window manifests but rejects unsupported versions', () => {
    const dir = mkdtempSync(join(tmpdir(), 'splitstream-manifest-version-'));
    try {
      const versioned = { ...valid, entries: [], totalIssuesClosed: 0 };
      writeFileSync(
        join(dir, 'cycle-1.json'),
        JSON.stringify({ ...versioned, cycleId: 1, version: 1 }),
      );
      expect(readLastManifestWindow(dir)).toEqual({
        cycleId: 1,
        generatedAt: valid.generatedAt,
      });

      writeFileSync(
        join(dir, 'cycle-1.json'),
        JSON.stringify({ ...versioned, cycleId: 1, version: 2 }),
      );
      expect(() => readLastManifestWindow(dir)).toThrow(/unsupported version/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});