import { describe, expect, it } from 'vitest';
import process from 'node:process';
import {
  Account,
  Contract,
  Keypair,
  nativeToScVal,
  rpc,
  scValToBigInt,
  Transaction,
  xdr,
} from '@stellar/stellar-sdk';
import {
  ledgerCloseTime,
  parseCycleInfo,
  queryCycleInfo,
  relayCycleRoot,
  verifyPostedCycle,
} from '../src/relay.js';
import { networkPassphrase } from '../src/registry.js';

/**
 * Testnet-only integration tests. Skipped unless every gate is satisfied:
 *
 *   RUN_RELAY_INTEGRATION=1        run the read-only suite
 *   SOROBAN_RPC_URL=...            e.g. https://soroban-testnet.stellar.org
 *   SPLITSTREAM_VAULT_CONTRACT=... deployed splitstream-core contract (C...)
 *   ORACLE_SECRET_KEY=...          funded relay keypair secret (S...)
 *
 * The submit test additionally requires RUN_RELAY_SUBMIT=1 because it is
 * state-changing on testnet (posts a real cycle root). Run it against a throwaway
 * vault/contract, never a shared one.
 */

const rpcUrl = process.env.SOROBAN_RPC_URL ?? '';
const vaultContract = process.env.SPLITSTREAM_VAULT_CONTRACT ?? '';
const oracleSecret = process.env.ORACLE_SECRET_KEY ?? '';

const runReadOnly =
  process.env.RUN_RELAY_INTEGRATION === '1' &&
  rpcUrl !== '' &&
  vaultContract !== '' &&
  oracleSecret !== '';
const runSubmit = runReadOnly && process.env.RUN_RELAY_SUBMIT === '1';

describe('relayCycleRoot oracle self-verification (unit)', () => {
  it('fails loudly before any RPC call when the secret does not match the registry oracleAccount', async () => {
    const keypair = Keypair.random();
    const otherKeypair = Keypair.random();
    // A trap server: if the identity check does not run first, getAccount
    // would be hit and throw — the mismatch must be caught before any RPC.
    const trapServer = {
      getAccount: async () => {
        throw new Error('RPC should never be reached: oracle identity mismatch must fail first');
      },
    } as unknown as rpc.Server;
    await expect(
      relayCycleRoot({
        server: trapServer,
        vault: new Contract('CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM'),
        keypair,
        expectedOracleAccount: otherKeypair.publicKey(),
        networkPassphrase: networkPassphrase('testnet'),
        cycleId: 1,
        root: Buffer.alloc(32, 0xab),
        totalAmount: 1n,
      }),
    ).rejects.toThrow(/oracle identity mismatch/);
  });

  it('accepts a matching secret and proceeds to the RPC layer', async () => {
    const keypair = Keypair.random();
    let rpcCalled = false;
    const stubServer = {
      getAccount: async () => {
        rpcCalled = true;
        throw new Error('getAccount reached (expected — identity matched)');
      },
    } as unknown as rpc.Server;
    await expect(
      relayCycleRoot({
        server: stubServer,
        vault: new Contract('CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM'),
        keypair,
        expectedOracleAccount: keypair.publicKey(),
        networkPassphrase: networkPassphrase('testnet'),
        cycleId: 1,
        root: Buffer.alloc(32, 0xab),
        totalAmount: 1n,
      }),
    ).rejects.toThrow(/getAccount reached/);
    expect(rpcCalled).toBe(true);
  });

  it('encodes total_amount as ScVal i128 (never u64 or JS number) in post_cycle_root (#126)', async () => {
    const keypair = Keypair.random();
    // Value exceeding Number.MAX_SAFE_INTEGER to also guard against JS number truncation.
    const totalAmount = 10_000_000_000_000_000_123n;
    const cycleId = 7;
    const root = Buffer.alloc(32, 0xcd);
    let capturedTx: Transaction | undefined;

    const stubServer = {
      getAccount: async (pubkey: string) => new Account(pubkey, '100'),
      prepareTransaction: async (tx: Transaction) => {
        capturedTx = tx;
        throw new Error('stop after prepareTransaction capture');
      },
    } as unknown as rpc.Server;

    await expect(
      relayCycleRoot({
        server: stubServer,
        vault: new Contract('CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM'),
        keypair,
        expectedOracleAccount: keypair.publicKey(),
        networkPassphrase: networkPassphrase('testnet'),
        cycleId,
        root,
        totalAmount,
      }),
    ).rejects.toThrow(/stop after prepareTransaction capture/);

    expect(capturedTx).toBeDefined();
    const envelope = capturedTx!.toEnvelope();
    expect(envelope.type).toBe('envelopeTypeTx');
    if (envelope.type !== 'envelopeTypeTx') throw new Error('expected envelopeTypeTx');
    const txBody = envelope.v1.tx.operations[0]!.body;
    expect(txBody.type).toBe('invokeHostFunction');
    if (txBody.type !== 'invokeHostFunction') throw new Error('expected invokeHostFunction');
    const hostFn = txBody.invokeHostFunctionOp.hostFunction;
    expect(hostFn.type).toBe('hostFunctionTypeInvokeContract');
    if (hostFn.type !== 'hostFunctionTypeInvokeContract') {
      throw new Error('expected hostFunctionTypeInvokeContract');
    }

    const args = hostFn.invokeContract.args;
    expect(args).toHaveLength(3);
    // arg 0: cycle_id as u64
    expect(args[0]!.type).toBe('scvU64');
    // arg 1: root as 32-byte Bytes
    expect(args[1]!.type).toBe('scvBytes');
    // arg 2: total_amount strictly encoded as i128
    expect(args[2]!.type).toBe('scvI128');
    expect(scValToBigInt(args[2]!)).toBe(totalAmount);
  });
});

describe.skipIf(!runReadOnly)('relay integration (testnet, read-only)', () => {
  // Construction happens inside the tests: describe.skipIf still evaluates the
  // callback body, so building the client here would throw when gated off.

  it('queries cycle info for an explicit cycle id without error', async () => {
    const server = new rpc.Server(rpcUrl);
    const vault = new Contract(vaultContract);
    const keypair = Keypair.fromSecret(oracleSecret);
    // The contract cannot enumerate cycles: the caller supplies the id. Cycle 0
    // exists on a vault that has run once; a never-posted cycle returns None
    // (ScVal void). Either is a well-formed reply.
    const cycle = await queryCycleInfo(
      server,
      vault,
      keypair.publicKey(),
      networkPassphrase('testnet'),
      0,
    );
    if (cycle !== null) {
      expect(cycle.root).toHaveLength(32);
      expect(cycle.postedAt).toBeGreaterThan(0);
      expect(typeof cycle.totalAmount).toBe('bigint');
      expect(typeof cycle.claimsStarted).toBe('boolean');
      expect(typeof cycle.replaced).toBe('boolean');
    }
  });

  it('resolves a ledger close time to ISO 8601', async () => {
    const server = new rpc.Server(rpcUrl);
    const latest = await server.getLatestLedger();
    const iso = await ledgerCloseTime(server, latest.sequence);
    expect(Number.isNaN(Date.parse(iso))).toBe(false);
    expect(new Date(iso).getUTCFullYear()).toBeGreaterThan(2020);
  });
});

describe.skipIf(!runSubmit)('relay submit (testnet, state-changing)', () => {
  it('posts a cycle root and confirms it landed', async () => {
    const server = new rpc.Server(rpcUrl);
    const vault = new Contract(vaultContract);
    const keypair = Keypair.fromSecret(oracleSecret);
    const result = await relayCycleRoot({
      server,
      vault,
      keypair,
      expectedOracleAccount: keypair.publicKey(),
      networkPassphrase: networkPassphrase('testnet'),
      // Deliberately absurd cycle id so it can never collide with a real cycle.
      cycleId: 999_999,
      root: Buffer.alloc(32, 0xab),
      totalAmount: 1n,
    });
    expect(result.status).toBe('SUCCESS');
    expect(result.hash).toMatch(/^[0-9a-f]{64}$/);
    expect(result.ledger).toBeGreaterThan(0);
  });
});

describe('ledgerCloseTime (unit)', () => {
  /** Stub RPC returning one ledger record. */
  function ledgerServer(ledger: { sequence: number; ledgerCloseTime: string | number }) {
    return {
      getLedgers: async () => ({ ledgers: [ledger], oldestLedger: 1 }),
    } as unknown as rpc.Server;
  }

  it('treats the RPC close time as unix seconds, not a date string', async () => {
    await expect(
      ledgerCloseTime(ledgerServer({ sequence: 42, ledgerCloseTime: '1757520000' }), 42),
    ).resolves.toBe('2025-09-10T16:00:00.000Z');
  });

  it('accepts a numeric close time', async () => {
    await expect(
      ledgerCloseTime(ledgerServer({ sequence: 42, ledgerCloseTime: 1757520000 }), 42),
    ).resolves.toBe('2025-09-10T16:00:00.000Z');
  });

  it('throws on a missing or unparseable close time', async () => {
    await expect(
      ledgerCloseTime(ledgerServer({ sequence: 42, ledgerCloseTime: 'not-a-time' }), 42),
    ).rejects.toThrow(/unusable ledger close time/);
  });

  it('throws when the RPC returns no ledger for that sequence', async () => {
    const empty = { getLedgers: async () => ({ ledgers: [], oldestLedger: 1 }) } as unknown as rpc.Server;
    await expect(ledgerCloseTime(empty, 42)).rejects.toThrow(/no ledger 42/);
  });
});

describe('verifyPostedCycle (unit)', () => {
  const root = Buffer.alloc(32, 7);
  const totalAmount = 5000000000n;
  const ctx = {
    vault: new Contract('CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM'),
    sourcePubkey: Keypair.random().publicKey(),
    networkPassphrase: networkPassphrase('testnet'),
    cycleId: 4,
    root,
    totalAmount,
  };

  /** Minimal CycleInfo map, as soroban-sdk returns it from get_cycle_info. */
  function cycleInfoMap(overrides: { root?: Buffer; total?: bigint; retval?: xdr.ScVal } = {}) {
    if (overrides.retval !== undefined) return overrides.retval;
    return xdr.ScVal.scvMap([
      new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('root'), val: xdr.ScVal.scvBytes(overrides.root ?? root) }),
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol('total_amount'),
        val: nativeToScVal(overrides.total ?? totalAmount, { type: 'i128' }),
      }),
      new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('posted_at'), val: xdr.ScVal.scvU64(1757520000n) }),
      new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('claims_started'), val: xdr.ScVal.scvBool(false) }),
      new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('replaced'), val: xdr.ScVal.scvBool(false) }),
    ]);
  }

  /** Stub RPC: load the source account, then return the supplied retval. */
  function stubServer(retval: xdr.ScVal): rpc.Server {
    return {
      getAccount: async (pubkey: string) => new Account(pubkey, '1'),
      simulateTransaction: async () => ({ result: { retval } }),
    } as unknown as rpc.Server;
  }

  it('accepts a readback that matches the submitted root and total', async () => {
    const info = await verifyPostedCycle({ ...ctx, server: stubServer(cycleInfoMap()) });
    expect(info.root.equals(root)).toBe(true);
    expect(info.totalAmount).toBe(totalAmount);
    expect(info.postedAt).toBe(1757520000);
  });

  it('throws when the stored root differs from the submitted root', async () => {
    await expect(
      verifyPostedCycle({ ...ctx, server: stubServer(cycleInfoMap({ root: Buffer.alloc(32, 9) })) }),
    ).rejects.toThrow(/on-chain root mismatch/);
  });

  it('throws when the stored total differs from the submitted total', async () => {
    await expect(
      verifyPostedCycle({ ...ctx, server: stubServer(cycleInfoMap({ total: 1n })) }),
    ).rejects.toThrow(/on-chain total mismatch/);
  });

  it('throws when the cycle is missing on-chain', async () => {
    await expect(
      verifyPostedCycle({ ...ctx, server: stubServer(xdr.ScVal.scvVoid()) }),
    ).rejects.toThrow(/returned no cycle/);
  });
});

describe('parseCycleInfo (unit)', () => {
  /** Builds the ScVal map soroban-sdk emits for a #[contracttype] CycleInfo. */
  function cycleInfoMap(overrides: {
    root?: xdr.ScVal;
    totalAmount?: xdr.ScVal;
    postedAt?: xdr.ScVal;
    claimsStarted?: xdr.ScVal;
    replaced?: xdr.ScVal;
    extra?: Array<[string, xdr.ScVal]>;
    drop?: string[];
    nonSymbolKey?: boolean;
  } = {}): xdr.ScVal {
    const entry = (key: string, val: xdr.ScVal) =>
      new xdr.ScMapEntry({
        key: overrides.nonSymbolKey === true ? xdr.ScVal.scvU32(1) : xdr.ScVal.scvSymbol(key),
        val,
      });
    const fields: Array<[string, xdr.ScVal]> = [
      ['root', xdr.ScVal.scvBytes(Buffer.alloc(32, 7))],
      ['total_amount', nativeToScVal(5000000000n, { type: 'i128' })],
      ['posted_at', xdr.ScVal.scvU64(1757520000n)],
      ['claims_started', xdr.ScVal.scvBool(false)],
      ['replaced', xdr.ScVal.scvBool(true)],
      ...(overrides.extra ?? []),
    ];
    const byName = {
      root: overrides.root,
      total_amount: overrides.totalAmount,
      posted_at: overrides.postedAt,
      claims_started: overrides.claimsStarted,
      replaced: overrides.replaced,
    };
    const entries = fields
      .filter(([name]) => !(overrides.drop ?? []).includes(name))
      .map(([name, val]) => entry(name, (byName as Record<string, xdr.ScVal | undefined>)[name] ?? val));
    return xdr.ScVal.scvMap(entries);
  }

  it('parses the real 5-field CycleInfo map', () => {
    const info = parseCycleInfo(cycleInfoMap());
    expect(info).toEqual({
      root: Buffer.alloc(32, 7),
      totalAmount: 5000000000n,
      postedAt: 1757520000,
      claimsStarted: false,
      replaced: true,
    });
  });

  it('is order-independent (soroban-sdk emits keys sorted alphabetically)', () => {
    const info = parseCycleInfo(
      cycleInfoMap({ extra: [['zzz', xdr.ScVal.scvU32(9)]] }), // unsorted extra entry
    );
    expect(info?.postedAt).toBe(1757520000);
    expect(info?.replaced).toBe(true);
  });

  it('treats void / missing results as "no such cycle"', () => {
    expect(parseCycleInfo(xdr.ScVal.scvVoid())).toBeNull();
    expect(parseCycleInfo(undefined)).toBeNull();
    expect(parseCycleInfo(null)).toBeNull();
  });

  it('throws on a non-map reply rather than guessing', () => {
    expect(() => parseCycleInfo(xdr.ScVal.scvU32(1))).toThrow();
    expect(() => parseCycleInfo(xdr.ScVal.scvVec([]))).toThrow();
  });

  it('throws on an empty map', () => {
    expect(() => parseCycleInfo(xdr.ScVal.scvMap([]))).toThrow();
  });

  it('throws when a required field is missing', () => {
    expect(() => parseCycleInfo(cycleInfoMap({ drop: ['root'] }))).toThrow(/missing required fields/);
    expect(() => parseCycleInfo(cycleInfoMap({ drop: ['posted_at', 'replaced'] }))).toThrow(
      /missing required fields/,
    );
  });

  it('throws on a non-symbol map key', () => {
    expect(() => parseCycleInfo(cycleInfoMap({ nonSymbolKey: true }))).toThrow(/non-symbol key/);
  });

  it('throws on wrong field types', () => {
    expect(() =>
      parseCycleInfo(cycleInfoMap({ root: xdr.ScVal.scvU32(1) })),
    ).toThrow(/root must be a 32-byte Bytes/);
    expect(() =>
      parseCycleInfo(cycleInfoMap({ root: xdr.ScVal.scvBytes(Buffer.alloc(16)) })),
    ).toThrow(/32-byte/);
    expect(() =>
      parseCycleInfo(cycleInfoMap({ postedAt: xdr.ScVal.scvI128(new xdr.Int128Parts({ hi: xdr.Int64(0n), lo: xdr.Uint64(0n) })) })),
    ).toThrow(/posted_at must be a u64/);
    expect(() =>
      parseCycleInfo(cycleInfoMap({ claimsStarted: xdr.ScVal.scvU64(1n) })),
    ).toThrow(/must be booleans/);
    expect(() =>
      parseCycleInfo(cycleInfoMap({ totalAmount: xdr.ScVal.scvU64(1n) })),
    ).toThrow(/total_amount must be an i128/);
  });
});