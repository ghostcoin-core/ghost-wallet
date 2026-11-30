// Release-network upgrade behavior after a same-chain-ID genesis reset:
// existing pre-reset histories (without genesisHash or with the older genesis),
// cached Home snapshots, and card changes/activity on chainId 6777972 are
// preserved on disk without reserving stale nonces, resending, cancelling, or
// polluting the new chain's balance and activity.
import { cardActivityOnChain, type CardActivityEntry } from '../../lib/ghost-card/card-activity';
import * as flows from '../../lib/ghost-card/flows';
import type { CheckResult, FillResult, OpenResult } from '../../lib/ghost-card/flows';
import { cardBalance, changeCard, pendingCardChange, type CardChange, type VaultDeps } from '../../lib/ghost-card/vault';
import { SNAPSHOT_VERSION, readCachedSnapshot } from '../../lib/home/cache-refresh';
import { savedActivity, savedHashes } from '../../lib/home/saved-activity';
import {
  GHOST_PUBLIC_TEST_CHAIN_ID,
  GHOST_PUBLIC_TEST_GENESIS_HASH,
  RELEASE_NODE_URLS,
} from '../../lib/network/build-network';
import { advanceSend, cancelStuck, reservedNonce, startSend, type SendKit } from '../../lib/send/send-payment';
import { WRONG_NETWORK_TEXT } from '../../lib/vanish/actions';
import { OTHER_NETWORK_TEXT, decodeDetails, encodeDetails, onOtherChain, type SendDetails } from '../../lib/vanish/payments';
import { pendingPayments, resetPending } from '../../lib/vanish/pending';
import type { CorePaymentIntent, CorePaymentRecord, CorePaymentSequence } from '../../modules/ghost-core';

jest.mock('../../lib/network/build-network', () => {
  const actual = jest.requireActual('../../lib/network/build-network');
  return { ...actual, buildNetwork: actual.RELEASE_NETWORK };
});

jest.mock('../../lib/storage', () => ({ jsonFile: () => ({ read: () => null, write: async () => {} }) }));

const ACCOUNT = `0x${'aa'.repeat(20)}`;
const RECIPIENT = `0x${'bb'.repeat(20)}`;
const OLD_GENESIS = '0xdfe4271f00000000000000000000000000000000000000000000000000000000';
const PUBLIC_CHAIN = GHOST_PUBLIC_TEST_CHAIN_ID.toString();

function fakeSequence(id: string, intent: CorePaymentIntent, step: number): CorePaymentSequence & {
  recover: jest.Mock;
  addAttempt: jest.Mock;
  markSent: jest.Mock;
  markBackedUp: jest.Mock;
} {
  const record: CorePaymentRecord = {
    id,
    intent,
    step,
    attempts: [],
    version: 1,
    checksum: new ArrayBuffer(0),
  };
  return {
    record: () => record,
    step: () => record.step,
    recover: jest.fn(() => ({ tag: 'Sign' })),
    markBackedUp: jest.fn(() => {
      record.step = 1;
    }),
    addAttempt: jest.fn(() => new ArrayBuffer(32)),
    markSent: jest.fn(() => {
      record.step = 3;
      return new Uint8Array([0x52, 0x01]).buffer;
    }),
  };
}

function makeIntent(nonce: bigint, details: SendDetails): CorePaymentIntent {
  return {
    kind: 0,
    identity: { tag: 'AccountNonce', inner: { account: new Uint8Array(20).fill(0xaa).buffer, nonce } },
    details: encodeDetails(details),
  };
}

function releaseKit(genesisHash = GHOST_PUBLIC_TEST_GENESIS_HASH) {
  const saved = new Map<string, ReturnType<typeof fakeSequence>>();
  const node = {
    chainId: jest.fn(async () => GHOST_PUBLIC_TEST_CHAIN_ID),
    tipHeight: jest.fn(async () => 364),
    block: jest.fn(async (height: number) => ({ height, hash: genesisHash, baseFeePerGas: 1_000_000_000n, transactions: [] })),
    receipts: jest.fn(async (hashes: string[]) => hashes.map(() => null)),
    known: jest.fn(async (hashes: string[]) => hashes.map(() => false)),
    nonce: jest.fn(async () => 0n),
    maxPriorityFeePerGas: jest.fn(async () => 1_000_000_000n),
    checkSend: jest.fn(async () => {}),
    sendRaw: jest.fn(async () => `0x${'cc'.repeat(32)}`),
  };
  const core = {
    signSend: jest.fn(() => ({
      transactionHash: new ArrayBuffer(32),
      sender: new Uint8Array(20).fill(0xaa).buffer,
      envelope: new Uint8Array([0x52, 0x01]).buffer,
    })),
    testSendGasLimit: () => 84_256n,
    PaymentSequence: {
      start: jest.fn((_store: unknown, id: string, intent: CorePaymentIntent) => {
        const sequence = fakeSequence(id, intent, 0);
        saved.set(id, sequence);
        return sequence;
      }),
      open: jest.fn((_store: unknown, id: string) => {
        const found = saved.get(id);
        if (!found) throw new Error('no such payment');
        return found;
      }),
    },
  };
  const store = { list: () => [...saved.keys()], load: (id: string) => saved.get(id)?.record(), remove: jest.fn() };
  const kit = { core, store, node, nodeUrl: RELEASE_NODE_URLS[0] } as unknown as SendKit;
  return { kit, core, node, store, saved };
}

beforeEach(() => {
  resetPending();
});

describe('upgraded release wallet after public testnet reset', () => {
  it('ignores pre-reset histories synchronously (offline and online) and starts plain Send at nonce 0', async () => {
    const { kit, core, node, store, saved } = releaseKit();
    // Simulate an upgraded wallet carrying 22 pre-reset settled records plus a stuck nonce-22 send (no genesisHash).
    for (let i = 0; i < 22; i++) {
      const id = `send-pre-${i}`;
      saved.set(
        id,
        fakeSequence(
          id,
          makeIntent(BigInt(i), {
            kind: 'send',
            to: RECIPIENT,
            amountWei: '1000000000000000000',
            nonce: String(i),
            maxFeePerGas: '2000000000',
            fromHeight: 100 + i,
            at: 1000 + i,
            chainId: PUBLIC_CHAIN,
          }),
          5,
        ),
      );
    }
    const stuck22 = fakeSequence(
      'send-stuck-22',
      makeIntent(22n, {
        kind: 'send',
        to: RECIPIENT,
        amountWei: '5000000000000000000',
        nonce: '22',
        maxFeePerGas: '2000000000',
        fromHeight: 291,
        at: 2000,
        chainId: PUBLIC_CHAIN,
      }),
      3,
    );
    saved.set('send-stuck-22', stuck22);

    // Synchronously (without calling the node), all pre-fix release records are treated as other-chain.
    expect(onOtherChain(stuck22.record())).toBe(true);
    expect(reservedNonce(kit, ACCOUNT)).toBe(0n);
    expect(savedActivity(kit)).toEqual([]);
    expect(savedHashes(kit).size).toBe(0);
    expect(pendingPayments(kit)).toEqual([
      expect.objectContaining({ id: 'send-stuck-22', otherNetwork: true, stepText: OTHER_NETWORK_TEXT }),
    ]);

    // Existing stuck nonce-22 record is never advanced, signed, cancelled, or deleted.
    await advanceSend(kit, stuck22);
    await expect(cancelStuck(kit, stuck22)).rejects.toThrow(/another network/);
    expect(stuck22.recover).not.toHaveBeenCalled();
    expect(stuck22.markSent).not.toHaveBeenCalled();
    expect(store.remove).not.toHaveBeenCalled();

    // Starting a new plain Send picks nonce 0 and stamps the current public testnet genesisHash.
    const fresh = await startSend(kit, {
      account: ACCOUNT,
      to: RECIPIENT,
      amountWei: 5n * 10n ** 18n,
      maxFeePerGas: 3_000_000_000n,
      cached: null,
    });
    expect(fresh.record().intent.identity).toMatchObject({ tag: 'AccountNonce', inner: { nonce: 0n } });
    expect(decodeDetails(fresh.record().intent.details)).toMatchObject({
      kind: 'send',
      nonce: '0',
      chainId: PUBLIC_CHAIN,
      genesisHash: GHOST_PUBLIC_TEST_GENESIS_HASH,
    });

    // The new send reserves nonce 1 for any immediate follow-up send on this genesis.
    expect(reservedNonce(kit, ACCOUNT)).toBe(1n);

    // Advancing the new send signs and broadcasts nonce 0.
    await advanceSend(kit, fresh);
    expect(core.signSend).toHaveBeenCalledTimes(1);
    expect(core.signSend).toHaveBeenCalledWith(
      expect.objectContaining({ chainId: GHOST_PUBLIC_TEST_CHAIN_ID, nonce: 0n }),
    );
    expect(node.sendRaw).toHaveBeenCalledTimes(1);
  });

  it('refuses a stale node serving the old genesis under the same public chainId', async () => {
    const { kit } = releaseKit(OLD_GENESIS);
    await expect(
      startSend(kit, {
        account: ACCOUNT,
        to: RECIPIENT,
        amountWei: 1n * 10n ** 18n,
        maxFeePerGas: null,
        cached: null,
      }),
    ).rejects.toThrow(WRONG_NETWORK_TEXT);
  });

  it('drops pre-reset Home cache and ignores pre-reset card changes and card activity on release builds', () => {
    const legacyHomeCache = {
      version: SNAPSHOT_VERSION,
      nodeUrl: RELEASE_NODE_URLS[0],
      address: ACCOUNT,
      balanceWei: '5000000000000000000',
      nonce: 22,
      tipHeight: 50_000,
      checkedAt: 1_800_000_000_000,
      activity: [],
      historyHeight: 50_000,
    };
    expect(readCachedSnapshot(legacyHomeCache, legacyHomeCache.nodeUrl, ACCOUNT)).toBeNull();
    expect(readCachedSnapshot({ ...legacyHomeCache, genesisHash: OLD_GENESIS }, legacyHomeCache.nodeUrl, ACCOUNT)).toBeNull();
    expect(
      readCachedSnapshot({ ...legacyHomeCache, genesisHash: GHOST_PUBLIC_TEST_GENESIS_HASH }, legacyHomeCache.nodeUrl, ACCOUNT),
    ).not.toBeNull();

    const preResetCardChange: CardChange = {
      id: 'change-old',
      cardId: '0x11',
      cardNumber: 'CARD',
      oldFill: 0,
      oldMarker: null,
      oldCommitData: null,
      oldCounted: false,
      beforeWei: '0',
      afterWei: '3000000000000000000',
      commitData: '0x22',
      newFill: 1,
      summonId: null,
      vanishId: null,
      at: 1000,
      chainId: PUBLIC_CHAIN,
    };
    expect(pendingCardChange([preResetCardChange], () => 'not-yet')).toBe(0n);

    const preResetCardRow: CardActivityEntry = {
      id: 'change-old',
      kind: 'add',
      amountWei: '3000000000000000000',
      at: 1000,
      paymentIds: ['vanish-old'],
      done: true,
      chainId: PUBLIC_CHAIN,
    };
    const currentCardRow: CardActivityEntry = {
      ...preResetCardRow,
      id: 'change-new',
      genesisHash: GHOST_PUBLIC_TEST_GENESIS_HASH,
    };
    expect(cardActivityOnChain([preResetCardRow, currentCardRow]).map((e) => e.id)).toEqual(['change-new']);
  });

  it('never recovers an interrupted pre-reset card change balance onto the new genesis', async () => {
    const cardId = new Uint8Array(16).fill(0x11);
    const cardIdHex = `0x${'11'.repeat(16)}`;
    const preResetInterrupted: CardChange = {
      id: 'change-pre-reset-cut-off',
      cardId: cardIdHex,
      cardNumber: 'CARD',
      oldFill: 1,
      oldMarker: `0x${'aa'.repeat(32)}`,
      oldCommitData: null,
      oldCounted: true,
      beforeWei: '3000000000000000000',
      afterWei: '4000000000000000000',
      commitData: null,
      newFill: null,
      summonId: null,
      vanishId: null,
      at: 1000,
      chainId: PUBLIC_CHAIN,
    };
    let savedChanges: CardChange[] = [preResetInterrupted];
    const openSpy = jest.spyOn(flows, 'openGhostCard').mockResolvedValue({
      ok: false,
      status: { kind: 'blank', fill: 1, checksLeft: 900, cardNumber: 'CARD' },
      blank: { cardId, fill: 1, cardNumber: 'CARD' },
    } as OpenResult);
    const remakeSpy = jest.spyOn(flows, 'remakeGhostCard').mockImplementation(async (_deps, _card, amount) => ({
      ok: true,
      fill: 2,
      cardNumber: 'CARD',
      commitData: new Uint8Array(446).fill(0x22),
      amountWei: amount,
    }) as FillResult);
    const deps: VaultDeps = {
      card: {
        core: {} as never,
        nfc: { javaCardHold: jest.fn() } as never,
        chainId: GHOST_PUBLIC_TEST_CHAIN_ID,
        coinOnChain: jest.fn(),
      },
      keys: {
        keepCardKey: jest.fn(),
        restoreCardKey: jest.fn(() => true),
        hasKeptCardKey: jest.fn(() => true),
        forgetKeptCardKey: jest.fn(),
      },
      payments: {
        lookUpHeldKey: jest.fn(async () => 'not-found' as const),
        summonHeldKey: jest.fn(async () => 'summon-1'),
        moveSummon: jest.fn(async () => {}),
        paymentState: jest.fn(() => 'moving' as const),
        startVanish: jest.fn(async () => 'vanish-1'),
        vanishSavedInto: jest.fn(() => false),
        forgetHeldKey: jest.fn(),
      },
      changes: {
        read: () => savedChanges,
        write: async (next) => {
          savedChanges = next;
        },
      },
    };
    try {
      // Checking the blank card does NOT report the stale pre-reset 3 GHOST balance.
      const check: CheckResult = {
        status: { kind: 'blank', fill: 1, checksLeft: 900, cardNumber: 'CARD' },
        statement: {
          cardId: cardId.buffer,
          cardNumber: 'CARD',
          fill: 1,
          amountWei: '0',
        } as unknown as CheckResult['statement'],
        ms: 1,
        commitData: null,
      };
      expect(cardBalance(deps, check)).toEqual({ kind: 'empty', cardNumber: 'CARD' });

      // Adding 2 GHOST creates a brand-new 2 GHOST change on the current genesis, NOT 5 GHOST,
      // and preserves the pre-reset record untouched.
      const result = await changeCard(deps, { kind: 'add', amountWei: 2_000_000_000_000_000_000n }, 100_000_000_000_000_000n);
      expect(result).toEqual({
        ok: true,
        cardNumber: 'CARD',
        beforeWei: 0n,
        afterWei: 2_000_000_000_000_000_000n,
      });
      expect(savedChanges).toHaveLength(2);
      expect(savedChanges.find((c) => c.id === 'change-pre-reset-cut-off')).toEqual(preResetInterrupted);
      const created = savedChanges.find((c) => c.id !== 'change-pre-reset-cut-off');
      expect(created).toMatchObject({
        beforeWei: '0',
        afterWei: '2000000000000000000',
        chainId: PUBLIC_CHAIN,
        genesisHash: GHOST_PUBLIC_TEST_GENESIS_HASH,
      });
    } finally {
      openSpy.mockRestore();
      remakeSpy.mockRestore();
    }
  });
});
