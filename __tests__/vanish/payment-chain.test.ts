import { act, renderHook } from '@testing-library/react-native';

import { usePendingPayments } from '../../lib/home/use-pending';
import { savedActivity, savedCredits, savedHashes } from '../../lib/home/saved-activity';
import {
  GHOST_DEV_CHAIN_ID,
  GHOST_PUBLIC_TEST_CHAIN_ID,
  GHOST_PUBLIC_TEST_GENESIS_HASH,
  buildNetwork,
} from '../../lib/network/build-network';
import { advanceSend, reservedNonce, signSend, startSend, type SendKit } from '../../lib/send/send-payment';
import { ALREADY_SUMMONED_TEXT, signVanishAgain, startReveal, startVanish } from '../../lib/vanish/actions';
import {
  OTHER_NETWORK_TEXT,
  advance,
  decodeDetails,
  encodeDetails,
  onOtherChain,
  savedChainId,
  savedGenesisHash,
  type PaymentDetails,
  type SendDetails,
} from '../../lib/vanish/payments';
import { pendingPayments, resetPending } from '../../lib/vanish/pending';
import type { CorePaymentIntent, CorePaymentRecord, CorePaymentSequence } from '../../modules/ghost-core';

jest.mock('../../lib/storage', () => ({ jsonFile: () => ({ read: () => null, write: async () => {} }) }));

let mockKit: unknown = null;
jest.mock('../../lib/vanish/use-payment', () => ({
  paymentKit: () => mockKit,
  treeAtTip: async () => ({ tree: { height: 1, hash: '', leaves: [], spent: [], spentBy: {} }, tip: 1 }),
}));

const ACCOUNT = `0x${'aa'.repeat(20)}`;
const MARKER = `0x${'0b'.repeat(32)}`;
const OWN = buildNetwork.chainId.toString();
const OTHER = (buildNetwork.chainId === GHOST_DEV_CHAIN_ID ? GHOST_PUBLIC_TEST_CHAIN_ID : GHOST_DEV_CHAIN_ID).toString();

// Steps are the core's Step: 1 BackedUp, 3 Sent, 5 Settled.
type FakeSequence = CorePaymentSequence & {
  recover: jest.Mock;
  addAttempt: jest.Mock;
  markSent: jest.Mock;
  markBackedUp: jest.Mock;
};

function fakeSequence(id: string, intent: CorePaymentIntent, step: number, recovery = 'Sign'): FakeSequence {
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
    recover: jest.fn(() => ({ tag: recovery })),
    markBackedUp: jest.fn(() => {
      record.step = 1;
    }),
    addAttempt: jest.fn(() => new ArrayBuffer(32)),
    markSent: jest.fn(() => {
      record.step = 3;
      return new Uint8Array([0x02, 0x01]).buffer;
    }),
  };
}

function fakeKit() {
  const saved = new Map<string, FakeSequence>();
  const node = {
    chainId: jest.fn(async () => buildNetwork.chainId),
    tipHeight: jest.fn(async () => 100),
    block: jest.fn(async (height: number) => ({ height, hash: `0x${'47'.repeat(32)}`, baseFeePerGas: 7n, transactions: [] })),
    receipts: jest.fn(async (hashes: string[]) => hashes.map(() => null)),
    known: jest.fn(async (hashes: string[]) => hashes.map(() => false)),
    nonce: jest.fn(async () => 4n),
    maxPriorityFeePerGas: jest.fn(async () => 1n),
    checkSend: jest.fn(async (_bytes: string, _from: string | null) => {}),
    sendRaw: jest.fn(async () => `0x${'cc'.repeat(32)}`),
  };
  const core = {
    prepareVanish: jest.fn(() => ({ commitData: new Uint8Array([1, 2]).buffer, amountWei: '500', commitment: new ArrayBuffer(32) })),
    takePhantomKeyWords: jest.fn(() => ['able']),
    forgetPhantomKey: jest.fn(),
    feeWindow: jest.fn(() => ({ referenceHeight: 99n, validUntil: 120n })),
    proveKeyReveal: jest.fn((_key: string, request: { outWei?: string }) => ({
      transactionHash: new ArrayBuffer(32),
      marker: new Uint8Array(32).fill(0x0b).buffer,
      envelope: new Uint8Array([0x03]).buffer,
      feeWei: '10',
      outWei: request.outWei ?? '700',
      remainderWei: '0',
      proveMillis: 1n,
    })),
    signVanish: jest.fn(() => ({ transactionHash: new ArrayBuffer(32), sender: new ArrayBuffer(20), envelope: new Uint8Array([0x04]).buffer })),
    signSend: jest.fn(() => ({ transactionHash: new ArrayBuffer(32), sender: new ArrayBuffer(20), envelope: new Uint8Array([0x05]).buffer })),
    vanishGasLimit: () => 100_000n,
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
  const store = { list: () => [...saved.keys()], remove: jest.fn() };
  // A Vanish is signed only when the account pays its amount and fee.
  const balance = jest.fn(async () => 10n ** 18n);
  const kit = { core, store, node, nodeUrl: 'http://127.0.0.1:8547', balance } as unknown as SendKit;
  return { kit, core, node, saved };
}

const NODE_ASKED = [
  'chainId',
  'tipHeight',
  'block',
  'receipts',
  'known',
  'nonce',
  'maxPriorityFeePerGas',
  'checkSend',
  'sendRaw',
] as const;

function expectNodeUntouched(node: ReturnType<typeof fakeKit>['node']) {
  for (const method of NODE_ASKED) {
    expect(node[method]).not.toHaveBeenCalled();
  }
}

function vanishDetails(chainId?: string): PaymentDetails {
  return { kind: 'vanish', commitData: '0x0102', amountWei: '500', nonce: '4', at: 1, ...(chainId ? { chainId } : {}) };
}
function sendDetails(chainId?: string): SendDetails {
  return {
    kind: 'send',
    to: `0x${'bb'.repeat(20)}`,
    amountWei: '900',
    nonce: '7',
    maxFeePerGas: null,
    fromHeight: 90,
    at: 2,
    ...(chainId ? { chainId } : {}),
  };
}
function revealDetails(kind: 'summon' | 'claim', chainId?: string): PaymentDetails {
  return { kind, amountWei: '700', feeWei: '10', marker: MARKER, at: 3, ...(chainId ? { chainId } : {}) };
}
function accountIntent(kind: number, details: PaymentDetails): CorePaymentIntent {
  return {
    kind,
    identity: { tag: 'AccountNonce', inner: { account: new Uint8Array(20).fill(0xaa).buffer, nonce: 7n } },
    details: encodeDetails(details),
  };
}
function markerIntent(details: PaymentDetails): CorePaymentIntent {
  return { kind: 2, identity: { tag: 'RevealMarker', inner: { marker: new Uint8Array(32).fill(0x0b).buffer } }, details: encodeDetails(details) };
}

function savedDetails(sequence: CorePaymentSequence): PaymentDetails | null {
  return decodeDetails(sequence.record().intent.details);
}

beforeEach(() => {
  resetPending();
  mockKit = null;
});

describe('a new payment', () => {
  it('saves a Vanish with the chain of this build', async () => {
    const { kit } = fakeKit();
    const { sequence } = await startVanish(kit, ACCOUNT, 500n);
    expect(savedDetails(sequence)).toMatchObject({ kind: 'vanish', chainId: OWN });
  });

  it.each([
    ['summon', null],
    ['claim', 300n],
  ] as const)('saves a %s with the chain of this build', async (kind, outWei) => {
    const { kit } = fakeKit();
    const sequence = await startReveal(kit, 'typed key words', ACCOUNT, outWei);
    expect(savedDetails(sequence)).toMatchObject({ kind, chainId: OWN });
  });

  it('saves a send with the chain of this build, even with the node out of reach', async () => {
    const { kit, node } = fakeKit();
    node.nonce.mockRejectedValue(new Error('offline'));
    node.tipHeight.mockRejectedValue(new Error('offline'));
    const sequence = await startSend(kit, {
      account: ACCOUNT,
      to: `0x${'bb'.repeat(20)}`,
      amountWei: 900n,
      maxFeePerGas: null,
      cached: { nonce: 2, tipHeight: 50 },
    });
    expect(savedDetails(sequence)).toMatchObject({ kind: 'send', chainId: OWN });
  });
});

describe('a Summon or Claim whose send may have reached the node', () => {
  it.each([
    ['the send timed out', new Error('the node did not answer in time')],
    ['the connection dropped', new TypeError('Network request failed')],
  ])('stays saved and sending when %s', async (_why, failure) => {
    const { kit, node, saved } = fakeKit();
    node.sendRaw.mockRejectedValueOnce(failure);
    const sequence = await startReveal(kit, 'typed key words', ACCOUNT, null);
    expect(saved.get(sequence.record().id)).toBe(sequence);
    expect(sequence.addAttempt).toHaveBeenCalledTimes(1);
    expect(sequence.markSent).toHaveBeenCalledTimes(1);
    expect(savedDetails(sequence)).toMatchObject({ kind: 'summon', marker: MARKER });

    // The payment mover takes it on: it sends the saved attempt again.
    (sequence.recover as jest.Mock).mockReturnValue({ tag: 'Send' });
    const moved = await advance(kit.node, sequence, null, null);
    expect(moved.otherNetwork).toBeUndefined();
    expect(moved.needsKey).toBe(false);
    expect(node.sendRaw).toHaveBeenCalledTimes(2);
    expect(node.sendRaw).toHaveBeenLastCalledWith('0x0201');
  });

  it('is listed as pending on Home after a timed-out send', async () => {
    const { kit, node } = fakeKit();
    node.sendRaw.mockRejectedValueOnce(new Error('the node did not answer in time'));
    const sequence = await startReveal(kit, 'typed key words', ACCOUNT, 300n);
    expect(pendingPayments(kit).map((payment) => payment.id)).toEqual([sequence.record().id]);
  });

  it('fails only when the node refuses it', async () => {
    const { kit, node } = fakeKit();
    node.sendRaw.mockRejectedValueOnce(new Error('the node refused a call: invalid sender'));
    await expect(startReveal(kit, 'typed key words', ACCOUNT, null)).rejects.toThrow(/refused a call: invalid sender/);
    node.sendRaw.mockRejectedValueOnce(new Error('the node refused a call: marker already spent'));
    await expect(startReveal(kit, 'typed key words', ACCOUNT, null)).rejects.toThrow(ALREADY_SUMMONED_TEXT);
  });
});

describe('a record saved before the chain was written down', () => {
  it('reads as a dev-chain payment', () => {
    expect(savedChainId(vanishDetails())).toBe(6777971n);
    expect(savedChainId(sendDetails())).toBe(6777971n);
    const record = { intent: accountIntent(1, vanishDetails()) };
    expect(onOtherChain(record, GHOST_DEV_CHAIN_ID)).toBe(false);
    expect(onOtherChain(record, GHOST_PUBLIC_TEST_CHAIN_ID)).toBe(true);
  });

  it('reads as another chain when what it says is not a chain id', () => {
    expect(savedChainId({ chainId: 'release' })).toBeNull();
    expect(onOtherChain({ intent: accountIntent(1, vanishDetails('release')) }, GHOST_DEV_CHAIN_ID)).toBe(true);
  });
});

describe('a payment saved on another chain', () => {
  it('is never signed or sent by advance', async () => {
    const { kit, core, node } = fakeKit();
    const sequence = fakeSequence('vanish-1', accountIntent(1, vanishDetails(OTHER)), 3, 'Rebuild');
    const result = await advance(kit.node, sequence, signVanishAgain(kit, sequence), null);
    expect(result).toMatchObject({ step: 3, needsKey: false, needsBackup: false, otherNetwork: true });
    expect(sequence.recover).not.toHaveBeenCalled();
    expect(sequence.addAttempt).not.toHaveBeenCalled();
    expect(sequence.markSent).not.toHaveBeenCalled();
    expect(core.signVanish).not.toHaveBeenCalled();
    expectNodeUntouched(node);
  });

  it('is never signed again by signVanishAgain', async () => {
    const { kit, core, node } = fakeKit();
    const sequence = fakeSequence('vanish-1', accountIntent(1, vanishDetails(OTHER)), 3);
    await expect(signVanishAgain(kit, sequence)(100)).rejects.toThrow(/another network/);
    expect(core.signVanish).not.toHaveBeenCalled();
    expectNodeUntouched(node);
  });

  it('is never signed or sent by advanceSend, and holds no nonce of this chain', async () => {
    const { kit, core, node, saved } = fakeKit();
    const sequence = fakeSequence('send-1', accountIntent(0, sendDetails(OTHER)), 1, 'Sign');
    saved.set('send-1', sequence);
    const result = await advanceSend(kit, sequence);
    expect(result.step).toBe(1);
    expect(sequence.recover).not.toHaveBeenCalled();
    expect(sequence.addAttempt).not.toHaveBeenCalled();
    expect(sequence.markSent).not.toHaveBeenCalled();
    expect(core.signSend).not.toHaveBeenCalled();
    expectNodeUntouched(node);
    await expect(signSend(kit, sendDetails(OTHER))).rejects.toThrow(/another network/);
    expect(reservedNonce(kit, ACCOUNT)).toBe(0n);
  });

  it('is listed as pending on another network, and the Home mover leaves it alone', async () => {
    const { kit, core, node, saved } = fakeKit();
    const vanish = fakeSequence('vanish-1', accountIntent(1, vanishDetails(OTHER)), 3, 'Rebuild');
    const send = fakeSequence('send-2', accountIntent(0, sendDetails(OTHER)), 1, 'Sign');
    const summon = fakeSequence('summon-3', markerIntent(revealDetails('summon', OTHER)), 3, 'Send');
    saved.set('vanish-1', vanish);
    saved.set('send-2', send);
    saved.set('summon-3', summon);
    mockKit = kit;

    const listed = pendingPayments(kit);
    expect(listed.map((payment) => payment.id).sort()).toEqual(['send-2', 'summon-3', 'vanish-1']);
    for (const payment of listed) {
      expect(payment.otherNetwork).toBe(true);
      expect(payment.stepText).toBe(OTHER_NETWORK_TEXT);
    }
    expect(OTHER_NETWORK_TEXT).toBe('Saved on another network. Not sent.');

    const { result, unmount } = renderHook(() => usePendingPayments('http://127.0.0.1:8547'));
    await act(async () => {});
    expect(result.current.map((payment) => payment.stepText)).toEqual([
      OTHER_NETWORK_TEXT,
      OTHER_NETWORK_TEXT,
      OTHER_NETWORK_TEXT,
    ]);
    for (const sequence of [vanish, send, summon]) {
      expect(sequence.recover).not.toHaveBeenCalled();
      expect(sequence.addAttempt).not.toHaveBeenCalled();
      expect(sequence.markSent).not.toHaveBeenCalled();
    }
    expect(core.signVanish).not.toHaveBeenCalled();
    expect(core.signSend).not.toHaveBeenCalled();
    expectNodeUntouched(node);
    unmount();
  });

  it('is kept out of this chain’s Activity and balance increases', () => {
    const { kit, saved } = fakeKit();
    saved.set('summon-1', fakeSequence('summon-1', markerIntent(revealDetails('summon', OTHER)), 5));
    saved.set('claim-2', fakeSequence('claim-2', markerIntent(revealDetails('claim', OWN)), 5));
    expect(savedActivity(kit).map((item) => item.id)).toEqual(['claim-2']);
    expect([...savedCredits(kit).keys()]).toEqual(['claim-2']);
  });
});

describe('a payment saved on this build’s chain', () => {
  it('is signed again and sent by advance as before', async () => {
    const { kit, core, node } = fakeKit();
    const sequence = fakeSequence('vanish-1', accountIntent(1, vanishDetails(OWN)), 3, 'Rebuild');
    const result = await advance(kit.node, sequence, signVanishAgain(kit, sequence), null);
    expect(result.otherNetwork).toBeUndefined();
    expect(sequence.recover).toHaveBeenCalledTimes(1);
    expect(core.signVanish).toHaveBeenCalledWith(expect.objectContaining({ chainId: buildNetwork.chainId, nonce: 4n }));
    expect(sequence.addAttempt).toHaveBeenCalledTimes(1);
    expect(node.sendRaw).toHaveBeenCalledWith('0x0201');
  });

  it('is signed and sent by advanceSend as before', async () => {
    const { kit, core, node } = fakeKit();
    const sequence = fakeSequence('send-1', accountIntent(0, sendDetails(OWN)), 1, 'Sign');
    await advanceSend(kit, sequence);
    expect(core.signSend).toHaveBeenCalledWith(expect.objectContaining({ chainId: buildNetwork.chainId, nonce: 7n }));
    expect(node.sendRaw).toHaveBeenCalledWith('0x0201');
  });

  it('is moved by the Home mover as before', async () => {
    const { kit, saved } = fakeKit();
    // Saved before the chain was written down: a dev-chain payment, this build's chain in tests.
    const vanish = fakeSequence('vanish-1', accountIntent(1, vanishDetails()), 3, 'Wait');
    const send = fakeSequence('send-2', accountIntent(0, sendDetails(OWN)), 1, 'Sign');
    saved.set('vanish-1', vanish);
    saved.set('send-2', send);
    mockKit = kit;

    const listed = pendingPayments(kit);
    expect(listed.every((payment) => !payment.otherNetwork && payment.stepText !== OTHER_NETWORK_TEXT)).toBe(true);
    const { unmount } = renderHook(() => usePendingPayments('http://127.0.0.1:8547'));
    await act(async () => {});
    expect(vanish.recover).toHaveBeenCalled();
    expect(send.recover).toHaveBeenCalled();
    expect(send.markSent).toHaveBeenCalled();
    unmount();
  });
});

describe('a same-chain-ID genesis reset', () => {
  const OLD_GENESIS = '0xdfe4271f00000000000000000000000000000000000000000000000000000000';
  const NEW_GENESIS = GHOST_PUBLIC_TEST_GENESIS_HASH;
  const DEV_GENESIS_OLD = `0x${'11'.repeat(32)}`;
  const DEV_GENESIS_NEW = `0x${'22'.repeat(32)}`;

  it('saves block 0 genesisHash on new sends, Vanishes and reveals', async () => {
    const { kit, node } = fakeKit();
    node.block.mockImplementation(async (height: number) => ({ height, hash: DEV_GENESIS_NEW, baseFeePerGas: 7n, transactions: [] }));

    const send = await startSend(kit, {
      account: ACCOUNT,
      to: `0x${'bb'.repeat(20)}`,
      amountWei: 900n,
      maxFeePerGas: null,
      cached: null,
    });
    expect(savedDetails(send)).toMatchObject({ kind: 'send', chainId: OWN, genesisHash: DEV_GENESIS_NEW });

    const { sequence: vanish } = await startVanish(kit, ACCOUNT, 500n);
    expect(savedDetails(vanish)).toMatchObject({ kind: 'vanish', chainId: OWN, genesisHash: DEV_GENESIS_NEW });

    const reveal = await startReveal(kit, 'typed key words', ACCOUNT, null);
    expect(savedDetails(reveal)).toMatchObject({ kind: 'summon', chainId: OWN, genesisHash: DEV_GENESIS_NEW });
  });

  it('treats pre-reset public-testnet records (missing or older genesisHash) as another chain', () => {
    const legacyPublic = { intent: accountIntent(0, sendDetails(GHOST_PUBLIC_TEST_CHAIN_ID.toString())) };
    const oldGenesisPublic = {
      intent: accountIntent(0, { ...sendDetails(GHOST_PUBLIC_TEST_CHAIN_ID.toString()), genesisHash: OLD_GENESIS }),
    };
    const currentGenesisPublic = {
      intent: accountIntent(0, { ...sendDetails(GHOST_PUBLIC_TEST_CHAIN_ID.toString()), genesisHash: NEW_GENESIS }),
    };
    const malformedGenesis = {
      intent: accountIntent(0, { ...sendDetails(GHOST_PUBLIC_TEST_CHAIN_ID.toString()), genesisHash: 'not-a-hash' }),
    };

    expect(savedGenesisHash({ genesisHash: undefined })).toBeUndefined();
    expect(savedGenesisHash({ genesisHash: NEW_GENESIS.toUpperCase().replace('0X', '0x') })).toBe(NEW_GENESIS);
    expect(savedGenesisHash({ genesisHash: 'bad' })).toBeNull();

    // Missing genesisHash (saved before genesis tracking) on the public testnet is other-chain.
    expect(onOtherChain(legacyPublic, GHOST_PUBLIC_TEST_CHAIN_ID)).toBe(true);
    // Older genesisHash on the same chainId is other-chain.
    expect(onOtherChain(oldGenesisPublic, GHOST_PUBLIC_TEST_CHAIN_ID)).toBe(true);
    // Matching genesisHash is on the current chain.
    expect(onOtherChain(currentGenesisPublic, GHOST_PUBLIC_TEST_CHAIN_ID)).toBe(false);
    // Malformed genesisHash is always other-chain.
    expect(onOtherChain(malformedGenesis, GHOST_PUBLIC_TEST_CHAIN_ID)).toBe(true);
  });

  it('ignores pre-reset and old-genesis histories when choosing nonces after a same-ID reset', async () => {
    const { kit, core, node, saved } = fakeKit();
    node.nonce.mockResolvedValue(0n);
    node.block.mockImplementation(async (height: number) => ({
      height,
      hash: DEV_GENESIS_NEW,
      baseFeePerGas: 7n,
      transactions: [],
    }));

    // Existing upgraded-wallet history: pre-reset settled sends (0..20 without genesisHash),
    // an older-genesis Vanish (nonce 21), and a stuck legacy send (nonce 22 without genesisHash).
    for (let n = 0; n <= 20; n++) {
      const details: SendDetails = { ...sendDetails(OWN), nonce: String(n) };
      saved.set(`send-old-${n}`, fakeSequence(`send-old-${n}`, {
        kind: 0,
        identity: { tag: 'AccountNonce', inner: { account: new Uint8Array(20).fill(0xaa).buffer, nonce: BigInt(n) } },
        details: encodeDetails(details),
      }, 5));
    }
    const oldGenesisVanish: PaymentDetails = {
      kind: 'vanish',
      commitData: '0x0102',
      amountWei: '500',
      nonce: '21',
      at: 1,
      chainId: OWN,
      genesisHash: DEV_GENESIS_OLD,
    };
    saved.set('vanish-old-21', fakeSequence('vanish-old-21', {
      kind: 1,
      identity: { tag: 'AccountNonce', inner: { account: new Uint8Array(20).fill(0xaa).buffer, nonce: 21n } },
      details: encodeDetails(oldGenesisVanish),
    }, 5));
    const stuckLegacySend = fakeSequence('send-stuck-22', {
      kind: 0,
      identity: { tag: 'AccountNonce', inner: { account: new Uint8Array(20).fill(0xaa).buffer, nonce: 22n } },
      details: encodeDetails({ ...sendDetails(OWN), nonce: '22' }),
    }, 3, 'Send');
    saved.set('send-stuck-22', stuckLegacySend);

    // Against the live reset genesis, none of those pre-reset records reserve a nonce.
    expect(reservedNonce(kit, ACCOUNT, DEV_GENESIS_NEW)).toBe(0n);

    // A new plain Send picks nonce 0 (NOT 23) and tags itself with the new genesis hash.
    const next = await startSend(kit, {
      account: ACCOUNT,
      to: `0x${'bb'.repeat(20)}`,
      amountWei: 5n * 10n ** 18n,
      maxFeePerGas: 5_000_000_000n,
      cached: null,
    });
    expect(next.record().intent.identity).toMatchObject({ tag: 'AccountNonce', inner: { nonce: 0n } });
    expect(savedDetails(next)).toMatchObject({ kind: 'send', nonce: '0', chainId: OWN, genesisHash: DEV_GENESIS_NEW });

    // A second send on the SAME new genesis reserves nonce 1 (does not reuse 0).
    expect(reservedNonce(kit, ACCOUNT, DEV_GENESIS_NEW)).toBe(1n);

    // All existing pre-reset records remain preserved on disk and untouched.
    expect(saved.has('send-stuck-22')).toBe(true);
    expect(stuckLegacySend.recover).not.toHaveBeenCalled();
    expect(stuckLegacySend.markSent).not.toHaveBeenCalled();

    // Activity and savedHashes exclude records from the earlier genesis.
    expect(savedActivity(kit, DEV_GENESIS_NEW)).toEqual([]);
    expect(savedHashes(kit, DEV_GENESIS_NEW).size).toBe(0);
    expect(pendingPayments(kit, DEV_GENESIS_NEW).find((p) => p.id === 'send-stuck-22')).toMatchObject({
      otherNetwork: true,
      stepText: OTHER_NETWORK_TEXT,
    });

    // Advancing the new send signs with nonce 0 and the new genesis hash.
    await advanceSend(kit, next);
    expect(core.signSend).toHaveBeenCalledWith(expect.objectContaining({ chainId: buildNetwork.chainId, nonce: 0n }));
  });

  it('never advances, signs or sends a record whose genesisHash differs from the live node', async () => {
    const { kit, core, node } = fakeKit();
    node.block.mockImplementation(async (height: number) => ({
      height,
      hash: DEV_GENESIS_NEW,
      baseFeePerGas: 7n,
      transactions: [],
    }));

    const oldSend = fakeSequence('send-old-gen', accountIntent(0, { ...sendDetails(OWN), genesisHash: DEV_GENESIS_OLD }), 1, 'Sign');
    const sendResult = await advanceSend(kit, oldSend);
    expect(sendResult.step).toBe(1);
    expect(oldSend.recover).not.toHaveBeenCalled();
    expect(core.signSend).not.toHaveBeenCalled();
    expect(node.sendRaw).not.toHaveBeenCalled();
    await expect(signSend(kit, { ...sendDetails(OWN), genesisHash: DEV_GENESIS_OLD })).rejects.toThrow(/another network/);

    const oldVanish = fakeSequence('vanish-old-gen', accountIntent(1, { ...vanishDetails(OWN), genesisHash: DEV_GENESIS_OLD }), 3, 'Rebuild');
    const vanishResult = await advance(kit.node, oldVanish, signVanishAgain(kit, oldVanish), null);
    expect(vanishResult).toMatchObject({ otherNetwork: true });
    expect(oldVanish.recover).not.toHaveBeenCalled();
    expect(core.signVanish).not.toHaveBeenCalled();
    await expect(signVanishAgain(kit, oldVanish)(100)).rejects.toThrow(/another network/);
  });
});
