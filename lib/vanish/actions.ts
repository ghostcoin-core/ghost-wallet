// The steps of a Vanish and of a Summon or Claim that talk to both the native
// core and the node: preparing a Vanish, signing it (again), finding a key's
// coins and proving a reveal (again, when its fee window passed).
import type { CorePaymentSequence, KeyCoins } from '../../modules/ghost-core';
import { bytesToHex } from '../../modules/ghost-core/account-lookup';
import { buildNetwork } from '../network/build-network';
import { getAccountState, isRefusal } from '../node/rpc';
import { coversVanish } from './amount';
import { readSpentMarkers, type SpentHint } from './coin-pages';
import { spentBuffers, type CoinTree } from './coin-tree';
import type { VanishNode } from './node';
import {
  buffer,
  decodeDetails,
  defaultGenesisHash,
  newPaymentId,
  normalizeGenesisHash,
  onOtherChain,
  revealIntent,
  savedGenesisHash,
  vanishIntent,
  type PaymentDetails,
  type Rebuild,
} from './payments';
import { discardableVanish, moveAlone, openShared, stoppedVanish } from './pending';
import { stepName } from './status-mapping';
import type { PaymentKit } from './use-payment';
import { treeAtTip } from './use-payment';

export const WRONG_NETWORK_TEXT = 'the node is not the Ghost test network';

/**
 * The node must be this build's test chain (`expected`): the internal net in
 * dev builds, the public test network in release builds. The core signs and
 * proves for the chain id passed on from here.
 */
export async function checkedChainId(kit: PaymentKit, expected: bigint = buildNetwork.chainId): Promise<bigint> {
  const chainId = await kit.node.chainId();
  if (chainId !== expected) {
    throw new Error(WRONG_NETWORK_TEXT);
  }
  return chainId;
}

/**
 * Verifies the node's chain id and block 0 hash against this build's network
 * (checking genesis hash whenever one is pinned) and returns both.
 */
export async function checkedChain(
  kit: PaymentKit,
  expectedChainId: bigint = buildNetwork.chainId,
  expectedGenesisHash: string | null = defaultGenesisHash(expectedChainId),
): Promise<{ chainId: bigint; genesisHash: string }> {
  const [chainId, genesis] = await Promise.all([kit.node.chainId(), kit.node.block(0)]);
  if (chainId !== expectedChainId) {
    throw new Error(WRONG_NETWORK_TEXT);
  }
  const genesisHash = normalizeGenesisHash(genesis.hash);
  if (genesisHash === null) {
    throw new Error('the node sent a malformed genesis hash');
  }
  if (expectedGenesisHash !== null && genesisHash !== expectedGenesisHash.toLowerCase()) {
    throw new Error(WRONG_NETWORK_TEXT);
  }
  return { chainId, genesisHash };
}

/** The smallest Vanish at the node's tip: four Summon fees. */
export async function minimumVanish(kit: PaymentKit): Promise<bigint> {
  const tip = await kit.node.tipHeight();
  const window = kit.core.feeWindow(BigInt(tip));
  const reference = await kit.node.block(Number(window.referenceHeight));
  return BigInt(kit.core.minVanishWei(reference.baseFeePerGas.toString()));
}

/** The fee a Summon pays now, taken from the coin it Summons. */
export async function summonFee(kit: PaymentKit): Promise<bigint> {
  const tip = await kit.node.tipHeight();
  const window = kit.core.feeWindow(BigInt(tip));
  const reference = await kit.node.block(Number(window.referenceHeight));
  return BigInt(kit.core.revealFeeWei(reference.baseFeePerGas.toString()));
}

/** The most a Vanish pays in fee now: its gas limit at the max fee it is signed with. */
export async function vanishFee(kit: PaymentKit): Promise<bigint> {
  const tip = await kit.node.tipHeight();
  const [block, priority] = await Promise.all([kit.node.block(tip), kit.node.maxPriorityFeePerGas()]);
  return vanishMaxFeePerGas(block.baseFeePerGas, priority) * kit.core.vanishGasLimit();
}

function vanishMaxFeePerGas(baseFeePerGas: bigint, priority: bigint): bigint {
  return 2n * baseFeePerGas + priority;
}

/** The balance of `account` at block `blockHash`, from the kit's reader or the node. */
async function balanceAt(kit: PaymentKit, account: string, blockHash: string): Promise<bigint> {
  if (kit.balance) {
    return kit.balance(account, blockHash);
  }
  return (await getAccountState(kit.nodeUrl, account, blockHash)).balance;
}

/**
 * Makes a fresh Phantom Key in the core and saves the Vanish as prepared,
 * with the account nonce as its identity. Nothing is signed until the key is
 * written down and checked.
 */
export function startVanish(
  kit: PaymentKit,
  account: string,
  amountWei: bigint,
): Promise<{ sequence: CorePaymentSequence; words: string[] }> {
  return startPrepared(kit, account, amountWei, 'words', (sequence) => ({ sequence, words: kit.core.takePhantomKeyWords() }));
}

/**
 * Makes a fresh card-only Phantom Key in the core and saves the Vanish as
 * prepared. Its words are never asked for: they go from the core to the card
 * only, and the card is the only copy. Nothing is signed until the key is on
 * the card.
 */
export function startCardVanish(
  kit: PaymentKit,
  account: string,
  amountWei: bigint,
): Promise<{ sequence: CorePaymentSequence }> {
  return startPrepared(kit, account, amountWei, 'card', (sequence) => ({ sequence }));
}

/** The size of a coin's commit data (core/src/vanish.rs, `COMMIT_DATA_BYTES`). */
export const COMMIT_DATA_BYTES = 446;

/**
 * The Vanish that fills a Ghost Sealed card. The Seal made the card's key on
 * the card and handed back only the coin's public commit data and its exact
 * amount: those replace the key the core would have made, and the payment
 * then goes through the same machinery as any Vanish. No key is made, shown
 * or held on this phone, and the card already holds the key, so the Vanish is
 * backed up as soon as it is saved. A Fill asked again hands back the same
 * commit data: the Vanish already saved for it is returned, never a second
 * one paying the same coin twice.
 */
export async function startSealedCardVanish(
  kit: PaymentKit,
  account: string,
  amountWei: bigint,
  commitData: Uint8Array,
): Promise<{ sequence: CorePaymentSequence; again: boolean }> {
  if (commitData.length !== COMMIT_DATA_BYTES) {
    throw new Error('the card handed back commit data of the wrong size');
  }
  if (amountWei <= 0n) {
    throw new Error('a card is filled with more than nothing');
  }
  const commitHex = bytesToHex(commitData);
  const { chainId, genesisHash } = await checkedChain(kit);
  for (const id of kit.store.list()) {
    const saved = kit.store.load(id);
    if (!saved || onOtherChain(saved, chainId, genesisHash)) {
      continue;
    }
    const details = decodeDetails(saved.intent.details);
    if (details?.kind === 'vanish' && details.commitData === commitHex) {
      if (details.amountWei !== amountWei.toString()) {
        throw new Error('this card is already being filled with another amount');
      }
      return { sequence: kit.core.PaymentSequence.open(kit.store, id), again: true };
    }
  }
  const nonce = await kit.node.nonce(account);
  const details: PaymentDetails = {
    kind: 'vanish',
    commitData: commitHex,
    amountWei: amountWei.toString(),
    nonce: nonce.toString(),
    at: Date.now(),
    chainId: chainId.toString(),
    genesisHash,
  };
  const sequence = kit.core.PaymentSequence.start(kit.store, newPaymentId('vanish'), vanishIntent(account, nonce, details));
  // The Seal wrote the key to the card and read it back before it answered.
  sequence.markBackedUp();
  return { sequence, again: false };
}

async function startPrepared<T>(
  kit: PaymentKit,
  account: string,
  amountWei: bigint,
  key: 'words' | 'card',
  then: (sequence: CorePaymentSequence) => T,
): Promise<T> {
  const { chainId, genesisHash } = await checkedChain(kit);
  const nonce = await kit.node.nonce(account);
  const commit =
    key === 'card'
      ? kit.core.prepareCardVanish(chainId, amountWei.toString())
      : kit.core.prepareVanish(chainId, amountWei.toString());
  const details: PaymentDetails = {
    kind: 'vanish',
    commitData: bytesToHex(commit.commitData),
    amountWei: commit.amountWei,
    nonce: nonce.toString(),
    at: Date.now(),
    chainId: chainId.toString(),
    genesisHash,
  };
  try {
    const sequence = kit.core.PaymentSequence.start(kit.store, newPaymentId('vanish'), vanishIntent(account, nonce, details));
    return then(sequence);
  } catch (error) {
    kit.core.forgetPhantomKey();
    throw error;
  }
}

/** Signs the Vanish of `sequence` (again) with the fees of the tip. Needs no key. */
export function signVanishAgain(kit: PaymentKit, sequence: CorePaymentSequence): Rebuild {
  return async (tip) => {
    const record = sequence.record();
    if (onOtherChain(record)) {
      throw new Error('this Vanish was saved on another network');
    }
    // Refused for lack of funds once, or by the node's check, it is never
    // signed again, whatever the balance now: the person can only cancel (or
    // discard) it.
    if (stoppedVanish(record.id, kit.store) !== null) {
      throw new Error(
        discardableVanish(record.id, kit.store)
          ? 'the node would not take this Vanish when it was checked: it is stopped and will not be sent'
          : 'not enough GHOST for this Vanish when it was sent: it is stopped and will not be sent',
      );
    }
    const details = decodeDetails(record.intent.details);
    if (!details || details.kind !== 'vanish') {
      throw new Error('the saved Vanish cannot be read');
    }
    const [{ chainId, genesisHash }, block, priority] = await Promise.all([
      checkedChain(kit),
      kit.node.block(tip),
      kit.node.maxPriorityFeePerGas(),
    ]);
    if (savedGenesisHash(details) !== undefined && onOtherChain(record, chainId, genesisHash)) {
      throw new Error('this Vanish was saved on another network');
    }
    const maxFeePerGas = vanishMaxFeePerGas(block.baseFeePerGas, priority);
    const gasLimit = kit.core.vanishGasLimit();
    // Never signed while the account cannot pay for it: after a restart a
    // Vanish refused for lack of funds is refused here, not sent again.
    if (record.intent.identity.tag === 'AccountNonce') {
      const account = bytesToHex(record.intent.identity.inner.account);
      const balance = await balanceAt(kit, account, block.hash);
      if (!coversVanish(BigInt(details.amountWei), balance, maxFeePerGas * gasLimit)) {
        throw new Error('not enough GHOST in this account for the amount and its fee');
      }
    }
    const signed = kit.core.signVanish({
      chainId,
      genesisHash: buffer(genesisHash),
      nonce: BigInt(details.nonce),
      commitData: buffer(details.commitData),
      amountWei: details.amountWei,
      maxPriorityFeePerGas: priority,
      maxFeePerGas,
      gasLimit,
    });
    return { signed: signed.envelope };
  };
}

export type KeyLookup = {
  status: string;
  amountWei: string;
  feeWei: string;
  tree: CoinTree;
  tip: number;
  /**
   * What the spent markers say, read in the background after the lookup:
   * unchecked, and never waited on, so Summon is never held for it.
   */
  spentHint?: Promise<SpentHint>;
};

/**
 * Reads every spent marker page of the node that served `tree`, in the
 * background, and fills `tree.spent` with them: a hint, unchecked. Asks the
 * core again whether the key's coins are among them; any failure is no hint.
 */
function startSpentHint(node: VanishNode, tree: CoinTree, find: (tree: CoinTree) => KeyCoins): Promise<SpentHint> {
  return readSpentMarkers(node, tree.hash)
    .then((markers): SpentHint => {
      if (markers === null) {
        return { checked: false, spent: null };
      }
      tree.spent = markers;
      return { checked: false, spent: find(tree).status === 'spent' };
    })
    .catch((): SpentHint => ({ checked: false, spent: null }));
}

/** The key a tapped card handed to the native core; JavaScript never holds it. */
export const CARD_KEY = { card: true } as const;

/** The key of a Summon or Claim: the typed text, or the card key the core holds. */
export type KeySource = string | typeof CARD_KEY;

/**
 * Looks the key up in the coin tree at the tip, from the node's checked pages,
 * with the fee a reveal pays now. Spent markers are only a hint: a coin
 * already spent is refused by the node when it is summoned.
 */
export async function lookUpKey(kit: PaymentKit, key: KeySource): Promise<KeyLookup> {
  const chainId = await checkedChainId(kit);
  const find = (tree: CoinTree) =>
    typeof key === 'string'
      ? kit.core.findKeyCoins(key, chainId, tree.leaves, spentBuffers(tree))
      : kit.core.findCardKeyCoins(chainId, tree.leaves, spentBuffers(tree));
  let { tree, tip, node, reusedNotes } = await treeAtTip(kit, chainId, { keyText: typeof key === 'string' ? key : null });
  let coins = find(tree);
  if (coins.status !== 'found' && (tree.complete === false || reusedNotes)) {
    // The pages the buckets named show no unspent coin: the key may have more
    // coins than one batch of lookup tags reaches. Or notes kept from before
    // were used, and no root covers notes: a node could have sent them wrong.
    // Every page decides, with kept notes read again.
    ({ tree, tip, node } = await treeAtTip(kit, chainId, { complete: true, freshNotes: reusedNotes === true }));
    coins = find(tree);
  }
  const window = kit.core.feeWindow(BigInt(tip));
  const reference = await kit.node.block(Number(window.referenceHeight));
  // Started only once the lookup is done, and not waited on.
  const spentHint = coins.status === 'found' ? startSpentHint(node ?? kit.node, tree, find) : undefined;
  return { ...coins, feeWei: kit.core.revealFeeWei(reference.baseFeePerGas.toString()), tree, tip, spentHint };
}

/**
 * Proves a reveal of the key's coin to `account` for the fee window of the
 * tip: the whole coin (Summon, `outWei` null) or part of it (Claim).
 */
export async function proveReveal(
  kit: PaymentKit,
  key: KeySource,
  account: string,
  outWei: bigint | null,
): Promise<{ envelope: ArrayBuffer; validUntil: bigint; marker: string; feeWei: string; outWei: string; genesisHash: string }> {
  const { chainId, genesisHash } = await checkedChain(kit);
  // A proof's path needs every leaf of the tree.
  const { tree, tip } = await treeAtTip(kit, chainId, { complete: true });
  const window = kit.core.feeWindow(BigInt(tip));
  const reference = await kit.node.block(Number(window.referenceHeight));
  const request = {
    chainId,
    genesisHash: buffer(genesisHash),
    recipient: buffer(account),
    baseFeeRefWei: reference.baseFeePerGas.toString(),
    outWei: outWei === null ? undefined : outWei.toString(),
  };
  const proved =
    typeof key === 'string'
      ? kit.core.proveKeyReveal(key, request, tree.leaves, spentBuffers(tree))
      : kit.core.proveCardKeyReveal(request, tree.leaves, spentBuffers(tree));
  return {
    envelope: proved.envelope,
    validUntil: window.validUntil,
    marker: bytesToHex(proved.marker),
    feeWei: proved.feeWei,
    outWei: proved.outWei,
    genesisHash,
  };
}

/** What the screen says when the node refuses a reveal of a coin already spent. */
export const ALREADY_SUMMONED_TEXT = 'These coins were already summoned.';
/** How a node refuses a reveal whose marker is spent. */
const SPENT_REFUSAL = /already spent|marker (is )?(already )?(spent|used)|spent marker/i;

/** A node's refusal of a reveal, as the screen says it: a coin already spent reads as such. */
function revealRefusal(error: unknown): unknown {
  // The lookup never waits on a spent check: the node is what refuses a coin already spent.
  return error instanceof Error && SPENT_REFUSAL.test(error.message) ? new Error(ALREADY_SUMMONED_TEXT) : error;
}

/**
 * Proves the reveal, then saves it with its marker as identity and sends it.
 * The node checks a reveal when it is sent: its check before sending
 * (`checkSend`, `eth_estimateGas`) cannot run one, so `checkSend` passes a
 * reveal with no call. The node's refusal of the send fails it, with the coins
 * still in the key: a send that timed out or lost its connection
 * may have reached the node, so the saved payment is returned as sending, and
 * the payment mover sends it again or finds its receipt.
 */
export async function startReveal(
  kit: PaymentKit,
  key: KeySource,
  account: string,
  outWei: bigint | null,
): Promise<CorePaymentSequence> {
  const kind = outWei === null ? 'summon' : 'claim';
  const proved = await proveReveal(kit, key, account, outWei);
  try {
    // A private transaction has no sender.
    await kit.node.checkSend(bytesToHex(proved.envelope), null);
  } catch (error) {
    throw revealRefusal(error);
  }
  // A Summon or Claim of this coin already saved and not yet in a block (its
  // send failed, or its window passed): the new proof joins it as its next
  // attempt, so one coin is never two payments.
  const saved = savedRevealOf(kit, kind, proved.marker, proved.outWei, proved.genesisHash);
  if (saved) {
    return joinSavedReveal(kit, saved, proved);
  }
  const details: PaymentDetails = {
    kind,
    amountWei: proved.outWei,
    feeWei: proved.feeWei,
    marker: proved.marker,
    at: Date.now(),
    // The node was checked to be this build's chain when it was proved.
    chainId: buildNetwork.chainId.toString(),
    genesisHash: proved.genesisHash,
  };
  const sequence = kit.core.PaymentSequence.start(kit.store, newPaymentId(kind), revealIntent(kind, proved.marker, details));
  // The key (typed, or on its card) is the backup: nothing more to save before sending.
  sequence.markBackedUp();
  sequence.addAttempt(proved.envelope, proved.validUntil);
  try {
    await kit.node.sendRaw(bytesToHex(sequence.markSent()));
  } catch (error) {
    if (!isRefusal(error)) {
      // Saved with its attempt and marked sent before it went: not lost.
      return sequence;
    }
    throw revealRefusal(error);
  }
  return sequence;
}

/**
 * The saved Summon or Claim of the same amount, of the coin with `marker`,
 * on this build's chain, still waiting for its first block and with room for
 * another attempt. Null when there is none: then a new payment is started.
 */
export function savedRevealOf(
  kit: Pick<PaymentKit, 'core' | 'store'>,
  kind: 'summon' | 'claim',
  marker: string,
  outWei: string,
  genesisHash: string | null = defaultGenesisHash(buildNetwork.chainId),
): CorePaymentSequence | null {
  let ids: string[];
  try {
    ids = kit.store.list();
  } catch {
    return null;
  }
  for (const id of ids) {
    if (!id.startsWith(`${kind}-`)) {
      continue;
    }
    const sequence = openShared(kit, id);
    if (!sequence) {
      continue;
    }
    const record = sequence.record();
    const { identity } = record.intent;
    if (identity.tag !== 'RevealMarker' || bytesToHex(identity.inner.marker).toLowerCase() !== marker.toLowerCase()) {
      continue;
    }
    const step = stepName(sequence.step());
    if (onOtherChain(record, buildNetwork.chainId, genesisHash) || (step !== 'BackedUp' && step !== 'Signed' && step !== 'Sent')) {
      continue;
    }
    const details = decodeDetails(record.intent.details);
    // The same amount only: the saved details are what Activity shows, and a
    // Summon whose fee moved brings back a different amount.
    if (!details || details.kind !== kind || details.amountWei !== outWei || record.attempts.length >= MAX_REVEAL_ATTEMPTS) {
      continue;
    }
    return sequence;
  }
  return null;
}

/** The core's limit on attempts a payment keeps (`MAX_ATTEMPTS` in core/src/step_sequence.rs). */
export const MAX_REVEAL_ATTEMPTS = 32;

/** How long a new try waits for Home to finish moving the saved payment it joins. */
const JOIN_WAIT_MS = 250;
const JOIN_TRIES = 40;

/**
 * Adds `proved` to the saved `sequence` as its newest attempt and sends it,
 * as a rebuild does. The node's refusal fails it; a send that timed out may
 * have reached the node, so the payment is returned as sending.
 */
async function joinSavedReveal(
  kit: PaymentKit,
  sequence: CorePaymentSequence,
  proved: { envelope: ArrayBuffer; validUntil: bigint },
): Promise<CorePaymentSequence> {
  const record = sequence.record();
  const id = record.id;
  const newest = record.attempts.at(-1);
  // Its last attempt is still at the node: it may yet land, so it is shown, not tried again.
  if (newest && (await kit.node.known([bytesToHex(newest.transactionHash)]).catch(() => [false]))[0]) {
    return sequence;
  }
  for (let tries = 0; tries < JOIN_TRIES; tries++) {
    let refused: unknown = null;
    const joined = await moveAlone(id, async () => {
      sequence.addAttempt(proved.envelope, proved.validUntil);
      try {
        await kit.node.sendRaw(bytesToHex(sequence.markSent()));
      } catch (error) {
        if (isRefusal(error)) {
          refused = error;
        }
      }
      return true;
    });
    if (refused !== null) {
      throw revealRefusal(refused);
    }
    if (joined) {
      return sequence;
    }
    await new Promise((resolve) => setTimeout(resolve, JOIN_WAIT_MS));
  }
  throw new Error('The saved Summon of these coins is busy. Try again.');
}

/** A new proof of the same coin, for a fee window that moved. Needs the key typed (or its card tapped) again after a restart. */
export function proveRevealAgain(kit: PaymentKit, sequence: CorePaymentSequence, key: KeySource, account: string): Rebuild {
  return async () => {
    const record = sequence.record();
    if (onOtherChain(record)) {
      throw new Error('this Summon was saved on another network');
    }
    const details = decodeDetails(record.intent.details);
    if (!details || (details.kind !== 'summon' && details.kind !== 'claim')) {
      throw new Error('the saved Summon cannot be read');
    }
    const proved = await proveReveal(kit, key, account, details.kind === 'claim' ? BigInt(details.amountWei) : null);
    if (savedGenesisHash(details) !== undefined && onOtherChain(record, buildNetwork.chainId, proved.genesisHash)) {
      throw new Error('this Summon was saved on another network');
    }
    if (proved.marker !== details.marker) {
      throw new Error('this key does not hold the coin of this Summon');
    }
    return { signed: proved.envelope, validUntil: proved.validUntil };
  };
}
