// Vanish, Summon and Claim payments left mid-way. Leaving a progress screen
// (or closing the app) never stops a payment: its record is saved at every
// step, Home lists it as pending with the step it is at, and tapping it opens
// its screen again on that payment.
//
// A new Phantom Key is held by the native core until its words are checked
// (or it is on a card, or the person skipped the check): that key is never
// lost by leaving. A card Vanish's key is never shown: only its card step is
// kept, with no words. Which step the
// Vanish was at (the words shown, the check, the card) is kept here while the
// core holds the key, so reopening the Vanish returns to it. The words stay
// in this memory only as long as the core holds the key: they go when the
// key is confirmed written down or the Vanish is cancelled, and with the app.
import type { CorePaymentSequence, CorePaymentStore, VanishBindings } from '../../modules/ghost-core';
import { bytesToHex } from '../../modules/ghost-core/account-lookup';
import { buildNetwork } from '../network/build-network';
import { failureReason } from '../node/failure-reason';
import { refusedMarks } from './payment-store';
import { OTHER_NETWORK_TEXT, decodeDetails, defaultGenesisHash, onOtherChain } from './payments';
import { sendStatusLabel, sendStatusOf } from '../send/payment-status';
import { hasReached } from '../send/reached';
import { jsonFile, type JsonFile } from '../storage';
import {
  NOT_MINED_LABEL,
  STUCK_BLOCKS,
  isFinal,
  notSentReason,
  refusedNeverSent,
  statusLabel,
  statusOfStep,
  stepName,
  type PaymentStatus,
  type SavedKind,
} from './status-mapping';

/** Where a Vanish stood while the core still held its new key. */
export type HeldStep = 'save' | 'check' | 'card';

export type HeldVanish = {
  /** The payment id of the Vanish (`vanish-…`). */
  id: string;
  step: HeldStep;
  words: string[];
  /** The three positions asked at the check, kept so they do not change. */
  positions: number[] | null;
  /** At the card step: whether the three words were typed back first (a card needs no check). */
  checked?: boolean;
  /**
   * A card Vanish: the core's key is for a card only, its words never shown
   * (`words` is empty). It returns to the card step, never to words or a check.
   */
  cardOnly?: boolean;
};

type Kit = { core: Pick<VanishBindings, 'PaymentSequence'>; store: CorePaymentStore };

let held: HeldVanish | null = null;
let reopened: string | null = null;
const sequences = new Map<string, CorePaymentSequence>();
const moving = new Set<string>();
/**
 * Vanishes held stopped, with why: refused for lack of funds, or refused by
 * the node's check before sending. Never moved again here. `neverSent`: no
 * attempt of it reached the node, so it may be discarded.
 */
const stopped = new Map<string, { reason: string; neverSent: boolean }>();
const listeners = new Set<() => void>();

function notify() {
  for (const listener of listeners) {
    listener();
  }
}

/** Calls `listener` whenever a pending payment changes here. */
export function subscribePending(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/** Something moved a payment: Home reads the list again. */
export function paymentsChanged() {
  notify();
}

export function holdVanish(next: HeldVanish) {
  held = next;
  notify();
}

/** The Vanish whose new key the core holds, if any. */
export function heldKey(): HeldVanish | null {
  return held;
}

/** The held step of Vanish `id`, if the core still holds its key. */
export function heldVanish(id: string): HeldVanish | null {
  return held && held.id === id ? held : null;
}

/** Drops what is kept of the held key (the core's key is confirmed or forgotten apart). */
export function releaseHeldVanish() {
  held = null;
  notify();
}

/** One object per saved payment, so that two screens never move two copies of it. */
export function shared(sequence: CorePaymentSequence): CorePaymentSequence {
  let id: string;
  try {
    id = sequence.record().id;
  } catch {
    return sequence;
  }
  const known = sequences.get(id);
  if (known) {
    return known;
  }
  sequences.set(id, sequence);
  return sequence;
}

/** The saved payment `id`, opened once. */
export function openShared(kit: Kit, id: string): CorePaymentSequence | null {
  const known = sequences.get(id);
  if (known) {
    return known;
  }
  try {
    return shared(kit.core.PaymentSequence.open(kit.store, id));
  } catch {
    // A record that fails its checks is left for the core to report.
    return null;
  }
}

/** The newest saved payment of these kinds, opened once. */
export function newestShared(kit: Kit, kinds: readonly SavedKind[]): CorePaymentSequence | null {
  const [newest] = kit.store
    .list()
    .filter((id) => kinds.some((kind) => id.startsWith(`${kind}-`)))
    .sort((a, b) => idTime(b) - idTime(a));
  return newest ? openShared(kit, newest) : null;
}

function idTime(id: string): number {
  const at = parseInt(id.split('-')[1] ?? '', 36);
  return Number.isFinite(at) ? at : 0;
}

/** Forgets the object of a payment whose record is removed. */
export function forgetShared(id: string) {
  sequences.delete(id);
  stopped.delete(id);
  unmined.delete(id);
  notify();
}

/**
 * Holds Vanish `id` stopped: the account was short of its amount and fee, or
 * the node's check before sending refused it. Neither its screen nor Home
 * moves it again, so a later top-up does not send it by itself; the person
 * can only cancel it, or discard it when it was never sent (`neverSent`).
 * With `store`, the stop is saved beside the payment and holds after a
 * restart too.
 */
export function stopVanish(id: string, reason: string, store?: CorePaymentStore | null, neverSent = false) {
  stopped.set(id, { reason, neverSent });
  try {
    refusedMarks(store)?.markRefused(id, reason, neverSent);
  } catch {
    // Still held stopped here; the check before signing guards a restart.
  }
  notify();
}

/** Whether the node (or the balance check before signing) found the account short of funds. */
export function shortOfFunds(error: unknown): boolean {
  const message = error instanceof Error ? error.message : typeof error === 'string' ? error : '';
  return /insufficient ?(funds|balance)|not enough|exceeds balance|balance too low/.test(message.toLowerCase());
}

/**
 * After a failed move of payment `id`: a Vanish the account is short of funds
 * for is held stopped (true), and so is one the node's check refused with no
 * attempt of it ever reaching the node, with the node's reason. Anything else
 * is tried again (false): a check that could not reach the node, or a refusal
 * while an earlier attempt may still be out there.
 */
export function stopIfRefused(id: string, error: unknown, nodeUrl: string, store?: CorePaymentStore | null): boolean {
  if (kindOfId(id) !== 'vanish') {
    return false;
  }
  if (shortOfFunds(error)) {
    stopVanish(id, failureReason(error, nodeUrl), store);
    return true;
  }
  if (refusedNeverSent(error)) {
    stopVanish(id, notSentReason(error, nodeUrl), store, true);
    return true;
  }
  return false;
}

/** The same stop, by the name Home's mover calls it. */
export const stopIfShort = stopIfRefused;

/**
 * Why Vanish `id` was stopped, or null when it was not. With `store`, a stop
 * saved before a restart counts too, and is held here from then on.
 */
export function stoppedVanish(id: string, store?: CorePaymentStore | null): string | null {
  const known = stopped.get(id);
  if (known !== undefined) {
    return known.reason;
  }
  if (kindOfId(id) !== 'vanish') {
    return null;
  }
  const saved = savedRefusal(id, store);
  if (saved !== null) {
    stopped.set(id, { reason: saved, neverSent: savedNeverSent(id, store) });
  }
  return saved;
}

/**
 * Whether Vanish `id` is held stopped and no attempt of it ever reached the
 * node: nothing of it can be mined, so it may be discarded.
 */
export function discardableVanish(id: string, store?: CorePaymentStore | null): boolean {
  return stoppedVanish(id, store) !== null && stopped.get(id)?.neverSent === true;
}

/**
 * Removes Vanish `id` from this phone, on the person's tap, when it is held
 * stopped and was never sent. Nothing is signed or sent, and nothing is asked
 * of the chain: nothing of it was ever mined. False when it may not be
 * discarded; then nothing is removed.
 */
export function discardVanish(kit: Pick<Kit, 'store'>, id: string): boolean {
  if (moving.has(id) || !discardableVanish(id, kit.store)) {
    return false;
  }
  kit.store.remove(id);
  forgetShared(id);
  return true;
}

function savedNeverSent(id: string, store?: CorePaymentStore | null): boolean {
  try {
    return refusedMarks(store)?.refusedNeverSent(id) === true;
  } catch {
    return false;
  }
}

/** Why Vanish `id` was refused, as saved beside it; null when it was not. */
export function savedRefusal(id: string, store?: CorePaymentStore | null): string | null {
  const marks = refusedMarks(store);
  if (!marks) {
    return null;
  }
  let reason: string | null;
  try {
    reason = marks.refusedReason(id);
  } catch {
    return null;
  }
  return reason === null ? null : reason || STOPPED_TEXT;
}

/** A payment the node took and has not mined: since which tip, with how many attempts, as of which tip. */
type Unmined = { since: number; attempts: number; tip: number };
const unmined = new Map<string, Unmined>();

/**
 * Notes that payment `id` is sent and in no block at tip `tip`, with
 * `attempts` attempts, and says whether it is stuck: `STUCK_BLOCKS` blocks
 * went by since it was first seen so. With `newAttemptRestarts` (a payment
 * with an account nonce), a new attempt, such as a cancel, counts again from
 * here. Kept in memory: after a restart it counts from the first move.
 */
export function noteUnmined(id: string, attempts: number, tip: number, newAttemptRestarts: boolean): boolean {
  const known = unmined.get(id);
  const wasStuck = known !== undefined && known.tip - known.since >= STUCK_BLOCKS;
  const fresh = !known || tip < known.since || (newAttemptRestarts && known.attempts !== attempts);
  const next = fresh ? { since: tip, attempts, tip } : { since: known.since, attempts, tip: Math.max(tip, known.tip) };
  unmined.set(id, next);
  const stuck = next.tip - next.since >= STUCK_BLOCKS;
  if (stuck !== wasStuck) {
    notify();
  }
  return stuck;
}

/** Payment `id` is in a block, final, or not sent: it is not waiting for one. */
export function noteNotUnmined(id: string) {
  const known = unmined.get(id);
  if (known && unmined.delete(id) && known.tip - known.since >= STUCK_BLOCKS) {
    notify();
  }
}

/**
 * The Summons and Claims last seen needing a new proof while their coin was
 * already taken by another transaction (`advance` finds it on every move).
 * Kept in memory only, and set again or cleared by each move: a reorg, or a
 * node that read the markers wrong, never stops a Summon for good.
 */
const spentElsewhere = new Set<string>();

/** Notes what the last move of payment `id` found about its coin being taken by another transaction. */
export function noteSpentElsewhere(id: string, spent: boolean) {
  const changed = spent ? !spentElsewhere.has(id) : spentElsewhere.has(id);
  if (spent) {
    spentElsewhere.add(id);
  } else {
    spentElsewhere.delete(id);
  }
  if (changed) {
    notify();
  }
}

/** Whether the last move of Summon or Claim `id` found its coin taken by another transaction. */
export function isSpentElsewhere(id: string): boolean {
  return spentElsewhere.has(id);
}

/** How Home lists a Summon or Claim whose coin another of its transactions already took. */
export const SPENT_ELSEWHERE_STEP_TEXT = 'Already summoned. Open it to discard.';

/**
 * Removes Summon or Claim `id` from this phone, on the person's tap, when its
 * last move found its coin taken by another transaction and none of its own
 * attempts at the node: nothing of it can land. False otherwise; then nothing
 * is removed.
 */
export function discardSpentElsewhere(kit: Pick<Kit, 'store'>, id: string): boolean {
  const kind = kindOfId(id);
  if ((kind !== 'summon' && kind !== 'claim') || moving.has(id) || !spentElsewhere.has(id)) {
    return false;
  }
  kit.store.remove(id);
  spentElsewhere.delete(id);
  forgetShared(id);
  return true;
}

/** Whether payment `id` was last seen sent and not mined for `STUCK_BLOCKS` blocks. */
export function isStuck(id: string): boolean {
  const known = unmined.get(id);
  return known !== undefined && known.tip - known.since >= STUCK_BLOCKS;
}

/**
 * The attempts that are cancels (a send of 1 wei to the payment's own
 * account with its nonce), by transaction hash. One that lands means the
 * payment did not happen. Kept in a small file so it holds after a restart.
 * Hashes only, nothing secret.
 */
let cancelFile: JsonFile = jsonFile('payments-cancels.json');
let cancels: Set<string> | null = null;

function cancelHashes(): Set<string> {
  if (!cancels) {
    const raw = cancelFile.read();
    cancels = new Set(Array.isArray(raw) ? raw.filter((hash): hash is string => typeof hash === 'string') : []);
  }
  return cancels;
}

function saveCancels() {
  void cancelFile.write([...cancelHashes()]).catch(() => {
    // Kept in memory; the next cancel writes the file again.
  });
}

/** Remembers that the attempt `hash` is a cancel. */
export function markCancel(hash: string) {
  cancelHashes().add(hash.toLowerCase());
  saveCancels();
}

/** Forgets a cancel that was never sent. */
export function unmarkCancel(hash: string) {
  if (cancelHashes().delete(hash.toLowerCase())) {
    saveCancels();
  }
}

/** Whether the attempt `hash` is a cancel. */
export function isCancel(hash: string): boolean {
  return cancelHashes().has(hash.toLowerCase());
}

/** Whether the newest attempt of `sequence` is a cancel still waiting for a block. */
export function cancelWaiting(sequence: CorePaymentSequence | null): boolean {
  try {
    const record = sequence?.record();
    const newest = record?.attempts?.[record.attempts.length - 1];
    return !!record && !!newest && stepName(record.step) === 'Sent' && isCancel(bytesToHex(newest.transactionHash));
  } catch {
    return false;
  }
}

/** Starts the cancels again from `next` (or the real file); for tests. */
export function resetCancels(next?: JsonFile) {
  cancelFile = next ?? jsonFile('payments-cancels.json');
  cancels = null;
}

/** How Home lists a payment the node took and has not mined in `STUCK_BLOCKS` blocks. */
export function notMinedStepText(kind: SavedKind): string {
  return kind === 'vanish' ? `${NOT_MINED_LABEL}. The Phantom Key holds nothing yet.` : `${NOT_MINED_LABEL}.`;
}

/** How Home lists a Vanish held stopped. */
export const STOPPED_TEXT = 'Stopped, not enough GHOST. Open it to cancel.';

/** How Home lists a Vanish the node's check refused, never sent. */
export const REFUSED_STOPPED_TEXT = 'Stopped, the test node would not take it. Open it to discard.';

/** Asks the next screen of its kind to open payment `id`. */
export function reopenPayment(id: string) {
  reopened = id;
}

/** The payment Home asked to open, if it is of one of these kinds. */
export function takeReopened(kinds: readonly SavedKind[]): string | null {
  const id = reopened;
  if (id && kinds.some((kind) => id.startsWith(`${kind}-`))) {
    reopened = null;
    return id;
  }
  return null;
}

/**
 * Runs one move of payment `id`, unless another move of it is running (Home
 * and its screen both move payments): then nothing, and null.
 */
export async function moveAlone<T>(id: string, move: () => Promise<T>): Promise<T | null> {
  if (moving.has(id)) {
    return null;
  }
  moving.add(id);
  try {
    return await move();
  } finally {
    moving.delete(id);
    notify();
  }
}

export function kindOfId(id: string): SavedKind | null {
  const kind = id.split('-')[0];
  return kind === 'vanish' || kind === 'summon' || kind === 'claim' || kind === 'send' ? kind : null;
}

/** The amount the payment moves, from its saved details. */
export function paymentAmountWei(sequence: CorePaymentSequence): bigint | null {
  try {
    const details = decodeDetails(sequence.record().intent.details);
    return details ? BigInt(details.amountWei) : null;
  } catch {
    return null;
  }
}

function paymentAt(sequence: CorePaymentSequence, id: string): number {
  try {
    const details = decodeDetails(sequence.record().intent.details);
    if (details) {
      return details.at;
    }
  } catch {
    // The id holds the time too.
  }
  return idTime(id);
}

/** A payment still going, as Home lists it. */
export type PendingPayment = {
  id: string;
  kind: SavedKind;
  amountWei: string | null;
  at: number;
  status: PaymentStatus;
  /** Set while the core still holds the Vanish's new key. */
  held: HeldStep | null;
  /** Saved for another chain than this build's: listed, never moved. */
  otherNetwork: boolean;
  /** The step it is at, in words. */
  stepText: string;
};

function savedOnOtherChain(
  sequence: CorePaymentSequence,
  genesisHash: string | null = defaultGenesisHash(buildNetwork.chainId),
): boolean {
  try {
    return onOtherChain(sequence.record(), buildNetwork.chainId, genesisHash);
  } catch {
    return false;
  }
}

export function heldStepText(step: HeldStep): string {
  return step === 'card' ? 'Put the Phantom Key on a card' : 'Write down the Phantom Key';
}

/**
 * Every saved send, Vanish, Summon and Claim not settled or failed yet, newest
 * first. A Vanish still waiting for its key to be written down shows only
 * while the core holds that key. A send reads queued until the node holds it.
 */
export function pendingPayments(
  kit: Kit | null,
  genesisHash: string | null = defaultGenesisHash(buildNetwork.chainId),
): PendingPayment[] {
  if (!kit) {
    return [];
  }
  let ids: string[];
  try {
    ids = kit.store.list();
  } catch {
    return [];
  }
  const pending: PendingPayment[] = [];
  for (const id of ids) {
    const kind = kindOfId(id);
    if (!kind) {
      continue;
    }
    const sequence = openShared(kit, id);
    if (!sequence) {
      continue;
    }
    const step = sequence.step();
    const status = statusOfStep(step);
    if (isFinal(status)) {
      continue;
    }
    const keyStep = kind === 'vanish' ? (heldVanish(id)?.step ?? null) : null;
    if (stepName(step) === 'Prepared' && !keyStep) {
      continue;
    }
    const amount = paymentAmountWei(sequence);
    const otherNetwork = savedOnOtherChain(sequence, genesisHash);
    pending.push({
      id,
      kind,
      amountWei: amount === null ? null : amount.toString(),
      at: paymentAt(sequence, id),
      status,
      held: keyStep,
      otherNetwork,
      stepText: otherNetwork
        ? OTHER_NETWORK_TEXT
        : stoppedVanish(id, kit.store) !== null
          ? discardableVanish(id, kit.store)
            ? REFUSED_STOPPED_TEXT
            : STOPPED_TEXT
          : keyStep
            ? heldStepText(keyStep)
            : isSpentElsewhere(id)
              ? SPENT_ELSEWHERE_STEP_TEXT
            : stepName(step) === 'Sent' && isStuck(id)
              ? notMinedStepText(kind)
              : kind === 'send'
              ? sendStatusLabel(sendStatusOf(step, hasReached(id)))
              : statusLabel(status, kind),
    });
  }
  return pending.sort((a, b) => b.at - a.at);
}

/** Clears everything kept here; for tests. */
export function resetPending() {
  spentElsewhere.clear();
  held = null;
  reopened = null;
  sequences.clear();
  moving.clear();
  stopped.clear();
  unmined.clear();
}
