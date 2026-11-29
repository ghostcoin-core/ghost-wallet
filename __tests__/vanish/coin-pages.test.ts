// Finding a Phantom Key's coins from the node's coin tree pages, through the
// real JSON-RPC client (lib/vanish/node.ts) against a fake node that answers
// in the shapes of Ghost's node (internal/ethapi/ghosttree.go and
// ghostbuckets.go): every number a hex quantity, every call as of an anchor
// block hash. The native core's hashing is covered by core/tests/coin_tree_check.rs;
// here a fake core with the same signatures stands in for it.
import { createHash } from 'crypto';

import { lookUpKey, proveReveal } from '../../lib/vanish/actions';
import {
  coinPagesFileName,
  devicePageCache,
  MISMATCH_TEXT,
  NO_PAGES_TEXT,
  PAGE_SET,
  pageSetsFor,
  OTHER_CHAIN_TEXT,
  readCoinTree,
  readCoinTreeFrom,
  readSavedPages,
  SAVED_PAGES_VERSION,
  type PageCache,
  type PagesCore,
  type SavedPages,
} from '../../lib/vanish/coin-pages';
import type { JsonFile } from '../../lib/storage';
import { failureReason } from '../../lib/node/failure-reason';
import { failedNodeUrl } from '../../lib/node/rpc';
import { NOTE_BYTES, parseBucket, parsePage, vanishNode } from '../../lib/vanish/node';
import type { PaymentKit } from '../../lib/vanish/use-payment';
import { buildNetwork } from '../../lib/network/build-network';
import type { CoinLeaf, CoreCoinPage, VanishBindings } from '../../modules/ghost-core';
import { bytesToHex } from '../../modules/ghost-core/account-lookup';

const URL = 'http://node.test:8545';
const TIP = 1_000_000;
const PAGE = 4096;
const OURS = 'synthetic phantom key words for this test only';
/** The fake key's lookup tags: its numbers 0 to 15. */
const OUR_TAGS = Array.from({ length: 16 }, (_, number) => 0xa0b000 + number * 0x011111);

const hex32 = (n: number, salt = 0) => `0x${(salt * 0x1000000 + n).toString(16).padStart(64, '0')}`;
const sha = (parts: string[]) => `0x${createHash('sha256').update(parts.join('|')).digest('hex')}`;
const tagOf = (note: string) => parseInt(note.slice(2, 8), 16);
/** A version-3 note of 380 bytes, its lookup tag first. */
const noteWith = (tag: number, filler: string) => `0x${tag.toString(16).padStart(6, '0')}${filler.repeat(377)}`;

function bucketBits(n: number): number {
  return n < 2 * PAGE ? 0 : Math.min(24, Math.floor(Math.log2(n / PAGE)));
}

// --- The fake core: the page and tree "hash" is SHA-256 of the parts in order.

const pageRootOf = (leaves: string[]) => sha(leaves);
const treeRootOf = (roots: string[]) => sha(['tree', ...roots]);
const hexOf = (bytes: ArrayBuffer) => bytesToHex(new Uint8Array(bytes));

function fakeCore() {
  return {
    checkCoinPages: jest.fn((roots: ArrayBuffer[], pages: CoreCoinPage[], header: ArrayBuffer) => {
      const listed = roots.map(hexOf);
      if (treeRootOf(listed) !== hexOf(header)) {
        throw new Error('Mismatch: the page roots do not make the block root');
      }
      for (const page of pages) {
        if (pageRootOf(page.leaves.map(hexOf)) !== listed[page.page]) {
          throw new Error('Mismatch: a page does not make its root');
        }
      }
    }),
    noteBucketBits: jest.fn((n: bigint) => bucketBits(Number(n))),
    keyNoteBuckets: jest.fn((key: string, n: bigint) => {
      expect(key).toBe(OURS);
      const bits = bucketBits(Number(n));
      return { bits, prefixes: [...new Set(OUR_TAGS.map((tag) => tag >> (24 - bits)))] };
    }),
    keyBucketPositions: jest.fn((key: string, notes: { position: number; note: ArrayBuffer }[]) =>
      key === OURS ? notes.filter((n) => OUR_TAGS.includes(tagOf(hexOf(n.note)))).map((n) => n.position).sort((a, b) => a - b) : [],
    ),
  } satisfies PagesCore;
}

/** The fake core's lookup: the key's coin is a leaf whose note carries one of its tags. */
function found(leaves: CoinLeaf[]) {
  return leaves.some((leaf) => OUR_TAGS.includes(tagOf(hexOf(leaf.note)))) ? 'found' : 'not-found';
}

// --- The fake node.

type Entry = { leaf: string; note: string; salt?: string };

function treeOf(count: number, ours: number[] = []): Entry[] {
  return Array.from({ length: count }, (_, i) => ({
    leaf: hex32(i + 1),
    // Other notes' tags never collide with the key's.
    note: ours.includes(i) ? noteWith(OUR_TAGS[ours.indexOf(i)], '11') : noteWith((i * 7919) % 0x900000, '22'),
    ...(i % 3 === 0 ? {} : { salt: `0x${'33'.repeat(16)}` }),
  }));
}

type Call = { method: string; params: unknown[] };

function fakeNode(
  initial: Entry[],
  options: {
    tamperPage?: number;
    /** A page sent with its genuine leaves but every note zeroed: no root covers notes. */
    zeroNotesPage?: number;
    wrongRoot?: boolean;
    noGhost?: boolean;
    markers?: string[];
    chainId?: bigint;
    genesisHash?: string;
    down?: boolean;
    url?: string;
  } = {},
) {
  let entries = initial;
  const requests: Call[][] = [];
  const anchorHash = hex32(TIP, 7);
  const genesisHash = options.genesisHash ?? hex32(0, 3);
  const q = (n: number) => `0x${n.toString(16)}`;
  const pageCount = () => Math.ceil(entries.length / PAGE);
  const pageEntries = (page: number) => entries.slice(page * PAGE, (page + 1) * PAGE);
  const roots = () => Array.from({ length: pageCount() }, (_, p) => pageRootOf(pageEntries(p).map((e) => e.leaf)));

  function answer({ method, params }: Call): { result?: unknown; error?: { code: number; message: string } } {
    const refuse = (message: string) => ({ error: { code: -32602, message } });
    if (method.startsWith('ghost_')) {
      if (options.noGhost) {
        return { error: { code: -32601, message: `the method ${method} does not exist/is not available` } };
      }
      if (params[0] === 'coin-markers') {
        // The marker list's shape: pages of 32-byte markers, with no page roots.
        const markers = options.markers ?? [];
        if (params[1] !== '0x0' || params[params.length - 1] !== anchorHash) {
          return refuse('unexpected tree or anchor');
        }
        if (method === 'ghost_getPageRoots') {
          return refuse('a list of spent markers has no page roots: coin-markers');
        }
        if (method === 'ghost_getTreePage') {
          const page = parseInt(params[2] as string, 16);
          const onPage = markers.slice(page * PAGE, (page + 1) * PAGE);
          return { result: { count: q(onPage.length), markers: onPage } };
        }
        return refuse('the marker list serves pages only');
      }
      if (params[0] !== 'coin' || params[1] !== '0x0' || params[params.length - 1] !== anchorHash) {
        return refuse('unexpected tree or anchor');
      }
    }
    switch (method) {
      case 'eth_chainId':
        return { result: q(Number(options.chainId ?? buildNetwork.chainId)) };
      case 'eth_getBlockByNumber': {
        const height = params[0] === 'latest' ? TIP : parseInt(params[0] as string, 16);
        const coinTreeRoot = options.wrongRoot ? hex32(1, 9) : treeRootOf(roots());
        const hash = height === TIP ? anchorHash : height === 0 ? genesisHash : hex32(height, 3);
        return { result: { number: q(height), hash, baseFeePerGas: '0x7', coinTreeRoot, transactions: [] } };
      }
      case 'ghost_getPageRoots':
        return { result: roots() };
      case 'ghost_getPageSet': {
        const pages = (params[2] as string[]).map((page) => parseInt(page, 16));
        const count = pageCount();
        const every = count <= PAGE_SET;
        const ascending = pages.every((page, i) => i === 0 || page > pages[i - 1]);
        if (every ? pages.length !== count || !ascending : pages.length !== PAGE_SET || !ascending || pages.some((p) => p >= count)) {
          return refuse('a page set is every page of a small tree, or 8 distinct ascending pages');
        }
        return {
          result: pages.map((page) => ({
            kind: 'coin',
            treeIndex: '0x0',
            page: q(page),
            filled: q(pageEntries(page).length),
            entries: pageEntries(page).map((entry, i) =>
              page === options.tamperPage && i === 5
                ? { ...entry, leaf: hex32(99_999) }
                : page === options.zeroNotesPage
                  ? { ...entry, note: `0x${'00'.repeat(380)}` }
                  : entry,
            ),
          })),
        };
      }
      case 'ghost_getNoteBucket': {
        const bits = parseInt(params[2] as string, 16);
        const prefix = parseInt(params[3] as string, 16);
        if (bits !== bucketBits(entries.length) || prefix >= 2 ** bits) {
          return refuse('wrong bucket bits or prefix');
        }
        const inBucket = entries
          .map((entry, position) => ({ ...entry, position: q(position) }))
          .filter((entry) => tagOf(entry.note) >> (24 - bits) === prefix);
        return { result: { kind: 'coin', treeIndex: '0x0', bits: q(bits), prefix: q(prefix), count: q(inBucket.length), entries: inBucket } };
      }
      default:
        return refuse(`the fake node does not serve ${method}`);
    }
  }

  const fetchImpl = jest.fn(async (_url: string, init: RequestInit) => {
    const calls = JSON.parse(init.body as string) as (Call & { id: number })[];
    requests.push(calls.map(({ method, params }) => ({ method, params })));
    if (options.down) {
      throw new Error('Network request failed');
    }
    return { ok: true, status: 200, json: async () => calls.map((call) => ({ jsonrpc: '2.0', id: call.id, ...answer(call) })) } as Response;
  });

  return {
    node: vanishNode(options.url ?? URL, fetchImpl),
    requests,
    methods: () => requests.flat().map((call) => call.method),
    grow(more: Entry[]) {
      entries = [...entries, ...more];
    },
    bodies: () => JSON.stringify(requests),
  };
}

function memoryCache(): PageCache & { saved: SavedPages | null; saves: number } {
  const cache = {
    saved: null as SavedPages | null,
    saves: 0,
    load: () => cache.saved,
    save(saved: SavedPages) {
      cache.saved = saved;
      cache.saves += 1;
    },
  };
  return cache;
}

/** The cache as the app finds it after a restart: read back from the saved file. */
function afterRestart(before: { saved: SavedPages | null }) {
  const cache = memoryCache();
  cache.saved = readSavedPages(JSON.parse(JSON.stringify(before.saved)));
  return cache;
}

function noBlockScan(methods: string[]) {
  expect(methods).not.toContain('eth_getBlockReceipts');
  expect(methods).not.toContain('eth_getRawTransactionByHash');
}

describe("finding a key's coins from the node's coin tree pages", () => {
  it('finds a coin among 10,000 leaves on a chain of 1,000,000 blocks in at most 4 round trips, with no block read', async () => {
    const leaves = treeOf(10_000, [9_500]);
    const fake = fakeNode(leaves);
    const core = fakeCore();
    const { tree, tip } = await readCoinTree(core, fake.node, memoryCache(), { keyText: OURS });

    expect(found(tree.leaves)).toBe('found');
    expect(tip).toBe(TIP);
    expect(tree.height).toBe(TIP);
    expect(fake.requests.length).toBeLessThanOrEqual(4);
    noBlockScan(fake.methods());
    // Only the anchor's header and block 0 (for genesis keying): never a block scan.
    expect(fake.requests.flat().filter((call) => call.method === 'eth_getBlockByNumber')).toEqual([
      { method: 'eth_getBlockByNumber', params: ['latest', false] },
      { method: 'eth_getBlockByNumber', params: ['0x0', false] },
    ]);
    // Above 8,192 notes: the key's buckets (one batch), then the pages.
    expect(fake.methods()).toContain('ghost_getNoteBucket');
    // Three pages hold 8,193 to 12,288 notes: one bucket bit whatever the last page holds.
    expect(core.keyNoteBuckets.mock.results[0].value.bits).toBe(1);
    expect(fake.requests.flat().filter((call) => call.method === 'ghost_getNoteBucket').length).toBe(1);
    // The leaves come in position order, with their notes and salts.
    expect(tree.leaves).toHaveLength(10_000);
    expect(hexOf(tree.leaves[9_500].commitment)).toBe(leaves[9_500].leaf);
    expect(tree.leaves[0].salt).toBeUndefined();
    expect(hexOf(tree.leaves[1].salt as ArrayBuffer)).toBe(leaves[1].salt);
    expect(tree.complete).toBe(true);
    // Every page fetched was checked against the header's root.
    expect(core.checkCoinPages).toHaveBeenCalled();
    // No request names the key's coin, its leaf or its position.
    expect(fake.bodies()).not.toContain(leaves[9_500].leaf);
    expect(fake.bodies()).not.toContain(leaves[9_500].note);
    expect(fake.bodies()).not.toContain('0x251c');
  });

  it('makes at most 2 round trips for a second lookup on an unchanged chain', async () => {
    const fake = fakeNode(treeOf(10_000, [9_500]));
    const cache = memoryCache();
    await readCoinTree(fakeCore(), fake.node, cache, { keyText: OURS });
    fake.requests.length = 0;

    const core = fakeCore();
    const { tree } = await readCoinTree(core, fake.node, cache, { keyText: OURS });
    expect(found(tree.leaves)).toBe('found');
    expect(fake.requests.length).toBeLessThanOrEqual(2);
    expect(fake.methods()).toEqual(['eth_getBlockByNumber', 'eth_getBlockByNumber', 'ghost_getPageRoots']);
    // The roots are still checked against this header.
    expect(core.checkCoinPages).toHaveBeenCalledTimes(1);
  });

  it('keeps full pages and reads only the page whose root changed', async () => {
    const fake = fakeNode(treeOf(10_000, [9_500]));
    const cache = memoryCache();
    await readCoinTree(fakeCore(), fake.node, cache, { complete: true });
    fake.grow(treeOf(10_003).slice(10_000));
    fake.requests.length = 0;

    const core = fakeCore();
    const { tree } = await readCoinTree(core, fake.node, cache, { complete: true });
    expect(tree.leaves).toHaveLength(10_003);
    expect(fake.requests.length).toBe(3);
    // Only the new last page was checked; the kept full pages stay as they were.
    const checked = core.checkCoinPages.mock.calls.flatMap(([, pages]) => pages.map((page) => page.page));
    expect(checked).toEqual([2]);
    expect(cache.saved?.pages.map((page) => page.filled)).toEqual([PAGE, PAGE, 10_003 - 2 * PAGE]);
  });

  it('reads the whole tree as pages below 8,192 notes, with no bucket', async () => {
    const fake = fakeNode(treeOf(5_000, [4_200]));
    const core = fakeCore();
    const { tree } = await readCoinTree(core, fake.node, memoryCache(), { keyText: OURS });
    expect(found(tree.leaves)).toBe('found');
    expect(fake.methods()).not.toContain('ghost_getNoteBucket');
    expect(core.keyNoteBuckets).not.toHaveBeenCalled();
    expect(fake.requests.flat().find((call) => call.method === 'ghost_getPageSet')?.params[2]).toEqual(['0x0', '0x1']);
    expect(fake.requests.length).toBeLessThanOrEqual(3);
  });

  it('asks a large tree for 8 pages, the wanted one among decoys, never a single page', async () => {
    const fake = fakeNode(treeOf(40_000, [33_000]));
    const cache = memoryCache();
    const { tree } = await readCoinTree(fakeCore(), fake.node, cache, { keyText: OURS });
    expect(found(tree.leaves)).toBe('found');
    expect(tree.complete).toBe(false);
    const sets = fake.requests.flat().filter((call) => call.method === 'ghost_getPageSet');
    expect(sets).toHaveLength(1);
    const pages = (sets[0].params[2] as string[]).map((page) => parseInt(page, 16));
    expect(new Set(pages).size).toBe(PAGE_SET);
    expect(pages).toContain(Math.floor(33_000 / PAGE));
    expect([...pages].sort((a, b) => a - b)).toEqual(pages);
    expect(fake.requests.length).toBeLessThanOrEqual(4);

    // A proof needs every leaf: the rest is read in sets of 8, the kept pages not again.
    fake.requests.length = 0;
    const whole = await readCoinTree(fakeCore(), fake.node, cache, { keyText: OURS, complete: true });
    expect(whole.tree.leaves).toHaveLength(40_000);
    expect(whole.tree.complete).toBe(true);
    for (const call of fake.requests.flat().filter((c) => c.method === 'ghost_getPageSet')) {
      expect(call.params[2]).toHaveLength(PAGE_SET);
    }
  });

  it('reads every page when the buckets find nothing', async () => {
    const fake = fakeNode(treeOf(40_000));
    const { tree } = await readCoinTree(fakeCore(), fake.node, memoryCache(), { keyText: OURS });
    expect(found(tree.leaves)).toBe('not-found');
    expect(tree.complete).toBe(true);
    expect(fake.methods()).toContain('ghost_getNoteBucket');
  });

  it("reads a card key's tree (no lookup tags in JavaScript) as every page", async () => {
    const fake = fakeNode(treeOf(10_000, [9_500]));
    const { tree } = await readCoinTree(fakeCore(), fake.node, memoryCache(), { keyText: null });
    expect(tree.leaves).toHaveLength(10_000);
    expect(fake.methods()).not.toContain('ghost_getNoteBucket');
  });

  it("refuses a page whose leaves do not match its root, and keeps none of the node's data", async () => {
    const leaves = treeOf(10_000, [9_500]);
    const cache = memoryCache();
    const bad = fakeNode(leaves, { tamperPage: 2 });
    await expect(readCoinTree(fakeCore(), bad.node, cache, { keyText: OURS })).rejects.toThrow(MISMATCH_TEXT);
    expect(cache.saves).toBe(0);
    noBlockScan(bad.methods());

    // The next node's honest pages are found as usual.
    const good = fakeNode(leaves);
    const { tree } = await readCoinTree(fakeCore(), good.node, cache, { keyText: OURS });
    expect(found(tree.leaves)).toBe('found');
  });

  it("refuses page roots that do not match the header's coinTreeRoot", async () => {
    const cache = memoryCache();
    const fake = fakeNode(treeOf(5_000, [10]), { wrongRoot: true });
    await expect(readCoinTree(fakeCore(), fake.node, cache, {})).rejects.toThrow(MISMATCH_TEXT);
    expect(cache.saves).toBe(0);
  });

  it('refuses kept pages when the header no longer matches their roots', async () => {
    const cache = memoryCache();
    await readCoinTree(fakeCore(), fakeNode(treeOf(5_000, [10])).node, cache, {});
    const moved = fakeNode(treeOf(5_000, [10]), { wrongRoot: true });
    await expect(readCoinTree(fakeCore(), moved.node, cache, {})).rejects.toThrow(MISMATCH_TEXT);
  });

  it('says plainly when the node does not serve tree pages, and never reads blocks instead', async () => {
    const fake = fakeNode(treeOf(100), { noGhost: true });
    await expect(readCoinTree(fakeCore(), fake.node, memoryCache(), { keyText: OURS })).rejects.toThrow(NO_PAGES_TEXT);
    expect(NO_PAGES_TEXT).not.toMatch(/0x/);
    expect(MISMATCH_TEXT).not.toMatch(/0x/);
    noBlockScan(fake.methods());
  });

  it('refuses a page the node laid out wrong', async () => {
    // Page 0 of two pages must be full.
    const fake = fakeNode(treeOf(5_000));
    const node = { ...fake.node, pageSets: async () => [[{ page: 0, filled: 99, entries: treeOf(99) }]] };
    await expect(readCoinTree(fakeCore(), node, memoryCache(), {})).rejects.toThrow(/malformed/);
  });
});

describe('version-3 coin pages: 380-byte notes', () => {
  const page = (note: string) => ({
    kind: 'coin',
    treeIndex: '0x0',
    page: '0x0',
    filled: '0x1',
    entries: [{ leaf: hex32(1), note, salt: `0x${'33'.repeat(16)}` }],
  });
  const bucket = (note: string) => ({
    kind: 'coin',
    treeIndex: '0x0',
    bits: '0x1',
    prefix: '0x0',
    entries: [{ leaf: hex32(1), note, position: '0x2' }],
  });
  const v3 = noteWith(0x123456, 'ab');
  const v2 = `0x${'12'.repeat(156)}`;

  it("reads the node's 380-byte notes, as Ghost version 3 serves them", () => {
    expect(NOTE_BYTES).toBe(380);
    expect((v3.length - 2) / 2).toBe(380);
    expect(parsePage(page(v3), 0, 0).entries[0]).toEqual({ leaf: hex32(1), note: v3, salt: `0x${'33'.repeat(16)}` });
    expect(parseBucket(bucket(v3), 0, 1, 0).entries[0]).toEqual({ leaf: hex32(1), note: v3, position: 2 });
    // A reveal's 156-byte remainder note, served zero-padded to 380 bytes.
    const padded = `${v2}${'00'.repeat(224)}`;
    expect(parsePage(page(padded), 0, 0).entries[0].note).toBe(padded);
  });

  it('refuses a version-2 note of 156 bytes, and a note one byte short or long', () => {
    for (const note of [v2, v3.slice(0, -2), `${v3}00`]) {
      expect(() => parsePage(page(note), 0, 0)).toThrow(/malformed coin note/);
      expect(() => parseBucket(bucket(note), 0, 1, 0)).toThrow(/malformed coin note/);
    }
  });

  it('finds a coin on a node serving 380-byte notes, and refuses a node still serving 156-byte ones', async () => {
    const leaves = treeOf(100, [42]);
    const fake = fakeNode(leaves);
    const { tree } = await readCoinTree(fakeCore(), fake.node, memoryCache(), { keyText: OURS });
    expect(found(tree.leaves)).toBe('found');
    expect(tree.leaves[42].note.byteLength).toBe(380);

    const old = leaves.map((entry) => ({ ...entry, note: `0x${entry.note.slice(2, 2 + 2 * 156)}` }));
    await expect(readCoinTree(fakeCore(), fakeNode(old).node, memoryCache(), { keyText: OURS })).rejects.toThrow(/malformed/);
  });
});

describe('trying the next node when one is refused', () => {
  const CHAIN = buildNetwork.chainId;

  it('reads the next node when a page does not match its root, and keeps only what checked out', async () => {
    const leaves = treeOf(10_000, [9_500]);
    const cache = memoryCache();
    const bad = fakeNode(leaves, { tamperPage: 2 });
    const good = fakeNode(leaves);
    const { tree, node } = await readCoinTreeFrom(fakeCore(), [bad.node, good.node], cache, CHAIN, { keyText: OURS });
    expect(node).toBe(good.node);
    expect(found(tree.leaves)).toBe('found');
    expect(cache.saves).toBe(1);
    // The kept pages are the good node's.
    expect(cache.saved?.pages.find((page) => page.page === 2)?.leaves[5]).toBe(leaves[2 * PAGE + 5].leaf);
    // The next node was asked its chain before its pages were used.
    expect(good.methods()[0]).toBe('eth_chainId');
    noBlockScan([...bad.methods(), ...good.methods()]);
  });

  it("reads the next node when the page roots do not match the header's coinTreeRoot", async () => {
    const cache = memoryCache();
    const bad = fakeNode(treeOf(5_000, [10]), { wrongRoot: true });
    const good = fakeNode(treeOf(5_000, [10]));
    const { node } = await readCoinTreeFrom(fakeCore(), [bad.node, good.node], cache, CHAIN, {});
    expect(node).toBe(good.node);
    expect(cache.saves).toBe(1);
  });

  it('reads the next node when one does not serve pages or does not answer', async () => {
    const leaves = treeOf(5_000, [10]);
    const none = fakeNode(leaves, { noGhost: true });
    const down = fakeNode(leaves, { down: true });
    const good = fakeNode(leaves);
    const { node } = await readCoinTreeFrom(fakeCore(), [none.node, down.node, good.node], memoryCache(), CHAIN, {});
    expect(node).toBe(good.node);
  });

  it('never uses a next node on another chain, and says why the first node was refused', async () => {
    const leaves = treeOf(5_000, [10]);
    const cache = memoryCache();
    const bad = fakeNode(leaves, { tamperPage: 0 });
    const elsewhere = fakeNode(leaves, { chainId: CHAIN + 1n });
    await expect(readCoinTreeFrom(fakeCore(), [bad.node, elsewhere.node], cache, CHAIN, {})).rejects.toThrow(MISMATCH_TEXT);
    expect(elsewhere.methods()).toEqual(['eth_chainId']);
    expect(cache.saves).toBe(0);
    expect(OTHER_CHAIN_TEXT).not.toMatch(/0x/);
  });

  it('names the node whose pages were refused, and the backup node when it times out', async () => {
    const leaves = treeOf(5_000, [10]);
    const SETTINGS = 'http://settings.test:8545';
    const BACKUP = 'http://backup.test:8545';
    const bad = fakeNode(leaves, { url: SETTINGS, tamperPage: 0 });
    const down = fakeNode(leaves, { url: BACKUP, down: true });
    const refused = await readCoinTreeFrom(fakeCore(), [bad.node, down.node], memoryCache(), CHAIN, {}).catch((error: unknown) => error);
    expect(refused).toEqual(new Error(MISMATCH_TEXT));
    expect(failedNodeUrl(refused)).toBe(SETTINGS);

    // A backup node read first (the Settings node not in the list) is the one named.
    const backup = vanishNode(BACKUP, async () => {
      throw new Error('the request timed out');
    });
    const timedOut = await readCoinTreeFrom(fakeCore(), [backup], memoryCache(), CHAIN, {}).catch((error: unknown) => error);
    expect(failedNodeUrl(timedOut)).toBe(BACKUP);
    expect(failureReason(timedOut, SETTINGS)).toMatch(/^Can't reach the test node at http:\/\/backup\.test:8545\./);
  });

  it("does not ask the next node when the first one's pages check out", async () => {
    const leaves = treeOf(5_000, [10]);
    const first = fakeNode(leaves);
    const next = fakeNode(leaves);
    const { node } = await readCoinTreeFrom(fakeCore(), [first.node, next.node], memoryCache(), CHAIN, {});
    expect(node).toBe(first.node);
    expect(next.requests).toHaveLength(0);
  });
});

describe('page sets and kept pages', () => {
  it('asks a small tree for every page and a large one for 8 distinct ascending pages', () => {
    expect(pageSetsFor([1], 3)).toEqual([[0, 1, 2]]);
    expect(pageSetsFor([], 3)).toEqual([]);
    const [set] = pageSetsFor([40], 100, () => 0.999);
    expect(set).toHaveLength(8);
    expect(set).toContain(40);
    expect(new Set(set).size).toBe(8);
    expect([...set].sort((a, b) => a - b)).toEqual(set);
    expect(pageSetsFor([0, 1, 2, 3, 4, 5, 6, 7, 8], 20, () => 0)).toEqual([
      [0, 1, 2, 3, 4, 5, 6, 7],
      [0, 1, 2, 3, 4, 5, 6, 8],
    ]);
  });

  it('reads back what it saved and nothing else', () => {
    const genesisHash = hex32(10, 4);
    const saved: SavedPages = {
      version: SAVED_PAGES_VERSION,
      genesisHash,
      roots: [hex32(1)],
      pages: [
        {
          page: 0,
          root: hex32(1),
          filled: 2,
          leaves: [hex32(2), hex32(3)],
          payload: { source: URL, notes: [noteWith(1, '00'), noteWith(2, '00')], salts: [null, `0x${'33'.repeat(16)}`] },
        },
      ],
    };
    expect(readSavedPages(JSON.parse(JSON.stringify(saved)))).toEqual(saved);
    expect(readSavedPages(null)).toBeNull();
    expect(readSavedPages({ version: SAVED_PAGES_VERSION, genesisHash, roots: ['nope'], pages: [] })).toBeNull();
    expect(readSavedPages({ ...saved, genesisHash: 'nope' })).toBeNull();
    expect(readSavedPages({ ...saved, genesisHash: undefined })).toBeNull();
    expect(readSavedPages({ ...saved, pages: [{ ...saved.pages[0], filled: 3 }] })).toBeNull();
    expect(readSavedPages({ ...saved, pages: [{ ...saved.pages[0], payload: { ...saved.pages[0].payload, source: undefined } }] })).toBeNull();
    // Files of older layouts (v1 without payload separation, or v2 without a genesis hash) are dropped whole.
    const oldV1 = { roots: [hex32(1)], pages: [{ page: 0, root: hex32(1), filled: 1, entries: [{ leaf: hex32(2), note: noteWith(1, '00') }] }] };
    const oldV2 = { version: 2, roots: saved.roots, pages: saved.pages };
    expect(readSavedPages(oldV1)).toBeNull();
    expect(readSavedPages(oldV2)).toBeNull();
  });
});

describe('genesis-keyed coin page cache across chain resets', () => {
  const PUBLIC_TEST_CHAIN = 6777972n;
  const GENESIS_OLD = `0x${'aa'.repeat(32)}`;
  const GENESIS_NEW = `0x${'bb'.repeat(32)}`;

  function memoryFiles() {
    const store = new Map<string, unknown>();
    const openFile = (name: string): JsonFile => ({
      read: () => (store.has(name) ? JSON.parse(JSON.stringify(store.get(name))) : null),
      async write(value: unknown) {
        store.set(name, JSON.parse(JSON.stringify(value)));
      },
    });
    return { store, openFile };
  }

  it('invalidates cached pages when the same chain id resets to a new genesis hash', async () => {
    // Even if the new chain happens to share leaves/roots (e.g., identical leaves with different notes),
    // a new genesis hash must never reuse cached pages from the old chain.
    const leaves = treeOf(5_000, [4_200]);
    const oldChain = fakeNode(leaves, { chainId: PUBLIC_TEST_CHAIN, genesisHash: GENESIS_OLD, zeroNotesPage: 1 });
    const cache = memoryCache();

    const beforeReset = await readCoinTree(fakeCore(), oldChain.node, cache, { keyText: OURS });
    expect(found(beforeReset.tree.leaves)).toBe('not-found');
    expect(cache.saved?.genesisHash).toBe(GENESIS_OLD);

    // Same chain id and node URL, new block 0 hash after a reset: cached pages are ignored and re-fetched.
    const newChain = fakeNode(leaves, { chainId: PUBLIC_TEST_CHAIN, genesisHash: GENESIS_NEW });
    const afterReset = await readCoinTree(fakeCore(), newChain.node, cache, { keyText: OURS });
    expect(found(afterReset.tree.leaves)).toBe('found');
    expect(afterReset.reusedNotes).toBe(false);
    expect(newChain.methods()).toContain('ghost_getPageSet');
    expect(cache.saved?.genesisHash).toBe(GENESIS_NEW);
  });

  it('drops old cached pages when a reset chain starts with an empty coin tree', async () => {
    const cache = memoryCache();
    const oldChain = fakeNode(treeOf(5_000, [10]), { chainId: PUBLIC_TEST_CHAIN, genesisHash: GENESIS_OLD });
    await readCoinTree(fakeCore(), oldChain.node, cache, {});
    expect(cache.saved?.pages).toHaveLength(2);

    const emptyReset = fakeNode([], { chainId: PUBLIC_TEST_CHAIN, genesisHash: GENESIS_NEW });
    const result = await readCoinTree(fakeCore(), emptyReset.node, cache, {});
    expect(result.tree.leaves).toEqual([]);
    expect(result.reusedNotes).toBe(false);
    expect(cache.saved).toEqual({ version: SAVED_PAGES_VERSION, genesisHash: GENESIS_NEW, roots: [], pages: [] });
  });

  it('keys devicePageCache files by chain id and genesis hash and ignores legacy unkeyed files', async () => {
    const { store, openFile } = memoryFiles();
    const oldName = coinPagesFileName(PUBLIC_TEST_CHAIN, GENESIS_OLD, 0);
    const newName = coinPagesFileName(PUBLIC_TEST_CHAIN, GENESIS_NEW, 0);
    expect(oldName).toBe(`coin-pages-6777972-${'aa'.repeat(32)}-0.json`);
    expect(newName).toBe(`coin-pages-6777972-${'bb'.repeat(32)}-0.json`);
    expect(oldName).not.toBe(newName);

    // Seed a legacy v2 unkeyed cache file; it must never be read.
    store.set('coin-pages-6777972-0.json', {
      version: 2,
      roots: [hex32(1)],
      pages: [],
    });

    const cache = devicePageCache(PUBLIC_TEST_CHAIN, 0, openFile);
    const leaves = treeOf(5_000, [4_200]);

    const oldChain = fakeNode(leaves, { chainId: PUBLIC_TEST_CHAIN, genesisHash: GENESIS_OLD, zeroNotesPage: 1 });
    await readCoinTree(fakeCore(), oldChain.node, cache, { keyText: OURS });
    expect(store.has(oldName)).toBe(true);
    expect(store.has(newName)).toBe(false);

    // After reset on 6777972, the new genesis uses its own file and fetches fresh pages.
    const newChain = fakeNode(leaves, { chainId: PUBLIC_TEST_CHAIN, genesisHash: GENESIS_NEW });
    const resetRead = await readCoinTree(fakeCore(), newChain.node, cache, { keyText: OURS });
    expect(found(resetRead.tree.leaves)).toBe('found');
    expect(resetRead.reusedNotes).toBe(false);
    expect(newChain.methods()).toContain('ghost_getPageSet');
    expect(store.has(newName)).toBe(true);

    // A second read on the new genesis hits the new genesis's cache with no page fetch.
    newChain.requests.length = 0;
    const secondRead = await readCoinTree(fakeCore(), newChain.node, cache, { keyText: OURS });
    expect(found(secondRead.tree.leaves)).toBe('found');
    expect(secondRead.reusedNotes).toBe(true);
    expect(newChain.methods()).toEqual(['eth_getBlockByNumber', 'eth_getBlockByNumber', 'ghost_getPageRoots']);
  });
});

describe('notes and salts kept on the phone, which no root covers', () => {
  const EVIL = 'http://evil.test:8545';
  const HONEST = 'http://honest.test:8545';
  const CHAIN = buildNetwork.chainId;

  it("never lets one node's wrong notes hide a coin from an honest node, even after a restart", async () => {
    // Genuine leaves, roots and header, but the coin's page sent with zeroed notes: it checks out.
    const leaves = treeOf(5_000, [4_200]);
    const evil = fakeNode(leaves, { url: EVIL, zeroNotesPage: 1 });
    const cache = memoryCache();
    const { tree: poisoned } = await readCoinTree(fakeCore(), evil.node, cache, { keyText: OURS });
    expect(found(poisoned.leaves)).toBe('not-found');
    // What it sent is kept as that node's word, apart from the checked leaves.
    const kept = cache.saved?.pages.find((page) => page.page === 1);
    expect(kept?.payload.source).toBe(EVIL);
    expect(kept?.leaves[4_200 - PAGE]).toBe(leaves[4_200].leaf);

    // After a restart, an honest node is read for the notes, not the kept ones.
    const restarted = afterRestart(cache);
    expect(restarted.saved?.pages).toHaveLength(2);
    const honest = fakeNode(leaves, { url: HONEST });
    const { tree, node } = await readCoinTreeFrom(fakeCore(), [honest.node], restarted, CHAIN, { keyText: OURS });
    expect(node).toBe(honest.node);
    expect(found(tree.leaves)).toBe('found');
    expect(honest.methods()).toContain('ghost_getPageSet');
    // The honest node's notes replace the wrong ones, though the roots did not change.
    expect(restarted.saved?.pages.every((page) => page.payload.source === HONEST)).toBe(true);
    expect(restarted.saved?.pages.find((page) => page.page === 1)?.payload.notes[4_200 - PAGE]).toBe(leaves[4_200].note);

    // And the next lookup on the honest node uses them again: the header, block 0 and the roots only.
    honest.requests.length = 0;
    const again = await readCoinTree(fakeCore(), honest.node, afterRestart(restarted), { keyText: OURS });
    expect(found(again.tree.leaves)).toBe('found');
    expect(honest.methods()).toEqual(['eth_getBlockByNumber', 'eth_getBlockByNumber', 'ghost_getPageRoots']);
  });

  it('reads the notes again when a lookup on kept notes finds nothing, even from the same node', async () => {
    const leaves = treeOf(5_000, [4_200]);
    const cache = memoryCache();
    // The node at this address once sent wrong notes, and now sends the right ones.
    await readCoinTree(fakeCore(), fakeNode(leaves, { url: HONEST, zeroNotesPage: 1 }).node, cache, { keyText: OURS });
    const now = fakeNode(leaves, { url: HONEST });
    const restarted = afterRestart(cache);
    const core = {
      ...fakeCore(),
      findKeyCoins: jest.fn((_key: string, _chain: bigint, leaves_: CoinLeaf[]) => ({ status: found(leaves_), amountWei: '9' })),
      feeWindow: (tip: bigint) => ({ referenceHeight: tip - 1n, validUntil: tip + 3n }),
      revealFeeWei: () => '1',
    };
    const tools = { core: core as unknown as VanishBindings, node: now.node, nodeUrl: HONEST, store: {} as never, pages: restarted } satisfies PaymentKit;
    const lookup = await lookUpKey(tools, OURS);
    expect(lookup.status).toBe('found');
    // The kept notes found nothing; the notes read again found the coin.
    expect(core.findKeyCoins.mock.results.slice(0, 2).map((result) => result.value.status)).toEqual(['not-found', 'found']);
    expect(now.methods()).toContain('ghost_getPageSet');
    expect(restarted.saved?.pages.find((page) => page.page === 1)?.payload.notes[4_200 - PAGE]).toBe(leaves[4_200].note);
  });
});

describe('Summon and Claim on the pages', () => {
  /** The fake key's coin's spent marker, as the core would derive it. */
  const OUR_MARKER = hex32(4242, 5);

  function kit(fake: ReturnType<typeof fakeNode>, fallbackNodes: ReturnType<typeof fakeNode>[] = []) {
    const core = {
      ...fakeCore(),
      findKeyCoins: jest.fn((_key: string, _chain: bigint, leaves: CoinLeaf[], spent: ArrayBuffer[]) => ({
        status: spent.map(hexOf).includes(OUR_MARKER) ? 'spent' : found(leaves),
        amountWei: '9',
      })),
      proveKeyReveal: jest.fn((_key: string, _request: unknown, leaves: CoinLeaf[]) => ({
        transactionHash: new ArrayBuffer(32),
        marker: new Uint8Array(32).fill(1).buffer,
        envelope: new ArrayBuffer(4),
        feeWei: '1',
        outWei: '8',
        remainderWei: '0',
        proveMillis: BigInt(leaves.length),
      })),
      feeWindow: (tip: bigint) => ({ referenceHeight: tip - 1n, validUntil: tip + 3n }),
      revealFeeWei: () => '1',
    };
    return {
      core,
      kit: {
        core: core as unknown as VanishBindings,
        node: fake.node,
        nodeUrl: URL,
        store: {} as never,
        pages: memoryCache(),
        fallbackNodes: fallbackNodes.map((other) => other.node),
      } satisfies PaymentKit,
    };
  }

  it('looks a key up from the next node when the first one is refused', async () => {
    const leaves = treeOf(10_000, [9_500]);
    const bad = fakeNode(leaves, { tamperPage: 2 });
    const good = fakeNode(leaves);
    const { kit: tools, core } = kit(bad, [good]);
    const lookup = await lookUpKey(tools, OURS);
    expect(lookup.status).toBe('found');
    expect(good.methods()).toContain('ghost_getPageSet');

    // A proof's tree is the checked one: the first node's tampered leaf never reaches it.
    await proveReveal(tools, OURS, `0x${'55'.repeat(20)}`, null);
    const proved = core.proveKeyReveal.mock.calls[0][2];
    expect(proved).toHaveLength(10_000);
    expect(hexOf(proved[2 * PAGE + 5].commitment)).toBe(leaves[2 * PAGE + 5].leaf);
  });

  it('hints in the background, unchecked, that the coins were spent, never naming the marker or holding the lookup', async () => {
    const other = Array.from({ length: 5 }, (_, i) => hex32(i + 1, 6));
    const fake = fakeNode(treeOf(5_000, [10]), { markers: [...other, OUR_MARKER] });
    const { kit: tools } = kit(fake);
    const lookup = await lookUpKey(tools, OURS);
    // The lookup itself never waits on the markers: Summon stays open.
    expect(lookup.status).toBe('found');
    expect(lookup.spentHint).toBeDefined();
    const hint = await lookup.spentHint;
    expect(hint).toEqual({ checked: false, spent: true });
    expect(lookup.tree.spent).toEqual([...other, OUR_MARKER]);
    expect(lookup.tree.spentBy).toEqual({});
    // Every marker page is read; no request names the key's marker.
    const pageReads = fake.requests.flat().filter((call) => call.method === 'ghost_getTreePage');
    expect(pageReads.map((call) => call.params.slice(0, 3))).toEqual([['coin-markers', '0x0', '0x0']]);
    expect(fake.requests.flat().filter((call) => call.params[0] === 'coin-markers').map((call) => call.method)).toEqual([
      'ghost_getTreePage',
    ]);
    expect(fake.bodies()).not.toContain(OUR_MARKER);
  });

  it('hints unspent when the markers do not hold the coin, and no hint when they cannot be read', async () => {
    const fake = fakeNode(treeOf(5_000, [10]), { markers: [hex32(1, 6)] });
    const lookup = await lookUpKey(kit(fake).kit, OURS);
    await expect(lookup.spentHint).resolves.toEqual({ checked: false, spent: false });

    const broken = fakeNode(treeOf(5_000, [10]));
    const tools = kit(broken).kit;
    const failing = { ...tools, node: { ...broken.node, markerPages: async () => Promise.reject(new Error('down')) } };
    const without = await lookUpKey(failing, OURS);
    expect(without.status).toBe('found');
    await expect(without.spentHint).resolves.toEqual({ checked: false, spent: null });
    expect(without.tree.spent).toEqual([]);
  });

  it('looks a typed key up with no block scan, and proves over every leaf of the tree', async () => {
    const fake = fakeNode(treeOf(40_000, [33_000]));
    const { kit: tools, core } = kit(fake);
    const lookup = await lookUpKey(tools, OURS);
    expect(lookup.status).toBe('found');
    expect(lookup.tip).toBe(TIP);
    noBlockScan(fake.methods());

    await proveReveal(tools, OURS, `0x${'55'.repeat(20)}`, null);
    expect(core.proveKeyReveal.mock.calls[0][2]).toHaveLength(40_000);
    noBlockScan(fake.methods());
    // Blocks read by height are only the fee reference and block 0 (the proof's domain).
    const heights = fake.requests
      .flat()
      .filter((call) => call.method === 'eth_getBlockByNumber' && call.params[0] !== 'latest')
      .map((call) => call.params[0]);
    expect(new Set(heights)).toEqual(new Set([`0x${(TIP - 1).toString(16)}`, '0x0']));
  });

  it('reads every page when the buckets name pages with no unspent coin', async () => {
    const fake = fakeNode(treeOf(40_000, [33_000]));
    const { kit: tools, core } = kit(fake);
    core.findKeyCoins.mockImplementationOnce(() => ({ status: 'spent', amountWei: '0' }));
    const lookup = await lookUpKey(tools, OURS);
    expect(lookup.status).toBe('found');
    expect(core.findKeyCoins.mock.calls[1][2]).toHaveLength(40_000);
  });
});
