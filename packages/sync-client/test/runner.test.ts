import { describe, expect, it } from "vitest";
import type { Scenario } from "@nodra/sync-core/test-support/scenario";
import { newServer, remoteCommit } from "@nodra/sync-core/test-support/server";
import type { BlobCrypto, PrepareUploadInput } from "../src/ports.js";
import { runEntry, writeEntry } from "../src/executor.js";
import { newMemory, tick } from "../src/runner.js";
import { closeVaultStore, takeLeadership } from "../src/store.js";
import { VaultCryptoError } from "../src/vault-crypto.js";
import { devBlobCrypto, memBackend } from "./support/backend.js";
import { guardForeignAwaits } from "./guard.js";
import { QUIET, runToRest, startRun } from "./sim/e2e.js";
import { SPEC_WINDOWS } from "./sim/windows.js";
import { Crash } from "./support/memfs.js";
import { rev, rig } from "./support/shell.js";
import { tabsRig } from "./support/tabs.js";
import { utf8 } from "./support/bytes.js";

// Rule 13 write-ahead through the real store: the attempt (blob ids and exact ciphertext) is committed
// in IndexedDB before any prepareUpload, and a new instance resumes it without re-encrypting.

const edited = (): Scenario => ({
  objects: [{ path: "a.md", content: "one", second: null, replica: "head", mod: "edit", editContent: "local", moveTarget: "moved.md" }],
  localCreates: [],
  untracked: [],
  swap: false,
  merge: false,
});

describe("write-ahead upload attempts (§12.2 rule 13)", () => {
  it("the write-ahead oracle can fail: a prepare of a blob that was never persisted is reported", async () => {
    const server = newServer({ pendingBudgetBytes: 20000, maxBlobBytes: 5000, uploadWindow: 40 });
    const net = memBackend(server, "replica-1", devBlobCrypto(), () => 0.99, async () => new Set(), () => {
      throw new Error("no crash here");
    });
    await net.backend.prepareUpload({ blobId: "b-unpersisted", epochId: "e1", kind: "MANIFEST", declaredSize: 30, ciphertextSha256: "sha", forDelete: false, objectId: "o1" });
    expect(net.writeAheadViolations).toEqual(["b-unpersisted"]);
  });

  it("every prepare happens after its attempt is committed, and a crash right at the prepare resumes the same attempt", async () => {
    const run = await startRun(edited(), QUIET, 7);
    const prepares: PrepareUploadInput[] = [];
    const backend = run.client.backend as { prepareUpload: typeof run.client.backend.prepareUpload };
    const original = backend.prepareUpload.bind(backend);
    let crashed = false;
    backend.prepareUpload = async (input) => {
      prepares.push(input);
      if (!crashed) {
        crashed = true;
        run.disk.crash("at the first prepare");
      }
      return original(input);
    };
    expect(await runToRest(run, 300)).not.toBeNull();
    expect(run.log.crashes).toBe(1);
    expect(run.writeAheadViolations()).toEqual([]);
    // The blob prepared after the restart is the one of the persisted attempt: same id, same ciphertext hash.
    expect(prepares[1]).toEqual(prepares[0]);
    expect([...run.server.heads.values()].map((h) => h.content)).toEqual([`local-0${String.fromCharCode(10)}local`]);
    run.close();
  });
});

describe("no non-IndexedDB await inside a transaction, across a whole run", () => {
  it("a run with crashes, edits, remote changes and uploads never calls Web Crypto, fetch or a timer inside a Dexie transaction", async () => {
    const restore = guardForeignAwaits();
    try {
      const run = await startRun(edited(), { ...QUIET, fileCrash: 0.1, remoteWrite: 0.1, user: 0.1, activeUntil: 40 }, 11, {}, SPEC_WINDOWS);
      expect(await runToRest(run, 400)).not.toBeNull();
      run.close();
    } finally {
      restore();
    }
  });
});

describe("bug (Q65): livelock between a resolve and a case variant", () => {
  it("a local and a remote edit of a.md plus a new A.md converge: the resolve is not cancelled forever", async () => {
    const rig = await tabsRig();
    rig.disk.userWrite("a.md", "one\ntwo\nthree");
    const store = await rig.open();
    const c = await rig.client(store, await takeLeadership(store));
    const settle = async () => {
      for (let i = 0; i < 300; i++) {
        const busy = await tick(c);
        rig.server.now++;
        if (!busy) return i;
      }
      return null;
    };
    expect(await settle()).not.toBeNull();
    const id = [...c.shell.state.observations.keys()][0]!;
    remoteCommit(rig.server, id, { path: "a.md", content: "REMOTE\ntwo\nthree", deleted: false });
    rig.disk.files.get("a.md")!.content = "one\ntwo\nLOCAL";
    rig.disk.userWrite("A.md", "case variant");
    expect(await settle()).not.toBeNull();
    const heads = [...rig.server.heads.values()].map((h) => h.content).sort();
    expect(heads).toEqual(["REMOTE\ntwo\nLOCAL", "case variant"]);
    closeVaultStore(store);
  });
});

/** Settles one client: ticks until it has nothing to do, or null at the bound (a livelock). */
async function settleRig(rig: Awaited<ReturnType<typeof tabsRig>>, c: Awaited<ReturnType<Awaited<ReturnType<typeof tabsRig>>["client"]>>) {
  for (let i = 0; i < 200; i++) {
    const busy = await tick(c);
    rig.server.now++;
    if (!busy) return i;
  }
  return null;
}

/** One file synced at `from`, then renamed remotely to `to`: the client must follow without livelocking. */
async function remoteRename(from: string, to: string) {
  const rig = await tabsRig();
  rig.disk.userWrite(from, "x");
  const store = await rig.open();
  const c = await rig.client(store, await takeLeadership(store));
  try {
    expect(await settleRig(rig, c)).not.toBeNull();
    remoteCommit(rig.server, [...c.shell.state.observations.keys()][0]!, { path: to, content: "x", deleted: false });
    expect(await settleRig(rig, c)).not.toBeNull();
    return { files: [...rig.disk.files.keys()], folders: [...rig.disk.folders] };
  } finally {
    closeVaultStore(store);
  }
}

describe("bug (Q74): a move onto the name of the file's own parent folder", () => {
  // The richer e2e generator found it (about 1 run in 150). `Foo/y.md` renamed remotely to `foo`: the
  // destination's comparison key is the source's own parent folder, so every movePhysical was cancelled
  // (§16.7 rule 4, Q41) and the planner planned it again. The physical plan now parks the file outside
  // the folder first; the emptied folder is cleared when `foo` is written.
  it("converges", async () => {
    expect(await remoteRename("Foo/y.md", "foo")).toEqual({ files: ["foo"], folders: [] });
  });
});

describe("bug (Q75): a move into a folder named like the file itself", () => {
  // e2e runs 22 and 115 (fc.sample seed 11): an object whose file is `g` (or `foo`) takes the logical
  // path `g/f.md`; the folder `g/` cannot be created while the file `g` exists, so every movePhysical
  // was cancelled by ensureParent and planned again.
  it("converges", async () => {
    expect(await remoteRename("g", "g/f.md")).toEqual({ files: ["g/f.md"], folders: ["g"] });
  });
});

describe("bug (2026-12-08): a file the host cannot identify was imported again on every tick", () => {
  // Obsidian does not index dot paths, so its identityOf(".nodra/vault-settings.json") is null while the
  // file is on disk. Without an identity the import was never attributed on the next tick: the file stayed
  // untracked, got a fresh `import-` id each time and tick() reported work forever (232k observations in a
  // real vault, never reaching the upload). The disk side already falls back to `path:<path>`.
  it("the file is imported once, the observations stop growing and tick() comes to rest", async () => {
    const r = await rig();
    await r.disk.fs.mkdir(".nodra");
    await r.disk.fs.write(".nodra/vault-settings.json", utf8("{}"));
    const identityOf = r.shell.fs.identityOf.bind(r.shell.fs);
    const shell = { ...r.shell, fs: { ...r.shell.fs, identityOf: (p: string) => (p.startsWith(".nodra/") ? null : identityOf(p)) } };
    const server = newServer({ pendingBudgetBytes: 20000, maxBlobBytes: 5000, uploadWindow: 40 });
    const net = memBackend(server, "replica-1", devBlobCrypto(), () => 0.99, async () => new Set(), () => {
      throw new Error("no crash here");
    });
    const client = { shell, backend: net.backend, blobs: devBlobCrypto(), now: () => 0, pendingBudgetBytes: 20000, memory: newMemory() };
    let busy = true;
    let ticks = 0;
    while (busy && ticks < 50) {
      busy = await tick(client);
      ticks++;
    }
    expect(busy).toBe(false);
    const imports = [...client.shell.state.observations.keys()].filter((id) => id.startsWith("import-"));
    expect(imports).toHaveLength(1);
  });
});

describe("bug (2026-12-08): unconfirmed creates were forgotten one per tick, ahead of every upload", () => {
  // A 0.7.0 vault left ~232k ABSENT `import-` observations; 0.7.1 planned forgetUnconfirmedCreate (rank 1)
  // for each, ahead of the uploads (rank 3), and tick() ran one action per tick: ~15 days before the
  // first upload. All the forgets a plan holds now go in one commit.
  it("one tick forgets them all, and the next uploads the real file", async () => {
    const junk = Array.from({ length: 500 }, (_, i) => `import-old-${i}`);
    const r = await rig((s) => ({ ...s, observations: new Map([...s.observations, ...junk.map((id) => [id, { kind: "ABSENT" as const, logicalPath: ".nodra/vault-settings.json" }] as const)]) }));
    await r.disk.fs.write("note.md", utf8("hello"));
    const server = newServer({ pendingBudgetBytes: 20000, maxBlobBytes: 5000, uploadWindow: 40 });
    const net = memBackend(server, "replica-1", devBlobCrypto(), () => 0.99, async () => new Set(), () => {
      throw new Error("no crash here");
    });
    const client = { shell: r.shell, backend: net.backend, blobs: devBlobCrypto(), now: () => 0, pendingBudgetBytes: 20000, memory: newMemory() };
    for (let i = 0; i < 4; i++) await tick(client);
    expect(junk.filter((id) => client.shell.state.observations.has(id))).toEqual([]);
    let busy = true;
    for (let i = 0; i < 60 && busy; i++) busy = await tick(client);
    expect(busy).toBe(false);
    expect([...server.heads.values()].map((h) => h.path)).toEqual(["note.md"]);
  });
});

describe("bug (Q121): a client without `log` never replayed the open journal entry", () => {
  // `c.log?.({ kind: `replay:${await replayOpenEntry(...)}` })` skips its argument when there is no log,
  // so tick() reported work forever without touching the entry: a microtask-only livelock that froze the
  // plugin (which passes no log) after a failed write. The e2e harness always passes a log.
  it("tick() resolves the open entry whether or not a log is attached", async () => {
    const r = await rig();
    const e = await writeEntry(r.shell, { objectId: "o1", dest: "n.md", expectedPrevFp: "ABSENT", content: utf8("remote"), newSynced: rev("r2", "n.md", "remote"), logicalPath: "n.md" });
    r.disk.afterOp = (op) => {
      if (op === "replace") r.disk.crash("after replace");
    };
    await expect(runEntry(r.shell, e)).rejects.toThrow(Crash);
    r.disk.afterOp = null;
    await r.restart();
    expect(r.shell.state.journal).not.toBeNull();
    const server = newServer({ pendingBudgetBytes: 20000, maxBlobBytes: 5000, uploadWindow: 40 });
    const net = memBackend(server, "replica-1", devBlobCrypto(), () => 0.99, async () => new Set(), () => {
      throw new Error("no crash here");
    });
    await tick({ shell: r.shell, backend: net.backend, blobs: devBlobCrypto(), now: () => 0, pendingBudgetBytes: 20000, memory: newMemory() });
    expect(r.shell.state.journal).toBeNull();
    expect(r.shell.state.facts.synced.get("o1")?.revisionId).toBe("r2");
  });
});

describe("§12.7: the runner never gets new data sealed under an epoch older than the verified chain's head", () => {
  /**
   * The model's blob crypto, behind the real VaultCrypto's §12.7 check: `head()` is the head of the
   * replica's verified chain. Every seal that went through is recorded with its epoch.
   */
  const chainChecked = (blobs: BlobCrypto, head: () => string) => {
    const sealedUnder: string[] = [];
    const checked: BlobCrypto = {
      ...blobs,
      async encryptBlob(input) {
        if (input.epochId !== head()) throw new VaultCryptoError("EPOCH_STALE", `epoch ${input.epochId} is not the head`);
        sealedUnder.push(input.epochId);
        return blobs.encryptBlob(input);
      },
    };
    return { checked, sealedUnder };
  };

  /** One local edit to upload, over a server whose write epoch is `e1`. */
  async function edited() {
    const r = await tabsRig();
    r.disk.userWrite("a.md", "one");
    const store = await r.open();
    const plain = await r.client(store, await takeLeadership(store));
    for (let i = 0; i < 200 && (await tick(plain)); i++) r.server.now++;
    r.disk.files.get("a.md")!.content = "two";
    return { r, store, plain };
  }

  it("a server that keeps naming the pre-revocation epoch gets nothing sealed under it, prepared or committed", async () => {
    const { r, store, plain } = await edited();
    // The chain this replica verified already has e2 (a revocation rotated it); the server says e1 still.
    const { checked, sealedUnder } = chainChecked(plain.blobs, () => "e2");
    const c = { ...plain, blobs: checked };
    const prepares: string[] = [];
    const backend = c.backend as { prepareUpload: typeof c.backend.prepareUpload };
    const original = backend.prepareUpload.bind(backend);
    backend.prepareUpload = async (input) => (prepares.push(input.epochId), original(input));
    const errors: string[] = [];
    for (let i = 0; i < 20; i++) {
      await tick(c).catch((e: unknown) => errors.push((e as VaultCryptoError).code));
      r.server.now++;
    }
    expect(sealedUnder).toEqual([]);
    expect(prepares).toEqual([]);
    expect([...r.server.heads.values()].map((h) => h.content)).toEqual(["one"]);
    // The refusal is not silent: each attempt re-read the write epoch, found it unchanged, and failed the tick.
    expect(errors.length).toBeGreaterThan(0);
    expect(new Set(errors)).toEqual(new Set(["EPOCH_STALE"]));
    expect(c.shell.state.facts.outbox).toHaveLength(1);
    closeVaultStore(store);
  });

  it("a rotation the facts have not caught up with: the refusal re-reads the write epoch and the edit goes up under the new one", async () => {
    const { r, store, plain } = await edited();
    // The server rotated (e2) without this replica having listed the EPOCH_ROTATED yet; its chain has e2.
    r.server.epochs = 2;
    r.server.epoch = "e2";
    const { checked, sealedUnder } = chainChecked(plain.blobs, () => "e2");
    const c = { ...plain, blobs: checked };
    let rest = false;
    for (let i = 0; i < 200 && !rest; i++) {
      rest = !(await tick(c));
      r.server.now++;
    }
    expect(rest).toBe(true);
    expect([...r.server.heads.values()].map((h) => h.content)).toEqual(["two"]);
    expect(new Set(sealedUnder)).toEqual(new Set(["e2"]));
    expect(c.shell.state.facts.epochId).toBe("e2");
    closeVaultStore(store);
  });
});
