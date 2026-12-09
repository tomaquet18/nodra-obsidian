import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { PlanLimitError } from "../src/http-backend.js";
import { type FileRoom, freeFiles, heldCreations, markNotSynced, roomAfterCommit } from "../src/plan-limit.js";
import type { SyncBackend } from "../src/ports.js";
import { type Client, releaseHolds, retryAt, tick } from "../src/runner.js";
import { closeVaultStore, openVaultStore, takeLeadership } from "../src/store.js";
import { tabsRig } from "./support/tabs.js";

// §12.6 v24, §40.2 (ADR-026): a commit that creates objects past the plan's file limit answers
// PLAN_LIMIT_EXCEEDED (FILES). The new files stay on this device, marked "not synced" (a persisted fact);
// edits and deletes keep syncing; the creations are proposed again only when the room grows, never in a
// retry loop. The server model has no file limit, so the backend here enforces it at commit like the
// Worker does: live files + creations − deletes of the batch > max_files → refused, nothing applied.

type Commit = Parameters<SyncBackend["commitMutation"]>[0];

async function setup(maxFiles: number | null) {
  const rig = await tabsRig();
  const limit = { maxFiles };
  const live = () => [...rig.server.heads.values()].filter((h) => !h.deleted).length;
  const commits: Commit[] = [];
  const backend: SyncBackend = {
    ...rig.net.backend,
    async commitMutation(input: Commit) {
      commits.push(input);
      const creations = input.revisions.filter((r) => r.expectedHeadRevisionId === null && !r.deleted).length;
      const deletes = input.revisions.filter((r) => r.deleted).length;
      if (limit.maxFiles !== null && creations > 0 && live() + creations - deletes > limit.maxFiles) throw new PlanLimitError(limit.maxFiles, live());
      return rig.net.backend.commitMutation(input);
    },
  };
  let store = await rig.open();
  /** The room getRootState would serve now (what the controller hands each leadership and each refresh). */
  const served = (): FileRoom => ({ maxFiles: limit.maxFiles, liveFiles: live() });
  const fresh = async (): Promise<Client> => {
    const c = { ...(await rig.client(store, await takeLeadership(store))), backend };
    c.memory.files = served();
    return c;
  };
  const t = {
    rig,
    limit,
    commits,
    c: await fresh(),
    live,
    /** Ticks until nothing is left to do or retry; null at the bound (a loop). */
    async settle(max = 400): Promise<number | null> {
      for (let i = 0; i < max; i++) {
        const busy = await tick(t.c);
        rig.server.now++;
        if (!busy && retryAt(t.c) === null) return i;
      }
      return null;
    },
    /** A crash and a new instance: memory is lost; the facts are loaded; getRootState is read again. */
    async restart() {
      closeVaultStore(store);
      store = await openVaultStore({ installNs: "plugin:tabs", vaultId: "vault-1", ...rig.idb });
      t.c = await fresh();
    },
    /** The controller read getRootState again (an upgrade, "Sync now"). */
    refresh() {
      t.c.memory.files = served();
    },
    onServer: (path: string) => [...rig.server.heads.values()].some((h) => h.path === path && !h.deleted),
    contentOnServer: (path: string) => [...rig.server.heads.values()].find((h) => h.path === path && !h.deleted)?.content,
    marked: () => new Map([...t.c.shell.state.notSynced].map(([id, reason]) => [pathOf(t.c, id), reason])),
    logged: (kind: string) => rig.events.filter((e) => e.kind === kind).map((e) => e.detail),
    close: () => closeVaultStore(store),
  };
  return t;
}

const pathOf = (c: Client, id: string) => {
  const o = c.shell.state.observations.get(id);
  return o?.kind === "PRESENT" ? o.logicalPath : id;
};

describe("plan-limit.ts (pure)", () => {
  it("holds every FILES mark but the first free ones, in refusal order; QUOTA marks are never held here", () => {
    const marks = new Map([
      ["b", "FILES"],
      ["q", "QUOTA"],
      ["a", "FILES"],
      ["c", "FILES"],
    ] as const);
    expect([...heldCreations(marks, { maxFiles: 10, liveFiles: 10 })]).toEqual(["b", "a", "c"]);
    expect([...heldCreations(marks, { maxFiles: 10, liveFiles: 12 })]).toEqual(["b", "a", "c"]);
    expect([...heldCreations(marks, { maxFiles: 10, liveFiles: 9 })]).toEqual(["a", "c"]);
    expect([...heldCreations(marks, { maxFiles: null, liveFiles: 900 })]).toEqual([]);
    // Unknown room: nothing refused is proposed again.
    expect([...heldCreations(marks, null)]).toEqual(["b", "a", "c"]);
    expect(freeFiles(null)).toBe(0);
  });

  it("a new refusal moves the file to the end; an equal one changes nothing", () => {
    const m = markNotSynced(new Map(), ["a", "b"], "FILES");
    expect(markNotSynced(m, ["a"], "FILES")).toBe(m);
    expect([...markNotSynced(m, ["a"], "QUOTA")]).toEqual([
      ["b", "FILES"],
      ["a", "QUOTA"],
    ]);
  });

  it("this replica's own confirmed creations and deletes move live_files", () => {
    const rev = (expectedHeadRevisionId: string | null, deleted: boolean) => ({ objectId: "o", revisionId: "r", expectedHeadRevisionId, path: "p", deleted, localCompareHash: null, plaintext: null, newBlobBytes: 0 });
    const entry = { mutationId: "m", commitSent: true, objects: [rev(null, false), rev(null, false), rev("h", true), rev("h", false)] };
    expect(roomAfterCommit({ maxFiles: 5, liveFiles: 3 }, entry)).toEqual({ maxFiles: 5, liveFiles: 4 });
    expect(roomAfterCommit(null, entry)).toBeNull();
  });
});

describe("PLAN_LIMIT_EXCEEDED (FILES) in the runner (§12.6 v24)", () => {
  it("at the limit the new file stays local and marked, once; no retry loop; edits and deletes still sync", async () => {
    const t = await setup(2);
    t.rig.disk.userWrite("a.md", "one");
    t.rig.disk.userWrite("b.md", "two");
    expect(await t.settle()).not.toBeNull();
    expect(t.live()).toBe(2);

    t.rig.disk.userWrite("new.md", "fresh");
    t.rig.disk.userWrite("a.md", "one edited"); // same batch as the creation
    expect(await t.settle()).not.toBeNull();
    expect(t.onServer("new.md")).toBe(false);
    expect(t.rig.disk.files.get("new.md")).toBeDefined(); // kept on this device
    expect(t.contentOnServer("a.md")).toBe("one edited"); // the edit of the refused batch went in a new entry
    expect(t.marked()).toEqual(new Map([["new.md", "FILES"]]));
    expect(t.logged("not-synced")).toEqual(["FILES new.md"]);
    expect(t.logged("rejected:PLAN_LIMIT_EXCEEDED")).toHaveLength(1);

    // No loop: ticking on proposes nothing more, whatever drives it.
    const before = t.commits.length;
    for (let i = 0; i < 50; i++) await tick(t.c);
    releaseHolds(t.c, "user");
    expect(await t.settle()).not.toBeNull();
    expect(t.commits.length).toBe(before);

    // Editing the not-synced file does not propose it again either (the hold is per object, not per content).
    t.rig.disk.userWrite("new.md", "fresh, edited");
    expect(await t.settle()).not.toBeNull();
    expect(t.commits.length).toBe(before);

    // Deletes are never blocked by the file limit.
    await t.rig.disk.fs.remove("b.md");
    expect(await t.settle()).not.toBeNull();
    expect(t.onServer("b.md")).toBe(false);
    t.close();
  });

  it("when the limit rises (getRootState read again) the file syncs once and its mark goes", async () => {
    const t = await setup(1);
    t.rig.disk.userWrite("a.md", "one");
    await t.settle();
    t.rig.disk.userWrite("new.md", "fresh");
    await t.settle();
    expect(t.marked()).toEqual(new Map([["new.md", "FILES"]]));
    const before = t.commits.length;

    t.limit.maxFiles = null; // upgraded to Pro: no limit
    expect(await t.settle()).not.toBeNull();
    expect(t.commits.length).toBe(before); // nothing read yet: nothing proposed
    t.refresh();
    expect(await t.settle()).not.toBeNull();
    expect(t.onServer("new.md")).toBe(true);
    expect(t.commits.length).toBe(before + 1);
    expect(t.marked()).toEqual(new Map());
    t.close();
  });

  it("with room for one of two refused files, exactly one goes; the other stays marked", async () => {
    const t = await setup(1);
    t.rig.disk.userWrite("x.md", "x");
    t.rig.disk.userWrite("y.md", "y");
    t.rig.disk.userWrite("z.md", "z");
    expect(await t.settle()).not.toBeNull();
    // Each refused batch makes at most one more attempt per state; everything ends at rest within the limit.
    expect(t.live()).toBe(1);
    expect(t.marked().size).toBe(2);
    t.limit.maxFiles = 2;
    t.refresh();
    expect(await t.settle()).not.toBeNull();
    expect(t.live()).toBe(2);
    expect(t.marked().size).toBe(1);
    t.close();
  });

  it("deleting a not-synced file takes its mark with it", async () => {
    const t = await setup(0);
    t.rig.disk.userWrite("new.md", "fresh");
    await t.settle();
    expect(t.marked().size).toBe(1);
    await t.rig.disk.fs.remove("new.md");
    expect(await t.settle()).not.toBeNull();
    expect(t.c.shell.state.notSynced.size).toBe(0);
    t.close();
  });

  it("crash and restart keep the mark (a persisted fact); a new start with no room proposes nothing, one with room syncs it", async () => {
    const t = await setup(1);
    t.rig.disk.userWrite("a.md", "one");
    await t.settle();
    t.rig.disk.userWrite("new.md", "fresh");
    await t.settle();
    const before = t.commits.length;
    await t.restart();
    expect(t.marked()).toEqual(new Map([["new.md", "FILES"]]));
    expect(await t.settle()).not.toBeNull();
    expect(t.commits.length).toBe(before);
    t.limit.maxFiles = 5;
    await t.restart();
    expect(await t.settle()).not.toBeNull();
    expect(t.onServer("new.md")).toBe(true);
    expect(t.marked().size).toBe(0);
    t.close();
  });
});

describe("QUOTA_EXCEEDED marks the waiting new files (§12.6)", () => {
  it("the new file is marked QUOTA while the quota is full; it syncs and loses the mark when there is space", async () => {
    const t = await setup(null);
    t.rig.net.quota = "full";
    t.rig.disk.userWrite("new.md", "fresh");
    expect(await t.settle()).not.toBeNull();
    expect(t.marked()).toEqual(new Map([["new.md", "QUOTA"]]));
    expect(t.logged("not-synced")).toEqual(["QUOTA new.md"]);
    t.rig.net.quota = "free";
    releaseHolds(t.c, "user");
    expect(await t.settle()).not.toBeNull();
    expect(t.onServer("new.md")).toBe(true);
    expect(t.marked().size).toBe(0);
    t.close();
  });
});

// ---------------------------------------------------------------------------
// Random sequences with the uncomfortable inputs (CLAUDE.md "Disciplina de evidencia"): identical content
// in several files, empty files, files named like Nodra's temporaries, edits, deletes, limit changes and
// crashes. After each step, at rest: the account never exceeds the limit, every new file the server does
// not hold is either in flight or marked, a mark is always on a present, unconfirmed file, and settling
// again sends nothing (no loop). With room for every mark, none is left.

type Op =
  | { readonly kind: "create"; readonly name: string; readonly content: string }
  | { readonly kind: "edit"; readonly name: string; readonly content: string }
  | { readonly kind: "delete"; readonly name: string }
  | { readonly kind: "limit"; readonly maxFiles: number | null }
  | { readonly kind: "restart" };

const NAMES = ["a.md", "b.md", "c.md", "d.md", "e.md", "nodra-tmp-0000beef.md"];
const CONTENTS = ["", "same", "same", "x", "other"];
const name = fc.constantFrom(...NAMES);
const content = fc.constantFrom(...CONTENTS);
const op: fc.Arbitrary<Op> = fc.oneof(
  { weight: 4, arbitrary: fc.record({ kind: fc.constant("create" as const), name, content }) },
  { weight: 2, arbitrary: fc.record({ kind: fc.constant("edit" as const), name, content }) },
  { weight: 2, arbitrary: fc.record({ kind: fc.constant("delete" as const), name }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant("limit" as const), maxFiles: fc.option(fc.integer({ min: 0, max: 4 }), { nil: null }) }) },
  { weight: 1, arbitrary: fc.constant({ kind: "restart" as const }) },
);

describe("property: the file limit never loops and never loses a new file", () => {
  it("random sequences", async () => {
    await fc.assert(
      fc.asyncProperty(fc.integer({ min: 0, max: 3 }), fc.array(op, { minLength: 1, maxLength: 12 }), async (initial, ops) => {
        const t = await setup(initial);
        try {
          for (const o of ops) {
            const liveBefore = t.live();
            if (o.kind === "create" || o.kind === "edit") t.rig.disk.userWrite(o.name, o.content);
            else if (o.kind === "delete") await t.rig.disk.fs.remove(o.name).catch(() => undefined);
            else if (o.kind === "limit") {
              t.limit.maxFiles = o.maxFiles;
              t.refresh();
            } else await t.restart();
            expect(await t.settle()).not.toBeNull();
            const s = t.c.shell.state;
            // Never growth past the limit (a lowered limit leaves the account where it was, §40.2).
            if (t.limit.maxFiles !== null) expect(t.live()).toBeLessThanOrEqual(Math.max(t.limit.maxFiles, liveBefore));
            for (const id of s.notSynced.keys()) {
              expect(s.observations.get(id)?.kind).toBe("PRESENT");
              expect(s.facts.synced.has(id)).toBe(false);
            }
            const inFlight = new Set(s.facts.outbox.flatMap((e) => e.objects.map((x) => x.objectId)));
            for (const [id, obs] of s.observations) {
              if (obs.kind !== "PRESENT" || s.facts.synced.has(id)) continue;
              expect(inFlight.has(id) || s.notSynced.has(id)).toBe(true);
            }
            const before = t.commits.length;
            expect(await t.settle()).not.toBeNull();
            expect(t.commits.length).toBe(before);
            if (t.limit.maxFiles === null) expect([...s.notSynced.values()].filter((r) => r === "FILES")).toEqual([]);
          }
        } finally {
          t.close();
        }
      }),
      { numRuns: 60, seed: 26_0750 },
    );
  });
});

describe("§12.6 v24 the room goes to files the planner uploads now", () => {
  it("a held file that can no longer be uploaded (too large) does not take the room of the next one", async () => {
    const t = await setup(0);
    (t.c as { maxBlobBytes?: number }).maxBlobBytes = 5000;
    t.rig.disk.userWrite("a.md", "a");
    await t.settle();
    t.rig.disk.userWrite("b.md", "b");
    await t.settle();
    expect(t.c.shell.state.notSynced.size).toBe(2);
    t.rig.disk.userWrite("a.md", "x".repeat(6000));
    await t.settle();
    t.limit.maxFiles = 1;
    t.refresh();
    expect(await t.settle()).not.toBeNull();
    expect(t.onServer("b.md")).toBe(true);
    expect(t.onServer("a.md")).toBe(false);
    t.close();
  });
});
