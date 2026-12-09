import type { NotSyncedFile, SyncUsage } from "@nodra/sync-client";
import { describe, expect, it } from "vitest";
import { type PanelFacts, panelState, statusBarText, statusBarTitle } from "../src/panel.js";
import {
  NOT_SYNCED_NOTIFIED_KEY,
  type NoticeStore,
  TRIAL_NOTIFIED_KEY,
  formatMB,
  founderOfferMessage,
  planNotices,
  planView,
  trialDaysLeft,
  trialEndingMessage,
  trialMilestone,
  usageText,
} from "../src/plan-text.js";

// S8 (odd/tasks/two-plans-trial.md, L1 Step 6): the plan in the plugin. Every number is served
// (sync-client SyncUsage, from getRootState and GET /v1/billing), never hardcoded (ADR-014).

const DAY = 86_400_000;
const NOW = 1_800_000_000_000;
const free: SyncUsage = { maxFiles: 750, liveFiles: 412, quotaBytes: 200_000_000, usedBytes: 37_400_000, trialEndsAt: null };
const pro: SyncUsage = { maxFiles: null, liveFiles: 2_031, quotaBytes: 100_000_000_000, usedBytes: 812_000_000, trialEndsAt: null };
const file = (objectId: string, path: string, reason: NotSyncedFile["reason"] = "FILES"): NotSyncedFile => ({ objectId, path, reason });

const memoryStore = (): NoticeStore & { readonly data: Map<string, unknown> } => {
  const data = new Map<string, unknown>();
  return { data, load: (k) => data.get(k) ?? null, save: (k, v) => void data.set(k, JSON.parse(JSON.stringify(v))) };
};

describe("usage strings", () => {
  it('Free: "X of 750 files · Y of 200 MB", from the served limits', () => {
    expect(usageText(free)).toBe("412 of 750 files · 37 of 200 MB");
    expect(usageText({ ...free, maxFiles: 1_000, quotaBytes: 300_000_000 })).toBe("412 of 1000 files · 37 of 300 MB");
    expect(usageText({ ...free, liveFiles: 750, usedBytes: 4_250_000 })).toBe("750 of 750 files · 4.3 of 200 MB");
  });
  it("without the stored bytes, only the files; Pro shows no limit (fair use is never advertised as a number)", () => {
    expect(usageText({ ...free, usedBytes: null })).toBe("412 of 750 files");
    expect(usageText(pro)).toBe("2031 files · 812 MB");
    expect(usageText({ ...pro, liveFiles: 1, usedBytes: null })).toBe("1 file");
    expect(usageText(undefined)).toBeNull();
  });
  it("megabytes are decimal, one decimal under 10 MB", () => {
    expect([formatMB(0), formatMB(200_000_000), formatMB(9_960_000), formatMB(1_000_000), formatMB(450_000)]).toEqual(["0", "200", "10", "1", "0.5"]);
  });
});

describe('the "Not synced" marker', () => {
  it("each refused file is listed with the marker, the reason says the served limit, and Upgrade is offered", () => {
    const v = planView({ usage: { ...free, liveFiles: 750 }, notSynced: [file("o1", "inbox/new.md"), file("o2", "b.png")], now: NOW })!;
    expect(v.notSynced).toEqual([
      { path: "inbox/new.md", label: "Not synced" },
      { path: "b.png", label: "Not synced" },
    ]);
    expect(v.notSyncedText).toBe("These 2 notes aren't on your other devices. You've reached 750 files.");
    expect(v.upgrade).toBe(true);
  });
  it("no refused file: no marker, no notice text, no Upgrade", () => {
    const v = planView({ usage: free, notSynced: [], now: NOW })!;
    expect(v).toMatchObject({ notSynced: [], notSyncedText: null, upgrade: false, usage: "412 of 750 files · 37 of 200 MB" });
    expect(planView({ usage: undefined, notSynced: undefined, now: NOW })).toBeNull();
  });
  it("in the panel and the status bar: the count is the indicator, the reason its tooltip", () => {
    const facts: PanelFacts = { phase: { kind: "syncing", status: { kind: "idle", usage: free, notSynced: [file("o1", "new.md")] } }, email: "ana@example.test", protection: "MANAGED", busy: null, problem: null, online: true, lastSyncedAt: null, now: NOW };
    const s = panelState(facts);
    expect(s).toMatchObject({ kind: "connected", plan: { notSynced: [{ path: "new.md", label: "Not synced" }] } });
    expect(statusBarText(s)).toBe("Nodra: synced · 1 not synced");
    expect(statusBarTitle(s)).toBe("This note isn't on your other devices. You've reached 750 files.");
    // Previous behavior: nothing refused, the same words as before.
    const plain = panelState({ ...facts, phase: { kind: "syncing", status: { kind: "idle" } } });
    expect(statusBarText(plain)).toBe("Nodra: synced");
    expect(statusBarTitle(plain)).toBe("Open the Nodra panel");
  });
  it("a full quota keeps its attention screen, with the not-synced files under it", () => {
    const s = panelState({ phase: { kind: "syncing", status: { kind: "idle", code: "QUOTA_EXCEEDED", usage: free, notSynced: [file("o1", "a.md", "QUOTA")] } }, email: "e", protection: null, busy: null, problem: null, online: true, lastSyncedAt: null, now: NOW });
    expect(s).toMatchObject({ kind: "attention", title: "Storage full", plan: { notSyncedText: "This note isn't on your other devices. You've used your 200 MB of storage." } });
    expect(statusBarText(s)).toBe("Nodra: needs attention · 1 not synced");
  });
});

describe("the upgrade notice: once per new file, never a loop", () => {
  it('"This note isn\'t on your other devices. You\'ve reached 750 files." once; the same status again tells nothing', () => {
    const store = memoryStore();
    const status = { usage: free, notSynced: [file("o1", "new.md")], now: NOW, store };
    expect(planNotices(status)).toEqual(["This note isn't on your other devices. You've reached 750 files."]);
    expect(planNotices(status)).toEqual([]);
    expect(planNotices({ ...status, notSynced: [file("o1", "new.md")] })).toEqual([]);
    expect(store.data.get(NOT_SYNCED_NOTIFIED_KEY)).toEqual(["o1"]);
  });
  it("a second new file is told alone; several at once in one notice", () => {
    const store = memoryStore();
    planNotices({ usage: free, notSynced: [file("o1", "a.md")], now: NOW, store });
    expect(planNotices({ usage: free, notSynced: [file("o1", "a.md"), file("o2", "b.md")], now: NOW, store })).toEqual(["This note isn't on your other devices. You've reached 750 files."]);
    expect(planNotices({ usage: free, notSynced: [file("o1", "a.md"), file("o2", "b.md"), file("o3", "c.md"), file("o4", "d.md")], now: NOW, store })).toEqual([
      "These 2 notes aren't on your other devices. You've reached 750 files.",
    ]);
  });
  it("persisted: a restart (a new store reader over the same storage) does not tell it again; an unknown list forgets nothing", () => {
    const store = memoryStore();
    planNotices({ usage: free, notSynced: [file("o1", "a.md")], now: NOW, store });
    expect(planNotices({ usage: undefined, notSynced: undefined, now: NOW, store })).toEqual([]);
    expect(store.data.get(NOT_SYNCED_NOTIFIED_KEY)).toEqual(["o1"]);
    expect(planNotices({ usage: free, notSynced: [file("o1", "a.md")], now: NOW, store })).toEqual([]);
  });
  it("a file that synced is forgotten (bounded); refused again later, it is told again", () => {
    const store = memoryStore();
    planNotices({ usage: free, notSynced: [file("o1", "a.md")], now: NOW, store });
    planNotices({ usage: free, notSynced: [], now: NOW, store });
    expect(store.data.get(NOT_SYNCED_NOTIFIED_KEY)).toEqual([]);
    expect(planNotices({ usage: free, notSynced: [file("o1", "a.md")], now: NOW, store })).toHaveLength(1);
  });
});

describe("the trial", () => {
  const trial = (daysLeft: number, over: Partial<SyncUsage> = {}): SyncUsage => ({ ...pro, liveFiles: 1_204, usedBytes: 96_000_000, trialEndsAt: NOW + daysLeft * DAY - 1, ...over });

  it("days left, rounded up; none without a trial or after it", () => {
    expect(trialDaysLeft(NOW + 14 * DAY, NOW)).toBe(14);
    expect(trialDaysLeft(NOW + 3 * DAY + 1, NOW)).toBe(4);
    expect(trialDaysLeft(null, NOW)).toBeNull();
    expect(trialDaysLeft(NOW, NOW)).toBeNull();
    expect(planView({ usage: trial(9), notSynced: [], now: NOW })).toMatchObject({ trial: "Pro trial: 9 days left", trialMessage: null, upgrade: false });
  });

  it("day 10 (4 days left): what they would lose, with served values", () => {
    expect(trialMilestone(4)).toBe("day10");
    expect(trialEndingMessage(4, trial(4), { maxFiles: 750, quotaBytes: 200_000_000 })).toBe("Your trial ends in 4 days. You have 1204 files and 96 MB; Free syncs 750 files and 200 MB.");
    // getRootState serves the trial's (Pro) limits, not Free's: no Free number is invented.
    expect(trialEndingMessage(4, trial(4), null)).toBe("Your trial ends in 4 days. You have 1204 files and 96 MB; after it, your account moves to Free and its limits.");
    expect(planView({ usage: trial(4), notSynced: [], now: NOW, free: { maxFiles: 750, quotaBytes: 200_000_000 } })).toMatchObject({
      trial: "Pro trial: 4 days left",
      trialMessage: "Your trial ends in 4 days. You have 1204 files and 96 MB; Free syncs 750 files and 200 MB.",
      upgrade: true,
    });
  });

  it("day 10 reads the Free limits the server serves with the usage (GET /v1/billing freeLimits), verbatim", () => {
    const FREE = { quotaBytes: 200_000_000, maxBlobBytes: 10_485_760, maxVaults: 1, maxPlugins: 1, maxFiles: 750, historyRetentionDays: 7 };
    const served = trial(4, { liveFiles: 812, usedBytes: 143_200_000, freeLimits: FREE });
    expect(planView({ usage: served, notSynced: [], now: NOW })?.trialMessage).toBe("Your trial ends in 4 days. You have 812 files and 143 MB; Free syncs 750 files and 200 MB.");
    // Another served value, another sentence: nothing is hardcoded.
    const changed = { ...served, freeLimits: { ...FREE, maxFiles: 1000, quotaBytes: 300_000_000 } };
    expect(planView({ usage: changed, notSynced: [], now: NOW })?.trialMessage).toBe("Your trial ends in 4 days. You have 812 files and 143 MB; Free syncs 1000 files and 300 MB.");
    expect(planNotices({ usage: changed, notSynced: [], now: NOW, store: memoryStore() })).toEqual(["Your trial ends in 4 days. You have 812 files and 143 MB; Free syncs 1000 files and 300 MB."]);
  });

  it("day 12 (2 days left): the founder price only while the served offer is open, with the served prices; otherwise a plain reminder", () => {
    expect(trialMilestone(2)).toBe("day12");
    expect(trialMilestone(1)).toBe("day12");
    const OPEN = { open: true as const, prices: { EUR: { month: "3.99", year: "38.99" }, USD: { month: "3.99", year: "38.99" } }, maxSubscriptions: 300, until: "2027-03-31T22:00:00.000Z" };
    expect(planView({ usage: trial(2, { founderOffer: OPEN }), notSynced: [], now: NOW })).toMatchObject({
      trialMessage:
        "Your trial ends in 2 days. Keep Pro at the founder price: €3.99/month or €38.99/year, VAT included ($3.99 / $38.99 + tax), for the first 300 subscribers or until 31 March 2027, whichever comes first, locked while your subscription stays active. See it in Nodra Web.",
      upgrade: true,
    });
    // Other served terms, other words.
    const other = { ...OPEN, maxSubscriptions: 500, until: "2027-06-30T22:00:00.000Z" };
    expect(planView({ usage: trial(2, { founderOffer: other }), notSynced: [], now: NOW })!.trialMessage).toContain("for the first 500 subscribers or until 30 June 2027, whichever comes first");
    for (const usage of [trial(2, { founderOffer: { open: false } }), trial(2, { founderOffer: null }), trial(2)]) {
      const message = planView({ usage, notSynced: [], now: NOW })!.trialMessage!;
      expect(message).toBe("Your trial ends in 2 days. Upgrade to Pro in Nodra Web to keep syncing without Free's limits.");
      expect(message).not.toMatch(/founder|\d\.\d\d|€|\$/);
    }
  });

  it("each milestone is told once per trial (persisted), never again on later statuses", () => {
    const store = memoryStore();
    const at = (daysLeft: number) => planNotices({ usage: trial(5), notSynced: [], now: NOW + (5 - daysLeft) * DAY, store });
    expect(at(5)).toEqual([]);
    expect(at(4)).toEqual([trialEndingMessage(4, trial(5), null)]);
    expect(at(4)).toEqual([]);
    expect(at(3)).toEqual([]);
    expect(at(2)).toEqual([founderOfferMessage(2, null)]);
    expect(at(1)).toEqual([]);
    expect(store.data.get(TRIAL_NOTIFIED_KEY)).toEqual([`${trial(5).trialEndsAt}:day10`, `${trial(5).trialEndsAt}:day12`]);
  });
});
