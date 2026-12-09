import { type FounderOffer, type NotSyncedFile, type SyncUsage, founderTerms } from "@nodra/sync-client";

// The plan's words in the plugin (§12.6 v24, §40.2, ADR-026), all in one place and free of the `obsidian`
// runtime: the usage line, the "not synced" marker and its notice, the trial's days left and its day-10 and
// day-12 messages. Every number comes from the server (sync-client `SyncUsage`); none is hardcoded (ADR-014).

/** The action that opens the upgrade page (panel.ts `UPGRADE_URL`). */
export const UPGRADE_LABEL = "Upgrade";

/** The per-file marker in the panel and its tooltip. */
export const NOT_SYNCED_LABEL = "Not synced";

const DAY_MS = 86_400_000;

/** Bytes as decimal megabytes, the unit the plans are sold in ("200 MB"): one decimal under 10 MB. */
export function formatMB(bytes: number): string {
  const mb = bytes / 1_000_000;
  if (mb >= 10) return `${Math.round(mb)}`;
  const one = Math.round(mb * 10) / 10;
  return Number.isInteger(one) ? `${one}` : one.toFixed(1);
}

const files = (n: number) => `${n} ${n === 1 ? "file" : "files"}`;

/**
 * "X of 750 files · Y of 200 MB" on a plan with a file limit (Free); a plan without one (Pro) shows the
 * count and the bytes alone, since its quota is fair use, never advertised as a number. Null before the
 * first read of the limits.
 */
export function usageText(u: SyncUsage | undefined): string | null {
  if (u === undefined) return null;
  if (u.maxFiles !== null) {
    const bytes = u.usedBytes !== null && u.quotaBytes !== null ? ` · ${formatMB(u.usedBytes)} of ${formatMB(u.quotaBytes)} MB` : "";
    return `${u.liveFiles} of ${files(u.maxFiles)}${bytes}`;
  }
  return `${files(u.liveFiles)}${u.usedBytes !== null ? ` · ${formatMB(u.usedBytes)} MB` : ""}`;
}

/** Why the new files are not on the server, after "This note isn't on your other devices." */
export function limitReason(reason: NotSyncedFile["reason"], u: SyncUsage | undefined): string {
  if (reason === "FILES") return u?.maxFiles != null ? `You've reached ${files(u.maxFiles)}.` : "You've reached your plan's file limit.";
  return u?.quotaBytes != null ? `You've used your ${formatMB(u.quotaBytes)} MB of storage.` : "Your storage is full.";
}

/** The upgrade notice for files not synced yet, shown once per file (`notSyncedToNotify`). */
export function notSyncedNotice(newly: readonly NotSyncedFile[], u: SyncUsage | undefined): string {
  const reason = limitReason(newly.some((f) => f.reason === "FILES") ? "FILES" : "QUOTA", u);
  if (newly.length === 1) return `This note isn't on your other devices. ${reason}`;
  return `These ${newly.length} notes aren't on your other devices. ${reason}`;
}

/**
 * Notice once per new file (S8, not a loop): the files not notified yet, and the notified set to persist,
 * which keeps only files still not synced (a file that synced, or went, is forgotten: bounded).
 */
export function notSyncedToNotify(current: readonly NotSyncedFile[], notified: ReadonlySet<string>): { readonly show: NotSyncedFile[]; readonly notified: string[] } {
  const show = current.filter((f) => !notified.has(f.objectId));
  return { show, notified: current.map((f) => f.objectId) };
}

/** Whole days left in the trial (rounded up: day 10 of 14 is 4 days left); null without a trial. */
export function trialDaysLeft(trialEndsAt: number | null | undefined, now: number): number | null {
  if (trialEndsAt == null || trialEndsAt <= now) return null;
  return Math.ceil((trialEndsAt - now) / DAY_MS);
}

export function trialText(daysLeft: number): string {
  return `Pro trial: ${daysLeft} ${daysLeft === 1 ? "day" : "days"} left`;
}

/**
 * The account's free plan's limits as GET /v1/billing serves them (sync-client `SyncUsage.freeLimits`; null:
 * not served, see `trialEndingMessage`). `maxFiles` null: that plan has no file limit.
 */
export interface FreeLimits {
  readonly maxFiles: number | null;
  readonly quotaBytes: number;
}

/** The served Free limits: the host's (PanelFacts) when given, else the status's. */
const freeOf = (u: SyncUsage | undefined, free: FreeLimits | null | undefined): FreeLimits | null => free ?? u?.freeLimits ?? null;

export type TrialMilestone = "day10" | "day12";

/** Day 10 of 14 is 4 days left; day 12 is 2 days left (and the last two days keep the day-12 message). */
export function trialMilestone(daysLeft: number | null): TrialMilestone | null {
  if (daysLeft === null) return null;
  if (daysLeft <= 2) return "day12";
  if (daysLeft <= 4) return "day10";
  return null;
}

/**
 * Day 10: what Free keeps. "Your trial ends in 4 days. You have N files and M MB; Free syncs 750 files and
 * 200 MB." with served values only: getRootState serves the trial's (Pro) limits, not Free's, so without
 * `free` the sentence names no Free numbers rather than hardcode them (ADR-014).
 */
export function trialEndingMessage(daysLeft: number, u: SyncUsage, free: FreeLimits | null): string {
  const have = `You have ${files(u.liveFiles)}${u.usedBytes !== null ? ` and ${formatMB(u.usedBytes)} MB` : ""}`;
  const after =
    free === null
      ? "after it, your account moves to Free and its limits."
      : free.maxFiles === null
        ? `Free syncs ${formatMB(free.quotaBytes)} MB.`
        : `Free syncs ${files(free.maxFiles)} and ${formatMB(free.quotaBytes)} MB.`;
  return `Your trial ends in ${daysLeft} ${daysLeft === 1 ? "day" : "days"}. ${have}; ${after}`;
}

/**
 * Day 12: the founder price while the server says the offer is open (GET /v1/billing `founderOffer`, the rule
 * checkout applies: its date and its subscription cap), with the served prices; otherwise a plain reminder.
 */
export function founderOfferMessage(daysLeft: number, offer: FounderOffer | null | undefined): string {
  const ends = `Your trial ends in ${daysLeft} ${daysLeft === 1 ? "day" : "days"}.`;
  if (offer?.open !== true) return `${ends} Upgrade to Pro in Nodra Web to keep syncing without Free's limits.`;
  const { EUR, USD } = offer.prices;
  return `${ends} Keep Pro at the founder price: €${EUR.month}/month or €${EUR.year}/year, VAT included ($${USD.month} / $${USD.year} + tax), ${founderTerms(offer)}, locked while your subscription stays active. See it in Nodra Web.`;
}

/** What the panel shows about the plan, or null when nothing is known yet. */
export interface PlanView {
  readonly usage: string | null;
  readonly trial: string | null;
  readonly trialMessage: string | null;
  readonly notSynced: readonly { readonly path: string; readonly label: string }[];
  /** "This note isn't on your other devices. You've reached 750 files.", when any is not synced. */
  readonly notSyncedText: string | null;
  /** Offer the Upgrade action: a limit is reached, or the trial is ending. */
  readonly upgrade: boolean;
}

export function planView(o: { readonly usage: SyncUsage | undefined; readonly notSynced: readonly NotSyncedFile[] | undefined; readonly now: number; readonly free?: FreeLimits | null }): PlanView | null {
  const u = o.usage;
  const notSynced = o.notSynced ?? [];
  if (u === undefined && notSynced.length === 0) return null;
  const days = trialDaysLeft(u?.trialEndsAt, o.now);
  const milestone = trialMilestone(days);
  const trialMessage = u === undefined || days === null || milestone === null ? null : milestone === "day10" ? trialEndingMessage(days, u, freeOf(u, o.free)) : founderOfferMessage(days, u.founderOffer);
  return {
    usage: usageText(u),
    trial: days === null ? null : trialText(days),
    trialMessage,
    notSynced: notSynced.map((f) => ({ path: f.path, label: NOT_SYNCED_LABEL })),
    notSyncedText: notSynced.length === 0 ? null : notSyncedNotice(notSynced, u),
    upgrade: notSynced.length > 0 || milestone !== null,
  };
}

/** The trial notice to show once per milestone (persisted by the host as `<trialEndsAt>:<milestone>`). */
export function trialNoticeKey(u: SyncUsage | undefined, now: number): string | null {
  const milestone = trialMilestone(trialDaysLeft(u?.trialEndsAt, now));
  return milestone === null ? null : `${u!.trialEndsAt}:${milestone}`;
}

/** Device-local storage of what was already told (Obsidian's per-vault local storage in main.ts). */
export interface NoticeStore {
  load(key: string): unknown;
  save(key: string, value: unknown): void;
}

/** The files already told "not synced" on this vault and device. */
export const NOT_SYNCED_NOTIFIED_KEY = "nodra-not-synced-notified";
/** The trial milestones already told (`<trialEndsAt>:<milestone>`). */
export const TRIAL_NOTIFIED_KEY = "nodra-trial-notified";

const stringsOf = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

/**
 * The plan notices a new status brings, each told once (S8: never a loop): the upgrade notice for files
 * not told yet, and the trial's day-10 / day-12 message once per milestone. What was told is persisted
 * before it is returned, so a restart does not tell it again.
 */
export function planNotices(o: { readonly usage: SyncUsage | undefined; readonly notSynced: readonly NotSyncedFile[] | undefined; readonly now: number; readonly store: NoticeStore; readonly free?: FreeLimits | null }): string[] {
  const out: string[] = [];
  // An absent list is unknown (no leadership loaded the vault yet): nothing is told, nothing forgotten.
  if (o.notSynced !== undefined) {
    const told = new Set(stringsOf(o.store.load(NOT_SYNCED_NOTIFIED_KEY)));
    const { show, notified } = notSyncedToNotify(o.notSynced, told);
    if (notified.length !== told.size || notified.some((id) => !told.has(id))) o.store.save(NOT_SYNCED_NOTIFIED_KEY, notified);
    if (show.length > 0) out.push(notSyncedNotice(show, o.usage));
  }
  const u = o.usage;
  const key = trialNoticeKey(u, o.now);
  if (key !== null && u !== undefined) {
    const trialTold = stringsOf(o.store.load(TRIAL_NOTIFIED_KEY));
    if (!trialTold.includes(key)) {
      o.store.save(TRIAL_NOTIFIED_KEY, [...trialTold.filter((k) => k.startsWith(`${u.trialEndsAt}:`)), key]);
      const days = trialDaysLeft(u.trialEndsAt, o.now)!;
      out.push(trialMilestone(days) === "day10" ? trialEndingMessage(days, u, freeOf(u, o.free)) : founderOfferMessage(days, u.founderOffer));
    }
  }
  return out;
}
