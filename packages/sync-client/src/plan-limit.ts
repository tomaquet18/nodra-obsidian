import type { FounderOfferState, FreeLimits as ProtocolFreeLimits } from "@nodra/protocol";
import type { ObjectId, OutboxEntry } from "@nodra/sync-core";
import type { VaultState } from "./state.js";

// The plan's growth limits on this side of the wire (§12.6 v24, §40.2, ADR-026). Pure.
//
// A commit that would create objects past the plan's file limit answers PLAN_LIMIT_EXCEEDED (limit FILES):
// a definitive rejection. The entry is retired, its new files stay on this device and the fact "the
// server refused to create this object" is persisted (`VaultState.notSynced`). The planner's uploads of
// those objects are held back (`heldCreations`) until the account has room again: the plan's `max_files`
// and the account's `live_files` as getRootState last served them (§22), or as the rejection itself
// reported them, adjusted by this replica's own confirmed creations and deletes. Never a retry loop: a
// held creation is proposed again only when that room grows, and at most as many as fit.
//
// QUOTA_EXCEEDED keeps its own rule (§12.6: the outbox is kept and waits for space, retry.ts): its new
// files are marked too, so that the host shows them as "not synced"; the mark goes when they commit.

/** Why a new file is not on the server: the plan's file limit, or its storage quota. */
export type NotSyncedReason = "FILES" | "QUOTA";

/** The account's file room as last known (§22 getRootState, or a PLAN_LIMIT_EXCEEDED answer). */
export interface FileRoom {
  /** null: the plan sets no file limit. */
  readonly maxFiles: number | null;
  readonly liveFiles: number;
}

/** A new file of this vault the server has not accepted, as the host shows it. */
export interface NotSyncedFile {
  readonly objectId: ObjectId;
  /** The file's path in the vault (its last observed logical path). */
  readonly path: string;
  readonly reason: NotSyncedReason;
}

/**
 * The plan's usage as the hosts show it ("X of 750 files · Y of 200 MB"). Served values only, never
 * hardcoded (ADR-014). `liveFiles` follows this replica's own confirmed creations and deletes between reads.
 */
export interface SyncUsage {
  /** null: the plan sets no file limit. */
  readonly maxFiles: number | null;
  readonly liveFiles: number;
  /** null: not served (an older server). */
  readonly quotaBytes: number | null;
  /** The account's stored bytes; null when the server did not say. */
  readonly usedBytes: number | null;
  /** When the 14-day Pro trial ends (Unix ms) while it is what grants the plan; null otherwise. */
  readonly trialEndsAt: number | null;
  /** The account's free plan's limits (GET /v1/billing): what it drops to when the trial ends; null when not served. */
  readonly freeLimits?: FreeLimits | null;
  /** The founder offer as served (GET /v1/billing); null when not served. */
  readonly founderOffer?: FounderOffer | null;
}

/** A plan's limits as the server's plans row holds them (null max*: no limit). */
export type FreeLimits = ProtocolFreeLimits;
/** Open with its list prices ("3.99"; EUR VAT included, USD before tax) and its terms, or closed. */
export type FounderOffer = FounderOfferState;

/**
 * The founder offer's last day, in English, in Europe/Madrid ("31 March 2027"): `until` is its exclusive end,
 * so the last day is the Madrid date of the moment before it.
 */
export function founderLastDay(until: string): string {
  return new Intl.DateTimeFormat("en-GB", { timeZone: "Europe/Madrid", day: "numeric", month: "long", year: "numeric" }).format(new Date(Date.parse(until) - 1));
}

/** The served terms in words: "for the first 300 subscribers or until 31 March 2027, whichever comes first". */
export function founderTerms(offer: Extract<FounderOffer, { open: true }>): string {
  return `for the first ${offer.maxSubscriptions} subscribers or until ${founderLastDay(offer.until)}, whichever comes first`;
}

/** A revision of an outbox entry that creates its object (§12.5: no expected head, not a delete). */
export const isCreation = (o: OutboxEntry["objects"][number]): boolean => o.expectedHeadRevisionId === null && !o.deleted;

/** The objects an entry creates. */
export const creationsOf = (e: OutboxEntry): ObjectId[] => e.objects.filter(isCreation).map((o) => o.objectId);

/** How many more files the account can create: Infinity without a limit, 0 when unknown. */
export function freeFiles(room: FileRoom | null): number {
  if (room === null) return 0;
  if (room.maxFiles === null) return Infinity;
  return Math.max(0, room.maxFiles - room.liveFiles);
}

/**
 * The FILES-marked creations whose uploads the planner's output must not carry: all of them but the first
 * `freeFiles(room)` (in the marks' order, the order they were refused). QUOTA marks are never held here:
 * their entries stay in the outbox and wait for space (retry.ts).
 *
 * `proposed`: the objects the planner uploads this tick. Only those compete for the room: a marked file the
 * planner will not upload now (blocked, e.g. grown past max_blob_bytes) must not take the slot of the next
 * one. Without it, every mark counts (the count of held files the hosts show).
 */
export function heldCreations(marks: ReadonlyMap<ObjectId, NotSyncedReason>, room: FileRoom | null, proposed?: ReadonlySet<ObjectId>): Set<ObjectId> {
  let free = freeFiles(room);
  const held = new Set<ObjectId>();
  for (const [objectId, reason] of marks) {
    if (reason !== "FILES") continue;
    if (proposed !== undefined && !proposed.has(objectId)) continue;
    if (free > 0) free--;
    else held.add(objectId);
  }
  return held;
}

/** The marks after a refusal of `objectIds` for `reason` (a later reason replaces an earlier one). */
export function markNotSynced(marks: ReadonlyMap<ObjectId, NotSyncedReason>, objectIds: readonly ObjectId[], reason: NotSyncedReason): ReadonlyMap<ObjectId, NotSyncedReason> {
  if (objectIds.every((id) => marks.get(id) === reason)) return marks;
  const next = new Map(marks);
  for (const id of objectIds) {
    next.delete(id); // a new refusal moves it to the end of the order
    next.set(id, reason);
  }
  return next;
}

/** This replica's own confirmed entry moves the account's live files (§40.1: +1 per creation, −1 per delete). */
export function roomAfterCommit(room: FileRoom | null, e: OutboxEntry): FileRoom | null {
  if (room === null) return null;
  const delta = e.objects.filter(isCreation).length - e.objects.filter((o) => o.deleted).length;
  return delta === 0 ? room : { ...room, liveFiles: Math.max(0, room.liveFiles + delta) };
}

/**
 * A mark lasts while it is true: the object is still a file on this device (observed PRESENT) and the
 * server has not confirmed it (no S). A file deleted here, or confirmed, takes its mark with it.
 */
export function pruneNotSynced(s: VaultState): VaultState {
  if (s.notSynced.size === 0) return s;
  const kept = [...s.notSynced].filter(([id]) => s.observations.get(id)?.kind === "PRESENT" && s.facts.synced.get(id) === undefined);
  return kept.length === s.notSynced.size ? s : { ...s, notSynced: new Map(kept) };
}

/** The not-synced files as the host lists them, by path. */
export function notSyncedFiles(s: VaultState): NotSyncedFile[] {
  const out: NotSyncedFile[] = [];
  for (const [objectId, reason] of s.notSynced) {
    const o = s.observations.get(objectId);
    if (o?.kind === "PRESENT") out.push({ objectId, path: o.logicalPath, reason });
  }
  return out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}
