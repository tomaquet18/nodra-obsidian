import {
  type AccountProtection,
  type AccountSecrets,
  type AccountState,
  type ChannelPort,
  type Device,
  type Client,
  type FileSystem,
  type LocalSyncState,
  type LockManagerPort,
  type PendingRecovery,
  type RecoveryPhase,
  type Settings as SyncSettings,
  type SyncClientDeps,
  type SyncStatus,
  type Timing as ClientTiming,
  type TrustSession,
  DEFAULT_TIMING as CLIENT_TIMING,
  accessTokenSession,
  accountPins,
  accountProtection,
  accountState,
  createVaultFromClient,
  disconnectInstallation,
  enrollReplica,
  listDevices,
  localSyncState,
  pendingRecovery,
  recoverManagedAccountWithRelogin,
  revokeDevice,
  settleSecurityBundle,
  deleteVaultStore,
  startSyncClient,
  trustedIdentity,
  vaultNames,
  trustedReplica,
  vaultLimitProblem,
  vetoRecoveryWithKit,
  vetoRecoveryWithSecrets,
} from "@nodra/sync-client";
import { type Timers, debounce } from "./debounce.js";

// The plugin's sync wiring, free of the `obsidian` runtime so it runs in tests. The shared controller
// (sync-client `startSyncClient`) leads through `lead()` (never with `steal`: §20.2 plugin); here vault
// events become debounced wake-ups (§12.2 rule 2 hints, §14).

export type { LocalSyncState, OtherAccount, PendingRecovery, SecurityAlert, SyncStatus } from "@nodra/sync-client";
export { otherAccountOf } from "@nodra/sync-client";

/** Settings over a frozen access token (tests, and the §35.7 recovery, which swaps its token itself). */
export type Settings = SyncSettings & { readonly accessToken: string };

export interface Timing extends ClientTiming {
  /** §14 quiet period. */
  readonly quietMs: number;
  /** §14 maximum dirty window. */
  readonly maxDirtyMs: number;
}

// §14: 1.5 s of quiet, so a change reaches the other devices within a few seconds of the last keystroke
// (with realtime nudges, §13.5, the other side reads it at once).
export const DEFAULT_TIMING: Timing = { ...CLIENT_TIMING, quietMs: 1_500, maxDirtyMs: 30_000 };

export interface SyncDeps extends Pick<SyncClientDeps, "auth" | "vaultCrypto" | "planLimits" | "onSecurityAlert" | "protectionMode" | "nudges"> {
  readonly fs: FileSystem;
  readonly locks: LockManagerPort;
  readonly channel: (name: string) => ChannelPort & { close?(): void };
  readonly fetch: typeof fetch;
  /** The access token may be a getter: the login's, which renews (login.ts). */
  readonly settings: SyncSettings;
  /** UUIDv7 kept in Obsidian's per-vault, per-device local storage (§20.2 `install_ns`). */
  readonly installationId: string;
  readonly indexedDB?: IDBFactory;
  readonly IDBKeyRange?: typeof IDBKeyRange;
  readonly timing?: Partial<Timing>;
  readonly onStatus?: (status: SyncStatus) => void;
  readonly notice?: (message: string) => void;
  readonly log?: Client["log"];
  /** The §14 debounce's timers: Obsidian's `window` (popout windows); tests pass Node's. */
  readonly timers: Timers;
}

export interface SyncController {
  /** A vault event: debounced (§14), it wakes the idle leader. */
  hint(): void;
  /** Sync now (§14 "sync manual"): wakes the leader at once; after a failure pause, resumes. */
  syncNow(): void;
  pause(): Promise<void>;
  resume(): void;
  /** onunload: closes the disk queue, waits for the write in progress, releases the lock (§20.2). */
  stop(): Promise<void>;
  status(): SyncStatus;
  /** §37: the user acknowledged this security event (the only way one is acknowledged). */
  acknowledgeSecurityEvent(id: number): Promise<void>;
  /** §20.2 (NOTES question 419): "I removed the other tool, resume": accepts what the pause showed, resumes. */
  acknowledgeOtherSyncTool(): void;
}

/** §14 in one place: quiet period, and a maximum dirty window after which a burst fires anyway. */
export function hintDebouncer(fire: () => void, t: Pick<Timing, "quietMs" | "maxDirtyMs">, timers: Timers) {
  return debounce(fire, t.quietMs, { maxWait: t.maxDirtyMs, timers });
}

/** §20.2: `plugin:<installation_id hex>`, fixed for the life of the installation. */
export const pluginInstallNs = (installationId: string) => `plugin:${installationId.replaceAll("-", "")}`;

export function startSync(d: SyncDeps): SyncController {
  const timing = { ...DEFAULT_TIMING, ...d.timing };
  const { fs, installationId, timers: hintTimers, ...rest } = d;
  // §20.2 at run time: the plugin is the one host whose folder another tool can sync (NOTES question 419).
  const c = startSyncClient({ ...rest, timing, installNs: pluginInstallNs(installationId), fs: () => fs, detectOtherSyncTools: true });
  const debounced = hintDebouncer(() => c.wake(), timing, hintTimers);
  return {
    hint: () => debounced(),
    syncNow() {
      debounced.cancel();
      c.syncNow();
    },
    async pause() {
      debounced.cancel();
      await c.pause();
    },
    resume: () => c.resume(),
    async stop() {
      debounced.cancel();
      await c.stop();
    },
    status: () => c.status(),
    acknowledgeSecurityEvent: (id) => c.acknowledgeSecurityEvent(id),
    acknowledgeOtherSyncTool: () => c.acknowledgeOtherSyncTool(),
  };
}

interface Connection {
  readonly settings: SyncSettings;
  /** This installation's login session (login.ts `loginSession`); without it, `settings` holds a frozen token. */
  readonly session?: TrustSession;
  readonly installationId: string;
  readonly fetch: typeof fetch;
  readonly indexedDB?: IDBFactory;
  readonly IDBKeyRange?: typeof IDBKeyRange;
  /** The login's email: recorded with this installation's account binding, and shown if another account signs in here. */
  readonly email?: string;
}

const idbOf = (c: { readonly indexedDB?: IDBFactory | undefined; readonly IDBKeyRange?: typeof IDBKeyRange | undefined }) => (c.indexedDB && c.IDBKeyRange ? { indexedDB: c.indexedDB, IDBKeyRange: c.IDBKeyRange } : {});

function sessionOf(c: Connection): TrustSession {
  if (c.session !== undefined) return c.session;
  const { serverUrl, accessToken } = c.settings;
  if (typeof accessToken !== "string") throw new Error("a renewing login needs its loginSession");
  return accessTokenSession({ serverUrl, accessToken, fetch: c.fetch });
}

/**
 * Which Nodra vault this Obsidian vault syncs to, chosen ONCE: a folder synced to one vault and then
 * pointed at another would upload all its notes into the second as new files. The choice in the
 * settings is kept whatever the account lists (a vault that is gone answers VAULT_NOT_FOUND and sync
 * stops; it never falls back to another vault). With none, the user is always asked, even when the
 * account has a single vault: a new Obsidian vault is usually meant for a new Nodra vault, and taking
 * the only one silently mixed both. The panel offers the live vaults and "Create a new vault".
 */
export type VaultChoice = { readonly kind: "SYNC"; readonly vaultId: string } | { readonly kind: "ASK"; readonly vaults: readonly VaultOption[] };

/** A live vault the user can choose, with the name Nodra Web gives it ("Vault N" in the account's order). */
export interface VaultOption {
  readonly vaultId: string;
  readonly label: string;
}

export function chooseVault(chosen: string, vaults: AccountState["vaults"], names: ReadonlyMap<string, string> = new Map()): VaultChoice {
  if (chosen !== "") return { kind: "SYNC", vaultId: chosen };
  return { kind: "ASK", vaults: vaults.flatMap((v, i) => (v.state === "ACTIVE" ? [{ vaultId: v.vaultId, label: names.get(v.vaultId) ?? `Vault ${i + 1}` }] : [])) };
}

/**
 * The plugin's trusted replica (§35.4 done), or null when this installation has not enrolled yet, and
 * the vault decision (`chooseVault`). The session is this installation's own login (§11.3), never
 * another client's. A security bundle this installation sent without an answer is resent first (§35.1).
 * An installation enrolled with another account: INSTALLATION_OTHER_ACCOUNT, before any request
 * (`otherAccountOf` reads which one; NOTES question 413).
 */
export async function trustedPlugin(c: Connection): Promise<{ readonly session: TrustSession; readonly replica: Pick<SyncClientDeps, "auth" | "vaultCrypto" | "planLimits"> | null; readonly vault: VaultChoice }> {
  const session = sessionOf(c);
  const installNs = pluginInstallNs(c.installationId);
  const identity = await trustedIdentity({ ...session, installNs, ...idbOf(c) });
  await settleSecurityBundle({ ...session, ...idbOf(c), installNs }).catch(() => null);
  const vaults = c.settings.vaultId !== "" ? [] : (await accountState(session)).vaults;
  // ADR-027: the names this device can open; any failure leaves "Vault N", never blocks the choice.
  const names = identity === null || vaults.length === 0 ? new Map<string, string>() : await vaultNames(session, identity, vaults).catch(() => new Map<string, string>());
  const vault = chooseVault(c.settings.vaultId, vaults, names);
  return { session, replica: identity === null ? null : trustedReplica(session, identity), vault };
}

const emailOf = (c: Connection) => (c.email === undefined || c.email === "" ? {} : { accountEmail: c.email });

const accountOf = (c: Connection) => ({ ...sessionOf(c), ...idbOf(c), ...emailOf(c), installNs: pluginInstallNs(c.installationId) });

/** §35.1: the account's devices from the verified registry, this installation marked. */
export const pluginDevices = (c: Connection): Promise<readonly Device[]> => listDevices(accountOf(c));

/**
 * §3.6: the account's protection mode as the verified root chain derives it (through this
 * installation's pins once enrolled). It decides whether the user is asked for the two secrets.
 */
export const pluginProtection = (c: Connection): Promise<AccountProtection> => accountProtection(accountOf(c));

/** The two secrets, only for a Private account (§24); a Managed one unlocks with the login (§24.2). */
const secretsOf = (c: { readonly secrets?: AccountSecrets | undefined }) => (c.secrets === undefined ? {} : { secrets: c.secrets });

/** §35.5 from this plugin; on a Private account with the two secrets typed for this call only (§20.1). */
export const revokeFromPlugin = (c: Connection & { readonly secrets?: AccountSecrets | undefined; readonly recipientId: string }): Promise<void> =>
  revokeDevice({ ...accountOf(c), ...secretsOf(c), recipientId: c.recipientId });

/** §35.10 step 1 from getRootState: why no vault can be created, or null. */
export const pluginVaultLimit = (c: Connection): Promise<string | null> => vaultLimitProblem(accountOf(c));

/** §35.10 from this plugin: the new vault's id (other Obsidian vaults can then choose it). */
export const createVaultFromPlugin = (c: Connection & { readonly secrets?: AccountSecrets | undefined }, name?: string): Promise<string> => createVaultFromClient({ ...accountOf(c), ...secretsOf(c) }, name);

/**
 * §35.4 "alta de plugin" (and §35.8 again) for this installation: a Managed account with the login
 * alone (§24.2), a Private one with the secrets the user typed for this call only.
 */
export async function enrollPlugin(c: Connection & { readonly secrets?: AccountSecrets | undefined; readonly label: string }): Promise<void> {
  await enrollReplica({ ...accountOf(c), type: "PLUGIN_INSTALLATION", label: c.label, ...secretsOf(c) });
}

/**
 * §35.15: the account's live recovery request, verified against the root chain (through this
 * installation's pins once enrolled), or null. Every active client shows it.
 */
export async function pluginPendingRecovery(c: Connection): Promise<PendingRecovery | null> {
  const pins = await accountPins(accountOf(c)).catch(() => null);
  return pendingRecovery({ ...sessionOf(c), ...(pins === null ? {} : { pins }) });
}

/**
 * §35.15 the veto from this plugin, with the credential the request asks for: the two secrets for a
 * reset, the Recovery Kit file's bytes for a kit replacement or a switch. Neither is stored.
 */
export const vetoFromPlugin = (c: Connection & { readonly request: PendingRecovery } & ({ readonly secrets: AccountSecrets } | { readonly recoveryKit: Uint8Array })): Promise<void> =>
  "secrets" in c ? vetoRecoveryWithSecrets({ ...accountOf(c), secrets: c.secrets, request: c.request }) : vetoRecoveryWithKit({ ...sessionOf(c), recoveryKit: c.recoveryKit, request: c.request });

/** Where this Obsidian vault's local sync state is: its installation, and the Nodra vault it chose ("" when none). */
interface LocalPlugin {
  readonly installationId: string;
  readonly vaultId: string;
  readonly indexedDB?: IDBFactory;
  readonly IDBKeyRange?: typeof IDBKeyRange;
}

const localOf = (c: LocalPlugin) => ({ ...idbOf(c), installNs: pluginInstallNs(c.installationId), knownVaultIds: c.vaultId === "" ? [] : [c.vaultId] });

/** What "Disconnect this vault" would remove, for its confirmation: the vault databases and their unsynced changes. */
export const pluginLocalState = (c: LocalPlugin): Promise<LocalSyncState> => localSyncState(localOf(c));

/**
 * "Disconnect this vault", after the user confirmed (NOTES question 413): this installation's
 * connection (recipient key, pins, pending bundles) and its local sync state go; the notes on disk
 * stay. Sync must be stopped first. The host then forgets the chosen Nodra vault.
 */
export const disconnectPlugin = (c: LocalPlugin): Promise<void> => disconnectInstallation(localOf(c));

/**
 * "Reset local sync data" (bug 2026-12-08), after the user confirmed: only this vault's database goes (S,
 * R, observations, outbox, intents); the connection (keys, pins) and the notes on disk stay, so the next
 * sync observes the files and rebuilds it from them and the server. Sync must be stopped first.
 */
export const resetPluginVaultData = (c: LocalPlugin): Promise<void> => deleteVaultStore({ ...idbOf(c), installNs: pluginInstallNs(c.installationId), vaultId: c.vaultId });

/**
 * §35.7 "Modo Managed" from this plugin, trusted or not: the login alone, with a primary authentication
 * of the last 5 minutes; on REAUTH_REQUIRED `relogin` asks the user to log in again and yields the new
 * access token (null: they did not). Resolves with the access token that recovered the account. Every
 * device ends REVOKED, this installation too, which then enrolls again with that login (§35.8, §24.2).
 */
export const recoverFromPlugin = (
  c: { readonly settings: Pick<Settings, "serverUrl" | "accessToken">; readonly fetch: typeof fetch; readonly relogin: () => Promise<string | null>; readonly onPhase?: (phase: RecoveryPhase) => void },
): Promise<{ readonly accessToken: string }> =>
  recoverManagedAccountWithRelogin({ serverUrl: c.settings.serverUrl, accessToken: c.settings.accessToken, fetch: c.fetch, relogin: c.relogin, ...(c.onPhase ? { onPhase: c.onPhase } : {}) });
