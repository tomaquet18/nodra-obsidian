// ADR-027: a vault's name, sealed under one of its Epoch Keys and stored by the server as bytes it
// cannot read. Any recipient of the vault opens it the way it opens a blob: the root, registry and
// epoch chains verified from the wire (directory.ts), then its own envelope. Reading names writes no
// pin: a name is shown, never trusted for anything, so these reads keep the vault stores untouched.
import * as P from "@nodra/protocol";
import type { EnvelopeUnwrapKey } from "@nodra/crypto";
import { type EpochKey, type RecipientIdentity, openVaultName, sealVaultName } from "@nodra/key-lifecycle";
import { type DirectoryTransport, type PinRepository, openCryptoDirectory } from "./directory.js";
import { uuidToBytes } from "./manifest.js";
import { type EpochAccess, epochAccess } from "./vault-crypto.js";

// The name rules, re-exported so the web and the plugin need no protocol import for them.
export { VAULT_NAME_MAX, fitVaultName, normalizeVaultName, vaultNameProblem } from "@nodra/protocol";

/** Who reads or writes names: this recipient, over this account's directory. */
export interface VaultNameReader {
  readonly transport: DirectoryTransport;
  readonly accountId: string;
  readonly recipient: RecipientIdentity;
  readonly privateKey: EnvelopeUnwrapKey;
}

/** Pins that are never kept: every read verifies the chains from the start. */
const noPins: PinRepository = { read: async () => ({}), write: async () => {} };

const toHex = (bytes: Uint8Array) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (text: string) => Uint8Array.from({ length: text.length / 2 }, (_, i) => Number.parseInt(text.slice(i * 2, i * 2 + 2), 16));

/** The Epoch Keys of one vault this recipient can open, chains verified, no pin written. */
export async function vaultEpochKeys(o: VaultNameReader, vaultId: string): Promise<EpochAccess> {
  const directory = await openCryptoDirectory({ transport: o.transport, accountId: o.accountId, vaultId, recipient: o.recipient, pins: noPins });
  return epochAccess({
    vaultId,
    directory: directory.epochDirectory,
    recipient: o.recipient,
    privateKey: o.privateKey,
    accountSigningKeys: directory.accountSigningKeys,
    rootHashes: directory.rootHashes,
    rootCryptoVersions: directory.rootCryptoVersions,
    registryHashes: directory.registryHashes,
    onChainProved: async () => {},
  });
}

/** A name the client accepts to show: exactly what it would have sealed. Anything else reads as none. */
function shownName(text: string): string | null {
  return P.vaultNameProblem(text) === null && P.normalizeVaultName(text) === text ? text : null;
}

/** One sealed name opened with this recipient's keys, or null when it does not open or is not a name. */
export async function openSealedVaultName(o: VaultNameReader, vaultId: string, sealed: P.VaultNameView): Promise<string | null> {
  try {
    const key = await (await vaultEpochKeys(o, vaultId)).epochKey(sealed.epochId);
    return shownName(await openVaultName(key, fromHex(sealed.nameEnc)));
  } catch {
    return null;
  }
}

/**
 * The names of these vaults that open, by vault id. A vault without a name, or whose name does not
 * open for any reason, is left out: the caller shows "Vault N" for it. Never throws.
 */
export async function openVaultNames(
  o: VaultNameReader,
  vaults: readonly { readonly vaultId: string; readonly name: P.VaultNameView | null }[],
): Promise<ReadonlyMap<string, string>> {
  const opened = await Promise.all(vaults.map(async (v) => [v.vaultId, v.name === null ? null : await openSealedVaultName(o, v.vaultId, v.name)] as const));
  return new Map(opened.filter((e): e is readonly [string, string] => e[1] !== null));
}

/** The request that sets `name` under `epoch`. Throws a plain Error with the rule when `name` is not one. */
export async function sealVaultNameRequest(epoch: EpochKey, epochId: string, name: string): Promise<P.SetVaultNameRequest> {
  const problem = P.vaultNameProblem(name);
  if (problem !== null) throw new Error(problem);
  return { epochId, nameEnc: toHex(await sealVaultName(epoch, P.normalizeVaultName(name))) };
}

/** Where the request goes: PUT with the login session's headers (ADR-027, "solo login"). */
export interface VaultNameSink {
  readonly baseUrl: string;
  readonly fetch: typeof fetch;
  readonly headers: () => Record<string, string> | Promise<Record<string, string>>;
}

/** Sends a sealed name. Throws when the server does not store it. */
export async function putVaultName(sink: VaultNameSink, vaultId: string, request: P.SetVaultNameRequest): Promise<void> {
  const res = await sink.fetch(`${sink.baseUrl.replace(/\/+$/, "")}${P.vaultNameRoute(vaultId)}`, {
    method: "PUT",
    headers: { ...(await sink.headers()), "content-type": "application/json" },
    body: JSON.stringify(request),
  });
  if (!res.ok) {
    const error = P.ErrorBody.safeParse(await res.json().catch(() => null));
    throw new Error(`the server did not store the vault name: ${error.success ? error.data.error : res.status}`);
  }
}

/** Renames `vaultId` under its current write epoch (from getRootState), sealed with this recipient's key. */
export async function renameVaultWith(
  o: VaultNameReader & { readonly transport: DirectoryTransport & { rootState(): Promise<P.RootStateResponse> } },
  sink: VaultNameSink,
  vaultId: string,
  name: string,
): Promise<void> {
  const problem = P.vaultNameProblem(name);
  if (problem !== null) throw new Error(problem);
  const vault = (await o.transport.rootState()).vaults.find((v) => v.vaultId === vaultId);
  if (vault === undefined || vault.currentWriteEpochId === null) throw new Error("this vault is not one of the account's live vaults");
  const key = await (await vaultEpochKeys(o, vaultId)).epochKey(vault.currentWriteEpochId);
  await putVaultName(sink, vaultId, await sealVaultNameRequest(key, vault.currentWriteEpochId, name));
}

export const recipientOf = (identity: { readonly recipientId: string; readonly type: RecipientIdentity["type"] }): RecipientIdentity => ({
  recipientId: uuidToBytes(identity.recipientId),
  type: identity.type,
});
