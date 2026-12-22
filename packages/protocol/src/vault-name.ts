import { z } from "zod";
import { cleanLabelText, cutLabelText } from "./device.js";

// A vault's name, chosen by the user and end-to-end encrypted: the server stores `nonce ‖ ct‖tag`
// (key-lifecycle `sealVaultName`) and never the text. These are the client's rules for the text
// and the server's bound on the blob.

/** The longest name, in code points (as a device label, §29). */
export const VAULT_NAME_MAX = 64;

/** AES-GCM framing around the UTF-8 bytes: a 12-byte nonce and a 16-byte tag. */
const SEAL_OVERHEAD = 12 + 16;

/** The largest sealed name: {@link VAULT_NAME_MAX} code points of 4 UTF-8 bytes each, sealed. */
export const VAULT_NAME_BLOB_MAX = VAULT_NAME_MAX * 4 + SEAL_OVERHEAD;

/** A name as it is sealed: well-formed, NFC, one line, single spaces, trimmed. */
export function normalizeVaultName(text: string): string {
  return cleanLabelText(text);
}

/** Why `text` cannot be a vault name once normalised, or null. */
export function vaultNameProblem(text: string): string | null {
  const name = normalizeVaultName(text);
  if (name === "") return "Enter a name for the vault.";
  if ([...name].length > VAULT_NAME_MAX) return `A vault name can have at most ${VAULT_NAME_MAX} characters.`;
  return null;
}

/** Any text (an Obsidian vault's name) as a proposed vault name, cut with "…"; "" when nothing is left. */
export function fitVaultName(text: string): string {
  return cutLabelText(normalizeVaultName(text), VAULT_NAME_MAX);
}

/** PUT SetVaultNameRequest → SetVaultNameResponse. Login only; the vault must be the account's. */
export const vaultNameRoute = (v: string) => `/v1/vaults/${v}/name`;

const SealedName = z
  .string()
  .regex(/^(?:[0-9a-f]{2})*$/)
  .refine((hex) => hex.length / 2 > SEAL_OVERHEAD && hex.length / 2 <= VAULT_NAME_BLOB_MAX, "not a sealed vault name");

/** `epochId`: the epoch whose key sealed `nameEnc`; it must be one of the vault's epochs. */
export const SetVaultNameRequest = z.strictObject({
  epochId: z.uuid(),
  nameEnc: SealedName,
});
export type SetVaultNameRequest = z.infer<typeof SetVaultNameRequest>;

export const SetVaultNameResponse = z.object({ ok: z.literal(true) });
export type SetVaultNameResponse = z.infer<typeof SetVaultNameResponse>;

/** A vault's sealed name as getRootState serves it. Unsigned: a client that cannot open it shows "Vault N". */
export const VaultNameView = z.object({
  epochId: z.uuid(),
  nameEnc: z.string().regex(/^(?:[0-9a-f]{2})*$/),
});
export type VaultNameView = z.infer<typeof VaultNameView>;
