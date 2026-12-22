// The vault name blob: `nonce ‖ ct‖tag` under a key derived from the vault's Epoch Key, with an AAD
// that names the vault and the epoch. Each negative case breaks one input of a name that otherwise
// opens, so a rejection proves that input is bound.
import { AEAD_NONCE_BYTES, CryptoError, seal, splitBlob } from "@nodra/crypto";
import { describe, expect, it } from "vitest";
import { openContentBlob, openVaultName, sealContentBlob, sealVaultName } from "../src/blob.js";
import { vaultNameAad } from "../src/contexts.js";
import { deriveVaultNameKey } from "../src/epoch.js";
import type { EpochKey } from "../src/epoch.js";
import { makeEpoch, makeWorld } from "./epoch-support.js";
import { filled, flipByte, toHex } from "./support.js";

let cached: Promise<{ first: EpochKey; second: EpochKey }> | null = null;

function world(): Promise<{ first: EpochKey; second: EpochKey }> {
  cached ??= (async () => {
    const w = await makeWorld();
    const e1 = await makeEpoch(w, 0x51, null);
    const e2 = await makeEpoch(w, 0x52, e1);
    return { first: e1.epochKey, second: e2.epochKey };
  })();
  return cached;
}

describe("vault name blobs", () => {
  it("round-trips the exact text, accents and emoji included", async () => {
    const { first } = await world();
    for (const name of ["Work", "Notas personales", "Diário · 2026", "🧠 Brain"]) {
      expect(await openVaultName(first, await sealVaultName(first, name))).toBe(name);
    }
  });

  it("frames the blob as a 12-byte nonce, the UTF-8 bytes and a 16-byte tag", async () => {
    const { first } = await world();
    const blob = await sealVaultName(first, "Ñu");
    expect(blob.length).toBe(AEAD_NONCE_BYTES + new TextEncoder().encode("Ñu").length + 16);
  });

  it("uses a fresh nonce for every seal of the same name", async () => {
    const { first } = await world();
    const nonces = new Set<string>();
    for (let i = 0; i < 32; i++) nonces.add(toHex(splitBlob(await sealVaultName(first, "Same")).nonce));
    expect(nonces.size).toBe(32);
  });

  it("does not open under another epoch of the same vault", async () => {
    const { first, second } = await world();
    await expect(openVaultName(second, await sealVaultName(first, "Work"))).rejects.toBeInstanceOf(CryptoError);
  });

  it("does not open when a single byte is flipped", async () => {
    const { first } = await world();
    const blob = await sealVaultName(first, "Work");
    for (const index of [0, AEAD_NONCE_BYTES, blob.length - 1]) {
      await expect(openVaultName(first, flipByte(blob, index))).rejects.toBeInstanceOf(CryptoError);
    }
  });

  it("does not open under the AAD of another vault, even with the right key", async () => {
    const { first } = await world();
    const key = await deriveVaultNameKey(first);
    const wrong = await seal(key, vaultNameAad(filled(16, 0x99), first.epochId), new TextEncoder().encode("Work"));
    await expect(openVaultName(first, wrong)).rejects.toBeInstanceOf(CryptoError);
  });

  it("is not a content blob and a content blob is not a name (separate key and AAD)", async () => {
    const { first } = await world();
    const name = await sealVaultName(first, "Work");
    await expect(openContentBlob(first, filled(16, 0x01), name)).rejects.toBeInstanceOf(CryptoError);
    const content = await sealContentBlob(first, filled(16, 0x01), new TextEncoder().encode("Work"));
    await expect(openVaultName(first, content)).rejects.toBeInstanceOf(CryptoError);
  });

  it("refuses a plaintext that is not UTF-8 instead of returning replacement characters", async () => {
    const { first } = await world();
    const key = await deriveVaultNameKey(first);
    const blob = await seal(key, vaultNameAad(first.vaultId, first.epochId), Uint8Array.from([0xff, 0xfe]));
    await expect(openVaultName(first, blob)).rejects.toThrow();
  });
});
