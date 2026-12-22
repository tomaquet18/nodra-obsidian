import { describe, expect, it } from "vitest";
import {
  RootStateResponse,
  SetVaultNameRequest,
  VAULT_NAME_BLOB_MAX,
  VAULT_NAME_MAX,
  fitVaultName,
  normalizeVaultName,
  vaultNameProblem,
  vaultNameRoute,
} from "../src/index.js";

const VAULT = "0190f1a2-0000-7000-8000-000000000001";
const EPOCH = "0190f1a2-0000-7000-8000-000000000002";

describe("vault names", () => {
  it("normalises to NFC, one line, single spaces, trimmed", () => {
    expect(normalizeVaultName("  Cafe\u0301 \n\t notes  ")).toBe("Café notes");
    expect(normalizeVaultName("a\u0000b")).toBe("a b");
  });

  it("accepts 1 to 64 code points after normalising, emoji counted as one", () => {
    expect(vaultNameProblem("Work")).toBeNull();
    expect(vaultNameProblem("🧠".repeat(VAULT_NAME_MAX))).toBeNull();
    expect(vaultNameProblem("x".repeat(VAULT_NAME_MAX + 1))).toBe(`A vault name can have at most ${VAULT_NAME_MAX} characters.`);
    expect(vaultNameProblem("   ")).toBe("Enter a name for the vault.");
    expect(vaultNameProblem("")).toBe("Enter a name for the vault.");
  });

  it("fits any text, cutting with an ellipsis, and gives an empty string when nothing is left", () => {
    expect(fitVaultName("My Obsidian vault")).toBe("My Obsidian vault");
    const long = fitVaultName("y".repeat(100));
    expect([...long].length).toBe(VAULT_NAME_MAX);
    expect(long.endsWith("…")).toBe(true);
    expect(fitVaultName(" \n ")).toBe("");
  });

  it("bounds the blob: the longest valid name fits, one byte more does not", () => {
    const longest = new TextEncoder().encode("🧠".repeat(VAULT_NAME_MAX)).length + 12 + 16;
    expect(longest).toBe(VAULT_NAME_BLOB_MAX);
    const hex = (n: number) => "ab".repeat(n);
    expect(
      SetVaultNameRequest.safeParse({
        epochId: EPOCH,
        nameEnc: hex(VAULT_NAME_BLOB_MAX),
      }).success,
    ).toBe(true);
    expect(
      SetVaultNameRequest.safeParse({
        epochId: EPOCH,
        nameEnc: hex(VAULT_NAME_BLOB_MAX + 1),
      }).success,
    ).toBe(false);
    // A blob with no plaintext byte cannot be a name: nonce + tag only.
    expect(SetVaultNameRequest.safeParse({ epochId: EPOCH, nameEnc: hex(12 + 16) }).success).toBe(false);
    expect(
      SetVaultNameRequest.safeParse({
        epochId: EPOCH,
        nameEnc: hex(12 + 16 + 1),
      }).success,
    ).toBe(true);
    expect(
      SetVaultNameRequest.safeParse({
        epochId: EPOCH,
        nameEnc: hex(40),
        extra: 1,
      }).success,
    ).toBe(false);
  });

  it("routes the rename under the vault", () => {
    expect(vaultNameRoute(VAULT)).toBe(`/v1/vaults/${VAULT}/name`);
  });

  it("reads a root state vault without a name (an older server) as unnamed", () => {
    const base = {
      kind: "ROOT_STATE",
      accountState: "ACTIVE",
      maxBlobBytes: 1,
      quotaBytes: 1,
      pendingBudgetBytes: 1,
      forDeletePendingBytes: 1,
      deleteManifestAllowance: 1,
      maxVaults: null,
      profile: null,
      configBlob: null,
      configVersion: null,
      escrowKey: { keyId: "0".repeat(32), spki: "00" },
    };
    const old = RootStateResponse.parse({
      ...base,
      vaults: [{ vaultId: VAULT, state: "ACTIVE", currentWriteEpochId: EPOCH }],
    });
    expect(old.vaults[0]!.name).toBeNull();
    const named = RootStateResponse.parse({
      ...base,
      vaults: [
        {
          vaultId: VAULT,
          state: "ACTIVE",
          currentWriteEpochId: EPOCH,
          name: { epochId: EPOCH, nameEnc: "ab".repeat(40) },
        },
      ],
    });
    expect(named.vaults[0]!.name).toEqual({
      epochId: EPOCH,
      nameEnc: "ab".repeat(40),
    });
  });
});
