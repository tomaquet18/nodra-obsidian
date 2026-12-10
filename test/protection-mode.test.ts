import { describe, expect, it, vi } from "vitest";

// §3.6: the plugin hands the account's protection mode to the sync client, so a security alert on a
// Managed account never names an Encryption Password or Account Secret Key it does not have.
const started: unknown[] = [];
vi.mock("@nodra/sync-client", async (original) => ({
  ...(await original<typeof import("@nodra/sync-client")>()),
  startSyncClient: (deps: unknown) => {
    started.push(deps);
    return { wake() {}, syncNow() {}, pause: async () => {}, resume() {}, stop: async () => {}, status: () => null, acknowledgeSecurityEvent: async () => {}, acknowledgeOtherSyncTool() {} };
  },
}));

const { startSync } = await import("../src/controller.js");

const deps = (extra: object) =>
  ({ fs: {}, installationId: "00000000-0000-0000-0000-000000000001", timers: { setTimeout, clearTimeout }, ...extra }) as unknown as Parameters<typeof startSync>[0];

describe("the plugin passes the account's protection mode to the sync client", () => {
  it("Managed and Private reach the sync client as given", () => {
    started.length = 0;
    startSync(deps({ protectionMode: "MANAGED" }));
    startSync(deps({ protectionMode: "PRIVATE" }));
    expect(started).toEqual([expect.objectContaining({ protectionMode: "MANAGED" }), expect.objectContaining({ protectionMode: "PRIVATE" })]);
  });

  it("an unknown mode is left out, so the sync client keeps Private's words", () => {
    started.length = 0;
    startSync(deps({}));
    expect(started[0]).not.toHaveProperty("protectionMode");
  });
});
