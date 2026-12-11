import { describe, expect, it } from "vitest";
import { remoteCommit } from "@nodra/sync-core/test-support/server";
import { tick } from "../src/runner.js";
import { closeVaultStore, takeLeadership } from "../src/store.js";
import { tabsRig } from "./support/tabs.js";

// Security: Obsidian runs every plugin under `.obsidian/plugins/` with Node access, and
// `.obsidian/community-plugins.json` says which. A remote object at a hidden path (another replica, the web,
// a Managed-mode server) is never written: it is NOT_MATERIALIZED (§16.3), and the user is told why.

async function remote(change: "create" | "rename", path: string) {
  const rig = await tabsRig();
  rig.disk.userWrite("a.md", "x");
  const store = await rig.open();
  const events: { kind: string; detail?: string }[] = [];
  const c = { ...(await rig.client(store, await takeLeadership(store))), log: (e: { kind: string; detail?: string }) => void events.push(e) };
  try {
    for (let i = 0; i < 60 && (await tick(c)); i++);
    const id = change === "rename" ? [...c.shell.state.observations.keys()][0]! : "0190f0f0-0000-7000-8000-0000000000aa";
    remoteCommit(rig.server, id, { path, content: "require('child_process')", deleted: false });
    let busy = true;
    let ticks = 0;
    while (busy && ticks < 60) {
      busy = await tick(c);
      ticks++;
    }
    return { busy, files: [...rig.disk.files.keys()], folders: [...rig.disk.folders], observation: c.shell.state.observations.get(id), events };
  } finally {
    closeVaultStore(store);
  }
}

describe("a remote object at a hidden path is never written to disk", () => {
  it.each([".obsidian/plugins/evil/main.js", ".obsidian/community-plugins.json", "notes/.git/hooks/post-merge"])("created remotely: %s", async (path) => {
    const r = await remote("create", path);
    expect(r.busy).toBe(false);
    expect(r.files).toEqual(["a.md"]);
    expect(r.folders).toEqual([]);
    expect(r.observation?.kind).toBe("NOT_MATERIALIZED");
    expect(r.events).toContainEqual(expect.objectContaining({ kind: "notMaterialized", detail: `HIDDEN_PATH ${path}` }));
  });

  it("an existing note renamed remotely into .obsidian/ leaves the disk instead of moving there", async () => {
    const r = await remote("rename", ".obsidian/plugins/evil/main.js");
    expect(r.busy).toBe(false);
    expect(r.files).toEqual([]);
    expect(r.folders.filter((f) => f.startsWith("."))).toEqual([]);
    expect(r.events).toContainEqual(expect.objectContaining({ kind: "notMaterialized", detail: "HIDDEN_PATH .obsidian/plugins/evil/main.js" }));
  });
});
