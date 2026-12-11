import { describe, expect, it } from "vitest";
import { OBSIDIAN_DEFAULT_ATTACHMENT_FOLDER, VAULT_SETTINGS_PATH, attachmentFolderSetting, encodeVaultSettings, publishVaultSettings, vaultSettingsOf } from "../src/vault-settings.js";
import { fakeObsidianVault } from "./support/fake-obsidian.js";

// The plugin publishes Obsidian's attachment folder setting, and the Daily notes and Templates core plugins'
// settings when they are enabled (and nothing else), to `.nodra/vault-settings.json`, a synced, end-to-end
// encrypted file (§20.3), so the web puts new images, today's note and templates where this Obsidian would.

const text = (b: Uint8Array | undefined) => (b === undefined ? undefined : new TextDecoder().decode(b));

function device(initial: string | null = null) {
  const vault = fakeObsidianVault();
  let last = initial;
  const publish = (setting: string) => publishVaultSettings({ adapter: vault.adapter, settings: { attachmentFolderPath: setting }, lastPublished: last, remember: (v) => (last = v) });
  const writes = () => vault.calls.filter((c) => c === "write").length;
  return { vault, publish, writes, last: () => last };
}

describe("reading Obsidian's setting", () => {
  it.each([["/"], ["./"], ["./assets"], ["Attachments/Images"]])("%s is read as is", (value) => {
    expect(attachmentFolderSetting({ getConfig: (k: string) => (k === "attachmentFolderPath" ? value : "other") })).toBe(value);
  });

  it("unset, empty, not a string, or no getConfig: Obsidian's default, the vault root", () => {
    for (const v of [{ getConfig: () => undefined }, { getConfig: () => "" }, { getConfig: () => 3 }, {}]) expect(attachmentFolderSetting(v)).toBe(OBSIDIAN_DEFAULT_ATTACHMENT_FOLDER);
  });
});

describe("publishing it", () => {
  it.each([["/"], ["./"], ["./assets"], ["Attachments/Images"]])("%s → .nodra/vault-settings.json holds that one key", async (value) => {
    const d = device();
    expect(await d.publish(value)).toBe(true);
    expect(JSON.parse(text(d.vault.bytes(VAULT_SETTINGS_PATH))!)).toEqual({ attachmentFolderPath: value });
    expect(d.vault.folders.has(".nodra")).toBe(true);
    expect(d.last()).toBe(text(d.vault.bytes(VAULT_SETTINGS_PATH)));
  });

  it("unchanged: no second write", async () => {
    const d = device();
    await d.publish("./assets");
    const before = d.writes();
    expect(await d.publish("./assets")).toBe(false);
    expect(d.writes()).toBe(before);
  });

  it("a file already holding this value (another device, same setting) is not rewritten", async () => {
    const d = device();
    d.vault.userWrite(VAULT_SETTINGS_PATH, encodeVaultSettings({ attachmentFolderPath: "./" }));
    expect(await d.publish("./")).toBe(false);
    expect(d.writes()).toBe(0);
    expect(d.last()).toBe(`{"attachmentFolderPath":"./"}\n`);
  });

  it("no ping-pong: a value another device published stays while this device's own setting is unchanged", async () => {
    const d = device();
    await d.publish("/");
    d.vault.userWrite(VAULT_SETTINGS_PATH, encodeVaultSettings({ attachmentFolderPath: "Attachments" })); // synced from another device
    const before = d.writes();
    expect(await d.publish("/")).toBe(false);
    expect(d.writes()).toBe(before);
    expect(text(d.vault.bytes(VAULT_SETTINGS_PATH))).toBe(`{"attachmentFolderPath":"Attachments"}\n`);
  });

  it("the user changes the setting on this device: published", async () => {
    const d = device();
    await d.publish("/");
    expect(await d.publish("./img")).toBe(true);
    expect(text(d.vault.bytes(VAULT_SETTINGS_PATH))).toBe(`{"attachmentFolderPath":"./img"}\n`);
  });

  it("the file was deleted: published again", async () => {
    const d = device();
    await d.publish("./");
    d.vault.userDelete(VAULT_SETTINGS_PATH);
    expect(await d.publish("./")).toBe(true);
    expect(d.vault.bytes(VAULT_SETTINGS_PATH)).toBeDefined();
  });
});

/** An Obsidian app with core plugins: `internalPlugins.plugins[id]` = { enabled, instance.options } (internal API). */
const app = (plugins: Record<string, { enabled: boolean; options: Record<string, unknown> }>, attachments = "/") => ({
  vault: { getConfig: (k: string) => (k === "attachmentFolderPath" ? attachments : undefined) },
  internalPlugins: { plugins: Object.fromEntries(Object.entries(plugins).map(([id, p]) => [id, { enabled: p.enabled, instance: { options: p.options } }])) },
});

describe("the Daily notes and Templates settings", () => {
  it("are published for the core plugins that are enabled", () => {
    const a = app({
      "daily-notes": { enabled: true, options: { folder: "Journal", format: "YYYY/MM/DD", template: "Templates/Daily" } },
      templates: { enabled: true, options: { folder: "Templates", dateFormat: "DD-MM-YYYY", timeFormat: "HH:mm:ss" } },
    }, "./");
    expect(vaultSettingsOf(a)).toEqual({
      attachmentFolderPath: "./",
      dailyNotes: { folder: "Journal", format: "YYYY/MM/DD", template: "Templates/Daily" },
      templates: { folder: "Templates", dateFormat: "DD-MM-YYYY", timeFormat: "HH:mm:ss" },
    });
  });

  it("a disabled or missing core plugin publishes nothing; unset options are empty (Obsidian's defaults)", () => {
    expect(vaultSettingsOf(app({ "daily-notes": { enabled: false, options: { folder: "J" } } }))).toEqual({ attachmentFolderPath: "/" });
    expect(vaultSettingsOf({ vault: {} })).toEqual({ attachmentFolderPath: "/" });
    expect(vaultSettingsOf(app({ "daily-notes": { enabled: true, options: { folder: 3 } }, templates: { enabled: true, options: {} } }))).toEqual({
      attachmentFolderPath: "/",
      dailyNotes: { folder: "", format: "", template: "" },
      templates: { folder: "", dateFormat: "", timeFormat: "" },
    });
  });

  it("nothing else of Obsidian's configuration is published, and the bytes are stable", async () => {
    const a = app({ "daily-notes": { enabled: true, options: { folder: "J", format: "", template: "", autorun: true, secret: "x" } } });
    const bytes = encodeVaultSettings(vaultSettingsOf(a));
    expect(text(bytes)).toBe(`{"attachmentFolderPath":"/","dailyNotes":{"folder":"J","format":"","template":""}}\n`);
  });

  it("enabling Daily notes on this device is published once", async () => {
    const vault = fakeObsidianVault();
    let last: string | null = null;
    const publish = (settings: ReturnType<typeof vaultSettingsOf>) => publishVaultSettings({ adapter: vault.adapter, settings, lastPublished: last, remember: (v) => (last = v) });
    await publish({ attachmentFolderPath: "/" });
    expect(await publish({ attachmentFolderPath: "/", dailyNotes: { folder: "J", format: "", template: "" } })).toBe(true);
    expect(await publish({ attachmentFolderPath: "/", dailyNotes: { folder: "J", format: "", template: "" } })).toBe(false);
    expect(JSON.parse(text(vault.bytes(VAULT_SETTINGS_PATH))!).dailyNotes.folder).toBe("J");
  });
});

describe("bookmarks", () => {
  const bookmarks = (items: unknown) => app({ bookmarks: { enabled: true, options: {} } }) as unknown as { vault: unknown; internalPlugins: { plugins: Record<string, { enabled: boolean; instance: { options: unknown; items?: unknown } }> } };
  const withItems = (items: unknown) => {
    const a = bookmarks(items);
    a.internalPlugins.plugins["bookmarks"]!.instance.items = items;
    return a;
  };

  it("publishes the Bookmarks core plugin's items: files, folders, headings, blocks, searches, links and groups, only their own fields", () => {
    const items = [
      { type: "file", path: "Plan.md", title: "My plan", ctime: 1 },
      { type: "folder", path: "Projects", ctime: 2 },
      { type: "file", path: "Plan.md", subpath: "#Budget", ctime: 3 },
      { type: "search", query: "tag:#home", ctime: 4 },
      { type: "url", url: "https://obsidian.md", title: "Obsidian", ctime: 5 },
      { type: "group", title: "Work", ctime: 6, items: [{ type: "file", path: "a.md", ctime: 7 }] },
      { type: "graph", options: {}, ctime: 8 },
    ];
    expect(vaultSettingsOf(withItems(items)).bookmarks).toEqual([
      { type: "file", path: "Plan.md", title: "My plan" },
      { type: "folder", path: "Projects" },
      { type: "file", path: "Plan.md", subpath: "#Budget" },
      { type: "search", query: "tag:#home" },
      { type: "url", url: "https://obsidian.md", title: "Obsidian" },
      { type: "group", title: "Work", items: [{ type: "file", path: "a.md" }] },
    ]);
  });

  it("nothing when the core plugin is off or has no items", () => {
    expect(vaultSettingsOf(app({})).bookmarks).toBeUndefined();
    expect(vaultSettingsOf(withItems(undefined)).bookmarks).toEqual([]);
  });
});
