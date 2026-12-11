import { type AdapterPort, NODRA_FOLDER } from "./fs.js";

// The vault settings this plugin publishes for the other clients (§20.3): Obsidian's "Default location for
// new attachments", so that Nodra Web puts a pasted image where this Obsidian would, and, when those core
// plugins are enabled, the Daily notes settings (folder, date format, template), the Templates settings
// (folder, date and time formats) and the bookmarks, so that the web opens today's note, inserts templates
// and lists the bookmarks as this Obsidian does. `.obsidian/` does not sync, so the values are written to `.nodra/vault-settings.json`, an
// ordinary file of the vault: it syncs like a note, encrypted end to end (content blob, path inside the
// manifest, §31), and the server never sees it. Nothing else from `.obsidian/` is ever published. Readers
// ignore keys they do not know, so an older web or plugin keeps working with a newer file.
//
// No ping-pong between devices whose Obsidian settings differ: a device writes only when ITS settings
// differ from the last ones it published (kept on the device), or when the file is missing. Values another
// device published are left alone until this device's own settings change.

export const VAULT_SETTINGS_PATH = `${NODRA_FOLDER}/vault-settings.json`;
/**
 * Local storage key (per vault and device): the file this device last published. A new key: the one before
 * held only the attachment folder, and is ignored (the file is written once more if it differs).
 */
export const PUBLISHED_KEY = "nodra-vault-settings-published";

/** Obsidian's default: the vault root. */
export const OBSIDIAN_DEFAULT_ATTACHMENT_FOLDER = "/";

/**
 * `app.vault.getConfig("attachmentFolderPath")` (internal API, not in obsidian.d.ts): "/" the vault root,
 * "./" the note's folder, "./sub" a subfolder of it, "path" a fixed folder. Unset or not a string: "/".
 */
export function attachmentFolderSetting(vault: unknown): string {
  const getConfig = (vault as { getConfig?: unknown }).getConfig;
  if (typeof getConfig !== "function") return OBSIDIAN_DEFAULT_ATTACHMENT_FOLDER;
  const value: unknown = getConfig.call(vault, "attachmentFolderPath");
  return typeof value === "string" && value !== "" ? value : OBSIDIAN_DEFAULT_ATTACHMENT_FOLDER;
}

export interface VaultSettings {
  readonly attachmentFolderPath: string;
  /** The Daily notes core plugin's settings, when it is enabled ("" is Obsidian's default for each). */
  readonly dailyNotes?: { readonly folder: string; readonly format: string; readonly template: string };
  /** The Templates core plugin's settings, when it is enabled. */
  readonly templates?: { readonly folder: string; readonly dateFormat: string; readonly timeFormat: string };
  /** The Bookmarks core plugin's items, when it is enabled (Nodra Web lists them). */
  readonly bookmarks?: readonly Bookmark[];
}

/** A bookmark as published: only these fields of Obsidian's item (no timestamps, no graph or other types). */
export type Bookmark =
  | { readonly type: "file"; readonly path: string; readonly subpath?: string; readonly title?: string }
  | { readonly type: "folder"; readonly path: string; readonly title?: string }
  | { readonly type: "search"; readonly query: string; readonly title?: string }
  | { readonly type: "url"; readonly url: string; readonly title?: string }
  | { readonly type: "group"; readonly title: string; readonly items: readonly Bookmark[] };

/** Obsidian's bookmark items (`app.internalPlugins.plugins.bookmarks.instance.items`, internal API) as published. */
export function bookmarksOf(raw: unknown, depth = 0): Bookmark[] {
  if (!Array.isArray(raw) || depth > 8) return [];
  const out: Bookmark[] = [];
  for (const i of raw as Record<string, unknown>[]) {
    if (typeof i !== "object" || i === null) continue;
    const title = typeof i["title"] === "string" && i["title"] !== "" ? { title: i["title"] } : {};
    const str = (k: string) => (typeof i[k] === "string" ? (i[k] as string) : null);
    switch (i["type"]) {
      case "file": {
        const path = str("path");
        const subpath = str("subpath");
        if (path !== null) out.push({ type: "file", path, ...(subpath ? { subpath } : {}), ...title });
        break;
      }
      case "folder": {
        const path = str("path");
        if (path !== null) out.push({ type: "folder", path, ...title });
        break;
      }
      case "search": {
        const query = str("query");
        if (query !== null) out.push({ type: "search", query, ...title });
        break;
      }
      case "url": {
        const url = str("url");
        if (url !== null && /^https?:\/\//i.test(url)) out.push({ type: "url", url, ...title });
        break;
      }
      case "group":
        out.push({ type: "group", title: str("title") ?? "", items: bookmarksOf(i["items"], depth + 1) });
        break;
    }
  }
  return out;
}

/** An enabled core plugin's options (`app.internalPlugins.plugins[id].instance.options`, internal API); null when disabled or not exposed. */
function corePluginOptions(app: unknown, id: string): Record<string, unknown> | null {
  const plugin = (app as { internalPlugins?: { plugins?: Record<string, { enabled?: unknown; instance?: { options?: unknown } }> } }).internalPlugins?.plugins?.[id];
  if (plugin?.enabled !== true) return null;
  const options = plugin.instance?.options;
  return typeof options === "object" && options !== null ? (options as Record<string, unknown>) : {};
}

const str = (v: unknown) => (typeof v === "string" ? v : "");

/** An enabled core plugin's instance (internal API); null when disabled or not exposed. */
function corePluginInstance(app: unknown, id: string): Record<string, unknown> | null {
  const plugin = (app as { internalPlugins?: { plugins?: Record<string, { enabled?: unknown; instance?: unknown }> } }).internalPlugins?.plugins?.[id];
  return plugin?.enabled === true && typeof plugin.instance === "object" && plugin.instance !== null ? (plugin.instance as Record<string, unknown>) : null;
}

/** What this Obsidian publishes: the attachment folder, and the enabled Daily notes, Templates and Bookmarks settings (these keys only). */
export function vaultSettingsOf(app: { readonly vault: unknown }): VaultSettings {
  const daily = corePluginOptions(app, "daily-notes");
  const templates = corePluginOptions(app, "templates");
  const bookmarks = corePluginInstance(app, "bookmarks");
  return {
    attachmentFolderPath: attachmentFolderSetting(app.vault),
    ...(daily === null ? {} : { dailyNotes: { folder: str(daily["folder"]), format: str(daily["format"]), template: str(daily["template"]) } }),
    ...(templates === null ? {} : { templates: { folder: str(templates["folder"]), dateFormat: str(templates["dateFormat"]), timeFormat: str(templates["timeFormat"]) } }),
    ...(bookmarks === null ? {} : { bookmarks: bookmarksOf(bookmarks["items"]) }),
  };
}

/** The file's exact bytes, its keys in a fixed order: nothing else from Obsidian's configuration. */
export const encodeVaultSettings = (s: VaultSettings): Uint8Array => {
  const out: VaultSettings = {
    attachmentFolderPath: s.attachmentFolderPath,
    ...(s.dailyNotes === undefined ? {} : { dailyNotes: { folder: s.dailyNotes.folder, format: s.dailyNotes.format, template: s.dailyNotes.template } }),
    ...(s.templates === undefined ? {} : { templates: { folder: s.templates.folder, dateFormat: s.templates.dateFormat, timeFormat: s.templates.timeFormat } }),
    ...(s.bookmarks === undefined ? {} : { bookmarks: s.bookmarks }),
  };
  return new TextEncoder().encode(`${JSON.stringify(out)}\n`);
};

const same = (a: Uint8Array, b: Uint8Array) => a.byteLength === b.byteLength && a.every((x, i) => x === b[i]);

/** Writes the settings when this device's changed since it last published them, or the file is missing. True when it wrote. */
export async function publishVaultSettings(d: {
  readonly adapter: Pick<AdapterPort, "stat" | "mkdir" | "readBinary" | "writeBinary">;
  readonly settings: VaultSettings;
  /** The file this device last published (its text), from PUBLISHED_KEY. */
  readonly lastPublished: string | null;
  readonly remember: (value: string) => void;
}): Promise<boolean> {
  const bytes = encodeVaultSettings(d.settings);
  const published = new TextDecoder().decode(bytes);
  const existing = await d.adapter.stat(VAULT_SETTINGS_PATH);
  if (existing?.type === "file") {
    if (d.lastPublished === published) return false;
    if (same(new Uint8Array(await d.adapter.readBinary(VAULT_SETTINGS_PATH)), bytes)) {
      d.remember(published);
      return false;
    }
  }
  if ((await d.adapter.stat(NODRA_FOLDER)) === null) await d.adapter.mkdir(NODRA_FOLDER);
  await d.adapter.writeBinary(VAULT_SETTINGS_PATH, bytes.slice().buffer);
  d.remember(published);
  return true;
}
