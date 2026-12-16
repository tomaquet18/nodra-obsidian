/**
 * The new-version notice: the plugin reads the latest release of its public repository and, when it is
 * newer than the installed one, offers to open Nodra's page in Community plugins, where Obsidian's own
 * Update button installs it. The plugin never downloads or replaces its own code (Obsidian's developer
 * policies). Everything here is pure except `latestVersion`, which takes the request as a parameter.
 */

/** The public repository the plugin is released from (README, BUILDING.md). */
export const LATEST_RELEASE_URL = "https://api.github.com/repos/tomaquet18/nodra-obsidian/releases/latest";
/** Obsidian's URI for a plugin's page in Community plugins (its Update button is there). */
export const PLUGIN_PAGE_URI = "obsidian://show-plugin?id=nodra";
/** Checked when the plugin loads and then once a day. */
export const UPDATE_CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000;

/** `x.y.z` (a leading `v` allowed, as in a tag) as three numbers; null for anything else. */
export function parseVersion(v: string): readonly [number, number, number] | null {
  const m = /^v?(\d+)\.(\d+)\.(\d+)$/.exec(v.trim());
  return m === null ? null : [Number(m[1]), Number(m[2]), Number(m[3])];
}

/** Whether `a` is a later version than `b`; false when either is not `x.y.z`. */
export function isNewer(a: string, b: string): boolean {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  if (pa === null || pb === null) return false;
  for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pa[i]! > pb[i]!;
  return false;
}

/** The version of GitHub's "latest release" answer (its tag, without a leading `v`); null if it has none. */
export function releaseVersion(body: unknown): string | null {
  if (typeof body !== "object" || body === null) return null;
  const { tag_name: tag, draft, prerelease } = body as Record<string, unknown>;
  if (typeof tag !== "string" || draft === true || prerelease === true) return null;
  return parseVersion(tag) === null ? null : tag.trim().replace(/^v/, "");
}

/** The version to offer, or null: the latest is newer than the installed one and was not set aside with "Later". */
export function versionToOffer(o: { readonly installed: string; readonly latest: string | null; readonly dismissed: string }): string | null {
  if (o.latest === null || !isNewer(o.latest, o.installed)) return null;
  return o.latest === o.dismissed ? null : o.latest;
}

/** The latest released version, or null when it cannot be read (offline, rate limit, an answer that is not a release). */
export async function latestVersion(get: (url: string) => Promise<{ readonly status: number; readonly json: unknown }>): Promise<string | null> {
  try {
    const res = await get(LATEST_RELEASE_URL);
    return res.status === 200 ? releaseVersion(res.json) : null;
  } catch {
    return null;
  }
}
