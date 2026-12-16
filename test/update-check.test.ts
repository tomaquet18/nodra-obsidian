import { describe, expect, it, vi } from "vitest";
import { LATEST_RELEASE_URL, PLUGIN_PAGE_URI, isNewer, latestVersion, parseVersion, releaseVersion, versionToOffer } from "../src/update-check.js";

// The new-version notice's decisions: which version, if any, to offer. The plugin never updates itself;
// it only points at Obsidian's Community plugins page, where Obsidian's own Update button installs it.

describe("new-version check", () => {
  it("reads x.y.z versions, with or without a leading v, and nothing else", () => {
    expect(parseVersion("0.8.6")).toEqual([0, 8, 6]);
    expect(parseVersion("v1.10.0")).toEqual([1, 10, 0]);
    for (const bad of ["", "1.2", "1.2.3-beta.1", "latest", "1.2.3.4"]) expect(parseVersion(bad)).toBeNull();
  });

  it("compares versions by number, not as text", () => {
    expect(isNewer("0.8.10", "0.8.9")).toBe(true);
    expect(isNewer("0.9.0", "0.8.99")).toBe(true);
    expect(isNewer("1.0.0", "0.99.99")).toBe(true);
    expect(isNewer("0.8.6", "0.8.6")).toBe(false);
    expect(isNewer("0.8.5", "0.8.6")).toBe(false);
    expect(isNewer("garbage", "0.8.6")).toBe(false);
    expect(isNewer("0.8.7", "garbage")).toBe(false);
  });

  it("takes the version from GitHub's latest release, never from a draft or a pre-release", () => {
    expect(releaseVersion({ tag_name: "0.8.7", draft: false, prerelease: false })).toBe("0.8.7");
    expect(releaseVersion({ tag_name: "v0.8.7" })).toBe("0.8.7");
    expect(releaseVersion({ tag_name: "0.8.7", draft: true })).toBeNull();
    expect(releaseVersion({ tag_name: "0.8.7", prerelease: true })).toBeNull();
    expect(releaseVersion({ tag_name: "nightly" })).toBeNull();
    expect(releaseVersion({ message: "API rate limit exceeded" })).toBeNull();
    expect(releaseVersion(null)).toBeNull();
  });

  it("offers a newer version unless it was set aside with Later; an older, equal or unknown one never", () => {
    expect(versionToOffer({ installed: "0.8.6", latest: "0.8.7", dismissed: "" })).toBe("0.8.7");
    expect(versionToOffer({ installed: "0.8.6", latest: "0.8.7", dismissed: "0.8.7" })).toBeNull();
    // Later on 0.8.7 does not silence 0.8.8.
    expect(versionToOffer({ installed: "0.8.6", latest: "0.8.8", dismissed: "0.8.7" })).toBe("0.8.8");
    expect(versionToOffer({ installed: "0.8.6", latest: "0.8.6", dismissed: "" })).toBeNull();
    expect(versionToOffer({ installed: "0.8.6", latest: "0.8.5", dismissed: "" })).toBeNull();
    expect(versionToOffer({ installed: "0.8.6", latest: null, dismissed: "" })).toBeNull();
  });

  it("asks the public repository's latest release, and a failed request or a non-200 answer is no version", async () => {
    const get = vi.fn(async () => ({ status: 200, json: { tag_name: "0.8.7" } as unknown }));
    expect(await latestVersion(get)).toBe("0.8.7");
    expect(get).toHaveBeenCalledWith(LATEST_RELEASE_URL);
    expect(LATEST_RELEASE_URL).toBe("https://api.github.com/repos/tomaquet18/nodra-obsidian/releases/latest");
    expect(await latestVersion(async () => ({ status: 403, json: { tag_name: "0.8.7" } }))).toBeNull();
    expect(await latestVersion(async () => Promise.reject(new Error("offline")))).toBeNull();
    // requestUrl's `json` getter throws on a body that is not JSON.
    expect(
      await latestVersion(async () => ({
        status: 200,
        get json(): unknown {
          throw new SyntaxError("not JSON");
        },
      })),
    ).toBeNull();
  });

  it("opens Nodra's own page in Community plugins", () => {
    expect(PLUGIN_PAGE_URI).toBe("obsidian://show-plugin?id=nodra");
  });
});
