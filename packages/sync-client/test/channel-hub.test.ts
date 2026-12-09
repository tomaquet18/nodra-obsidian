import { describe, expect, it } from "vitest";
import { channelHub } from "./support/tabs.js";

// The test BroadcastChannel (support/tabs.ts) must deliver like the browser's, which §20.2 relies on: a tab
// opens several ports on the vault's channel (the page's, read by its takeover watchdog, and one per
// leadership). A port opened later under the same id used to replace the earlier one's listeners, so a page
// whose controller had opened its leadership port stopped hearing the other tab's heartbeats and took over
// every LEADER_TIMEOUT: two tabs handed leadership back and forth and the delete never settled
// (apps/web/test/export.test.ts "the delete to sync").

describe("channelHub (the test BroadcastChannel)", () => {
  it("like BroadcastChannel: every other open port hears a message, those of the sender's own tab included, never the sender", async () => {
    const hub = channelHub();
    const page = hub.open("tab-a");
    const leadership = hub.open("tab-a");
    const other = hub.open("tab-b");
    const heard: string[] = [];
    page.addEventListener("message", (e) => heard.push(`page:${String(e.data)}`));
    leadership.addEventListener("message", (e) => heard.push(`leadership:${String(e.data)}`));
    other.addEventListener("message", (e) => heard.push(`b:${String(e.data)}`));
    other.postMessage("heartbeat");
    page.postMessage("from-page");
    hub.flush();
    expect(heard).toEqual(["page:heartbeat", "leadership:heartbeat", "leadership:from-page", "b:from-page"]);

    // The same, on the runtime's own BroadcastChannel (Node's follows the HTML standard): the oracle.
    const real = ["page", "leadership", "b"].map(() => new BroadcastChannel("nodra-hub-oracle"));
    const realHeard: string[] = [];
    real.forEach((c, i) => (c.onmessage = (e) => realHeard.push(`${["page", "leadership", "b"][i]}:${String(e.data)}`)));
    real[2]!.postMessage("heartbeat");
    real[0]!.postMessage("from-page");
    await new Promise((r) => setTimeout(r, 50));
    for (const c of real) c.close();
    expect(realHeard.sort()).toEqual([...heard].sort());
  });

  it("a closed port neither sends nor receives; the tab's other ports keep hearing", () => {
    const hub = channelHub();
    const page = hub.open("tab-a");
    const leadership = hub.open("tab-a");
    const other = hub.open("tab-b");
    const heard: string[] = [];
    page.addEventListener("message", (e) => heard.push(`page:${String(e.data)}`));
    leadership.addEventListener("message", (e) => heard.push(`leadership:${String(e.data)}`));
    leadership.close();
    leadership.postMessage("ignored");
    other.postMessage("heartbeat");
    hub.flush();
    expect(heard).toEqual(["page:heartbeat"]);
  });
});
