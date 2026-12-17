import { describe, expect, it } from "vitest";
import { type NudgeTransport, nudgeTopic, vaultNudges, whileVisible } from "../src/realtime.js";

// §13.5: the nudge source. A nudge on each broadcast and on each (re)join (nudges sent while the socket
// was down are lost); none after stop; the web listens only while visible.

function fakeTransport() {
  const subs = new Map<string, { event: () => void; joined: () => void; open: boolean }>();
  const transport: NudgeTransport = {
    subscribe(topic, event, joined) {
      const sub = { event, joined, open: true };
      subs.set(topic, sub);
      return () => {
        sub.open = false;
      };
    },
  };
  return { transport, subs };
}

describe("§13.5 vault nudges", () => {
  it("listens on vault:<id>, nudges on each broadcast and each join, and never after stop", () => {
    const { transport, subs } = fakeTransport();
    let n = 0;
    const stop = vaultNudges(transport)("v1", () => n++);
    const sub = subs.get(nudgeTopic("v1"))!;
    expect(nudgeTopic("v1")).toBe("vault:v1");
    sub.joined();
    sub.event();
    sub.event();
    sub.joined(); // a reconnect: catch up
    expect(n).toBe(4);
    stop();
    expect(sub.open).toBe(false);
    sub.event();
    expect(n).toBe(4);
    stop(); // twice is harmless
  });

  it("whileVisible: a hidden page holds no channel; showing it again joins again", () => {
    const { transport, subs } = fakeTransport();
    let visible = false;
    const listeners = new Set<() => void>();
    const page = {
      visible: () => visible,
      onChange: (l: () => void) => {
        listeners.add(l);
        return () => listeners.delete(l);
      },
    };
    const flip = (v: boolean) => {
      visible = v;
      for (const l of listeners) l();
    };
    const stop = whileVisible(vaultNudges(transport), page)("v1", () => {});
    expect(subs.size).toBe(0);
    flip(true);
    const first = subs.get("vault:v1")!;
    expect(first.open).toBe(true);
    flip(false);
    expect(first.open).toBe(false);
    flip(true);
    const second = subs.get("vault:v1")!;
    expect(second).not.toBe(first);
    expect(second.open).toBe(true);
    stop();
    expect(second.open).toBe(false);
    expect(listeners.size).toBe(0);
  });
});
