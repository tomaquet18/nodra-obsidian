import type { RootStateResponse } from "@nodra/protocol";
import { describe, expect, it } from "vitest";
import { founderLastDay, founderTerms } from "../src/plan-limit.js";
import { type AccountTransport, type TrustSession, sessionPlanLimits } from "../src/trust.js";

// odd/tasks/two-plans-trial.md T8: the plan facts a host shows come from the server (ADR-014). getRootState
// serves the current plan's limits; GET /v1/billing adds the stored bytes, the account's free plan's limits
// (the trial's day-10 message) and the founder offer (day 12). Read best effort: a failure is null.

const ROOT = { pendingBudgetBytes: 1_073_741_824, maxBlobBytes: 67_108_864, maxFiles: null, liveFiles: 812, quotaBytes: 100_000_000_000, trialEndsAt: 1_000 } as unknown as RootStateResponse;
const transport = { rootState: async () => ROOT } as unknown as AccountTransport;
const FREE = { quotaBytes: 200_000_000, maxBlobBytes: 10_485_760, maxVaults: 1, maxPlugins: 1, maxFiles: 750, historyRetentionDays: 7 };
const OPEN = { open: true as const, prices: { EUR: { month: "3.99", year: "38.99" }, USD: { month: "3.99", year: "38.99" } }, maxSubscriptions: 300, until: "2027-03-31T22:00:00.000Z" };

const billing = (extra: Record<string, unknown>) => ({
  ok: true,
  billing: {
    plan: "PRO",
    interval: null,
    currency: null,
    status: null,
    currentPeriodEndsAt: null,
    cancelAt: null,
    pastDue: false,
    retentionGraceUntil: null,
    limits: { quotaBytes: 100_000_000_000, maxBlobBytes: 67_108_864, maxVaults: 100, maxPlugins: 20, historyRetentionDays: 365 },
    usage: { bytes: 143_200_000, vaults: 1 },
    ...extra,
  },
});

function session(respond: () => Response | Promise<Response>): { s: TrustSession; urls: string[] } {
  const urls: string[] = [];
  const s: TrustSession = {
    baseUrl: "https://api.example/",
    fetch: (async (url: string) => (urls.push(url), respond())) as typeof fetch,
    sessionHeaders: () => ({ authorization: "Bearer t" }),
    accountId: "acc",
    serverSessionId: "sid",
  };
  return { s, urls };
}

describe("sessionPlanLimits: GET /v1/billing's facts beside getRootState's", () => {
  it("serves the stored bytes, the free plan's limits and the founder offer as the server sends them", async () => {
    const { s, urls } = session(() => Response.json(billing({ freeLimits: FREE, founderOffer: OPEN })));
    expect(await sessionPlanLimits(s, transport)()).toEqual({
      pendingBudgetBytes: 1_073_741_824,
      maxBlobBytes: 67_108_864,
      maxFiles: null,
      liveFiles: 812,
      quotaBytes: 100_000_000_000,
      trialEndsAt: 1_000,
      usedBytes: 143_200_000,
      freeLimits: FREE,
      founderOffer: OPEN,
    });
    expect(urls).toEqual(["https://api.example/v1/billing"]);
    // A changed served value is what the host gets: nothing is hardcoded.
    const changed = session(() => Response.json(billing({ freeLimits: { ...FREE, maxFiles: 1000 }, founderOffer: { open: false } })));
    expect(await sessionPlanLimits(changed.s, transport)()).toMatchObject({ freeLimits: { maxFiles: 1000 }, founderOffer: { open: false } });
  });

  it("an older server (no freeLimits, no founderOffer): no free limits, the offer closed", async () => {
    const { s } = session(() => Response.json(billing({})));
    expect(await sessionPlanLimits(s, transport)()).toMatchObject({ usedBytes: 143_200_000, freeLimits: null, founderOffer: { open: false } });
  });

  it("a failed read is null, never a failed leadership", async () => {
    for (const respond of [() => new Response(null, { status: 503 }), () => Promise.reject(new Error("offline")), () => Response.json({ ok: false, code: "BILLING_UNAVAILABLE" })]) {
      const { s } = session(respond);
      expect(await sessionPlanLimits(s, transport)()).toMatchObject({ liveFiles: 812, usedBytes: null, freeLimits: null, founderOffer: null });
    }
  });
});

describe("the founder offer's served terms in words (Europe/Madrid)", () => {
  it("until is the exclusive end: 2027-03-31T22:00Z (1 April 00:00 in Madrid) makes 31 March the last day", () => {
    expect(founderLastDay("2027-03-31T22:00:00.000Z")).toBe("31 March 2027");
    // One moment later and 1 April is a day of the offer; an end at Madrid's midnight a day earlier, 30 March.
    expect(founderLastDay("2027-03-31T22:00:00.001Z")).toBe("1 April 2027");
    expect(founderLastDay("2027-03-30T22:00:00.000Z")).toBe("30 March 2027");
    expect(founderTerms(OPEN)).toBe("for the first 300 subscribers or until 31 March 2027, whichever comes first");
  });
});
