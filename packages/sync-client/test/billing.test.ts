import { billingRoutes } from "@nodra/protocol";
import { describe, expect, it } from "vitest";
import { SyncBackendError, checkoutTarget, httpBilling } from "../src/index.js";

// ADR-017 from a client: which headers each billing call carries (§11.3: GET with the login only, the
// four POSTs with the device's capability), how answers and refusals come back, and the checkout origin
// check that keeps the app from navigating anywhere the server says (§39.3).

const BILLING = { plan: "PRO", interval: "YEAR", currency: "EUR", status: "active", currentPeriodEndsAt: null, cancelAt: null, pastDue: false, retentionGraceUntil: null, limits: { quotaBytes: 1, maxBlobBytes: 1, maxVaults: 10, maxPlugins: 100, historyRetentionDays: 90 }, usage: { bytes: 0, vaults: 1 } };

function client(answers: Array<{ status: number; body: unknown }>, refusalFixes = true) {
  const sent: Array<{ path: string; method: string; headers: Record<string, string>; body: unknown }> = [];
  let refusals = 0;
  const c = httpBilling({
    baseUrl: "https://api.nodra.test/",
    fetch: (async (url: string, init: RequestInit) => {
      sent.push({ path: url.replace("https://api.nodra.test", ""), method: init.method!, headers: init.headers as Record<string, string>, body: init.body === undefined ? undefined : JSON.parse(init.body as string) });
      const a = answers.shift()!;
      return new Response(JSON.stringify(a.body), { status: a.status });
    }) as unknown as typeof fetch,
    sessionHeaders: () => ({ authorization: "Bearer session" }),
    capabilityHeaders: async () => ({ authorization: "Bearer session", "nodra-write-capability": "token" }),
    onAuthRefusal: async () => (refusals++, refusalFixes),
  });
  return { c, sent, refusals: () => refusals };
}

describe("httpBilling: abandonedCheckout (odd/tasks/paid-signup-flow.md C1)", () => {
  it("a server that sends it: kept; a malformed one: refused", async () => {
    const { c } = client([
      { status: 200, body: { ok: true, billing: { ...BILLING, abandonedCheckout: { plan: "MAX", interval: "MONTH" } } } },
      { status: 200, body: { ok: true, billing: { ...BILLING, abandonedCheckout: { plan: "FREE", interval: "MONTH" } } } },
    ]);
    expect(await c.state()).toMatchObject({ ok: true, billing: { abandonedCheckout: { plan: "MAX", interval: "MONTH" } } });
    await expect(c.state()).rejects.toThrow();
  });
});

describe("httpBilling", () => {
  it("state with the session alone; checkout with the capability and the plan", async () => {
    const { c, sent } = client([
      { status: 200, body: { ok: true, billing: BILLING } },
      { status: 200, body: { ok: true, transactionId: "txn_1", checkoutUrl: "https://nodranotes.com/checkout?_ptxn=txn_1", currency: "EUR", amount: "58.99" } },
    ]);
    // A server from before S3 sends no withdrawableUntil: read as null; from before T8, no freeLimits (null) and no founderOffer (closed).
    expect(await c.state()).toEqual({ ok: true, billing: { ...BILLING, withdrawableUntil: null, abandonedCheckout: null, freeLimits: null, founderOffer: { open: false } } });
    expect(await c.checkout("PRO", "YEAR")).toMatchObject({ ok: true, transactionId: "txn_1" });
    expect(sent.map((s) => [s.method, s.path, s.headers["nodra-write-capability"] ?? null, s.body ?? null])).toEqual([
      ["GET", billingRoutes.state, null, null],
      ["POST", billingRoutes.checkout, "token", { plan: "PRO", interval: "YEAR" }],
    ]);
  });

  it("a billing code is an answer; a capability refusal gets one fresh proof, then throws", async () => {
    const { c, refusals } = client([
      { status: 200, body: { ok: false, code: "NO_SUBSCRIPTION" } },
      { status: 403, body: { error: "WRITE_CAPABILITY_REQUIRED" } },
      { status: 200, body: { ok: true } },
      { status: 403, body: { error: "SCOPE_REQUIRED" } },
      { status: 403, body: { error: "SCOPE_REQUIRED" } },
    ]);
    expect(await c.portal()).toEqual({ ok: false, code: "NO_SUBSCRIPTION" });
    expect(await c.keep()).toEqual({ ok: true });
    await expect(c.keep()).rejects.toMatchObject({ code: "SCOPE_REQUIRED", status: 403 });
    expect(refusals()).toBe(2);
  });

  it("S3: withdraw is a POST with the capability and no body to speak of; its billing code comes back", async () => {
    const { c, sent } = client([
      { status: 200, body: { ok: true } },
      { status: 200, body: { ok: false, code: "WITHDRAWAL_PERIOD_OVER" } },
    ]);
    expect(await c.withdraw()).toEqual({ ok: true });
    expect(await c.withdraw()).toEqual({ ok: false, code: "WITHDRAWAL_PERIOD_OVER" });
    expect(sent.map((s) => [s.method, s.path, s.headers["nodra-write-capability"] ?? null, s.body])).toEqual([
      ["POST", billingRoutes.withdraw, "token", {}],
      ["POST", billingRoutes.withdraw, "token", {}],
    ]);
  });

  it("a body that is not the protocol's throws BAD_RESPONSE", async () => {
    const { c } = client([{ status: 200, body: { ok: true, url: 5 } }]);
    await expect(c.portal()).rejects.toBeInstanceOf(SyncBackendError);
  });
});

describe("checkoutTarget", () => {
  it("opens only the configured checkout origin", () => {
    expect(checkoutTarget("https://nodranotes.com/checkout?_ptxn=txn_1", "https://nodranotes.com")).toBe("https://nodranotes.com/checkout?_ptxn=txn_1");
    expect(checkoutTarget("http://localhost:5174/checkout?_ptxn=txn_1", "http://localhost:5174")).toBe("http://localhost:5174/checkout?_ptxn=txn_1");
  });

  it("the check can fail: another origin, a look-alike host, http, or a script URL is refused", () => {
    for (const url of ["https://evil.example/checkout?_ptxn=txn_1", "https://nodranotes.com.evil.example/checkout", "http://nodranotes.com/checkout", "javascript:alert(1)", "not a url"])
      expect(() => checkoutTarget(url, "https://nodranotes.com"), url).toThrow(/BAD_CHECKOUT_URL/);
  });
});
