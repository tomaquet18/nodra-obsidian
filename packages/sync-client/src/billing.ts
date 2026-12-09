import * as P from "@nodra/protocol";
import type { z } from "zod";
import type { AccountContext } from "./account-ops.js";
import { SyncBackendError } from "./http-backend.js";
import { TrustError, trustedCapability, trustedIdentity } from "./trust.js";

// ADR-025 / §22 `BillingBackend` from a client: the plan and its subscription (login only), and the four
// operations that need this trusted device's TRUSTED_SECURITY capability (§11.3): checkout, change of
// plan, the customer portal, "keep my subscription" and "withdraw from contract". No payment data goes through here: checkout and
// the portal are Stripe's hosted pages, opened top level.
//
// A protocol answer (ok: false with a billing code) is returned as it is; a gateway refusal or a body
// that does not parse throws a `SyncBackendError`.

export interface BillingClient {
  state(): Promise<P.BillingStateResponse>;
  checkout(plan: P.BillingPlanRequest["plan"], interval: P.BillingPlanRequest["interval"]): Promise<P.CheckoutResponse>;
  changePlan(plan: P.BillingPlanRequest["plan"], interval: P.BillingPlanRequest["interval"]): Promise<P.BillingStateResponse>;
  portal(): Promise<P.PortalResponse>;
  keep(): Promise<P.KeepResponse>;
  /** S3: Withdraw from contract (within 14 days of the subscription's start). */
  withdraw(): Promise<P.WithdrawResponse>;
}

/** The refusals a fresh proof of possession can fix (§11.3), as in http-backend.ts. */
const AUTH_REFUSALS: ReadonlySet<string> = new Set(["WRITE_CAPABILITY_REQUIRED", "SCOPE_REQUIRED", "UNAUTHENTICATED"]);

export function httpBilling(o: {
  readonly baseUrl: string;
  readonly fetch: typeof fetch;
  /** The login session's headers: enough for `state`. */
  readonly sessionHeaders: () => Record<string, string> | Promise<Record<string, string>>;
  /** The session's plus a TRUSTED_SECURITY (or ACCOUNT_SECURITY) Write Capability Token. */
  readonly capabilityHeaders: () => Promise<Record<string, string>>;
  readonly onAuthRefusal?: (code: string) => Promise<boolean>;
}): BillingClient {
  const base = o.baseUrl.replace(/\/+$/, "");
  async function send<T>(method: "GET" | "POST", path: string, schema: z.ZodType<T>, body?: unknown): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      const headers = { ...(method === "GET" ? await o.sessionHeaders() : await o.capabilityHeaders()), ...(body === undefined ? {} : { "content-type": "application/json" }) };
      const res = await o.fetch(`${base}${path}`, { method, headers, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
      const json: unknown = await res.json().catch(() => null);
      if (!res.ok) {
        const e = P.ErrorBody.safeParse(json);
        const code = e.success ? e.data.error : null;
        if (code !== null && method === "POST" && attempt === 0 && AUTH_REFUSALS.has(code) && o.onAuthRefusal !== undefined && (await o.onAuthRefusal(code))) continue;
        throw new SyncBackendError(code ?? "BAD_RESPONSE", res.status);
      }
      const parsed = schema.safeParse(json);
      if (!parsed.success) throw new SyncBackendError("BAD_RESPONSE", res.status);
      return parsed.data;
    }
  }
  return {
    state: () => send("GET", P.billingRoutes.state, P.BillingStateResponse),
    checkout: (plan, interval) => send("POST", P.billingRoutes.checkout, P.CheckoutResponse, { plan, interval }),
    changePlan: (plan, interval) => send("POST", P.billingRoutes.changePlan, P.BillingStateResponse, { plan, interval }),
    portal: () => send("POST", P.billingRoutes.portal, P.PortalResponse, {}),
    keep: () => send("POST", P.billingRoutes.keep, P.KeepResponse, {}),
    withdraw: () => send("POST", P.billingRoutes.withdraw, P.WithdrawResponse, {}),
  };
}

/**
 * The billing client of this trusted device: its TRUSTED_SECURITY capability for the four operations.
 * `NOT_TRUSTED` if this installation holds no ACTIVE recipient for the account (ADR-017: "the vault app
 * always has a token when it shows the billing screen").
 */
export async function billingFromThisDevice(o: AccountContext): Promise<BillingClient> {
  const identity = await trustedIdentity(o);
  if (identity === null) throw new TrustError("NOT_TRUSTED", "this installation is not a trusted device of the account");
  const capability = trustedCapability(o, identity);
  return httpBilling({
    baseUrl: o.baseUrl,
    fetch: o.fetch,
    sessionHeaders: o.sessionHeaders,
    capabilityHeaders: () => capability.headers(),
    onAuthRefusal: (code) => capability.onAuthRefusal(code),
  });
}

/**
 * §39.3 / ADR-017 section 3: the app navigates (top level, same tab) only to the configured checkout
 * origin over https; anything else the server answered is refused, never opened. Returns the URL to open.
 */
export function checkoutTarget(checkoutUrl: string, allowedOrigin: string): string {
  let u: URL;
  try {
    u = new URL(checkoutUrl);
  } catch {
    throw new SyncBackendError("BAD_CHECKOUT_URL");
  }
  if (u.origin !== new URL(allowedOrigin).origin || (u.protocol !== "https:" && u.hostname !== "localhost")) throw new SyncBackendError("BAD_CHECKOUT_URL");
  return u.toString();
}
