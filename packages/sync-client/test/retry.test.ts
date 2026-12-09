import { describe, expect, it } from "vitest";
import { reactionTo } from "../src/retry.js";

// retry.ts for the plan's growth limits (§12.6, §40.2). A commit's PLAN_LIMIT_EXCEEDED (FILES) never gets
// here in the runner (it is a definitive rejection of the creations, plan-limit.test.ts); this is the
// fallback for one the runner cannot read that way.

describe("reactionTo: growth limits", () => {
  it("PLAN_LIMIT_EXCEEDED waits for its condition (§12.6: never a retry loop) and lets deletes through", () => {
    expect(reactionTo({ code: "PLAN_LIMIT_EXCEEDED" }, 1)).toMatchObject({ kind: "hold", scope: "nonDeletes", delaySeconds: Infinity });
    expect(reactionTo({ code: "PLAN_LIMIT_EXCEEDED" }, 7)).toMatchObject({ kind: "hold", scope: "nonDeletes", delaySeconds: Infinity });
    expect(reactionTo({ code: "PLAN_LIMIT_EXCEEDED" }, 1, { deletesOnly: true }).kind).not.toBe("stop");
  });

  it("QUOTA_EXCEEDED keeps its rule (previous behavior)", () => {
    expect(reactionTo({ code: "QUOTA_EXCEEDED" }, 1)).toEqual({ kind: "hold", scope: "nonDeletes", code: "QUOTA_EXCEEDED", delaySeconds: Infinity });
    expect(reactionTo({ code: "QUOTA_EXCEEDED" }, 1, { deletesOnly: true })).toEqual({ kind: "hold", scope: "writes", code: "QUOTA_EXCEEDED", delaySeconds: Infinity });
  });
});
