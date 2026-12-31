import { afterEach, expect, it, vi } from "vitest";
import { ApiError, request } from "../src/api";

afterEach(() => vi.unstubAllGlobals());

it("keeps Problem Details fields and the Retry-After header", async () => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json(
    { ok: false, detail: "Wait before trying again.", code: "rate_limited", role: "operator" },
    { status: 429, headers: { "Content-Type": "application/problem+json", "Retry-After": "7" } },
  )));

  const response = request("audit");
  await expect(response).rejects.toBeInstanceOf(ApiError);
  await expect(response).rejects.toMatchObject({
    message: "Wait before trying again.", status: 429, code: "rate_limited",
    retryAfter: 7, extra: { role: "operator", retry_after: 7 },
  });
});

it("reports a lost mutation response as unknown and retains its operation ID", async () => {
  const fetch = vi.fn().mockRejectedValue(new TypeError("disconnected"));
  vi.stubGlobal("fetch", fetch);
  const response = request("commit", { instance: "a".repeat(32), body: { generation: "901" } });

  await expect(response).rejects.toMatchObject({ code: "outcome_unknown", operationId: expect.stringMatching(/^[a-f0-9]{32}$/) });
  expect(fetch).toHaveBeenCalledExactlyOnceWith("/api/v1/operations", expect.objectContaining({
    method: "POST", headers: expect.objectContaining({ "X-Requested-With": "lapis-webui" }),
  }));
});

it("rejects an unscoped mutation before sending it", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  await expect(request("commit", { body: { generation: "901" } }))
    .rejects.toMatchObject({ status: 409, code: "instance_required" });
  expect(fetch).not.toHaveBeenCalled();
});
