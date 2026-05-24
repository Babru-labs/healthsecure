import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";

import { ApiError, apiFetch } from "@/lib/api/client";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("apiFetch", () => {
  it("throws an ApiError carrying the status and the API's detail code", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ detail: "email_taken" }), {
          status: 409,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );

    await expect(
      apiFetch("/signup", {
        method: "POST",
        body: {},
        schema: z.object({}),
        skipAuth: true,
      }),
    ).rejects.toMatchObject({
      name: "ApiError",
      status: 409,
      code: "email_taken",
    });

    expect(
      (
        await apiFetch("/signup", {
          method: "POST",
          body: {},
          schema: z.object({}),
          skipAuth: true,
        }).catch((e) => e)
      ) instanceof ApiError,
    ).toBe(true);
  });
});
