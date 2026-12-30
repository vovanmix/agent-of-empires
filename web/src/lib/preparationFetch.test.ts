// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { preparationFetch } from "./preparationFetch";

beforeEach(() => vi.useFakeTimers());
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it("waits beyond the initial window on correlated advancing heartbeats without reposting", async () => {
  const answer = Promise.withResolvers<Response>();
  let revision = 0;
  const fetch = vi.fn<typeof globalThis.fetch>().mockImplementation(async (url, init) => {
    if (init?.method === "POST") return answer.promise;
    expect(String(url)).toMatch(/^\/api\/preparations\//);
    return Response.json({
      epoch: "boot",
      profile: "default",
      operation: "/api/suggestions/start-batch",
      revision: ++revision,
    });
  });
  vi.stubGlobal("fetch", fetch);
  const waiting = preparationFetch("/api/suggestions/start-batch", { method: "POST" }, 60);
  await vi.advanceTimersByTimeAsync(180);
  const response = Response.json({ results: [] });
  answer.resolve(response);
  expect(await waiting).toBe(response);
  expect(fetch.mock.calls.filter(([, init]) => init?.method === "POST")).toHaveLength(1);
  expect(new Headers(fetch.mock.calls[0]![1]?.headers).get("AoE-Preparation-Key")).toBeTruthy();
  expect(vi.getTimerCount()).toBe(0);
});

it.each(["missing", "unrelated", "frozen"])("does not extend the quiet window for %s progress", async (kind) => {
  const fetch = vi.fn<typeof globalThis.fetch>().mockImplementation(async (_url, init) => {
    if (init?.method === "POST") return Promise.withResolvers<Response>().promise;
    if (kind === "missing") return new Response(null, { status: 404 });
    return Response.json({
      epoch: "boot",
      profile: "default",
      operation: kind === "unrelated" ? "/api/health" : "/api/sandbox/login",
      revision: 1,
    });
  });
  vi.stubGlobal("fetch", fetch);
  const result = preparationFetch("/api/sandbox/login", { method: "POST" }, 60).catch((e: unknown) => e);
  await vi.advanceTimersByTimeAsync(90);
  expect(await result).toMatchObject({ name: "TimeoutError" });
  expect(fetch.mock.calls.filter(([, init]) => init?.method === "POST")).toHaveLength(1);
  expect(fetch.mock.calls[0]![1]?.signal?.aborted).toBe(true);
});

it.each(["epoch", "profile"])("rejects a changed %s without sending the operation again", async (field) => {
  let revision = 0;
  vi.stubGlobal(
    "fetch",
    vi.fn<typeof globalThis.fetch>().mockImplementation(async (_url, init) => {
      if (init?.method === "POST") return Promise.withResolvers<Response>().promise;
      return Response.json({
        epoch: "boot",
        profile: "default",
        operation: "/api/sessions/s/ensure",
        revision: ++revision,
        ...(revision > 1 ? { [field]: "replacement" } : {}),
      });
    }),
  );
  const result = preparationFetch("/api/sessions/s/ensure", { method: "POST" }, 60).catch((e: unknown) => e);
  await vi.advanceTimersByTimeAsync(25);
  expect(await result).toMatchObject({
    message: "The server changed while preparing this request. Its outcome is unknown.",
  });
});

it("preserves caller cancellation and leaves non-preparation requests alone", async () => {
  const fetch = vi.fn<typeof globalThis.fetch>().mockResolvedValue(new Response(null));
  vi.stubGlobal("fetch", fetch);
  const controller = new AbortController();
  controller.abort();
  await expect(
    preparationFetch("/api/sessions/s/start", { method: "POST", signal: controller.signal }, 60),
  ).rejects.toMatchObject({ name: "AbortError" });
  expect(fetch).not.toHaveBeenCalled();
  const init = { method: "POST" };
  await preparationFetch("/api/sessions/s/stop", init, 60);
  expect(fetch).toHaveBeenCalledExactlyOnceWith("/api/sessions/s/stop", init);
});
