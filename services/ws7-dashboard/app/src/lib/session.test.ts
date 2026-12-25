import { afterEach, beforeEach, expect, test, vi } from "vitest";
import type { Session } from "../data/api";
import { L } from "../views/login.i18n";
import { askAgain, askUntilAnswered, authFrom, retryMs, type Auth } from "./session";

beforeEach(() => { vi.useFakeTimers(); });
afterEach(() => { vi.useRealTimers(); });

test("a page opened before WS-3 answers asks again, and ends in the console when there is no sign-in", () => {
  const early = authFrom({ ok: false, status: 502 });
  expect(early).toEqual({ state: "login", down: true });
  expect(askAgain(early)).toBe(true);
  const later = authFrom({ ok: false, status: 404 });
  expect(later).toEqual({ state: "in", session: null, rbac: false });
  expect(askAgain(later)).toBe(false);
});

test("an install with a sign-in keeps its form and is not asked again", () => {
  const a = authFrom({ ok: false, status: 401 });
  expect(a).toEqual({ state: "login", down: false });
  expect(askAgain(a)).toBe(false);
});

test("a valid session opens the console", () => {
  const session = { username: "a" } as unknown as Session;
  expect(authFrom({ ok: true, data: session })).toEqual({ state: "in", session, rbac: true });
});

/** Answers with these statuses in turn, then with the last one for ever. */
function server(...statuses: number[]) {
  const asked: number[] = [], states: Auth[] = [], t0 = Date.now();
  const me = async () => {
    const status = statuses[Math.min(asked.length, statuses.length - 1)];
    asked.push(Date.now() - t0);
    return { ok: false as const, status };
  };
  return { asked, states, stop: askUntilAnswered(me, (a) => states.push(a)) };
}

test("the pause grows from 2 s and never passes 10 s", () => {
  const pauses = Array.from({ length: 20 }, (_, n) => retryMs(n));
  expect(pauses[0]).toBe(2000);
  for (let n = 1; n < 20; n++) expect(pauses[n]).toBeGreaterThanOrEqual(pauses[n - 1]);
  expect(pauses[4]).toBeGreaterThan(pauses[0]);
  expect(pauses[19]).toBe(10_000);
  expect(retryMs(10_000)).toBe(10_000);
});

test("no answer, then 502, then no sign-in: waits, recovers by itself, and stops asking", async () => {
  const s = server(0, 502, 404);
  await vi.advanceTimersByTimeAsync(60_000);
  expect(s.states.map((a) => a.state)).toEqual(["login", "login", "in"]);
  expect(s.states[0]).toEqual({ state: "login", down: true });
  expect(s.asked).toEqual([0, 2000, 4500]);
});

test.each([401, 403, 429])("a refusal (%i) is an answer: asked once, not for ever", async (status) => {
  const s = server(status);
  await vi.advanceTimersByTimeAsync(3_600_000);
  expect(s.asked).toEqual([0]);
  expect(s.states).toEqual([{ state: "login", down: false }]);
});

test("a closed page stops asking", async () => {
  const s = server(502);
  await vi.advanceTimersByTimeAsync(2000);
  s.stop();
  await vi.advanceTimersByTimeAsync(60_000);
  expect(s.asked).toEqual([0, 2000]);
});

test("the waiting text says that it waits, and does not ask for a reload", () => {
  expect(L.en.downText).toMatch(/waiting/i);
  expect(L.de.downText).toMatch(/warten/i);
  expect(L.en.downText + L.de.downText).not.toMatch(/reload|laden/i);
});
