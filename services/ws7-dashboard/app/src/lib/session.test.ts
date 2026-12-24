import { expect, test } from "vitest";
import type { Session } from "../data/api";
import { askAgain, authFrom } from "./session";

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
