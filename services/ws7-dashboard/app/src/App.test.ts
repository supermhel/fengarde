import { afterEach, expect, test, vi } from "vitest";

/* React without a page: state lives here, effects run when the test says so. Enough for App(), which only chooses what
   to show. */
const hooks = vi.hoisted(() => ({ state: undefined as unknown, effects: [] as (() => void | (() => void))[] }));
vi.mock("react", async (original) => ({
  ...(await original<typeof import("react")>()),
  useState: (first: unknown) => {
    hooks.state ??= first;
    return [hooks.state, (next: unknown) => { hooks.state = typeof next === "function" ? next(hooks.state) : next; }];
  },
  useEffect: (run: () => void) => { hooks.effects.push(run); },
  useCallback: (f: unknown) => f,
}));

import { App } from "./App";
import { api } from "./data/api";
import { ConsoleProvider } from "./store";
import { Login } from "./views/Login";

const shown = () => (App() as { type: unknown } | null)?.type;

afterEach(() => { vi.unstubAllGlobals(); });

test("the console stays while the session is unknown and gives way to the sign-in page when it has ended", async () => {
  let me = 200;
  vi.stubGlobal("window", { clearTimeout, setTimeout });
  vi.stubGlobal("fetch", async (path: string) =>
    new Response(JSON.stringify({ username: "ana" }), { status: path === "/api/auth/me" ? me : 401 }));
  expect(shown()).toBeUndefined();
  const cleanups = hooks.effects.splice(0).map((run) => run());
  await vi.waitFor(() => expect(shown()).toBe(ConsoleProvider));

  me = 503; // the session store is away
  await api.rules();
  expect(shown()).toBe(ConsoleProvider);

  me = 401;
  await api.rules();
  expect(shown()).toBe(Login);
  cleanups.forEach((c) => c?.());
});
