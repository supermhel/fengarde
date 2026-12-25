import type { Session } from "../data/api";

/* What the answer to /auth/me means for the page. */
export type Auth = { state: "checking" } | { state: "login"; error?: string; down?: boolean } | { state: "in"; session: Session | null; rbac: boolean };
type Me = { ok: true; data: Session } | { ok: false; status: number };

export function authFrom(r: Me): Auth {
  if (r.ok) return { state: "in", session: r.data, rbac: true };
  if (r.status === 404) return { state: "in", session: null, rbac: false }; // RBAC off: no auth backend
  // No answer at all, or nginx is up and WS-3 is not (5xx). Neither says whether there is a sign-in, so the
  // console is not opened on it: on an install with one, it would show nothing but errors until a reload.
  return { state: "login", down: r.status === 0 || r.status >= 500 };
}

/* While WS-3 does not answer, nobody knows yet whether this install has a sign-in at all. Ask again until it
   does; a page opened during `make demo` otherwise stayed on the sign-in form until it was reloaded. Any real
   answer ends it, a refusal (401, 403) too. */
export const askAgain = (a: Auth): boolean => a.state === "login" && !!a.down;

/** The pause after the n-th question without an answer (from 0): 2 s, each a quarter longer, at most 10 s. */
export const retryMs = (n: number): number => Math.min(10_000, Math.round(2000 * 1.25 ** n));

/** Asks until there is an answer and reports every state on the way. Returns the stop function. */
export function askUntilAnswered(me: () => Promise<Me>, report: (a: Auth, r: Me) => void): () => void {
  let timer: ReturnType<typeof setTimeout> | undefined, gone = false;
  const ask = async (n: number) => {
    const r = await me();
    if (gone) return;
    const a = authFrom(r);
    report(a, r);
    if (askAgain(a)) timer = setTimeout(() => ask(n + 1), retryMs(n));
  };
  ask(0);
  return () => { gone = true; clearTimeout(timer); };
}
