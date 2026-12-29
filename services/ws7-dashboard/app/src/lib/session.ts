import type { Session } from "../data/api";

/* What the answer to /auth/me means for the page. */
export type Auth = { state: "checking" } | { state: "login"; error?: string; down?: boolean } | { state: "in"; session: Session | null; rbac: boolean };
type Me = { ok: true; data: Session } | { ok: false; status: number };

export function authFrom(r: Me): Auth {
  if (r.ok) return { state: "in", session: r.data, rbac: true };
  if (r.status === 404) return { state: "in", session: null, rbac: false }; // RBAC off: no auth backend
  if (r.status === 0) return { state: "in", session: null, rbac: false };   // unreachable: show the console, which says so
  return { state: "login", down: r.status >= 500 };                         // 5xx: nginx is up but WS-3 is not answering
}

/* While WS-3 does not answer, nobody knows yet whether this install has a sign-in at all. Ask again until it
   does; a page opened during `make demo` otherwise stayed on the sign-in form until it was reloaded. */
export const RETRY_MS = 2000;
export const askAgain = (a: Auth): boolean => a.state === "login" && !!a.down;
