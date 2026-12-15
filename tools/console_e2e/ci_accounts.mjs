// Creates the analyst and read_only test accounts that check.mjs and mfa.mjs sign in with, on a stack whose
// WS-3 runs with RBAC on. Used by CI job container-smoke; works the same on a local stack.
// Reads the same env file as the other scripts (FENGARDE_ENV_FILE, default infra/.env.local-test): the admin
// account must already exist (WS-3 creates `admin` from FENGARDE_ADMIN_PASSWORD), the analyst and read_only
// user names and passwords are created as written there. Nothing is printed but user names and HTTP statuses.
// Usage: node ci_accounts.mjs
import { BASE, creds, launch, login } from "./lib.mjs";

const C = creds();
for (const [role, pair] of Object.entries(C)) {
  if (!pair[0] || !pair[1]) throw new Error(`env file is missing the ${role} user or password`);
}
const browser = await launch();
let failed = 0;
try {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await login(page, C.admin);
  const csrf = (await (await page.request.get(`${BASE}/api/auth/me`)).json()).csrf_token;
  for (const [key, role] of [["analyst", "analyst"], ["readonly", "read_only"]]) {
    const [username, password] = C[key];
    const r = await page.request.post(`${BASE}/api/triage/users`, {
      data: { username, password, role }, headers: { "X-CSRF-Token": csrf },
    });
    // 409: the account exists already (a re-run on the same stack); anything else but 201 is a failure.
    const ok = r.status() === 201 || r.status() === 409;
    if (!ok) failed++;
    console.log(`${ok ? "[ok]  " : "[FAIL]"} ${role} account ${username}: HTTP ${r.status()}`);
  }
  await ctx.close();
} finally {
  await browser.close();
}
process.exit(failed ? 1 : 0);
